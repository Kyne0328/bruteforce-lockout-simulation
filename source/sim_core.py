"""SimPy discrete-event engine for the FarmDashr brute-force login simulation.

Login arrivals are SimPy processes. Each login request competes for a limited
``simpy.Resource`` (the authentication server). Queueing, service, progressive
delay, and policy state changes are recorded in the same event trace used by the
Streamlit dashboard. Time-average queue length and server utilization are
accumulated as area-under-the-curve statistics, sampled at every state change.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple
import itertools

import numpy as np
import pandas as pd
import simpy
from scipy.stats import t as t_dist


SHORT = {
    "A. Baseline source throttle": "A. Baseline",
    "B1. Account lockout after 3 fails": "B1. Lockout 3",
    "B2. Account lockout after 5 fails": "B2. Lockout 5",
    "C. Improved source throttle + delay + alert": "C. Improved",
}

EVENT_ORDER = [
    "Arrival",
    "Queue",
    "Service Start",
    "Service Complete",
    "Rejected",
    "Delay",
    "Policy Response",
]


@dataclass(frozen=True)
class SimParams:
    horizon_seconds: float = 24 * 3600
    server_capacity: int = 3
    attacker_interval: float = 1.0
    legit_interval: float = 30 * 60
    legit_success_prob: float = 0.97
    proc_mean: float = 0.20
    proc_std: float = 0.05


def default_policies(
    baseline_threshold: int = 20,
    baseline_window: float = 60,
    baseline_block: float = 60,
    lockout_b1: int = 3,
    lockout_b2: int = 5,
    lock_seconds: float = 15 * 60,
    improved_threshold: int = 10,
    improved_window: float = 5 * 60,
    improved_block: float = 5 * 60,
    improved_alert_at: int = 5,
    improved_delay_after: int = 3,
    improved_delay_seconds: float = 5,
) -> List[Dict]:
    improved_alert_at = max(1, min(int(improved_alert_at), int(improved_threshold)))
    return [
        {
            "name": "A. Baseline source throttle",
            "type": "source_throttle",
            "threshold": int(baseline_threshold),
            "window": float(baseline_window),
            "block_seconds": float(baseline_block),
        },
        {
            "name": "B1. Account lockout after 3 fails",
            "type": "account_lockout",
            "threshold": int(lockout_b1),
            "lock_seconds": float(lock_seconds),
        },
        {
            "name": "B2. Account lockout after 5 fails",
            "type": "account_lockout",
            "threshold": int(lockout_b2),
            "lock_seconds": float(lock_seconds),
        },
        {
            "name": "C. Improved source throttle + delay + alert",
            "type": "source_plus_delay",
            "threshold": int(improved_threshold),
            "window": float(improved_window),
            "block_seconds": float(improved_block),
            "alert_at": int(improved_alert_at),
            "delay_after": int(improved_delay_after),
            "delay_seconds": float(improved_delay_seconds),
        },
    ]


def processing_time(rng: np.random.Generator, p: SimParams) -> float:
    if p.proc_std <= 0:
        return max(0.001, float(p.proc_mean))
    return max(0.001, float(rng.normal(p.proc_mean, p.proc_std)))


def fmt_time(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def actor_label(actor: str) -> str:
    if actor == "legit":
        return "Legitimate User"
    if actor == "attacker":
        return "Attacker"
    return "System"


def run_simulation(
    policy: Dict,
    seed: int,
    p: SimParams,
    collect_log: bool = False,
    max_log_events: int = 500,
) -> Dict:
    rng = np.random.default_rng(seed)
    horizon = float(p.horizon_seconds)
    capacity = max(1, int(p.server_capacity))

    env = simpy.Environment()
    server = simpy.Resource(env, capacity=capacity)
    request_counter = itertools.count(1)

    state = {
        "account_fails": 0,
        "account_locked_until": 0.0,
        "fail_times": {"attacker": [], "legit": []},
        "blocked_until": {"attacker": 0.0, "legit": 0.0},
        "consecutive": {"attacker": 0, "legit": 0},
    }

    metrics = {
        "attacker_attempts": 0,
        "attacker_processed": 0,
        "attacker_blocked": 0,
        "legit_attempts": 0,
        "legit_success": 0,
        "legit_blocked": 0,
        "account_lockouts": 0,
        "source_blocks": 0,
        "alerts": 0,
        "processed_total": 0,
    }

    # Time-average tracking. ``qlen`` and ``busy`` are mirrored here (rather than
    # read from the Resource) so that area is accumulated with the *old* value
    # right before each state change, exactly at the moment it changes.
    track = {
        "last_time": 0.0,
        "queue_area": 0.0,
        "busy_area": 0.0,
        "qlen": 0,
        "busy": 0,
        "max_queue": 0,
    }
    waits: List[float] = []
    service_times: List[float] = []
    log_rows: List[Dict] = []

    def policy_state(now: float) -> str:
        if policy["type"] == "account_lockout" and now < state["account_locked_until"]:
            return "Account Locked"
        blocked_sources = []
        if now < state["blocked_until"]["attacker"]:
            blocked_sources.append("Attacker Source Blocked")
        if now < state["blocked_until"]["legit"]:
            blocked_sources.append("User Source Blocked")
        if blocked_sources:
            return ", ".join(blocked_sources)
        return "Normal"

    def log(now: float, actor: str, event_type: str, event: str, result: str, request_id: object = "") -> None:
        if collect_log and len(log_rows) < max_log_events:
            log_rows.append({
                "Time": fmt_time(now),
                "Seconds": round(float(now), 3),
                # Stored as a string so the column has one Arrow-friendly dtype:
                # login events carry an integer id, system events carry "".
                "Request ID": "" if request_id == "" else str(request_id),
                "Actor": actor_label(actor),
                "Event Type": event_type,
                "Event": event,
                "Queue Length": track["qlen"],
                "Server Busy": track["busy"],
                "Server Capacity": capacity,
                "Policy State": policy_state(now),
                "Result": result,
                "Policy": SHORT.get(policy["name"], policy["name"]),
            })

    def update_areas(now: float) -> None:
        dt = max(0.0, now - track["last_time"])
        track["queue_area"] += track["qlen"] * dt
        track["busy_area"] += track["busy"] * dt
        track["last_time"] = now

    def is_blocked(now: float, actor: str) -> Tuple[bool, str]:
        if policy["type"] == "account_lockout" and now < state["account_locked_until"]:
            return True, "Rejected because the account is currently locked"
        if policy["type"] in ("source_throttle", "source_plus_delay") and now < state["blocked_until"][actor]:
            return True, "Rejected because this source is currently blocked"
        return False, ""

    def handle_wrong_password(now: float, actor: str) -> str:
        state["consecutive"][actor] += 1
        if actor == "attacker":
            metrics["attacker_processed"] += 1

        if policy["type"] == "account_lockout":
            state["account_fails"] += 1
            if state["account_fails"] >= policy["threshold"]:
                state["account_locked_until"] = now + policy["lock_seconds"]
                state["account_fails"] = 0
                metrics["account_lockouts"] += 1
                metrics["alerts"] += 1
                log(now, "system", "Policy Response", "Account lockout triggered", f"Account locked until {fmt_time(state['account_locked_until'])}")
                return "Wrong password; account lockout triggered"
            return f"Wrong password; account failure counter = {state['account_fails']}"

        window = float(policy["window"])
        state["fail_times"][actor].append(now)
        recent = [t for t in state["fail_times"][actor] if t >= now - window]
        state["fail_times"][actor] = recent

        alert_text = ""
        if policy["type"] == "source_plus_delay" and len(recent) == policy.get("alert_at", 999999):
            metrics["alerts"] += 1
            alert_text = "; admin alert generated"
            log(now, "system", "Policy Response", "Admin alert generated", f"{actor_label(actor)} reached {len(recent)} recent failed attempts")

        if len(recent) >= policy["threshold"]:
            state["blocked_until"][actor] = now + policy["block_seconds"]
            state["fail_times"][actor] = []
            state["consecutive"][actor] = 0
            metrics["source_blocks"] += 1
            log(now, "system", "Policy Response", "Source block triggered", f"{actor_label(actor)} source blocked until {fmt_time(state['blocked_until'][actor])}")
            return "Wrong password; source block triggered" + alert_text
        return f"Wrong password; recent failures = {len(recent)}" + alert_text

    def login(actor: str, correct: bool, service_time: float, req_id: int):
        """SimPy process for a single login request: queue, serve, resolve."""
        now = env.now
        log(now, actor, "Arrival", "Login attempt arrived", "Password submitted", req_id)

        blocked, reason = is_blocked(now, actor)
        if blocked:
            if actor == "legit":
                metrics["legit_blocked"] += 1
            else:
                metrics["attacker_blocked"] += 1
            log(now, actor, "Rejected", "Attempt rejected before authentication", reason, req_id)
            return

        if policy["type"] == "source_plus_delay" and state["consecutive"][actor] >= policy["delay_after"]:
            log(now, actor, "Delay", "Progressive delay applied", f"Request delayed {policy['delay_seconds']:.1f} seconds before queue entry", req_id)
            yield env.timeout(policy["delay_seconds"])

        # Enter the authentication queue. ``qlen`` counts only requests that
        # actually have to wait (all servers busy); a request that finds a free
        # server is served immediately and never joins the queue, so Max Queue
        # reads 0 under no contention instead of catching a zero-length transient.
        must_wait = server.count >= capacity
        if must_wait:
            update_areas(env.now)
            track["qlen"] += 1
            track["max_queue"] = max(track["max_queue"], track["qlen"])
        log(
            env.now, actor, "Queue", "Request entered authentication queue",
            "Waiting for available authentication-server capacity" if must_wait
            else "Authentication server available; no queue wait",
            req_id,
        )

        with server.request() as slot:
            enter_time = env.now
            yield slot  # wait (only if needed) for free server capacity

            # Capacity acquired: leave the queue (if it was waiting), begin service.
            update_areas(env.now)
            if must_wait:
                track["qlen"] -= 1
            track["busy"] += 1
            wait = env.now - enter_time
            waits.append(wait)
            service_times.append(service_time)
            log(env.now, actor, "Service Start", "Authentication service started", f"Waited {wait:.3f} seconds before processing", req_id)

            yield env.timeout(service_time)

            # Service complete: release capacity and resolve the attempt.
            update_areas(env.now)
            track["busy"] -= 1
            metrics["processed_total"] += 1
            if correct:
                metrics["legit_success"] += 1
                state["consecutive"][actor] = 0
                if policy["type"] == "account_lockout":
                    state["account_fails"] = 0
                log(env.now, actor, "Service Complete", "Authentication completed", "Password correct; login successful", req_id)
            else:
                result = handle_wrong_password(env.now, actor)
                log(env.now, actor, "Service Complete", "Authentication completed", result, req_id)

    def arrivals(actor: str):
        """SimPy process generating a Poisson stream of login attempts."""
        interval = p.attacker_interval if actor == "attacker" else p.legit_interval
        if interval <= 0:
            return
        while True:
            yield env.timeout(float(rng.exponential(interval)))
            if env.now > horizon:
                return
            if actor == "attacker":
                metrics["attacker_attempts"] += 1
            else:
                metrics["legit_attempts"] += 1
            correct = bool(actor == "legit" and rng.random() < p.legit_success_prob)
            service_time = processing_time(rng, p)
            env.process(login(actor, correct, service_time, next(request_counter)))

    env.process(arrivals("attacker"))
    env.process(arrivals("legit"))
    env.run(until=horizon)
    update_areas(horizon)

    legit_attempts = max(metrics["legit_attempts"], 1)
    hours = max(horizon / 3600, 1e-9)

    out = dict(metrics)
    out.update({
        "legit_success_rate": metrics["legit_success"] / legit_attempts,
        "legit_block_rate": metrics["legit_blocked"] / legit_attempts,
        "avg_wait_time": float(np.mean(waits)) if waits else 0.0,
        "avg_queue_length": track["queue_area"] / horizon if horizon > 0 else 0.0,
        "max_queue_length": int(track["max_queue"]),
        "throughput_per_hour": metrics["processed_total"] / hours,
        "server_utilization": track["busy_area"] / (capacity * horizon) if horizon > 0 else 0.0,
        "avg_processing_time": float(np.mean(service_times)) if service_times else 0.0,
        "event_log": pd.DataFrame(log_rows),
    })
    return out


METRICS = [
    "legit_success_rate",
    "legit_block_rate",
    "attacker_processed",
    "account_lockouts",
    "source_blocks",
    "alerts",
    "avg_wait_time",
    "avg_queue_length",
    "max_queue_length",
    "throughput_per_hour",
    "server_utilization",
    "avg_processing_time",
]


def ci95(values) -> float:
    x = np.asarray(values, dtype=float)
    n = len(x)
    if n < 2:
        return 0.0
    return float(t_dist.ppf(0.975, n - 1) * x.std(ddof=1) / np.sqrt(n))


def run_sweep(
    p: SimParams,
    policies: List[Dict],
    replications: int = 20,
    base_seed: int = 2026,
    progress: Optional[Callable[[int, int], None]] = None,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    rows = []
    total = int(replications) * len(policies)
    done = 0
    for r in range(int(replications)):
        for policy in policies:
            m = run_simulation(policy, int(base_seed) + r, p, collect_log=False)
            row = {"policy": policy["name"], "replication": r + 1}
            for key in METRICS:
                row[key] = m[key]
            rows.append(row)
            done += 1
            if progress is not None:
                progress(done, total)
    results = pd.DataFrame(rows)

    summary_rows = []
    for policy in policies:
        g = results[results["policy"] == policy["name"]]
        row = {"policy": policy["name"]}
        for key in METRICS:
            row[key] = float(g[key].mean())
            row[key + "_ci"] = ci95(g[key])
        summary_rows.append(row)
    return results, pd.DataFrame(summary_rows)


def event_log_df(policy: Dict, seed: int, p: SimParams, max_events: int = 500) -> pd.DataFrame:
    df = run_simulation(policy, seed, p, collect_log=True, max_log_events=max_events)["event_log"]
    if df.empty:
        return pd.DataFrame(columns=[
            "Time", "Seconds", "Request ID", "Actor", "Event Type", "Event", "Queue Length",
            "Server Busy", "Server Capacity", "Policy State", "Result", "Policy"
        ])
    return df


def combined_table(summary: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for _, r in summary.iterrows():
        rows.append({
            "Policy": SHORT.get(r.policy, r.policy),
            "Legitimate Success": f"{r.legit_success_rate * 100:.1f}%",
            "Legitimate Blocked": f"{r.legit_block_rate * 100:.1f}%",
            "Attacker Attempts": f"{r.attacker_processed:,.0f}",
            "Lockouts": f"{r.account_lockouts:,.0f}",
            "Source Blocks": f"{r.source_blocks:,.0f}",
            "Alerts": f"{r.alerts:,.0f}",
            "Throughput/hr": f"{r.throughput_per_hour:,.1f}",
            "Avg Wait (s)": f"{r.avg_wait_time:.4f}",
            "Avg Queue": f"{r.avg_queue_length:.4f}",
            "Max Queue": f"{r.max_queue_length:.0f}",
            "Utilization": f"{r.server_utilization * 100:.2f}%",
            "Processing (s)": f"{r.avg_processing_time:.4f}",
        })
    return pd.DataFrame(rows)


def headline(summary: pd.DataFrame) -> Dict[str, float]:
    names = list(summary["policy"])

    def row(prefix: str):
        for name in names:
            if name.startswith(prefix):
                return summary[summary["policy"] == name].iloc[0]
        return summary.iloc[0]

    rows = [row("A."), row("B1."), row("B2."), row("C.")]
    usable = [r for r in rows if r.legit_success_rate >= 0.90]
    best = min(usable, key=lambda r: r.attacker_processed) if usable else min(rows, key=lambda r: r.attacker_processed)
    return {
        "recommended_policy": SHORT.get(best.policy, best.policy),
        "legit_success_rate": float(best.legit_success_rate),
        "legit_block_rate": float(best.legit_block_rate),
        "attacker_processed": float(best.attacker_processed),
        "alerts": float(best.alerts),
    }


if __name__ == "__main__":
    params = SimParams(horizon_seconds=3600)
    policies = default_policies()
    results, summary = run_sweep(params, policies, replications=3, base_seed=2026)
    print(combined_table(summary).to_string(index=False))
    print(event_log_df(policies[-1], 2026, params, max_events=20).to_string(index=False))
