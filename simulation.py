"""
CSE10 Modeling and Simulation
Phase 3 Simulation Core Development
Project: Brute Force Login Attacks & Account Lockout Policy

This module implements the isolated discrete-event simulation described in the
Phase 3 plan. It does not attack FarmDashr or Firebase Auth. FarmDashr is the
context system; local bcrypt benchmark statistics are used as the simulated
login-processing-time distribution.
"""

import argparse
import csv
import math
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import numpy as np

try:
    import simpy  # type: ignore
    SIMPY_BACKEND = "official-simpy"
except ModuleNotFoundError:  # pragma: no cover - used only in constrained environments
    import simpy_fallback as simpy  # type: ignore
    SIMPY_BACKEND = "local-fallback"

import phase2_config as cfg

random.seed(42)
random_seed_initialized = True


@dataclass
class AccountState:
    """State for the one targeted account in the simulation."""

    failure_count: int = 0
    is_locked: bool = False
    locked_until: float = 0.0


@dataclass
class RunMetrics:
    """Metric collectors for one scenario/replication run."""

    scenario: str
    replication: int
    queue_wait_times_s: List[float] = field(default_factory=list)
    attacker_attempts_processed: int = 0
    legit_attempts_processed: int = 0
    attacker_attempts_blocked: int = 0
    legit_attempts_blocked: int = 0
    alert_count: int = 0
    lockout_event_count: int = 0
    first_lockout_time_s: float = math.nan

    def to_result_row(self) -> Dict[str, object]:
        if self.queue_wait_times_s:
            mean_queue_wait_ms = float(np.mean(self.queue_wait_times_s) * 1000.0)
        else:
            mean_queue_wait_ms = 0.0

        return {
            "scenario": self.scenario,
            "replication": self.replication,
            "mean_queue_wait_ms": mean_queue_wait_ms,
            "attacker_attempts_processed": self.attacker_attempts_processed,
            "legit_attempts_processed": self.legit_attempts_processed,
            "attacker_attempts_blocked": self.attacker_attempts_blocked,
            "legit_attempts_blocked": self.legit_attempts_blocked,
            "alert_count": self.alert_count,
            "lockout_event_count": self.lockout_event_count,
            "first_lockout_time_s": self.first_lockout_time_s,
        }


def make_rngs(replication_index: int) -> Tuple[np.random.RandomState, np.random.RandomState, np.random.RandomState]:
    """Create the three independent RandomState streams required by the plan."""

    rng_arrival = np.random.RandomState(cfg.ARRIVAL_SEED_BASE + replication_index)
    rng_proc = np.random.RandomState(cfg.PROCESSING_SEED_BASE + replication_index)
    rng_legit = np.random.RandomState(cfg.LEGITIMATE_SEED_BASE + replication_index)
    return rng_arrival, rng_proc, rng_legit


def sample_t_proc(rng_proc: np.random.RandomState) -> float:
    """Sample clamped login-processing time: max(0.001, N(mu, sigma^2))."""

    return max(cfg.T_PROC_MIN_SECONDS, float(rng_proc.normal(cfg.T_PROC_MU_SECONDS, cfg.T_PROC_SIGMA_SECONDS)))


def unlock_if_expired(account: AccountState, now: float) -> None:
    """Reset lockout state once the temporary lockout window has expired."""

    if account.is_locked and now >= account.locked_until:
        account.is_locked = False
        account.failure_count = 0
        account.locked_until = 0.0


def attack_interarrival_seconds(scenario_config: Dict[str, object], rng_arrival: np.random.RandomState) -> float:
    arrival_type = scenario_config["attack_arrival_type"]
    if arrival_type == "fixed":
        return float(scenario_config["attack_interval_seconds"])
    if arrival_type == "poisson":
        lambda_per_second = float(scenario_config["attack_lambda_per_second"])
        return float(rng_arrival.exponential(1.0 / lambda_per_second))
    raise ValueError(f"Unknown attack arrival type: {arrival_type!r}")


def process_login_request(
    env: simpy.Environment,
    server: simpy.Resource,
    account: AccountState,
    metrics: RunMetrics,
    rng_proc: np.random.RandomState,
    actor: str,
    lockout_threshold: float,
):
    """Queue and process a login request that passed the pre-queue lockout check."""

    arrival_time = float(env.now)
    with server.request() as request:
        yield request
        queue_wait_s = float(env.now) - arrival_time
        if queue_wait_s < 0:
            raise RuntimeError(f"Negative queue wait detected: {queue_wait_s}")
        metrics.queue_wait_times_s.append(queue_wait_s)

        yield env.timeout(sample_t_proc(rng_proc))

        if actor == "attacker":
            metrics.attacker_attempts_processed += 1
            account.failure_count += 1

            if account.failure_count == lockout_threshold:
                account.is_locked = True
                account.locked_until = float(env.now) + cfg.LOCKOUT_DURATION_SECONDS
                metrics.lockout_event_count += 1
                metrics.alert_count += 1
                if math.isnan(metrics.first_lockout_time_s):
                    metrics.first_lockout_time_s = float(env.now)
        elif actor == "legitimate":
            metrics.legit_attempts_processed += 1
        else:
            raise ValueError(f"Unknown actor: {actor!r}")


def attacker_process(
    env: simpy.Environment,
    server: simpy.Resource,
    account: AccountState,
    metrics: RunMetrics,
    scenario_config: Dict[str, object],
    rng_arrival: np.random.RandomState,
    rng_proc: np.random.RandomState,
):
    """Automated brute-force process: attempts continue blindly through lockout periods."""

    lockout_threshold = float(scenario_config["lockout_threshold"])
    while True:
        yield env.timeout(attack_interarrival_seconds(scenario_config, rng_arrival))
        unlock_if_expired(account, float(env.now))

        if account.is_locked:
            metrics.attacker_attempts_blocked += 1
            continue

        env.process(
            process_login_request(
                env=env,
                server=server,
                account=account,
                metrics=metrics,
                rng_proc=rng_proc,
                actor="attacker",
                lockout_threshold=lockout_threshold,
            )
        )


def legitimate_user_process(
    env: simpy.Environment,
    server: simpy.Resource,
    account: AccountState,
    metrics: RunMetrics,
    rng_legit: np.random.RandomState,
    rng_proc: np.random.RandomState,
    lockout_threshold: float,
):
    """Low-frequency legitimate login process with always-valid credentials."""

    while True:
        yield env.timeout(float(rng_legit.exponential(cfg.LEGITIMATE_USER_MEAN_INTERARRIVAL_SECONDS)))
        unlock_if_expired(account, float(env.now))

        if account.is_locked:
            metrics.legit_attempts_blocked += 1
            continue

        env.process(
            process_login_request(
                env=env,
                server=server,
                account=account,
                metrics=metrics,
                rng_proc=rng_proc,
                actor="legitimate",
                lockout_threshold=lockout_threshold,
            )
        )


def run_replication(scenario: str, replication: int) -> Dict[str, object]:
    """Run one scenario/replication and return one CSV-compatible result row."""

    if scenario not in cfg.SCENARIOS:
        raise ValueError(f"Unknown scenario {scenario!r}. Expected one of {sorted(cfg.SCENARIOS)}")
    if replication < 0:
        raise ValueError("replication must be non-negative")

    scenario_config = cfg.SCENARIOS[scenario]
    rng_arrival, rng_proc, rng_legit = make_rngs(replication)

    env = simpy.Environment()
    server = simpy.Resource(env, capacity=cfg.LOGIN_SERVER_CAPACITY)
    account = AccountState()
    metrics = RunMetrics(scenario=scenario, replication=replication)

    env.process(attacker_process(env, server, account, metrics, scenario_config, rng_arrival, rng_proc))
    env.process(
        legitimate_user_process(
            env=env,
            server=server,
            account=account,
            metrics=metrics,
            rng_legit=rng_legit,
            rng_proc=rng_proc,
            lockout_threshold=float(scenario_config["lockout_threshold"]),
        )
    )
    env.run(until=cfg.SIMULATION_HORIZON_SECONDS)

    row = metrics.to_result_row()
    return {column: row[column] for column in cfg.RESULT_COLUMNS}


def run_scenarios(scenarios: Optional[Iterable[str]] = None, replications: int = cfg.REPLICATIONS_PER_SCENARIO) -> List[Dict[str, object]]:
    selected_scenarios = list(scenarios) if scenarios is not None else list(cfg.SCENARIOS.keys())
    rows: List[Dict[str, object]] = []
    for scenario in selected_scenarios:
        for replication in range(replications):
            rows.append(run_replication(scenario, replication))
    return rows


def write_results_csv(rows: List[Dict[str, object]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=cfg.RESULT_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 3 brute-force lockout simulation.")
    parser.add_argument(
        "--scenario",
        choices=sorted(cfg.SCENARIOS.keys()) + ["ALL"],
        default="ALL",
        help="Scenario to run. Default: ALL.",
    )
    parser.add_argument(
        "--replications",
        type=int,
        default=cfg.REPLICATIONS_PER_SCENARIO,
        help="Replications per selected scenario. Default: 10.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("outputs/phase3_simulation_results.csv"),
        help="CSV output path.",
    )
    args = parser.parse_args()

    selected = None if args.scenario == "ALL" else [args.scenario]
    rows = run_scenarios(selected, args.replications)
    write_results_csv(rows, args.output)

    print(f"Phase 3 simulation completed using backend: {SIMPY_BACKEND}")
    print(f"Rows written: {len(rows)}")
    print(f"Output: {args.output}")


if __name__ == "__main__":
    main()
