import json
import time
from typing import Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

import sim_core as sc

C_BLUE = "#2563eb"
C_GREEN = "#16a34a"
C_RED = "#dc2626"
C_GOLD = "#b45309"
C_GRAY = "#64748b"
C_DARK = "#0f172a"

st.set_page_config(
    page_title="FarmDashr Login Security Simulation",
    page_icon="🔐",
    layout="wide",
)

st.markdown(
    """
    <style>
      .block-container {padding-top: 1.1rem; padding-bottom: 2.2rem;}
      div[data-testid="stMetricValue"] {font-size: 1.35rem;}
      div[data-testid="stMetricLabel"] {font-size: 0.80rem;}
      .subtitle {font-size: 1.03rem; color: #475569; margin-top: -0.55rem;}
      .section-note {font-size: 0.92rem; color: #64748b; margin-top: -0.4rem; margin-bottom: 0.75rem;}
    </style>
    """,
    unsafe_allow_html=True,
)


POLICY_LABELS = ["A. Baseline", "B1. Lockout 3", "B2. Lockout 5", "C. Improved"]


def preset_values(name: str) -> Dict:
    values = {
        "Balanced default": dict(
            attacker_rate=1.0,
            legit_minutes=30,
            horizon_hours=24.0,
            server_capacity=3,
            proc_mean=0.20,
            proc_std=0.05,
            replications=20,
        ),
        "Heavy brute-force traffic": dict(
            attacker_rate=5.0,
            legit_minutes=20,
            horizon_hours=4.0,
            server_capacity=3,
            proc_mean=0.20,
            proc_std=0.05,
            replications=15,
        ),
        "Limited server capacity": dict(
            attacker_rate=4.0,
            legit_minutes=20,
            horizon_hours=1.0,
            server_capacity=1,
            proc_mean=0.35,
            proc_std=0.08,
            replications=10,
        ),
        "Long-duration attack": dict(
            attacker_rate=2.0,
            legit_minutes=30,
            horizon_hours=48.0,
            server_capacity=3,
            proc_mean=0.20,
            proc_std=0.05,
            replications=10,
        ),
    }
    return values.get(name, values["Balanced default"])


def add_bar_labels(ax, bars, *, kind: str = "number") -> None:
    labels: List[str] = []
    for bar in bars:
        value = bar.get_height()
        if kind == "percent":
            labels.append(f"{value:.1f}%")
        elif kind == "decimal":
            labels.append(f"{value:.3f}")
        else:
            labels.append(f"{value:,.0f}")
    ax.bar_label(bars, labels=labels, padding=3, fontsize=8)


def set_axis_headroom(ax, values) -> None:
    vals = [float(v) for v in values if pd.notna(v)]
    top = max(vals) if vals else 1.0
    if top <= 0:
        top = 1.0
    ax.set_ylim(0, top * 1.18)


# -----------------------------------------------------------------------------
# Sidebar controls
# -----------------------------------------------------------------------------
with st.sidebar:
    st.header("Simulation Controls")

    selected_policy_label = st.selectbox("Selected policy", POLICY_LABELS, index=3)

    st.divider()
    attacker_rate = st.slider("Attacker rate (attempts/second)", 0.1, 50.0, 1.0, 0.1)
    legit_minutes = st.slider("Legitimate login interval (minutes)", 1, 240, 30, 1)
    legit_success_prob = st.slider("Legitimate correct-password probability", 0.50, 1.00, 0.97, 0.01)
    horizon_hours = st.slider("Simulation duration (hours)", 0.25, 72.0, 24.0, 0.25)
    server_capacity = st.slider("Authentication server capacity", 1, 50, 3, 1)

    st.subheader("Processing")
    proc_mean = st.slider("Mean service time (seconds)", 0.01, 3.00, 0.20, 0.01)
    proc_std = st.slider("Service-time standard deviation", 0.00, 1.50, 0.05, 0.01)

    with st.expander("Policy Settings", expanded=False):
        lockout_b1 = st.slider("B1 lockout threshold", 1, 25, 3, 1)
        lockout_b2 = st.slider("B2 lockout threshold", 1, 50, 5, 1)
        lock_minutes = st.slider("Account lockout duration (minutes)", 1, 240, 15, 1)
        baseline_threshold = st.slider("A source-block threshold", 1, 200, 20, 1)
        baseline_window_sec = st.slider("A failure window (seconds)", 5, 3600, 60, 5)
        baseline_block_min = st.slider("A source-block duration (minutes)", 0.25, 120.0, 1.0, 0.25)
        improved_threshold = st.slider("C source-block threshold", 1, 200, 10, 1)
        improved_window_sec = st.slider("C failure window (seconds)", 5, 7200, 300, 5)
        improved_block_min = st.slider("C source-block duration (minutes)", 0.25, 240.0, 5.0, 0.25)
        improved_delay_after = st.slider("C delay starts after failures", 1, 50, 3, 1)
        improved_delay_seconds = st.slider("C progressive delay (seconds)", 0.0, 120.0, 5.0, 0.5)
        if int(improved_threshold) <= 1:
            improved_alert_at = 1
            st.caption("C alert threshold fixed at 1 (source-block threshold is 1).")
        else:
            improved_alert_at = st.slider("C alert threshold", 1, int(improved_threshold), min(5, int(improved_threshold)), 1)

    st.subheader("Run Settings")
    replications = st.slider("Replications per policy", 1, 100, 20, 1)
    base_seed = st.number_input("Random seed", min_value=0, value=2026, step=1)
    event_limit = st.slider("Event trace rows", 50, 2000, 300, 50)

    run_clicked = st.button("Run Simulation", type="primary", use_container_width=True)

params = sc.SimParams(
    horizon_seconds=float(horizon_hours) * 3600,
    server_capacity=int(server_capacity),
    attacker_interval=1.0 / float(attacker_rate),
    legit_interval=float(legit_minutes) * 60,
    legit_success_prob=float(legit_success_prob),
    proc_mean=float(proc_mean),
    proc_std=float(proc_std),
)

policies = sc.default_policies(
    baseline_threshold=baseline_threshold,
    baseline_window=baseline_window_sec,
    baseline_block=baseline_block_min * 60,
    lockout_b1=lockout_b1,
    lockout_b2=lockout_b2,
    lock_seconds=lock_minutes * 60,
    improved_threshold=improved_threshold,
    improved_window=improved_window_sec,
    improved_block=improved_block_min * 60,
    improved_alert_at=improved_alert_at,
    improved_delay_after=improved_delay_after,
    improved_delay_seconds=improved_delay_seconds,
)
policy_lookup = {sc.SHORT.get(p["name"], p["name"]): p for p in policies}


# The sweep is NOT wrapped in st.cache_data because it drives a live progress
# bar; cached functions replay their UI calls on a hit, which is incompatible
# with the externally-created status container. Results are cached in
# st.session_state instead (keyed by ``sig_string`` below).
@st.cache_data(show_spinner=False)
def trace_cached(policy_json: str, params_dict: Dict, seed: int, limit: int):
    pol = json.loads(policy_json)
    p = sc.SimParams(**params_dict)
    return sc.event_log_df(pol, seed, p, limit)


params_dict = params.__dict__.copy()
sig_string = json.dumps(
    {"params": params_dict, "policies": policies, "replications": replications, "seed": base_seed},
    sort_keys=True,
)

# -----------------------------------------------------------------------------
# Workload guard — estimate the cost before launching a heavy sweep.
# Each login attempt is a discrete event, so runtime scales with
# (attacker_rate + legit_rate) × horizon × replications × policies.
# -----------------------------------------------------------------------------
EST_EVENTS_PER_SECOND = 150_000   # rough engine throughput (events / wall-second)
HEAVY_THRESHOLD_SECONDS = 90

horizon_seconds = float(horizon_hours) * 3600
arrivals_per_sim = float(attacker_rate) * horizon_seconds + horizon_seconds / max(float(legit_minutes) * 60, 1e-9)
total_events = arrivals_per_sim * int(replications) * len(policies)
est_seconds = total_events / EST_EVENTS_PER_SECOND
is_heavy = est_seconds > HEAVY_THRESHOLD_SECONDS


def fmt_duration(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} hr"


def fmt_count(n: float) -> str:
    if n >= 1e6:
        return f"{n / 1e6:.1f}M"
    if n >= 1e3:
        return f"{n / 1e3:.0f}K"
    return f"{n:.0f}"


def execute_run() -> None:
    total_runs = int(replications) * len(policies)

    # Centered loading panel. Built once so the progress bar and stats line
    # update smoothly in place; the whole placeholder is cleared when done.
    loader = st.empty()
    with loader.container():
        st.write("")
        st.write("")
        _, mid, _ = st.columns([1, 3, 1])
        with mid:
            st.markdown("#### 🔐 Running login-security simulation")
            st.caption("Discrete-event SimPy model · brute-force attempts vs. security policies")
            progress_bar = st.progress(0.0, text="Starting simulation…")
            stats_line = st.empty()
    start_time = time.perf_counter()

    def report_progress(done: int, total: int) -> None:
        frac = done / total if total else 1.0
        elapsed = time.perf_counter() - start_time
        eta = (elapsed / done) * (total - done) if done else 0.0
        rep = (done - 1) // len(policies) + 1
        current = sc.SHORT.get(policies[(done - 1) % len(policies)]["name"], "")
        progress_bar.progress(frac, text=f"{int(frac * 100)}%  ·  run {done} of {total}")
        stats_line.markdown(
            "<div style='text-align:center;color:#64748b;font-size:0.88rem;margin-top:0.25rem'>"
            f"Replication {rep} of {int(replications)} &nbsp;·&nbsp; latest policy: {current} &nbsp;·&nbsp; "
            f"elapsed {elapsed:.0f}s &nbsp;·&nbsp; ~{max(eta, 0):.0f}s remaining"
            "</div>",
            unsafe_allow_html=True,
        )

    results, summary = sc.run_sweep(
        params, policies, int(replications), int(base_seed), progress=report_progress
    )
    loader.empty()
    st.toast("Simulation complete", icon="✅")
    st.session_state["run_requested"] = False
    st.session_state["last_signature"] = sig_string
    st.session_state["results"] = results
    st.session_state["summary"] = summary


# A run is "requested" by the sidebar button; the flag persists so the
# heavy-config confirmation survives Streamlit's rerun.
if run_clicked:
    st.session_state["run_requested"] = True

first_load = "last_signature" not in st.session_state
want_run = bool(st.session_state.get("run_requested")) or first_load
ran_now = False


@st.dialog("⚠️ Heavy configuration")
def confirm_heavy_run() -> None:
    st.markdown(
        "This run is estimated to take a while. Reduce the workload in the sidebar "
        "for a faster result, or run it anyway."
    )
    m1, m2, m3 = st.columns(3)
    m1.metric("Est. runtime", fmt_duration(est_seconds))
    m2.metric("Login events", fmt_count(total_events))
    m3.metric("Simulations", f"{int(replications) * len(policies)}")
    st.caption(
        f"{float(attacker_rate):g} attempts/s · {float(horizon_hours):g} h horizon · "
        f"{int(replications)} replications × {len(policies)} policies"
    )
    st.write("")
    run_col, back_col = st.columns(2)
    if run_col.button("Run anyway", type="primary", use_container_width=True):
        st.session_state["heavy_confirmed"] = True
        st.rerun()
    if back_col.button("Go back", use_container_width=True):
        st.session_state["run_requested"] = False
        st.rerun()


needs_confirm = want_run and is_heavy and not st.session_state.get("heavy_confirmed")

if needs_confirm:
    confirm_heavy_run()
elif want_run:
    st.session_state["heavy_confirmed"] = False
    execute_run()
    ran_now = True

if "results" not in st.session_state:
    # Confirmation modal is open and nothing has been computed yet — wait for
    # the user to confirm or reduce the settings.
    st.stop()

if not ran_now and not want_run and sig_string != st.session_state.get("last_signature"):
    st.warning("Settings changed. Click Run Simulation to update the results.")

results = st.session_state["results"]
summary = st.session_state["summary"]

combined = sc.combined_table(summary)
selected_policy = policy_lookup[selected_policy_label]
selected_summary_row = summary[summary["policy"] == selected_policy["name"]].iloc[0]

# -----------------------------------------------------------------------------
# Dashboard
# -----------------------------------------------------------------------------
st.title("FarmDashr Login Security Simulation")
st.markdown(
    '<p class="subtitle">Discrete-event simulation of brute-force login attempts, authentication queueing, server processing, and security policy response.</p>',
    unsafe_allow_html=True,
)

st.subheader("Current Metrics")
metric_cols = st.columns(5)
metric_cols[0].metric("Legitimate Success", f"{selected_summary_row.legit_success_rate * 100:.1f}%")
metric_cols[1].metric("Legitimate Blocked", f"{selected_summary_row.legit_block_rate * 100:.1f}%")
metric_cols[2].metric("Attacker Attempts", f"{selected_summary_row.attacker_processed:,.0f}")
metric_cols[3].metric("Avg Wait", f"{selected_summary_row.avg_wait_time:.4f} s")
metric_cols[4].metric("Utilization", f"{selected_summary_row.server_utilization * 100:.2f}%")
metric_cols2 = st.columns(5)
metric_cols2[0].metric("Throughput/hr", f"{selected_summary_row.throughput_per_hour:,.1f}")
metric_cols2[1].metric("Avg Queue", f"{selected_summary_row.avg_queue_length:.4f}")
metric_cols2[2].metric("Max Queue", f"{selected_summary_row.max_queue_length:.0f}")
metric_cols2[3].metric("Lockouts", f"{selected_summary_row.account_lockouts:,.0f}")
metric_cols2[4].metric("Alerts", f"{selected_summary_row.alerts:,.0f}")

st.subheader("Policy Performance")
st.dataframe(combined, use_container_width=True, hide_index=True)

st.subheader("Visual Analysis")
plot_df = summary.copy()
plot_df["short"] = [sc.SHORT.get(p, p) for p in plot_df["policy"]]
chart_col1, chart_col2 = st.columns(2)
with chart_col1:
    fig, ax = plt.subplots(figsize=(6.2, 3.5))
    x = list(range(len(plot_df)))
    success = plot_df["legit_success_rate"] * 100
    blocked = plot_df["legit_block_rate"] * 100
    bars_success = ax.bar([i - 0.18 for i in x], success, width=0.36, label="Success", color=C_GREEN)
    bars_blocked = ax.bar([i + 0.18 for i in x], blocked, width=0.36, label="Blocked", color=C_RED)
    add_bar_labels(ax, bars_success, kind="percent")
    add_bar_labels(ax, bars_blocked, kind="percent")
    set_axis_headroom(ax, list(success) + list(blocked))
    ax.set_title("Legitimate Access by Policy")
    ax.set_ylabel("Percent")
    ax.set_xticks(x)
    ax.set_xticklabels(plot_df["short"], rotation=15, ha="right")
    ax.legend()
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)
with chart_col2:
    fig, ax = plt.subplots(figsize=(6.2, 3.5))
    bars = ax.bar(plot_df["short"], plot_df["attacker_processed"], color=C_RED)
    add_bar_labels(ax, bars, kind="number")
    set_axis_headroom(ax, plot_df["attacker_processed"])
    ax.set_title("Attacker Attempts Processed")
    ax.set_ylabel("Attempts")
    ax.tick_params(axis="x", rotation=15)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)
chart_col3, chart_col4 = st.columns(2)
with chart_col3:
    fig, ax = plt.subplots(figsize=(6.2, 3.5))
    util = plot_df["server_utilization"] * 100
    bars = ax.bar(plot_df["short"], util, color=C_BLUE)
    add_bar_labels(ax, bars, kind="percent")
    set_axis_headroom(ax, util)
    ax.set_title("Server Utilization")
    ax.set_ylabel("Percent Busy")
    ax.tick_params(axis="x", rotation=15)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)
with chart_col4:
    fig, ax = plt.subplots(figsize=(6.2, 3.5))
    bars = ax.bar(plot_df["short"], plot_df["max_queue_length"], color=C_GOLD)
    add_bar_labels(ax, bars, kind="number")
    set_axis_headroom(ax, plot_df["max_queue_length"])
    ax.set_title("Maximum Queue Length")
    ax.set_ylabel("Requests")
    ax.tick_params(axis="x", rotation=15)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)

st.subheader("Event Trace")
trace_df = trace_cached(
    json.dumps(selected_policy, sort_keys=True), params_dict, int(base_seed), int(event_limit)
)
filtered = trace_df.head(int(event_limit)) if not trace_df.empty else trace_df
trace_columns = [
    "Time",
    "Request ID",
    "Actor",
    "Event Type",
    "Event",
    "Queue Length",
    "Server Busy",
    "Policy State",
    "Result",
]
st.dataframe(filtered[trace_columns] if not filtered.empty else filtered, use_container_width=True, hide_index=True)

st.subheader("Download Results")
down_col1, down_col2, down_col3 = st.columns(3)
with down_col1:
    st.download_button(
        "Policy performance CSV",
        combined.to_csv(index=False),
        "farmdashr_policy_performance.csv",
        "text/csv",
        use_container_width=True,
    )
with down_col2:
    st.download_button(
        "Raw replications CSV",
        results.to_csv(index=False),
        "farmdashr_raw_replications.csv",
        "text/csv",
        use_container_width=True,
    )
with down_col3:
    st.download_button(
        "Event trace CSV",
        trace_df.to_csv(index=False),
        "farmdashr_event_trace.csv",
        "text/csv",
        use_container_width=True,
    )
