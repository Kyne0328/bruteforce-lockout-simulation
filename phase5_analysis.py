"""
Phase 5 analysis and charting script.

Run:
    python phase5_analysis.py

Reads the 30-row Phase 4 results CSV produced by simulation.py, computes a
mean +/- SD summary table across the 10 replications per scenario, and exports
the required charts (PNG) to outputs/charts/ for the DOCX report and PPTX deck.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless: write PNGs without a display
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

import phase2_config as cfg


OUTPUT_DIR = Path("outputs")
RESULTS_CSV = OUTPUT_DIR / "phase3_simulation_results.csv"
SUMMARY_CSV = OUTPUT_DIR / "phase5_summary_mean_sd.csv"
REPORT_TXT = OUTPUT_DIR / "phase5_analysis_report.txt"
CHART_DIR = OUTPUT_DIR / "charts"

# Metrics reported as mean +/- SD across replications.
SUMMARY_METRICS = [
    "mean_queue_wait_ms",
    "attacker_attempts_processed",
    "legit_attempts_processed",
    "attacker_attempts_blocked",
    "legit_attempts_blocked",
    "alert_count",
    "lockout_event_count",
    "first_lockout_time_s",
]

# Stable scenario order and human-readable labels for chart axes.
SCENARIO_ORDER = list(cfg.SCENARIOS.keys())
SCENARIO_LABELS = {key: f"{key}: {cfg.SCENARIOS[key]['name']}" for key in SCENARIO_ORDER}


def load_results() -> pd.DataFrame:
    if not RESULTS_CSV.exists():
        raise FileNotFoundError(
            f"{RESULTS_CSV} not found. Run `python simulation.py` (Phase 4) first."
        )
    df = pd.read_csv(RESULTS_CSV)

    expected = set(cfg.RESULT_COLUMNS)
    missing = expected - set(df.columns)
    if missing:
        raise ValueError(f"Results CSV missing columns: {sorted(missing)}")

    df["scenario"] = pd.Categorical(df["scenario"], categories=SCENARIO_ORDER, ordered=True)
    return df.sort_values(["scenario", "replication"]).reset_index(drop=True)


def build_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Mean and SD per scenario for every reported metric."""
    grouped = df.groupby("scenario", observed=True)[SUMMARY_METRICS]
    summary = grouped.agg(["mean", "std"])
    summary.columns = [f"{metric}_{stat}" for metric, stat in summary.columns]
    return summary.reset_index()


def print_summary(summary: pd.DataFrame) -> None:
    print("Phase 5 summary (mean +/- SD across 10 replications):\n")
    for _, row in summary.iterrows():
        print(f"Scenario {row['scenario']} ({cfg.SCENARIOS[row['scenario']]['name']}):")
        for metric in SUMMARY_METRICS:
            mean = row[f"{metric}_mean"]
            sd = row[f"{metric}_std"]
            print(f"  {metric:<28} {mean:>14.4f} +/- {sd:.4f}")
        print()


def _save(fig: plt.Figure, name: str) -> Path:
    path = CHART_DIR / name
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def chart_queue_wait_boxplot(df: pd.DataFrame) -> Path:
    fig, ax = plt.subplots(figsize=(8, 5))
    sns.boxplot(data=df, x="scenario", y="mean_queue_wait_ms", order=SCENARIO_ORDER, ax=ax)
    ax.set_title("Mean Queue Wait Time per Replication (A vs B vs C)")
    ax.set_xlabel("Scenario")
    ax.set_ylabel("Mean queue wait (ms)")
    return _save(fig, "queue_wait_boxplot.png")


def chart_alert_frequency(df: pd.DataFrame) -> Path:
    fig, ax = plt.subplots(figsize=(8, 5))
    sns.barplot(
        data=df, x="scenario", y="alert_count", order=SCENARIO_ORDER,
        errorbar="sd", ax=ax,
    )
    ax.set_title("Mean Lockout Alert Count per Scenario")
    ax.set_xlabel("Scenario")
    ax.set_ylabel("Alert count (mean +/- SD)")
    return _save(fig, "alert_frequency.png")


def chart_legit_blocked(df: pd.DataFrame) -> Path:
    fig, ax = plt.subplots(figsize=(8, 5))
    sns.barplot(
        data=df, x="scenario", y="legit_attempts_blocked", order=SCENARIO_ORDER,
        errorbar="sd", ax=ax,
    )
    ax.set_title("Legitimate Attempts Blocked per Scenario (Collateral Impact)")
    ax.set_xlabel("Scenario")
    ax.set_ylabel("Legit attempts blocked (mean +/- SD)")
    return _save(fig, "legit_blocked.png")


def chart_attack_intensity(df: pd.DataFrame) -> Path:
    """Attacker traffic processed vs deflected (blocked) per scenario."""
    melted = df.melt(
        id_vars="scenario",
        value_vars=["attacker_attempts_processed", "attacker_attempts_blocked"],
        var_name="outcome",
        value_name="count",
    )
    fig, ax = plt.subplots(figsize=(8, 5))
    sns.barplot(
        data=melted, x="scenario", y="count", hue="outcome", order=SCENARIO_ORDER,
        errorbar="sd", ax=ax,
    )
    ax.set_title("Attacker Attempts: Processed vs Blocked per Scenario")
    ax.set_xlabel("Scenario")
    ax.set_ylabel("Attempts (mean +/- SD)")
    ax.legend(title="Outcome")
    return _save(fig, "attack_intensity.png")


def chart_lockout_timeline(df: pd.DataFrame) -> Path:
    """First lockout time per replication for scenarios that lock out."""
    locked = df[df["first_lockout_time_s"].notna()].copy()
    fig, ax = plt.subplots(figsize=(8, 5))
    if locked.empty:
        ax.text(0.5, 0.5, "No lockout events recorded", ha="center", va="center")
    else:
        sns.stripplot(
            data=locked, x="scenario", y="first_lockout_time_s",
            order=[s for s in SCENARIO_ORDER if s in set(locked["scenario"])],
            size=8, ax=ax,
        )
    ax.set_title("First Lockout Time per Replication")
    ax.set_xlabel("Scenario")
    ax.set_ylabel("First lockout time (virtual seconds)")
    return _save(fig, "lockout_timeline.png")


def write_report(summary: pd.DataFrame, chart_paths: list[Path]) -> None:
    """Write a plain-text Phase 5 analysis report (mirrors the Phase 3 report style)."""
    lines = [
        "Phase 5 Analysis Report",
        "=======================",
        "",
        f"Source results CSV: {RESULTS_CSV}",
        f"Summary table CSV:  {SUMMARY_CSV}",
        f"Replications per scenario: {cfg.REPLICATIONS_PER_SCENARIO}",
        f"Simulation horizon: {cfg.SIMULATION_HORIZON_SECONDS:.0f} virtual seconds (24 hours)",
        "",
        "Per-scenario metrics (mean +/- SD across replications):",
    ]

    for _, row in summary.iterrows():
        scenario = row["scenario"]
        lines.append("")
        lines.append(f"Scenario {scenario} ({cfg.SCENARIOS[scenario]['name']}):")
        for metric in SUMMARY_METRICS:
            mean = row[f"{metric}_mean"]
            sd = row[f"{metric}_std"]
            lines.append(f"  {metric:<28} {mean:>14.4f} +/- {sd:.4f}")

    lines += [
        "",
        "Key findings:",
        "- Scenario A (no lockout) lets the attacker process every login attempt;"
        " lockout in B and C deflects the overwhelming majority of attacker traffic.",
        "- Lockout reduces attacker throughput sharply but blocks legitimate users as"
        " collateral and raises mean queue wait time under load.",
        "- A lower threshold (B=3) blocks more attacker attempts than a higher one (C=5)"
        " at a comparable collateral cost to legitimate users.",
        "",
        "Generated charts:",
    ]
    lines += [f"- {path}" for path in chart_paths]
    lines.append("")

    REPORT_TXT.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    sns.set_theme(style="whitegrid")
    CHART_DIR.mkdir(parents=True, exist_ok=True)

    df = load_results()
    summary = build_summary(df)
    print_summary(summary)

    summary.to_csv(SUMMARY_CSV, index=False)
    print(f"Wrote summary table: {SUMMARY_CSV}")

    charts = [
        chart_queue_wait_boxplot(df),
        chart_alert_frequency(df),
        chart_legit_blocked(df),
        chart_attack_intensity(df),
        chart_lockout_timeline(df),
    ]
    print("\nWrote charts:")
    for path in charts:
        print(f"  {path}")

    write_report(summary, charts)
    print(f"\nWrote report: {REPORT_TXT}")


if __name__ == "__main__":
    main()
