"""
Phase 3 validation script.

Run:
    python phase3_validate.py

This verifies that the implemented simulation matches the Phase 3 design before
Phase 4 data collection begins.
"""

import csv
import math
from pathlib import Path
from typing import Dict, List

import phase2_config as cfg
import simulation


OUTPUT_DIR = Path("outputs")
VALIDATION_CSV = OUTPUT_DIR / "phase3_validation_results.csv"
VALIDATION_REPORT = OUTPUT_DIR / "phase3_validation_report.txt"


def assert_true(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def assert_schema(row: Dict[str, object]) -> None:
    assert_true(list(row.keys()) == cfg.RESULT_COLUMNS, f"Schema mismatch: {list(row.keys())}")


def validate_parameter_alignment() -> List[str]:
    checks = []
    assert_true(simulation.random_seed_initialized is True, "random.seed(42) was not initialized in simulation.py")
    checks.append("Global random.seed(42) initialized")

    assert_true(cfg.LOGIN_SERVER_CAPACITY == 1, "Login server capacity must be 1")
    checks.append("Login server configured as single-capacity resource")

    assert_true(math.isinf(cfg.SCENARIOS["A"]["lockout_threshold"]), "Scenario A must use math.inf threshold")
    assert_true(cfg.SCENARIOS["B"]["lockout_threshold"] == 3, "Scenario B threshold must be 3")
    assert_true(cfg.SCENARIOS["C"]["lockout_threshold"] == 5, "Scenario C threshold must be 5")
    checks.append("Scenario thresholds match plan: A=inf, B=3, C=5")

    assert_true(cfg.LOCKOUT_DURATION_SECONDS == 900.0, "Lockout duration must be 900 seconds")
    checks.append("Temporary lockout duration is 900 virtual seconds")

    rng_arrival, rng_proc, rng_legit = simulation.make_rngs(0)
    assert_true(rng_arrival is not rng_proc and rng_proc is not rng_legit and rng_arrival is not rng_legit, "Random streams are not separate objects")
    checks.append("Three separate RandomState streams are created per replication")

    t_proc_samples = [simulation.sample_t_proc(rng_proc) for _ in range(100)]
    assert_true(all(sample >= cfg.T_PROC_MIN_SECONDS for sample in t_proc_samples), "T_proc clamp failed")
    checks.append("T_proc sampler is clamped at 0.001 seconds")
    return checks


def validate_scenario_a_smoke_tests() -> List[str]:
    checks = []

    row_a1 = simulation.run_replication("A", 0)
    row_a2 = simulation.run_replication("A", 0)
    assert_schema(row_a1)
    assert_true(row_a1 == row_a2, f"Scenario A reproducibility failed: {row_a1} != {row_a2}")
    checks.append("Scenario A replication 0 is exactly reproducible")

    rows_a = simulation.run_scenarios(["A"], cfg.REPLICATIONS_PER_SCENARIO)
    assert_true(len(rows_a) == cfg.REPLICATIONS_PER_SCENARIO, "Scenario A replication count mismatch")
    for row in rows_a:
        assert_schema(row)
        assert_true(float(row["mean_queue_wait_ms"]) >= 0.0, f"Negative queue wait in {row}")
        assert_true(int(row["alert_count"]) == 0, f"Scenario A generated alert_count in {row}")
        assert_true(int(row["attacker_attempts_blocked"]) == 0, f"Scenario A blocked attacker attempts in {row}")
        assert_true(int(row["lockout_event_count"]) == 0, f"Scenario A generated lockout event in {row}")
        first_lockout = row["first_lockout_time_s"]
        assert_true(isinstance(first_lockout, float) and math.isnan(first_lockout), f"Scenario A first_lockout_time_s should be NaN in {row}")
    checks.append("Scenario A passed all 10 smoke-test replications")
    return checks


def validate_lockout_sanity() -> List[str]:
    checks = []

    for scenario in ["B", "C"]:
        row = simulation.run_replication(scenario, 0)
        assert_schema(row)
        assert_true(float(row["mean_queue_wait_ms"]) >= 0.0, f"Negative queue wait in {scenario}: {row}")
        assert_true(int(row["lockout_event_count"]) > 0, f"{scenario} should generate lockout events: {row}")
        assert_true(int(row["alert_count"]) == int(row["lockout_event_count"]), f"{scenario} alert count should equal lockout activations: {row}")
        assert_true(int(row["attacker_attempts_blocked"]) > 0, f"{scenario} should block attacker attempts during lockout: {row}")
        assert_true(not math.isnan(float(row["first_lockout_time_s"])), f"{scenario} first lockout time should exist: {row}")
    checks.append("Scenarios B and C produce lockouts, alerts, and blocked attacker attempts")
    return checks


def write_validation_outputs(rows: List[Dict[str, object]], checks: List[str]) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with VALIDATION_CSV.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=cfg.RESULT_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    with VALIDATION_REPORT.open("w", encoding="utf-8") as f:
        f.write("Phase 3 Validation Report\n")
        f.write("=========================\n\n")
        f.write(f"Simulation backend: {simulation.SIMPY_BACKEND}\n")
        f.write(f"Validation CSV: {VALIDATION_CSV}\n\n")
        f.write("Passed checks:\n")
        for check in checks:
            f.write(f"- {check}\n")
        f.write("\nGenerated validation run rows:\n")
        f.write(f"- {len(rows)} rows: 3 scenarios x 10 replications\n")


def main() -> None:
    checks: List[str] = []
    checks.extend(validate_parameter_alignment())
    checks.extend(validate_scenario_a_smoke_tests())
    checks.extend(validate_lockout_sanity())

    all_rows = simulation.run_scenarios(replications=cfg.REPLICATIONS_PER_SCENARIO)
    assert_true(len(all_rows) == cfg.TOTAL_REPLICATION_ROWS, f"Expected {cfg.TOTAL_REPLICATION_ROWS} rows, got {len(all_rows)}")
    for row in all_rows:
        assert_schema(row)
    checks.append("Full validation run produced 30 rows with the required CSV schema")

    write_validation_outputs(all_rows, checks)

    print("Phase 3 validation passed.")
    print(f"Simulation backend: {simulation.SIMPY_BACKEND}")
    for check in checks:
        print(f"  PASS - {check}")
    print(f"Validation CSV: {VALIDATION_CSV}")
    print(f"Validation report: {VALIDATION_REPORT}")


if __name__ == "__main__":
    main()
