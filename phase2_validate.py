"""
Phase 2 validation script.

Run:
    python phase2_validate.py

This checks that the Phase 2 dependency environment and frozen parameter config
are ready before Phase 3 simulation process logic is implemented.
"""

from __future__ import annotations

import importlib.metadata
import math
import platform
import sys

import phase2_config as cfg


REQUIRED_PACKAGES = {
    "simpy": "4.1.1",
    "numpy": "1.26.4",
    "matplotlib": "3.8.4",
    "seaborn": "0.13.2",
    "pandas": "2.2.2",
    "bcrypt": "4.1.3",
}


def get_installed_version(package_name: str) -> str:
    return importlib.metadata.version(package_name)


def assert_equal(actual, expected, label: str) -> None:
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


def assert_close(actual: float, expected: float, label: str, tolerance: float = 1e-12) -> None:
    if abs(actual - expected) > tolerance:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


def validate_python_version() -> None:
    if sys.version_info < (3, 8):
        raise RuntimeError("Python 3.8+ is required for the project plan.")


def validate_dependencies() -> None:
    mismatches = []
    for package_name, expected_version in REQUIRED_PACKAGES.items():
        installed_version = get_installed_version(package_name)
        if installed_version != expected_version:
            mismatches.append((package_name, expected_version, installed_version))

    if mismatches:
        lines = ["Dependency version mismatch detected:"]
        for package_name, expected, installed in mismatches:
            lines.append(f"  - {package_name}: expected {expected}, installed {installed}")
        lines.append("Run: pip install -r requirements.txt")
        raise RuntimeError("\n".join(lines))


def validate_config() -> None:
    assert_equal(cfg.BCRYPT_COST_FACTOR, 12, "bcrypt cost factor")
    assert_equal(cfg.RECORDED_BENCHMARK_RUNS, 27, "recorded benchmark runs")
    assert_equal(cfg.WARMUP_RUNS_DISCARDED, 3, "warm-up runs discarded")
    assert_close(cfg.T_PROC_MU_SECONDS, 0.179436, "T_proc mean")
    assert_close(cfg.T_PROC_SIGMA_SECONDS, 0.001578, "T_proc standard deviation")
    assert_close(cfg.T_PROC_MIN_SECONDS, 0.001, "T_proc lower clamp")

    assert_close(cfg.ATTACK_LAMBDA_PER_SECOND, 1.0, "attack lambda")
    assert_close(cfg.SCENARIO_A_FIXED_ATTACK_INTERVAL_SECONDS, 1.0, "Scenario A fixed interval")
    assert_close(cfg.LOCKOUT_DURATION_SECONDS, 900.0, "lockout duration")
    assert_equal(cfg.LOGIN_SERVER_CAPACITY, 1, "login server capacity")
    assert_equal(cfg.REPLICATIONS_PER_SCENARIO, 10, "replications per scenario")
    assert_close(cfg.SIMULATION_HORIZON_SECONDS, 86_400.0, "simulation horizon")

    assert_equal(math.isinf(cfg.SCENARIOS["A"]["lockout_threshold"]), True, "Scenario A no lockout")
    assert_equal(cfg.SCENARIOS["B"]["lockout_threshold"], 3, "Scenario B threshold")
    assert_equal(cfg.SCENARIOS["C"]["lockout_threshold"], 5, "Scenario C threshold")

    expected_columns = [
        "scenario",
        "replication",
        "mean_queue_wait_ms",
        "attacker_attempts_processed",
        "legit_attempts_processed",
        "attacker_attempts_blocked",
        "legit_attempts_blocked",
        "alert_count",
        "lockout_event_count",
        "first_lockout_time_s",
    ]
    assert_equal(cfg.RESULT_COLUMNS, expected_columns, "Phase 4 CSV schema")


def main() -> None:
    validate_python_version()
    validate_dependencies()
    validate_config()

    print("Phase 2 validation passed.")
    print(f"Python: {platform.python_version()}")
    print(f"Platform: {platform.system()} {platform.release()}")
    print("Frozen benchmark baseline:")
    print(f"  bcrypt cost factor: {cfg.BCRYPT_COST_FACTOR}")
    print(f"  T_proc mu:          {cfg.T_PROC_MU_SECONDS:.6f} seconds")
    print(f"  T_proc sigma:       {cfg.T_PROC_SIGMA_SECONDS:.6f} seconds")
    print("Scenario setup:")
    print("  A: no lockout, fixed 1.0s attack interval")
    print("  B: threshold 3, Poisson attack arrivals")
    print("  C: threshold 5, Poisson attack arrivals")


if __name__ == "__main__":
    main()
