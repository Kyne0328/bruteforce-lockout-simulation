"""
CSE10 Modeling and Simulation
Phase 2 Simulation Environment Setup
Project: Brute Force Login Attacks & Account Lockout Policy

Purpose:
    This file freezes all Phase 2 simulation parameters before Phase 3 process
    logic is implemented. FarmDashr uses Firebase Auth in production, so the
    bcrypt benchmark here is used only as a controlled local CPU baseline for
    simulated login-processing time.
"""

import math

# -----------------------------------------------------------------------------
# Phase 1 empirical benchmark baseline
# -----------------------------------------------------------------------------
BCRYPT_COST_FACTOR = 12
RECORDED_BENCHMARK_RUNS = 27
WARMUP_RUNS_DISCARDED = 3

# T_proc = max(0.001, N(mu, sigma^2)) in Phase 3.
T_PROC_MU_SECONDS = 0.179436
T_PROC_SIGMA_SECONDS = 0.001578
T_PROC_MIN_SECONDS = 0.001

# -----------------------------------------------------------------------------
# Core simulation horizon and replications
# -----------------------------------------------------------------------------
SIMULATION_HORIZON_SECONDS = 86_400.0  # 24 virtual hours
REPLICATIONS_PER_SCENARIO = 10
TOTAL_SCENARIOS = 3
TOTAL_REPLICATION_ROWS = TOTAL_SCENARIOS * REPLICATIONS_PER_SCENARIO

# -----------------------------------------------------------------------------
# Attack process parameters
# -----------------------------------------------------------------------------
ATTACK_LAMBDA_PER_SECOND = 1.0
SCENARIO_A_FIXED_ATTACK_INTERVAL_SECONDS = 1.0 / ATTACK_LAMBDA_PER_SECOND

# -----------------------------------------------------------------------------
# Lockout policy parameters
# -----------------------------------------------------------------------------
LOCKOUT_DURATION_SECONDS = 900.0  # 15 virtual minutes
SCENARIO_A_LOCKOUT_THRESHOLD = math.inf
SCENARIO_B_LOCKOUT_THRESHOLD = 3
SCENARIO_C_LOCKOUT_THRESHOLD = 5

# -----------------------------------------------------------------------------
# Legitimate user process parameters
# -----------------------------------------------------------------------------
LEGITIMATE_USER_MEAN_INTERARRIVAL_SECONDS = 30.0
LEGITIMATE_CREDENTIALS_ALWAYS_VALID = True

# -----------------------------------------------------------------------------
# Server/resource model
# -----------------------------------------------------------------------------
LOGIN_SERVER_CAPACITY = 1
LOCKED_REQUESTS_BYPASS_QUEUE = True

# -----------------------------------------------------------------------------
# Random seed framework
# -----------------------------------------------------------------------------
GLOBAL_RANDOM_SEED = 42
ARRIVAL_SEED_BASE = 42
LEGITIMATE_SEED_BASE = 142
PROCESSING_SEED_BASE = 242

# For replication i:
# rng_arrival = numpy.random.RandomState(ARRIVAL_SEED_BASE + i)
# rng_legit   = numpy.random.RandomState(LEGITIMATE_SEED_BASE + i)
# rng_proc    = numpy.random.RandomState(PROCESSING_SEED_BASE + i)

# -----------------------------------------------------------------------------
# Scenario definitions
# -----------------------------------------------------------------------------
SCENARIOS = {
    "A": {
        "name": "No lockout baseline",
        "lockout_threshold": SCENARIO_A_LOCKOUT_THRESHOLD,
        "attack_arrival_type": "fixed",
        "attack_interval_seconds": SCENARIO_A_FIXED_ATTACK_INTERVAL_SECONDS,
    },
    "B": {
        "name": "Temporary lockout after 3 failures",
        "lockout_threshold": SCENARIO_B_LOCKOUT_THRESHOLD,
        "attack_arrival_type": "poisson",
        "attack_lambda_per_second": ATTACK_LAMBDA_PER_SECOND,
    },
    "C": {
        "name": "Temporary lockout after 5 failures",
        "lockout_threshold": SCENARIO_C_LOCKOUT_THRESHOLD,
        "attack_arrival_type": "poisson",
        "attack_lambda_per_second": ATTACK_LAMBDA_PER_SECOND,
    },
}

# -----------------------------------------------------------------------------
# Required CSV output schema for Phase 4
# -----------------------------------------------------------------------------
RESULT_COLUMNS = [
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

# -----------------------------------------------------------------------------
# Required Scenario A smoke-test checks before Phase 4
# -----------------------------------------------------------------------------
SCENARIO_A_SMOKE_TESTS = [
    "Seed reproducibility: run Scenario A twice with replication i=0 and expect identical CSV output.",
    "No negative wait times: mean_queue_wait_ms >= 0.0 for every Scenario A replication.",
    "No alerts: alert_count == 0 for every Scenario A replication.",
    "No attacker blocking: attacker_attempts_blocked == 0 for every Scenario A replication.",
]
