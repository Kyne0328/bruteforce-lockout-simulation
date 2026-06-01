# Phase 2 Frozen Simulation Parameters

## Project

**Discrete Event Simulation of Brute Force Login Attacks and Account Lockout Policy**

FarmDashr is not attacked live. FarmDashr uses Firebase Auth in the application code, so the Firebase backend's real password-hashing cost is not exposed in the repository. For this project, the local bcrypt benchmark is used only as a controlled CPU baseline for simulated login-processing time.

## Phase 1 Benchmark Values

| Parameter | Value |
|---|---:|
| bcrypt cost factor | 12 |
| total benchmark runs | 30 |
| warm-up runs discarded | 3 |
| recorded runs | 27 |
| T_proc mean, mu | 0.179436 s |
| T_proc standard deviation, sigma | 0.001578 s |

Phase 3 must sample login processing time as:

```python
T_proc = max(0.001, rng_proc.normal(0.179436, 0.001578))
```

## Scenario Framework

| Scenario | Attack Arrival | Lockout Threshold | Lockout Duration |
|---|---|---:|---:|
| A | Fixed, 1.0 second interval | No lockout, `math.inf` | N/A |
| B | Poisson, lambda = 1.0 attempt/second | 3 failed attempts | 900 seconds |
| C | Poisson, lambda = 1.0 attempt/second | 5 failed attempts | 900 seconds |

## Other Fixed Parameters

| Parameter | Value |
|---|---:|
| simulation horizon | 86,400 virtual seconds |
| replications | 10 per scenario |
| total output rows | 30 |
| login server capacity | 1 |
| legitimate user inter-arrival time | Exponential, mean 30 seconds |
| locked request behavior | bypass queue immediately |
| attacker after lockout | continues attempts blindly |

## Random Seed Framework

For replication index `i`:

```python
rng_arrival = numpy.random.RandomState(42 + i)
rng_legit = numpy.random.RandomState(142 + i)
rng_proc = numpy.random.RandomState(242 + i)
```

Also set:

```python
random.seed(42)
```

## Phase 4 CSV Schema

```text
scenario
replication
mean_queue_wait_ms
attacker_attempts_processed
legit_attempts_processed
attacker_attempts_blocked
legit_attempts_blocked
alert_count
lockout_event_count
first_lockout_time_s
```

## Scenario A Smoke Tests Before Moving to B/C

1. Run Scenario A twice with replication `i = 0`; all CSV values must match.
2. `mean_queue_wait_ms >= 0.0` for every Scenario A replication.
3. `alert_count == 0` for every Scenario A replication.
4. `attacker_attempts_blocked == 0` for every Scenario A replication.
