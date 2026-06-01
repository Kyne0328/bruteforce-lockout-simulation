# CSE10: Modeling and Simulation
## Discrete Event Simulation — Implementation Plan v4
### Brute Force Login Attacks & Account Lockout Policy

FarmDashr is not attacked live. It is an empirical baseline — login processing times are extracted from local CPU bcrypt benchmarking and used as distribution inputs for an isolated SimPy discrete event simulation.

---

## 1. Full Audit Trace

All issues across four audit rounds are logged below. Version column indicates when each fix was introduced: v1 (first audit), v2 (second audit), v3 (third audit), v4 (fourth audit/this revision).

| Issue | Ver | Resolution | Phase | Risk |
| :--- | :--- | :--- | :--- | :--- |
| bcrypt cost factor not documented | v1 | Extract from FarmDashr auth config before benchmarking. Record explicitly. | Ph 1 | High |
| T_proc modeled as static constant | v1 | Use N(µ, σ²) derived from 20–30 benchmark runs (warm-up discarded). | Ph 1 | High |
| Benchmark warm-up not handled | v1 | Discard first 3 iterations per batch to remove cold-start skew. | Ph 1 | Med |
| ATTACK_INTERVAL not committed | v1 | Fixed rate for Scenario A. Poisson arrival for Scenarios B & C. | Ph 2 | High |
| Lockout reset behavior undefined | v1 | Permanent lockout. Reset only via explicit admin action in sim state. | Ph 2 | High |
| Random seed not specified | v1 | random.seed(42) at script entry. Separate RandomState per process. | Ph 3 | High |
| User account count undefined | v1 | 1 targeted account + low-frequency background legitimate user process. | Ph 3 | High |
| Server queue capacity not set | v1 | simpy.Resource(capacity=1) — single-threaded sequential queue. | Ph 3 | High |
| Only 1 run per scenario | v1 | 10 replications per scenario (30 total). Report mean ± SD. | Ph 4 | Med |
| 'Resource consumption' undefined | v1 | Replaced with: queue wait time, requests processed, requests blocked, alert count, lockout timestamp. | Ph 4 | Med |
| Infinite attacker loop (runtime freeze) | v2 | Attacker process reads is_locked; breaks loop immediately on True. No drop-intensity ambiguity. | Ph 3 | Crit |
| Legitimate user process missing | v2 | Independent low-frequency process added to measure collateral lockout impact. | Ph 3 | Crit |
| Attacker post-lockout: break vs. drop | v3 | Committed to break (loop exits fully on is_locked == True). Simpler and academically defensible. Documents zero-activity post-lockout phase. **[SUPERSEDED by v4 — see row below]** | Ph 3 | High |
| Legit user rate & credentials undefined | v3 | Inter-arrival: 1 attempt per 30 virtual seconds. Credentials always valid (always succeeds unless locked). Eliminates self-lockout confound. | Ph 3 | High |
| RandomState instances not named | v3 | Two explicit instances: rng_arrival (attacker intervals) and rng_proc (T_proc sampling). Documented in code header. | Ph 3 | Med |
| legitimate_blocked_count metric missing | v3 | Added to Phase 4 log vectors. Records count of legitimate attempts rejected due to active lockout. | Ph 4 | Med |
| Scenario A rate value not specified | v3 | Fixed rate set to 1/λ where λ = Poisson mean used in Sc. B & C — same mean arrival rate, different distribution. Controls for confound. | Ph 2 | Med |
| Legit user seed not pinned per replication | v3 | Seeded as: rng_legit = numpy.random.RandomState(seed=142 + replication_index). Independent from attacker and proc seeds. | Ph 3 | Med |
| 'Packets processed' wrong terminology | v3 | Replaced with 'total login attempts processed' throughout. | Ph 4 | Low |
| Live Firebase Auth benchmarking skew | v4 | Switched to isolated local CPU benchmarking via standard Python-bcrypt module (cost factor 12) to isolate pure crypt computation time from network RTT. | Ph 1 | High |
| T_proc negative timeout risk | v4 | Mandate a clamped normal distribution: max(0.001, N(µ, σ²)) to prevent negative SimPy timeouts. | Ph 3 | High |
| Permanent lockout collateral saturation | v4 | Replaced permanent lockout with temporary lockout (LOCKOUT_DURATION = 900s) to avoid complete collateral blockage of legitimate users over 24h. | Ph 3 | High |
| Stochastic vs. deterministic legit user | v4 | Legit user inter-arrival modeled stochastically via Exponential distribution with mean 30s using rng_legit. | Ph 3 | Med |
| Queue entry on lockout ambiguity | v4 | Locked requests bypass the sequential SimPy resource queue entirely, simulating gateway-level rejection before database query. | Ph 3 | Med |
| Attacker post-lockout inactive phase | v4 | Attacker continues attempts blindly at rate λ, generating a non-zero attacker_blocked_count metric to measure deflected traffic. | Ph 3 | Low |
| RandomState count mismatch | v4 | Updated trace to explicitly document all three separate RandomState streams (arrival, proc, legit). | Ph 3 | Low |

---

## 2. Fixed Parameter Framework

All parameters are frozen. No changes permitted after Phase 2 team sign-off.

| Parameter | Decision | Owner |
| :--- | :--- | :--- |
| T_proc | max(0.001, N(µ, σ²)) from Phase 1 local bcrypt benchmarks (cost factor 12, 3 warm-ups discarded) | Alexander |
| ATTACK_INTERVAL — Sc. A | Fixed rate: interval = 1/λ (same mean as Poisson in Sc. B & C) | Kyne |
| ATTACK_INTERVAL — Sc. B/C | Poisson arrival process with rate λ (exponential inter-arrival times via rng_arrival) | Kyne |
| LOCKOUT_THRESHOLD | Scenario B: 3 failures \| Scenario C: 5 failures | Kyne |
| LOCKOUT_THRESHOLD — Sc. A | `math.inf` — failure_count increments freely; threshold check never triggers; alert_count = 0 for all Sc. A runs | Kyne |
| λ (mean attack rate) | 1.0 attempt per virtual second. Sc. A fixed interval = 1.0s. Sc. B/C Poisson: `rng_arrival.exponential(1.0)` | Kyne |
| Lockout Expiry | Temporary lockout — automatically expires after 900 virtual seconds (LOCKOUT_DURATION = 900) | Kyne |
| Queue entry on lockout | Bypass SimPy resource queue entirely if target_account.is_locked == True | Kyne |
| Attacker post-lockout | Continue attempts blindly at rate λ to simulate automated brute-force tools | Kyne |
| Legitimate User rate | Stochastic: Exponential distribution with mean 30s (rng_legit.exponential(30.0)) | Kyne |
| Legitimate User seed | rng_legit = numpy.random.RandomState(seed=142 + replication_index) | Kyne |
| RandomState instances | rng_arrival (seed: 42 + i), rng_proc (seed: 242 + i), rng_legit (seed: 142 + i) — all separate, non-overlapping offsets prevent correlated streams | Kyne |
| Global seed | random.seed(42). Replication seeds: rng_arrival = RandomState(42 + i), rng_proc = RandomState(242 + i), rng_legit = RandomState(142 + i) | Kyne |
| User accounts | 1 targeted account. 1 legitimate user process (separate, always-valid credentials) | Kyne |
| Simulation horizon | 24 virtual hours (86 400 virtual seconds) | Kyne |
| Replications | 10 per scenario (30 total). Report mean ± SD. | Gerald |
| bcrypt cost factor | Pinned to 12. Benchmarked locally. | Alexander |
| Metrics logged | Mean queue wait time per run (ms, excludes bypassed locked requests), attacker\_attempts\_processed, legit\_attempts\_processed, attacker\_attempts\_blocked, legitimate\_blocked\_count, alert\_count (one per lockout activation event only), lockout\_event\_count, first\_lockout\_time\_s | Gerald |
| Charting tools | Matplotlib + Seaborn. Export PNG. | Gerald |
| Deliverables | DOCX report + PPTX slide deck + Jupyter notebook | All |

---

## 3. Phase Execution Plan

### Phase 1 — Empirics & Baseline Gathering (Alexander)
* Write a local Python script using the standard `bcrypt` module. Pin the cost factor to `12`.
* Run 30 local benchmark iterations (successful / failed hashes) on the target simulation hardware. Discard the first 3 runs per batch as warm-up.
* Compute µ and σ for the computation runtimes. T_proc is modeled as a clamped normal distribution $\max(0.001, N(\mu, \sigma^2))$.
* **Deliverable:** Benchmark Report CSV — bcrypt factor, µ, σ, hardware specifications, Python runtime version.

### Phase 2 — Simulation Environment Setup (Kyne)
* Install Python 3.8+, SimPy 4.x, NumPy, Matplotlib, Seaborn. Pin all versions in `requirements.txt`.
* Set Scenario A fixed attack interval to 1/λ, where λ is the Poisson mean used in Scenarios B & C. Document λ explicitly.
* Hardcode all Section 2 parameters as constants (including `LOCKOUT_DURATION = 900`) in the simulation config header before writing process logic.
* **Prerequisite:** Phase 1 Benchmark Report must be received before Phase 2 begins.

### Phase 3 — Simulation Core Development (Kyne)
* Set `random.seed(42)` as the first executable line of the script.
* Instantiate three separate RandomState objects in the config header: `rng_arrival`, `rng_proc`, `rng_legit`.
* Model login server as `simpy.Resource(capacity=1)`.
* User account state: `{ failure_count: int, is_locked: bool, locked_until: float }`. Initialize to 0 / False / 0.0.
* **Attacker Process**:
  * Generate inter-arrival times using `rng_arrival`.
  * For Scenario A: Fixed rate (1/λ). For Scenarios B & C: Poisson arrival (sampled exponentially with mean 1/λ).
  * Before requesting the server resource, check if the account is locked:
    * If locked and lockout expired (current_time >= locked_until), reset `is_locked = False`, `failure_count = 0`.
    * If still locked, log to `attacker_attempts_blocked` instantly and skip server queue request.
    * If unlocked, request `simpy.Resource(capacity=1)`, queue, and wait for server processing.
* **Legitimate User Process**:
  * Generate inter-arrival times using `rng_legit.exponential(30.0)`.
  * Before requesting the server resource, check if the account is locked:
    * If locked and lockout expired, reset state and proceed.
    * If still locked, log to `legitimate_blocked_count` instantly and skip server queue request.
    * If unlocked, request `simpy.Resource`, queue, and complete login successfully (taking $T_{proc}$ time).
* **Server Process / Request Handling**:
  * Sample $T_{proc}$ from $\max(0.001, N(\mu, \sigma^2))$ using `rng_proc`.
  * Increment `attacker_attempts_processed` if the caller is the attacker process; `legit_attempts_processed` if the caller is the legitimate user process.
  * If processing an attacker attempt:
    * Increment `failure_count`.
    * If `failure_count == LOCKOUT_THRESHOLD`, set `is_locked = True`, `locked_until = current_time + LOCKOUT_DURATION`, increment `lockout_event_count`, record `first_lockout_time_s = env.now` (only if this is the first lockout event), and log one alert. One alert fires per lockout activation (False → True transition only); subsequent blocked attempts do not generate additional alerts.

### Phase 4 — Experimentation & Data Collection (Gerald)
* Run 3 scenarios × 10 replications = 30 total runs. Replication seeds: rng_arrival uses `42 + i`, rng_proc uses `242 + i`, rng_legit uses `142 + i`.
* **Scenario A**: No lockout (LOCKOUT_THRESHOLD = math.inf). Fixed attack rate = 1.0s interval.
* **Scenario B**: Lockout at 3 failures. Poisson attack arrival (rate λ = 1.0).
* **Scenario C**: Lockout at 5 failures. Poisson attack arrival (rate λ = 1.0). All other parameters identical to Scenario B.
* CSV Schema (one row per replication run, 30 rows total):

| Column | Type | Description |
| :--- | :--- | :--- |
| scenario | str | "A", "B", or "C" |
| replication | int | 0–9 |
| mean\_queue\_wait\_ms | float | Mean wait time (ms) for requests that entered the SimPy queue; excludes instantly-rejected locked requests |
| attacker\_attempts\_processed | int | Attacker requests that acquired the server resource |
| legit\_attempts\_processed | int | Legit requests that acquired the server resource |
| attacker\_attempts\_blocked | int | Attacker requests rejected while account locked |
| legit\_attempts\_blocked | int | Legit requests rejected while account locked |
| alert\_count | int | Lockout activation events (False → True transitions only) |
| lockout\_event\_count | int | Total number of times account was locked during the run |
| first\_lockout\_time\_s | float | env.now at first lockout; NaN if account never locked (all Sc. A runs) |

* Export all 30 rows to CSV before any charting begins.

### Phase 5 — Analysis & Final Reporting (All)
* **Charts**: attack intensity curve, queue wait time boxplot (A vs B vs C), lockout timeline, alert frequency, `legitimate_blocked_count` per scenario.
* Report all metrics as mean ± SD across 10 replications.
* **Deliverables**: DOCX written report, PPTX slide deck, Jupyter notebook with reproducible code.

---

## 4. Task Allocation & Handoff Protocol

| Member | Role | Deliverables |
| :--- | :--- | :--- |
| Alexander L. Arche | Phase 1 — Benchmarking | bcrypt factor, T_proc distribution (µ & σ), benchmark log CSV |
| Kyne Anthony F. Pizon | Phase 2 & 3 — Simulation | Env setup, all seeds & RandomState instances, user state model, attacker/server/legit user processes, lockout logic |
| Gerald Andrei P. Villa | Phase 4 & 5 — Data & Report | 30 replication runs, all metric CSVs (incl. legitimate_blocked_count), charts, DOCX report, PPTX deck |

### Handoff Checkpoints
* **Ph 1 → Ph 2/3**: Alexander delivers Benchmark Report (bcrypt factor, µ, σ). Kyne cannot begin until received.
* **Ph 2 → Ph 3**: All members sign off on Section 2 parameter table. No changes after this point.
* **Ph 3 → Ph 4**: Scenario A must pass all four smoke-test checks before Gerald begins Scenarios B and C: (1) **Seed reproducibility** — run Sc. A twice with i=0 and assert all 10 CSV columns are identical; (2) **No negative wait times** — assert `mean_queue_wait_ms >= 0.0` for every replication; (3) **alert\_count = 0** for all Sc. A replications (LOCKOUT\_THRESHOLD = math.inf, so no lockout ever fires); (4) **attacker\_attempts\_blocked = 0** for all Sc. A replications (account never locks).
* **Ph 4 → Ph 5**: All 30 replication CSVs exported before charting begins.
