
import bcrypt
import time 
import csv
import platform
import sys
import statistics

cost_factor = 12
total_runs = 30
warmup_runs = 3
password = b"testpassword"

timings = []
print(f"Running {total_runs} bcrypt hashes at cost = {cost_factor}...")
print(f"First {warmup_runs} are warm-up and will be discarded\n")

for i in range(total_runs):
    salt = bcrypt.gensalt(rounds=cost_factor)
    start_time = time.perf_counter()
    bcrypt.hashpw(password,salt)
    elapsed = time.perf_counter() - start_time

    label = "warmup(discarded)" if i < warmup_runs else "recorded"
    print(f"  Run {i+1:02d}: {elapsed:.4f}s  [{label}]")


    if i >= warmup_runs:
        timings.append(elapsed)

mu = statistics.mean(timings)
sigma = statistics.stdev(timings)

print(f"\nResults ({len(timings)} recorded runs):")
print(f"  µ  (mean) = {mu:.6f} s")
print(f"  σ  (std)  = {sigma:.6f} s")

# Write CSV
output_file = "benchmark_report.csv"
with open(output_file, "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow([
        "bcrypt_cost_factor", "mu_seconds", "sigma_seconds",
        "recorded_runs", "os", "cpu", "python_version"
    ])
    writer.writerow([
        cost_factor,
        round(mu, 6),
        round(sigma, 6),
        len(timings),
        platform.system() + " " + platform.release(),
        platform.processor(),
        sys.version.split()[0]
    ])

print(f"\nSaved to: {output_file}")
