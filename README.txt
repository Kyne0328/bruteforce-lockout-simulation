FarmDashr Professor Final Package - One-Page Simulation Update

This package keeps the professor-ready documents and presentation, and updates the simulation demo to a single-page dashboard.

Updated simulation files:
- source/app.py
- source/sim_core.py
- source/requirements.txt
- results/one_page_combined_results.csv
- results/des_metrics_table.csv
- results/policy_summary_table.csv
- results/event_log_preview_improved_policy.csv

Run:
cd source
pip install -r requirements.txt
streamlit run app.py

Recommended live settings:
Default demo:
- attacker speed: 1 attempt/second
- duration: 24 hours
- server capacity: 3
- replications: 20

Stress demo for queue behavior:
- attacker speed: 5 attempts/second
- duration: 1 hour
- server capacity: 1
- replications: 10
