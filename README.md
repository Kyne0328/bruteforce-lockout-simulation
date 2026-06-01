# FarmDashr CSE10 Modeling and Simulation Package

This folder contains Phase 2 setup files and Phase 3 simulation core files for the brute-force login attack and account lockout discrete-event simulation.

## Phase 2

Run:

```powershell
python phase2_validate.py
```

This verifies the frozen configuration and pinned dependencies.

## Phase 3

Run:

```powershell
python phase3_validate.py
```

This verifies the simulation core, Scenario A smoke tests, and lockout behavior for Scenarios B and C.

To run the simulation manually:

```powershell
python simulation.py --scenario ALL --replications 10 --output outputs/phase3_simulation_results.csv
```

See `PHASE3_README.md` for details.
