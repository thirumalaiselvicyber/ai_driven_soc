# AI-Driven Security Operations Center (SOC)

**Author:** Thirumalaiselvi S

A beginner-friendly Python project that reads login logs, detects suspicious activity, analyses anomalies with a statistical AI method, and simulates an automated incident response.

## What it does

1. **Rule-based detection** (`src/main.py`): counts failed logins per user and per IP, raises brute-force alerts, and detects fast attacks (3 failed logins from one IP within 120 seconds).
2. **AI anomaly detection** (`src/ai_detector.py`): builds a behaviour table per IP (total events, failed logins, failure %) and flags IPs whose failure rate has a z-score above 2.
3. **Automated response (simulation)**: writes flagged IPs to a blocklist and records every action in a response log. No real firewall changes are made.
4. **Reports**: saves results as text files in the `reports` folder.

## Project structure

| Path | Purpose |
|---|---|
| `src/generate_logs.py` | Creates fictional login logs (335 events, 3 fake attackers) |
| `src/main.py` | Rule-based detection and alert report |
| `src/ai_detector.py` | Z-score anomaly detection, reports and simulated blocking |
| `src/run_soc.py` | Runs the full SOC flow in order |
| `logs/sample_logs.csv` | Small sample log (9 events) |
| `datasets/large_logs.csv` | Generated fictional log (335 events) |
| `reports/` | Alert report, AI anomaly report, blocklist, response log |

## How to run

1. Open the project folder in VS Code and activate the virtual environment (`.venv`).
2. Create the dataset: `python src\generate_logs.py`
3. Run the whole SOC: `python src\run_soc.py`

## Results on the generated dataset

| Method | Result |
|---|---|
| Simple rule (3 or more failures per IP) | 6 alerts, including 3 false positives from normal users |
| Fast-attack rule | 3 alerts, all real attackers |
| Z-score anomaly detection | 3 anomalies (z-score 2.58), all real attackers |

Detected attacker IPs: `172.16.5.7`, `10.0.0.55`, `192.168.1.99`

## Limitations and future work

## Real-time monitoring (simulation)

`src/simulate_live_logs.py` writes a new login event to `logs/live_logs.csv` every second and injects a fake attack burst every 20 seconds. `src/monitor.py` watches that file, reads only the new lines, and raises an alert when one IP has 3 failed logins within 60 seconds. It then writes the IP to `reports/live_blocked_ips.txt` and records a simulated block in `reports/response_log.txt`.

To try it, open two terminals:

1. Terminal 1: `python src\simulate_live_logs.py`
2. Terminal 2: `python src\monitor.py`

Press Ctrl + C in each terminal to stop.
## Sample output

![SOC run output](screenshort/soc_run_output.png)

### Anomaly chart

![Failed login rate per IP](reports/failure_chart.svg)


- All data is fictional, and the blocking is a simulation.
- The z-score method uses one feature (failure %). More features, such as login time, can be added.
- Next idea: compare with a machine learning model (scikit-learn IsolationForest), for example in Google Colab.