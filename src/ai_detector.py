import csv
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent.parent / "datasets" / "large_logs.csv"


def build_ip_features(log_file):
    stats = {}

    with open(log_file, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            ip = row["source_ip"]

            if ip not in stats:
                stats[ip] = {"total": 0, "failed": 0}

            stats[ip]["total"] += 1

            if row["status"] == "failed":
                stats[ip]["failed"] += 1

    for ip in stats:
        total = stats[ip]["total"]
        failed = stats[ip]["failed"]
        stats[ip]["failure_rate"] = round(failed / total * 100, 1)

    return stats


features = build_ip_features(LOG_FILE)

print("IP | total | failed | failure %")
for ip, f in features.items():
    print(ip, "|", f["total"], "|", f["failed"], "|", f["failure_rate"])
print("Number of IPs:", len(features))

import statistics

rates = [f["failure_rate"] for f in features.values()]
average = statistics.mean(rates)
spread = statistics.pstdev(rates)

print("\nAverage failure %:", round(average, 2))
print("Spread (standard deviation):", round(spread, 2))

print("\nAI ANOMALY DETECTION (z-score)")
for ip, f in features.items():
    z_score = (f["failure_rate"] - average) / spread
    if z_score > 2:
        print("ANOMALY:", ip, "| failure % =", f["failure_rate"], "| z-score =", round(z_score, 2))

        AI_REPORT_FILE = Path(__file__).resolve().parent.parent / "reports" / "ai_anomaly_report.txt"

with open(AI_REPORT_FILE, "w", encoding="utf-8") as report:
    report.write("===== AI ANOMALY REPORT =====\n")
    report.write(f"Average failure %: {round(average, 2)}\n")
    report.write(f"Spread (standard deviation): {round(spread, 2)}\n\n")

    for ip, f in features.items():
        z_score = (f["failure_rate"] - average) / spread
        if z_score > 2:
            report.write(f"ANOMALY: {ip} | failure % = {f['failure_rate']} | z-score = {round(z_score, 2)}\n")

from datetime import datetime

BLOCKLIST_FILE = Path(__file__).resolve().parent.parent / "reports" / "blocked_ips.txt"
RESPONSE_LOG_FILE = Path(__file__).resolve().parent.parent / "reports" / "response_log.txt"

blocked_ips = []
for ip, f in features.items():
    z_score = (f["failure_rate"] - average) / spread
    if z_score > 2:
        blocked_ips.append((ip, round(z_score, 2)))

with open(BLOCKLIST_FILE, "w", encoding="utf-8") as blocklist:
    for ip, z in blocked_ips:
        blocklist.write(ip + "\n")

with open(RESPONSE_LOG_FILE, "a", encoding="utf-8") as log:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for ip, z in blocked_ips:
        log.write(f"{now} | ACTION: SIMULATED BLOCK | IP: {ip} | reason: anomaly z-score {z}\n")

print("\nAUTOMATED RESPONSE (simulation)")
for ip, z in blocked_ips:
    print("BLOCKED (simulated):", ip, "| z-score =", z)            