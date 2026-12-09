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

CHART_FILE = Path(__file__).resolve().parent.parent / "reports" / "failure_chart.svg"

chart_width = 1000
chart_height = 520
left = 70
top = 60
plot_width = 900
plot_height = 340
bar_gap = 6

sorted_ips = sorted(features.items(), key=lambda item: item[1]["failure_rate"], reverse=True)
bar_width = plot_width / len(sorted_ips) - bar_gap
threshold = average + 2 * spread

svg = []
svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{chart_width}" height="{chart_height}" viewBox="0 0 {chart_width} {chart_height}">')
svg.append(f'<rect width="{chart_width}" height="{chart_height}" fill="white"/>')
svg.append(f'<text x="{chart_width / 2}" y="30" text-anchor="middle" font-size="20" font-family="Arial">Failed login rate per IP (red = anomaly)</text>')

for percent in [0, 25, 50, 75, 100]:
    y = top + plot_height - percent / 100 * plot_height
    svg.append(f'<line x1="{left}" y1="{y}" x2="{left + plot_width}" y2="{y}" stroke="#dddddd"/>')
    svg.append(f'<text x="{left - 8}" y="{y + 4}" text-anchor="end" font-size="12" font-family="Arial">{percent}%</text>')

for index, (ip, f) in enumerate(sorted_ips):
    x = left + index * (bar_width + bar_gap)
    bar_height = f["failure_rate"] / 100 * plot_height
    y = top + plot_height - bar_height
    z_score = (f["failure_rate"] - average) / spread
    color = "#d62728" if z_score > 2 else "#1f77b4"
    svg.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_width:.1f}" height="{bar_height:.1f}" fill="{color}"/>')
    label_x = x + bar_width / 2
    label_y = top + plot_height + 15
    svg.append(f'<text x="{label_x:.1f}" y="{label_y}" text-anchor="end" font-size="11" font-family="Arial" transform="rotate(-60 {label_x:.1f} {label_y})">{ip}</text>')

threshold_y = top + plot_height - threshold / 100 * plot_height
svg.append(f'<line x1="{left}" y1="{threshold_y:.1f}" x2="{left + plot_width}" y2="{threshold_y:.1f}" stroke="#ff7f0e" stroke-dasharray="6 4"/>')
svg.append(f'<text x="{left + plot_width}" y="{threshold_y - 6:.1f}" text-anchor="end" font-size="12" font-family="Arial" fill="#ff7f0e">anomaly threshold (z = 2): {threshold:.1f}%</text>')
svg.append('</svg>')

with open(CHART_FILE, "w", encoding="utf-8") as file:
    file.write("\n".join(svg))

print("\nChart saved to", CHART_FILE)    