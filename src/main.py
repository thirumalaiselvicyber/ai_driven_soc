import csv
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent.parent / "datasets" / "large_logs.csv"

def analyse_logs(log_file):
    failed_attempts = {}
    failed_by_ip = {}
    successful_logins = 0
    total_events = 0

    with open(log_file, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            total_events += 1

            username = row["username"]
            source_ip = row["source_ip"]
            status = row["status"]

            if status == "success":
                successful_logins += 1

            elif status == "failed":
                failed_attempts[username] = failed_attempts.get(username, 0) + 1
                failed_by_ip[source_ip] = failed_by_ip.get(source_ip, 0) + 1

    return total_events, successful_logins, failed_attempts, failed_by_ip


total_events, successful_logins, failed_attempts, failed_by_ip = analyse_logs(LOG_FILE)

print("===== AI-SOC LOGIN ANALYSER =====")
print("Total login events:", total_events)
print("Successful logins:", successful_logins)

print("\nFailed Login Attempts by User:")
for username, count in failed_attempts.items():
    print(username, ":", count)
    if count >= 3:
        print("WARNING: Repeated failed login attempts!")

print("\nFailed Login Attempts by IP:")
for ip, count in failed_by_ip.items():
    print(ip, ":", count)
    if count >= 3:
        print("ALERT: Possible brute-force attack from", ip)
REPORT_FILE = Path(__file__).resolve().parent.parent / "reports" / "alert_report.txt"

with open(REPORT_FILE, "w", encoding="utf-8") as report:
    report.write("===== AI-SOC ALERT REPORT =====\n")
    report.write(f"Total login events: {total_events}\n")
    report.write(f"Successful logins: {successful_logins}\n\n")

    for ip, count in failed_by_ip.items():
        if count >= 3:
            report.write(f"ALERT: Possible brute-force attack from {ip} ({count} failed attempts)\n")


from datetime import datetime


def find_fast_attacks(log_file, limit=3, window_seconds=120):
    failed_times = {}

    with open(log_file, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            if row["status"] == "failed":
                time = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S")
                ip = row["source_ip"]
                failed_times.setdefault(ip, []).append(time)

    fast_attacks = []
    for ip, times in failed_times.items():
        for i in range(len(times) - limit + 1):
            gap = (times[i + limit - 1] - times[i]).total_seconds()
            if gap <= window_seconds:
                fast_attacks.append((ip, limit, gap))
                break

    return fast_attacks


print("\nFast Attack Detection:")
for ip, limit, gap in find_fast_attacks(LOG_FILE):
    print("ALERT:", limit, "failed logins from", ip, "within", int(gap), "seconds")

with open(REPORT_FILE, "a", encoding="utf-8") as report:
    report.write("\nFAST ATTACK DETECTION\n")
    for ip, limit, gap in find_fast_attacks(LOG_FILE):
        report.write(f"ALERT: {limit} failed logins from {ip} within {int(gap)} seconds\n")  