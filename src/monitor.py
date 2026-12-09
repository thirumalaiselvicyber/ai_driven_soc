import csv
import time
from datetime import datetime
from pathlib import Path

LIVE_LOG = Path(__file__).resolve().parent.parent / "logs" / "live_logs.csv"
RESPONSE_LOG = Path(__file__).resolve().parent.parent / "reports" / "response_log.txt"
LIVE_BLOCKLIST = Path(__file__).resolve().parent.parent / "reports" / "live_blocked_ips.txt"

WINDOW_SECONDS = 60
LIMIT = 3

recent_failures = {}
alerted_ips = set()
position = 0

print("Monitor started. Waiting for events... Press Ctrl + C to stop.")

try:
    while True:
        if LIVE_LOG.exists():
            if LIVE_LOG.stat().st_size < position:
                position = 0
                recent_failures.clear()
                alerted_ips.clear()

            with open(LIVE_LOG, "r", encoding="utf-8", newline="") as file:
                file.seek(position)
                new_lines = file.readlines()
                position = file.tell()

            for line in new_lines:
                row = next(csv.reader([line]), [])

                if len(row) != 4 or row[0] == "timestamp":
                    continue

                time_text, username, ip, status = row

                if status != "failed":
                    continue

                event_time = datetime.strptime(time_text, "%Y-%m-%d %H:%M:%S")

                times = recent_failures.setdefault(ip, [])
                times.append(event_time)
                recent_failures[ip] = [t for t in times if (event_time - t).total_seconds() <= WINDOW_SECONDS]
                count = len(recent_failures[ip])

                print("Failed login from", ip, "| failures in last", WINDOW_SECONDS, "seconds:", count)

                if count >= LIMIT and ip not in alerted_ips:
                    alerted_ips.add(ip)
                    print("ALERT: possible brute-force attack from", ip)

                    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    with open(LIVE_BLOCKLIST, "w", encoding="utf-8") as blocklist:
                        for blocked_ip in alerted_ips:
                            blocklist.write(blocked_ip + "\n")

                    with open(RESPONSE_LOG, "a", encoding="utf-8") as log:
                        log.write(f"{now} | ACTION: SIMULATED BLOCK (live monitor) | IP: {ip} | reason: {count} failed logins within {WINDOW_SECONDS} seconds\n")

                    print("BLOCKED (simulated):", ip)

        time.sleep(1)

except KeyboardInterrupt:
    print("\nMonitor stopped.")