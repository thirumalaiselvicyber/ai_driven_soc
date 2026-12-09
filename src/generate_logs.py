import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

OUTPUT_FILE = Path(__file__).resolve().parent.parent / "datasets" / "large_logs.csv"

users = ["admin", "user1", "user2", "user3", "user4", "user5"]
start = datetime(2026, 12, 8, 8, 0, 0)
rows = []

# Normal activity: 300 events spread over 10 hours
for i in range(300):
    time = start + timedelta(seconds=random.randint(0, 10 * 3600))
    user = random.choice(users)
    ip = "192.168.1." + str(random.randint(10, 30))
    status = "success" if random.random() < 0.9 else "failed"
    rows.append([time, user, ip, status])

# Fake attackers: many fast failed logins from one IP
attackers = [("192.168.1.99", "admin", 12), ("10.0.0.55", "user2", 8), ("172.16.5.7", "admin", 15)]
for ip, user, count in attackers:
    attack_start = start + timedelta(seconds=random.randint(0, 9 * 3600))
    for j in range(count):
        time = attack_start + timedelta(seconds=j * random.randint(2, 6))
        rows.append([time, user, ip, "failed"])

rows.sort(key=lambda row: row[0])

with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
    writer = csv.writer(file)
    writer.writerow(["timestamp", "username", "source_ip", "status"])
    for time, user, ip, status in rows:
        writer.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), user, ip, status])

print("Created", len(rows), "log events in", OUTPUT_FILE)