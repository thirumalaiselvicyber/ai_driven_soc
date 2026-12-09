import csv
import random
import time
from datetime import datetime
from pathlib import Path

LIVE_LOG = Path(__file__).resolve().parent.parent / "logs" / "live_logs.csv"

USERS = ["admin", "user1", "user2", "user3"]
NORMAL_IPS = ["192.168.1." + str(number) for number in range(10, 20)]
ATTACKER_IP = "10.0.0.77"


def write_event(username, ip, status):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(LIVE_LOG, "a", newline="", encoding="utf-8") as file:
        csv.writer(file).writerow([now, username, ip, status])

    print("Event:", now, username, ip, status)


with open(LIVE_LOG, "w", newline="", encoding="utf-8") as file:
    csv.writer(file).writerow(["timestamp", "username", "source_ip", "status"])

print("Live log simulator started. Press Ctrl + C to stop.")

seconds = 0

try:
    while True:
        seconds += 1

        if seconds % 20 == 0:
            print(">>> Simulating an attack burst")
            for attempt in range(5):
                write_event("admin", ATTACKER_IP, "failed")
                time.sleep(0.5)
        else:
            status = "success" if random.random() < 0.95 else "failed"
            write_event(random.choice(USERS), random.choice(NORMAL_IPS), status)
            time.sleep(1)

except KeyboardInterrupt:
    print("\nSimulator stopped.")