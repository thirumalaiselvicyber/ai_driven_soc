import subprocess
import sys
from pathlib import Path

SRC_FOLDER = Path(__file__).resolve().parent

steps = [
    ("Step 1: Rule-based detection", "main.py"),
    ("Step 2: AI anomaly detection and automated response", "ai_detector.py"),
]

print("########## AI-DRIVEN SOC STARTED ##########")

all_ok = True

for title, script in steps:
    print("\n>>>", title)
    result = subprocess.run([sys.executable, str(SRC_FOLDER / script)])

    if result.returncode != 0:
        print("ERROR: step failed:", script)
        all_ok = False
        break

if all_ok:
    print("\n########## SOC RUN COMPLETE ##########")