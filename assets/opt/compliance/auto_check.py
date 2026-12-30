#!/usr/bin/env python3
"""Hourly auto-report check: reads dashboard settings + last-auto state,
generates the compliance report when the configured interval has elapsed.
Also refreshes framework coverage data for the dashboard panel.
Settings: /var/lib/xdr/compliance-settings.json {autoInterval, autoScope}
State:    /var/lib/xdr/compliance-auto-state.json {lastAutoAt}
"""
import datetime as dt
import json
import os
import subprocess
import sys

STATE_DIR = "/var/lib/xdr"
SETTINGS = os.path.join(STATE_DIR, "compliance-settings.json")
AUTO_STATE = os.path.join(STATE_DIR, "compliance-auto-state.json")
REPORT = "/opt/compliance/report.py"
INTERVALS = {"daily": 24, "weekly": 24 * 7, "monthly": 24 * 30}


def read_json(path, default):
    try:
        return json.load(open(path))
    except Exception:
        return default


def main():
    # keep the dashboard framework panel fresh
    subprocess.run([sys.executable, REPORT, "--scan"], timeout=300, capture_output=True)
    settings = read_json(SETTINGS, {})
    interval = settings.get("autoInterval", "off")
    if interval not in INTERVALS:
        print("auto reports off")
        return
    state = read_json(AUTO_STATE, {})
    last = state.get("lastAutoAt")
    now = dt.datetime.now(dt.timezone.utc)
    due = True
    if last:
        try:
            last_dt = dt.datetime.fromisoformat(last)
            due = (now - last_dt).total_seconds() >= INTERVALS[interval] * 3600
        except Exception:
            due = True
    if not due:
        print("not due yet")
        return
    scope = str(settings.get("autoScope", "all"))
    r = subprocess.run([sys.executable, REPORT, "--scope", scope, "--kind", "auto"],
                       timeout=600, capture_output=True, text=True)
    print(r.stdout.strip()[-200:], r.stderr.strip()[-200:])
    if r.returncode == 0:
        with open(AUTO_STATE, "w") as f:
            json.dump({"lastAutoAt": now.isoformat()}, f)


if __name__ == "__main__":
    main()
