#!/usr/bin/env python3
"""CyberTitan XDR watchdog: health checks, one auto-restart per incident,
Telegram escalation, daily digest. Runs as root via systemd timer.
Secrets live ONLY in /etc/xdr-watchdog.env (600). State in /var/lib/xdr-watchdog/.
"""
import json, os, ssl, subprocess, sys, time, urllib.request, urllib.error

ENV_FILE = "/etc/xdr-watchdog.env"
STATE_DIR = "/var/lib/xdr-watchdog"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
ALERT_LOG = os.path.join(STATE_DIR, "alerts.log")
REMIND_AFTER = 6 * 3600  # re-alert a persistent outage after 6h

UNITS_AUTO = ["wazuh-manager", "xdr-api", "xdr-bridge", "xdr-gateway", "xdr-engine", "ct-forensics-bridge", "wazuh-indexer", "velociraptor_server", "nginx", "filebeat"]
UNITS_ALERT_ONLY = ["wazuh-dashboard", "postgresql", "docker"]
HTTP_CHECKS = [
    ("dashboard-http", "http://127.0.0.1:8090/", {200}),
    ("dashboard-9090-http", "http://127.0.0.1:9090/", {200}),
    ("xdr-api-http", "http://127.0.0.1:8797/api/health", {200}),
    ("cases-http", "https://127.0.0.1:8443/", {200, 302}),
    ("gateway-http", "http://127.0.0.1:8088/v1/verdicts", {401, 200}),
    ("shuffle-http", "http://127.0.0.1:5001/api/v1/workflows", {401, 200}),
]
# Cases (IRIS): container "Up" is NOT enough (2026-12-22 app dead, nginx 502,
# containers running) -> HTTP check above + docker health status below.
IRIS_CONTAINERS = ["iriswebapp_app", "iriswebapp_worker", "iriswebapp_nginx"]
SHUFFLE_CONTAINERS = ["shuffle-backend", "shuffle-orborus", "shuffle-frontend"]
INTELOWL_CONTAINERS = ["intelowl_postgres", "intelowl_rabbitmq", "intelowl_uwsgi", "intelowl_nginx", "intelowl_daphne", "intelowl_redis", "intelowl_celery_beat", "intelowl_celery_worker_default"]
SHUFFLE_DIR = "/home/main-server/Shuffle"


def sh(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 1, str(e)


def load_env():
    env = {}
    try:
        for line in open(ENV_FILE):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    except FileNotFoundError:
        pass
    return env


def load_state():
    try:
        return json.load(open(STATE_FILE))
    except Exception:
        return {}


def save_state(s):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    json.dump(s, open(tmp, "w"), indent=1)
    os.replace(tmp, STATE_FILE)


def log_alert(msg):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(ALERT_LOG, "a") as f:
        f.write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + msg + "\n")
    print(msg)


def telegram(env, text):
    tok = env.get("TELEGRAM_BOT_TOKEN", "")
    chat = env.get("TELEGRAM_CHAT_ID", "")
    if not tok or not chat:
        log_alert("[no telegram configured] " + text)
        return False
    try:
        data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
        req = urllib.request.Request("https://api.telegram.org/bot" + tok + "/sendMessage", data=data)
        urllib.request.urlopen(req, timeout=20).read()
        log_alert("[telegram sent] " + text.split("\n")[0])
        return True
    except Exception as e:
        log_alert("[telegram FAILED: " + str(e)[:120] + "] " + text.split("\n")[0])
        return False


import urllib.parse  # noqa: E402


def check_unit(u):
    rc, out = sh("systemctl is-active " + u, 15)
    return out.strip() in ("active", "activating")


def check_container(name):
    rc, out = sh("docker inspect -f '{{.State.Status}}:{{if .State.Health}}{{.State.Health.Status}}{{end}}' " + name + " 2>/dev/null", 20)
    v = out.strip()
    return v.startswith("running") and not v.endswith(":unhealthy")


def check_http(url, ok_codes):
    try:
        req = urllib.request.Request(url, method="GET")
        ctx = ssl._create_unverified_context() if url.startswith("https://127.0.0.1") else None
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                return r.status in ok_codes
        except urllib.error.HTTPError as e:
            return e.code in ok_codes
    except Exception:
        return False


def check_agent004():
    rc, out = sh("/var/ossec/bin/agent_control -l 2>/dev/null", 30)
    for line in out.splitlines():
        if "ID: 004" in line:
            return "Active" in line
    return False


def check_velo_api():
    rc, out = sh("/usr/local/bin/velociraptor --api_config /etc/xdr/velociraptor-api-client.yaml query \"SELECT * FROM artifact_definitions() LIMIT 1\" --format json", 35)
    return rc == 0


def check_indexer_json():
    # 2026-12-29: indexer security warm-up returns plain text, not JSON;
    # that broke Overview charts. Ready == body starts with { (401 JSON ok).
    try:
        # Unauthenticated indexer replies are plain text even when healthy;
        # probe with indexer creds from /etc/xdr.env (never logged).
        creds = {}
        for line in open("/etc/xdr.env"):
            if line.startswith("WAZUH_INDEXER_USER=") or line.startswith("WAZUH_INDEXER_PASS="):
                k, v = line.strip().split("=", 1); creds[k] = v
        import base64
        auth = base64.b64encode((creds.get("WAZUH_INDEXER_USER", "") + ":" + creds.get("WAZUH_INDEXER_PASS", "")).encode()).decode()
        ctx = ssl._create_unverified_context()
        req = urllib.request.Request("https://127.0.0.1:9200/", method="GET", headers={"Authorization": "Basic " + auth})
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                return r.read(1) == b"{"
        except urllib.error.HTTPError as e:
            return e.read(1) == b"{"
    except Exception:
        return False


def check_overview_latency():
    # Alert-only: Overview breakdown route must answer (401 unauth is fine)
    # within 5s; a hang here is what Titan saw as minutes-long loading.
    try:
        t0 = time.time()
        req = urllib.request.Request("http://127.0.0.1:8797/api/dashboard/breakdown?range=24h", method="GET")
        try:
            with urllib.request.urlopen(req, timeout=6) as r:
                r.read(64)
        except urllib.error.HTTPError:
            pass
        return (time.time() - t0) < 5
    except Exception:
        return False


def run_checks():
    results = {}
    for u in UNITS_AUTO + UNITS_ALERT_ONLY:
        results["unit:" + u] = check_unit(u)
    for c in SHUFFLE_CONTAINERS:
        results["container:" + c] = check_container(c)
    for c in INTELOWL_CONTAINERS:
        results["container:" + c] = check_container(c)
    for c in IRIS_CONTAINERS:
        results["container:" + c] = check_container(c)
    for name, url, codes in HTTP_CHECKS:
        results["http:" + name] = check_http(url, codes)
    results["agent:004"] = check_agent004()
    results["velo:api"] = check_velo_api()
    results["indexer:json-ready"] = check_indexer_json()
    results["overview:latency"] = check_overview_latency()
    return results


def do_restart(key):
    if key.startswith("unit:"):
        u = key.split(":", 1)[1]
        if u in UNITS_AUTO:
            if u == "wazuh-indexer":
                rc, _ = sh("systemctl restart --no-block wazuh-indexer", 30)
            else:
                rc, _ = sh("systemctl restart " + u, 180)
            return rc == 0
        return False
    if key.startswith("container:"):
        cname = key.split(":", 1)[1]
        if cname in IRIS_CONTAINERS:
            # one restart of app+worker+web only; db/rabbitmq/data untouched
            rc, _ = sh("docker restart iriswebapp_app iriswebapp_worker iriswebapp_nginx", 300)
            return rc == 0
        if cname in INTELOWL_CONTAINERS:
            rc, _ = sh("docker start " + cname, 120)
            return rc == 0
        rc, _ = sh("cd " + SHUFFLE_DIR + " && docker compose up -d", 300)
        return rc == 0
    if key == "http:cases-http":
        rc, _ = sh("docker restart iriswebapp_app iriswebapp_worker iriswebapp_nginx", 300)
        return rc == 0
    if key == "http:shuffle-http":
        rc, _ = sh("cd " + SHUFFLE_DIR + " && docker compose up -d", 300)
        return rc == 0
    if key == "velo:api":
        rc, _ = sh("systemctl restart velociraptor_server", 180)
        return rc == 0
    if key.startswith("http:"):
        # map http failures of our own services back to their units
        m = {"http:dashboard-http": "xdr-api", "http:dashboard-9090-http": "nginx", "http:xdr-api-http": "xdr-api", "http:gateway-http": "xdr-gateway"}
        u = m.get(key)
        if u:
            rc, _ = sh("systemctl restart " + u, 180)
            return rc == 0
    return False


def main():
    dry = "--dry-run" in sys.argv
    digest = "--digest" in sys.argv
    env = load_env()
    results = run_checks()
    now = int(time.time())

    if digest:
        fails = [k for k, v in results.items() if not v]
        _, agents = sh("/var/ossec/bin/agent_control -l 2>/dev/null | grep -c Active", 30)
        _, disk = sh("df / | tail -1 | awk '{print $5}'", 10)
        if fails:
            msg = "🟠 XDR daily status: PROBLEMS: " + ", ".join(sorted(fails)) + " | disk " + disk.strip() + " used"
        else:
            msg = "🟢 XDR daily status: all " + str(len(results)) + " checks green | agents active: " + agents.strip() + " | disk " + disk.strip() + " used"
        if dry:
            print(msg)
        else:
            telegram(env, msg)
        return

    state = load_state()
    for key, ok in sorted(results.items()):
        st = state.get(key, {"status": "ok", "since": now, "restarted": False, "alerted": False, "last_alert": 0})
        if ok:
            if st["status"] == "down":
                if st.get("alerted"):
                    if not dry:
                        telegram(env, "✅ RECOVERED: " + key + " is healthy again (was down " + str((now - st["since"]) // 60) + " min)")
                elif st.get("restarted"):
                    if not dry:
                        telegram(env, "✅ AUTO-RECOVERED: " + key + " (watchdog restart worked)")
                else:
                    log_alert("recovered silently: " + key)
            state[key] = {"status": "ok", "since": now, "restarted": False, "alerted": False, "last_alert": 0}
        else:
            if st["status"] == "ok":
                st = {"status": "down", "since": now, "restarted": False, "alerted": False, "last_alert": 0}
                log_alert("DOWN detected: " + key)
                if not dry:
                    if do_restart(key):
                        st["restarted"] = True
                        log_alert("auto-restart attempted: " + key)
            else:
                # still down from a previous run
                if not st.get("alerted") and st.get("restarted"):
                    if not dry:
                        telegram(env, "🔴 DOWN: " + key + " — watchdog auto-restart did NOT fix it. Manual check needed. (down since " + time.strftime("%H:%M UTC", time.gmtime(st["since"])) + ")")
                    st["alerted"] = True
                    st["last_alert"] = now
                elif not st.get("alerted") and not st.get("restarted"):
                    # not auto-restartable, or restart was not possible: alert on second sighting
                    if not dry:
                        telegram(env, "🔴 DOWN: " + key + " — not auto-restartable by policy. Manual check needed.")
                    st["alerted"] = True
                    st["last_alert"] = now
                elif now - st.get("last_alert", 0) > REMIND_AFTER:
                    if not dry:
                        telegram(env, "🔴 STILL DOWN: " + key + " (" + str((now - st["since"]) // 3600) + "h)")
                    st["last_alert"] = now
            state[key] = st
    if dry:
        print(json.dumps(results, indent=1))
        print("state transitions computed; dry-run: no restarts, no messages")
    else:
        save_state(state)


if __name__ == "__main__":
    main()
