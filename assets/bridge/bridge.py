#!/usr/bin/env python3
"""CyberTitan SOAR forensics bridge (2026-10-24).

Localhost/LAN service called by CT-Endpoint-Malware-Respond after a
quarantine executes (Phase D; the D4 approval gate was lifted by Titan on
2026-10-24, so collection is automatic). It:
  1. validates the caller's Wazuh JWT against the Wazuh API,
  2. launches a Velociraptor collection (Linux.Network.Netstat +
     Linux.Sys.Pslist) on the DFIR client mapped to the alert's agent id,
  3. waits for the flow to finish, counts result rows,
  4. appends the flow id + summary to the IRIS case,
  5. returns the same summary as JSON to the workflow.

Binds 0.0.0.0:8899 (Shuffle http actions run in swarm containers and reach
the host via 10.0.2.51). The Wazuh-JWT check is the access gate: only a
caller holding a valid SIEM API token (the SOAR workflow's own token) can
trigger a collection.
"""
import json, os, re, ssl, sys, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = "/etc/xdr.env"
AGENTS_FILE = os.path.join(APP_DIR, "agents.json")
WAZUH_API = "https://127.0.0.1:55000"
IRIS_API = "https://127.0.0.1:8443"
ARTIFACTS = ["Linux.Network.Netstat", "Linux.Sys.Pslist"]
FLOW_TIMEOUT_S = 180

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

def log(msg):
    print("[ct-forensics-bridge] %s" % msg, flush=True)

def env_val(key):
    for line in open(ENV_FILE):
        m = re.match(r"^%s=(.*)$" % key, line.strip())
        if m:
            return m.group(1).strip().strip('"').strip("'")
    return None

def http_json(method, url, token=None, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    if token:
        r.add_header("Authorization", "Bearer " + token)
    if body is not None:
        r.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(r, context=CTX, timeout=timeout) as resp:
        t = resp.read().decode()
        return resp.status, (json.loads(t) if t else {})

# ---------------- Velociraptor ----------------
sys.path.insert(0, os.path.join(APP_DIR, "venv", "lib"))
import pyvelociraptor
from pyvelociraptor import api_pb2, api_pb2_grpc
import grpc

def velo_stub():
    cfg_path = env_val("VELOCIRAPTOR_API_CONFIG") or "/etc/xdr/velociraptor-api-client.yaml"
    config = pyvelociraptor.LoadConfigFile(cfg_path)
    creds = grpc.ssl_channel_credentials(
        root_certificates=config["ca_certificate"].encode(),
        private_key=config["client_private_key"].encode(),
        certificate_chain=config["client_cert"].encode())
    ch = grpc.secure_channel(config["api_connection_string"], creds,
                             options=(("grpc.ssl_target_name_override", "VelociraptorServer"),))
    return api_pb2_grpc.APIStub(ch)

def vql(stub, query, max_wait=60):
    req = api_pb2.VQLCollectorArgs(max_wait=max_wait,
                                   Query=[api_pb2.VQLRequest(VQL=query, Name="q")])
    out = []
    for r in stub.Query(req):
        if r.Response:
            out.extend(json.loads(r.Response))
    return out

def collect_and_wait(client_id):
    stub = velo_stub()
    arts = ", ".join("'%s'" % a for a in ARTIFACTS)
    rows = vql(stub, "SELECT collect_client(client_id='%s', artifacts=[%s]) AS F FROM scope()"
               % (client_id, arts), max_wait=30)
    blob = json.dumps(rows)
    m = re.findall(r"F\.[A-Z0-9]{10,}", blob)
    if not m:
        raise RuntimeError("collect_client returned no flow id: %s" % blob[:300])
    flow_id = m[0]
    log("launched flow %s on %s" % (flow_id, client_id))
    deadline = time.time() + FLOW_TIMEOUT_S
    state = "UNKNOWN"
    while time.time() < deadline:
        time.sleep(3)
        frows = vql(stub, "SELECT session_id, state FROM flows(client_id='%s')" % client_id,
                    max_wait=30)
        for fr in frows:
            if fr.get("session_id") == flow_id:
                state = fr.get("state", "UNKNOWN")
                break
        if state in ("FINISHED", "ERROR"):
            break
    counts = {}
    for art in ARTIFACTS:
        try:
            if art == "Linux.Network.Netstat":
                # Netstat results land under per-stack sub-artifacts.
                n = 0
                for sub in ("Linux.Network.Netstat/TCP4", "Linux.Network.Netstat/TCP6",
                            "Linux.Network.Netstat/UDP4", "Linux.Network.Netstat/UDP6"):
                    srows = vql(stub, "SELECT * FROM source(client_id='%s', flow_id='%s', artifact='%s')"
                                % (client_id, flow_id, sub), max_wait=60)
                    n += len(srows)
                counts[art] = n
            else:
                srows = vql(stub, "SELECT * FROM source(client_id='%s', flow_id='%s', artifact='%s')"
                            % (client_id, flow_id, art), max_wait=60)
                counts[art] = len(srows)
        except Exception as e:
            counts[art] = -1
            log("count failed for %s: %s" % (art, e))
    return flow_id, state, counts

# ---------------- IRIS ----------------
def iris_append(case_id, text):
    tok = env_val("IRIS_API_TOKEN")
    st, case = http_json("GET", "%s/manage/cases/%s" % (IRIS_API, case_id), token=tok)
    data = case.get("data", case)
    name = data.get("case_name", "")
    desc = data.get("case_description", "") or ""
    new_desc = desc + "\n\n" + text
    body = {"case_name": name, "case_description": new_desc}
    st2, _ = http_json("POST", "%s/manage/cases/update/%s" % (IRIS_API, case_id),
                       token=tok, body=body)
    return st2 in (200, 201)

# ---------------- HTTP ----------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        log(fmt % args)

    def _send(self, code, obj):
        try:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # caller may have timed out; the case append already happened

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"ok": True, "service": "ct-forensics-bridge"})
        else:
            self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path != "/collect":
            self._send(404, {"ok": False, "error": "not found"})
            return
        try:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode() or "{}")
        except Exception:
            self._send(400, {"ok": False, "error": "bad json"})
            return
        auth = self.headers.get("Authorization", "")
        jwt = auth[7:] if auth.lower().startswith("bearer ") else ""
        if not jwt:
            self._send(401, {"ok": False, "error": "missing bearer token"})
            return
        try:
            st, _ = http_json("GET", WAZUH_API + "/security/users/me", token=jwt)
            if st != 200:
                raise RuntimeError("jwt check http %s" % st)
        except Exception as e:
            self._send(401, {"ok": False, "error": "invalid wazuh jwt: %s" % e})
            return
        agent_id = str(body.get("agent_id", "")).strip()
        case_id = str(body.get("case_id", "")).strip()
        agents = json.load(open(AGENTS_FILE))
        client_id = agents.get(agent_id)
        if not client_id:
            self._send(400, {"ok": False, "error": "no velo client mapped for agent %s" % agent_id})
            return
        if not case_id:
            self._send(400, {"ok": False, "error": "case_id required"})
            return
        try:
            flow_id, state, counts = collect_and_wait(client_id)
        except Exception as e:
            log("collect failed: %s" % e)
            self._send(502, {"ok": False, "error": "velo collect failed: %s" % e})
            return
        ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        summary = ("--- FORENSICS (automatic; CT forensics bridge; approval gate lifted 2026-10-24) ---\n"
                   "Velociraptor flow %s on client %s (agent %s): state %s; "
                   "Linux.Network.Netstat rows: %s; Linux.Sys.Pslist rows: %s; collected %s."
                   % (flow_id, client_id, agent_id, state,
                      counts.get(ARTIFACTS[0]), counts.get(ARTIFACTS[1]), ts))
        updated = False
        try:
            updated = iris_append(case_id, summary)
        except Exception as e:
            log("iris append failed: %s" % e)
        log("case %s flow %s state %s counts %s updated=%s" % (case_id, flow_id, state, counts, updated))
        self._send(200, {"ok": True, "flow_id": flow_id, "state": state,
                         "counts": counts, "case_updated": updated,
                         "summary": summary})

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", 8899), Handler)
    log("listening on 0.0.0.0:8899")
    srv.serve_forever()
