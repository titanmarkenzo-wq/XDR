#!/usr/bin/env python3
"""Create current-system indexer users/roles via the Security API ONLY.

Never disk-push security config (securityadmin.sh deletes API-created
users — field lesson 2026-11-11). Uses the Wazuh assistant admin cert.

Env in: CERT, KEY, and generated passwords XDR_READER_PASSWORD,
VULN_INDEXER_PASS, GATEWAY_INDEXER_PASSWORD, RETENTION_MGR_PASSWORD.
Creates/updates: role xdr_dashboard_readers, users xdr_reader,
dashboard_vuln_reader, gateway, retention_mgr + role mappings.
Passwords are never printed.
"""
import json, os, ssl, urllib.request, urllib.error

BASE = "https://127.0.0.1:9200/_plugins/_security/api"
ctx = ssl._create_unverified_context()
ctx.load_cert_chain(os.environ["CERT"], os.environ["KEY"])

def call(method, path, body):
    req = urllib.request.Request(BASE + path, method=method,
                                 data=json.dumps(body).encode())
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            print(f"{method} {path} -> {r.status}")
            return r.status
    except urllib.error.HTTPError as e:
        print(f"{method} {path} -> HTTP {e.code} {e.read().decode(errors='replace')[:200]}")
        if e.code not in (200, 201, 409):
            raise SystemExit(f"indexer security call failed: {method} {path} HTTP {e.code}")

READ = ["read", "search"]
call("PUT", "/roles/xdr_dashboard_readers", {
    "cluster_permissions": ["cluster:monitor/health", "cluster:monitor/state"],
    "index_permissions": [{
        "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*",
                           "wazuh-monitoring-*", "wazuh-statistics-*",
                           "wazuh-states-*"],
        "allowed_actions": READ}],
    "tenant_permissions": []})
call("PUT", "/roles/dashboard_vuln_reader", {
    "cluster_permissions": [],
    "index_permissions": [{
        "index_patterns": ["wazuh-states-vulnerabilities-*"],
        "allowed_actions": READ}],
    "tenant_permissions": []})
call("PUT", "/roles/gateway_ro", {
    "cluster_permissions": ["cluster:monitor/health"],
    "index_permissions": [{
        "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
        "allowed_actions": READ}],
    "tenant_permissions": []})
# retention_mgr drives ISM policy management (retention apply.py).
# Live role body was not exported in the audit; ISM admin actions are
# granted explicitly here rather than all_access.
call("PUT", "/roles/retention_ism", {
    "cluster_permissions": ["cluster:admin/opendistro/ism/*",
                            "cluster:monitor/*"],
    "index_permissions": [{
        "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
        "allowed_actions": READ + ["indices:admin/ism/*"]}],
    "tenant_permissions": []})

USERS = [
    ("xdr_reader", "XDR_READER_PASSWORD", ["xdr_dashboard_readers", "own_index"]),
    ("dashboard_vuln_reader", "VULN_INDEXER_PASS", ["dashboard_vuln_reader"]),
    ("gateway", "GATEWAY_INDEXER_PASSWORD", ["gateway_ro"]),
    ("retention_mgr", "RETENTION_MGR_PASSWORD", ["retention_ism"]),
]
for user, env_key, roles in USERS:
    pw = os.environ.get(env_key, "")
    if not pw:
        raise SystemExit(f"{env_key} not set — refusing to create {user} without a generated password")
    call("PUT", f"/internalusers/{user}", {
        "password": pw, "opendistro_security_roles": roles,
        "backend_roles": [], "attributes": {}})
print("indexer users/roles converged via Security API")
