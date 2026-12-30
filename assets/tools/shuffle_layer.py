#!/usr/bin/env python3
"""CyberTitan one-shot deploy — Shuffle (SOAR) layer helper.

Creates/updates, idempotently and in this order:
  1. the three app authentication entries the CT-* workflows reference
     (Wazuh API / Case Management API / VirusTotal),
  2. the ten canonical CT-* workflows (bundled JSON exports, with the
     reference auth-entry IDs and the reference VM IP rewritten to this
     deployment's fresh IDs / VM IP),
  3. one webhook hook per WEBHOOK trigger (POST /api/v1/hooks/new).

Inputs (environment): SHUFFLE_TOKEN, VM_IP, IRIS_TOKEN (may be empty),
VT_KEY (may be empty), SOAR_WAZUH_USER, SOAR_WAZUH_PASSWORD,
ASSETS_DIR (must contain workflows/*.json).
Output: JSON state written to $CT_STATE_JSON (default /tmp/ct_shuffle_state.json)
with the fresh auth IDs, workflow IDs and trigger (hook) IDs — the deploy
script consumes it for the ossec.conf integrator blocks and the intel
pullers. No secret values are printed to stdout.
"""
import json
import os
import sys
import urllib.request
import urllib.error

BASE = "http://127.0.0.1:5001/api/v1"
TOKEN = os.environ["SHUFFLE_TOKEN"]
VM_IP = os.environ["VM_IP"]
ASSETS = os.environ["ASSETS_DIR"]
STATE_JSON = os.environ.get("CT_STATE_JSON", "/tmp/ct_shuffle_state.json")

# Reference (source-system) identifiers inside the bundled export JSONs.
# They are replaced with this deployment's fresh IDs before upload.
REF_IP = "10.0.2.53"  # harvested current-system IP, rewritten to VM_IP at import
REF_AUTH = {
    "wazuh": "1fbde837-3255-4d21-8b77-f6e9e5b6969f",
    "iris": "0442580b53666147f0d8fe3ec39f3bd0",
    "vt": "59788a6e9097147cefa8ea323c3c2e82",
}


def api(method, path, body=None, ok=(200, 201)):
    req = urllib.request.Request(BASE + path, method=method)
    req.add_header("Authorization", "Bearer " + TOKEN)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=60) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        if e.code in ok:
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {}
        raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {raw[:300]}")


def find_app(apps, name, version):
    for a in apps:
        if a.get("name") == name and str(a.get("app_version")) == version:
            return a
    raise RuntimeError(f"Shuffle app {name} {version} not found on this install")


def resolve_org():
    """This deployment's org object + admin user id (for re-homing imports).

    The bundled exports carry the SOURCE system's org/owner identifiers.
    A workflow create tolerates them, but an update (PUT) honors them:
    the workflow is re-homed to a nonexistent org — it disappears from
    the workflow list, direct GETs return 401, and hook creation fails
    with 401 for every workflow. Resolve the local org from /orgs and
    rewrite the org context of every import explicitly.
    """
    _, orgs_resp = api("GET", "/orgs")
    orgs = orgs_resp if isinstance(orgs_resp, list) else orgs_resp.get("orgs", [])
    if not orgs:
        raise RuntimeError("could not resolve this install's org via /orgs")
    org = orgs[0]
    user_id = ""
    try:
        _, users_resp = api("GET", "/users")
        users = users_resp if isinstance(users_resp, list) else users_resp.get("users", [])
        admins = [u for u in users if u.get("role") == "admin"] or users
        if admins:
            user_id = admins[0].get("id", "")
    except RuntimeError:
        pass
    return org, user_id


def main():
    iris_token = os.environ.get("IRIS_TOKEN", "")
    vt_key = os.environ.get("VT_KEY", "")

    _, apps_resp = api("GET", "/apps")
    apps = apps_resp if isinstance(apps_resp, list) else apps_resp.get("apps", [])
    # Harvested CT-* actions run on the http 1.4.0 app; auth entries must
    # belong to that app. Fall back to the legacy store apps if absent.
    def find_any(cands):
        for nm, ver in cands:
            try: return find_app(apps, nm, ver)
            except RuntimeError: pass
        raise RuntimeError(f"none of {cands} found on this Shuffle install")
    app_siemonster = find_any([("http", "1.4.0"), ("siemonster", "1.0.0")])
    app_twilio = find_any([("http", "1.4.0"), ("twilio", "1.9.0")])

    desired = [
        {
            "label": "CyberTitan Wazuh API",
            "app": app_siemonster,
            "fields": [
                {"key": "username", "value": os.environ["SOAR_WAZUH_USER"]},
                {"key": "password", "value": os.environ["SOAR_WAZUH_PASSWORD"]},
            ],
        },
        {
            "label": "CyberTitan IRIS API v2",
            "app": app_twilio,
            "fields": [
                {"key": "username", "value": ""},
                {"key": "password", "value": ""},
                {"key": "headers", "value": "Content-Type: application/json\n"
                                            f"Authorization: Bearer {iris_token or 'NOT-SET'}"},
            ],
        },
        {
            "label": "CyberTitan VirusTotal",
            "app": app_twilio,
            "fields": [
                {"key": "username", "value": ""},
                {"key": "password", "value": ""},
                {"key": "headers", "value": f"x-apikey: {vt_key or 'NOT-CONFIGURED'}"},
            ],
        },
    ]

    def list_entries():
        _, r = api("GET", "/apps/authentication")
        return r.get("data", []) if isinstance(r, dict) else []

    existing = {e.get("label"): e for e in list_entries()}
    for d in desired:
        payload = {
            "label": d["label"],
            "app": {"id": d["app"]["id"], "name": d["app"]["name"],
                    "app_version": d["app"]["app_version"]},
            "fields": d["fields"],
            "active": True,
        }
        if d["label"] in existing:
            payload["id"] = existing[d["label"]]["id"]
        # Auth-entry writes differ by Shuffle API revision: newer builds
        # upsert via PUT on the collection (POST -> 405); older builds
        # create via POST and update via PUT /<id>. Try the upsert first,
        # fall back to the legacy verbs.
        try:
            api("PUT", "/apps/authentication", payload)
            print(f"auth entry upserted: {d['label']}")
        except RuntimeError:
            if "id" in payload:
                eid = payload.pop("id")
                try:
                    api("PUT", f"/apps/authentication/{eid}", payload)
                    print(f"auth entry updated: {d['label']}")
                except RuntimeError as ex:
                    print(f"WARN: could not update auth entry {d['label']} ({ex}); keeping existing values")
            else:
                api("POST", "/apps/authentication", payload)
                print(f"auth entry created: {d['label']}")

    entries = {e.get("label"): e for e in list_entries()}
    auth_ids = {}
    for key, label in (("wazuh", "CyberTitan Wazuh API"),
                       ("iris", "CyberTitan IRIS API v2"),
                       ("vt", "CyberTitan VirusTotal")):
        if label not in entries:
            raise RuntimeError(f"auth entry missing after create: {label}")
        auth_ids[key] = entries[label]["id"]

    def list_workflows():
        _, r = api("GET", "/workflows")
        if isinstance(r, dict):
            return r.get("workflows", [])
        return r

    wf_dir = os.path.join(ASSETS, "workflows")
    files = sorted(f for f in os.listdir(wf_dir) if f.endswith(".json"))
    if len(files) != 10:
        raise RuntimeError(f"expected 10 bundled workflow JSONs, found {len(files)}")
    org, user_id = resolve_org()
    print(f"re-homing workflows to org {org.get('id')}")
    for fn in files:
        text = open(os.path.join(wf_dir, fn)).read()
        for key, ref in REF_AUTH.items():
            text = text.replace(ref, auth_ids[key])
        text = text.replace(REF_IP, VM_IP)
        wf = json.loads(text)
        # Harvested exports scrub authentication_id to "<REDACTED>".
        # Rebind by action purpose: case actions -> IRIS entry,
        # wazuh_authenticate -> Wazuh entry, VT lookups -> VirusTotal.
        for a in wf.get("actions") or []:
            if a.get("authentication_id") in ("<REDACTED>", "REDACTED"):
                lbl = str(a.get("label") or "")
                urls = " ".join(str(x.get("value") or "") for x in a.get("parameters") or [])
                if lbl in ("create_case", "case_update") or ":8443/" in urls:
                    a["authentication_id"] = auth_ids["iris"]
                elif "virustotal.com" in urls or lbl in ("enrich_ip", "vt_lookup"):
                    a["authentication_id"] = auth_ids["vt"]
                else:
                    a["authentication_id"] = auth_ids["wazuh"]
        # Re-home to this deployment (see resolve_org): never let the
        # source system's org/owner/revision pointers reach the API.
        wf["org_id"] = org.get("id", "")
        wf["execution_org"] = org
        if user_id:
            wf["owner"] = user_id
        wf["published_id"] = ""
        wf["revision_id"] = ""
        name = wf.get("name")
        current = {w.get("name"): w for w in list_workflows()}
        if name in current:
            wf["id"] = current[name]["id"]
            api("PUT", f"/workflows/{wf['id']}", wf)
            print(f"workflow updated: {name}")
        else:
            api("POST", "/workflows", wf)
            print(f"workflow created: {name}")

    final = {w.get("name"): w for w in list_workflows()}
    state = {"auth": auth_ids, "workflows": {}, "hooks": {}}
    for name, w in final.items():
        if not name or not name.startswith("CT-"):
            continue
        trig = []
        for t in w.get("triggers", []) or []:
            if t.get("trigger_type") == "WEBHOOK":
                trig.append(t["id"])
                state["hooks"][name] = t["id"]
        state["workflows"][name] = {"id": w["id"], "webhook_triggers": trig}

    # Newer Shuffle builds have no hook-list route (GET /hooks -> 405).
    # Registration is idempotent by trigger id (re-POSTing the same id
    # returns success and replaces the record), so the listing is only a
    # courtesy dedupe — proceed without it when unavailable.
    try:
        _, hooks_resp = api("GET", "/hooks")
        hooks = hooks_resp if isinstance(hooks_resp, list) else hooks_resp.get("hooks", [])
        have_hooks = {h.get("id") for h in hooks}
    except RuntimeError:
        have_hooks = set()
        print("hook list unavailable on this build; registering all hooks (idempotent by id)")
    for name, info in state["workflows"].items():
        for tid in info["webhook_triggers"]:
            if tid in have_hooks:
                print(f"hook already registered: {name}")
                continue
            api("POST", "/hooks/new", {
                "name": f"{name} hook",
                "type": "webhook",
                "id": tid,
                "workflow": info["id"],
                "start": tid,
                "environment": "Shuffle",
                "auth": "",
                "version_timeout": 15,
            })
            print(f"hook registered: {name}")

    intel = state["workflows"].get("CT-Intel-ProactiveBlock", {})
    state["intel_workflow_id"] = intel.get("id", "")
    state["intel_hook_id"] = state["hooks"].get("CT-Intel-ProactiveBlock", "")
    with open(STATE_JSON, "w") as f:
        json.dump(state, f, indent=1)
    print(f"state written: {STATE_JSON} "
          f"(workflows={len(state['workflows'])}, hooks={len(state['hooks'])})")


if __name__ == "__main__":
    main()
