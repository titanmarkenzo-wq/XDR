#!/usr/bin/env python3
"""CyberTitan one-shot deploy — manager ossec.conf layer patcher.

Idempotently maintains, inside /var/ossec/etc/ossec.conf:
  1. the marker-delimited CyberTitan SOAR block: the five Shuffle
     integrator blocks (hook URLs rebuilt from the fresh trigger IDs in
     the state JSON produced by shuffle_layer.py), the ct-yara-scan
     command, the stock + custom active-response bindings, and the ten
     ct-* command definitions — in the same order as the proven
     reference configuration;
  2. the vulnerability-detection block (enabled, index-status, 60m feed);
  3. the SCA block (enabled, scan on start, 12h interval, skip NFS).

Usage: ossec_patch.py <ossec.conf> <state.json>
Prints "changed" or "unchanged". The block sits between
'<!-- CyberTitan SOAR (script-managed): BEGIN/END -->' markers and is
regenerated on every run, so re-runs converge (e.g. after hooks are
re-registered). Commands are always defined before their bindings
(analysisd error 1303 otherwise).
"""
import json
import re
import sys

BEGIN = "<!-- CyberTitan SOAR (script-managed): BEGIN -->"
END = "<!-- CyberTitan SOAR (script-managed): END -->"

WAVE2_COMMANDS = [
    ("ct-kill-process", "yes"),
    ("ct-quarantine-file", "no"),
    ("ct-restore-file", "no"),
    ("ct-block-hash", "no"),
    ("ct-force-reset", "no"),
    ("ct-revoke-sessions", "no"),
    ("ct-sinkhole-domain", "yes"),
    ("ct-isolate-host", "yes"),
    ("ct-unisolate-host", "yes"),
    ("ct-unblock-ip", "yes"),
]

INTEGRATIONS = [
    # (comment, workflow name, alert groups) — endpoint + escalation go last
    ("Auth", "CT-Auth-BruteForce-Respond", "authentication_failed,authentication_failures"),
    ("Network", "CT-Network-BlockIOC", "suricata,web,network_monitor"),
    ("Identity", "CT-Identity-Compromise-Respond", "rootcheck,rootkit"),
]
INTEGRATIONS_LAST = [
    ("Endpoint", "CT-Endpoint-Malware-Respond", "syscheck,malware,clamav"),
    ("Escalation", "CT-Auth-SuccessEscalation", "ct_escalation"),
]

VD_BLOCK = """  <vulnerability-detection>
    <enabled>yes</enabled>
    <index-status>yes</index-status>
    <feed-update-interval>60m</feed-update-interval>
  </vulnerability-detection>"""

SCA_BLOCK = """  <sca>
    <enabled>yes</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>12h</interval>
    <skip_nfs>yes</skip_nfs>
  </sca>"""


def integration(workflow, groups, hooks):
    tid = hooks.get(workflow)
    if not tid:
        raise SystemExit(f"no webhook trigger recorded for {workflow}")
    return f"""    <integration>
      <name>shuffle</name>
      <hook_url>http://127.0.0.1:5001/api/v1/hooks/webhook_{tid}</hook_url>
      <level>10</level>
      <group>{groups}</group>
      <alert_format>json</alert_format>
    </integration>"""


def command(name, executable, timeout):
    return f"""  <command>
    <name>{name}</name>
    <executable>{executable}</executable>
    <timeout_allowed>{timeout}</timeout_allowed>
  </command>"""


def binding(name):
    return f"""    <active-response>
      <command>{name}</command>
      <location>all</location>
      <disabled>no</disabled>
    </active-response>"""


def build_block(hooks):
    parts = [BEGIN, "    <!-- Shuffle integrator blocks (hook URLs = this deployment's trigger IDs) -->"]
    for _, wf, groups in INTEGRATIONS:
        parts.append(integration(wf, groups, hooks))
    parts.append("")
    parts.append(command("ct-yara-scan", "ct-yara-scan0", "yes"))
    parts.append("")
    parts.append("    <!-- API-usable active-response bindings -->")
    for name in ("firewall-drop", "disable-account", "ct-yara-scan"):
        parts.append(binding(name))
    parts.append("")
    parts.append("    <!-- CyberTitan wave-2 custom AR commands -->")
    for name, timeout in WAVE2_COMMANDS:
        parts.append(command(name, name, timeout))
    parts.append("")
    for name, _ in WAVE2_COMMANDS:
        parts.append(binding(name))
    parts.append("")
    for _, wf, groups in INTEGRATIONS_LAST:
        parts.append(integration(wf, groups, hooks))
    parts.append(END)
    return "\n".join(parts)


def ensure_block(conf, tag, block):
    pat = re.compile(r"[ \t]*<" + tag + r">.*?</" + tag + r">", re.S)
    m = pat.search(conf)
    if m:
        return conf[:m.start()] + block + conf[m.end():]
    return conf.replace("</ossec_config>", block + "\n</ossec_config>", 1)


def main():
    path, state_path = sys.argv[1], sys.argv[2]
    state = json.load(open(state_path))
    hooks = state.get("hooks", {})
    conf = open(path).read()
    orig = conf

    block = build_block(hooks)
    if BEGIN in conf:
        pat = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END), re.S)
        conf = pat.sub(lambda _: block, conf, count=1)
    else:
        conf = conf.replace("</ossec_config>", "\n" + block + "\n</ossec_config>", 1)

    conf = ensure_block(conf, "vulnerability-detection", VD_BLOCK)
    conf = ensure_block(conf, "sca", SCA_BLOCK)

    if conf != orig:
        open(path, "w").write(conf)
        print("changed")
    else:
        print("unchanged")


if __name__ == "__main__":
    main()
