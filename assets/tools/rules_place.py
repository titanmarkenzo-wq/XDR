#!/usr/bin/env python3
"""Install harvested current Wazuh custom rules/decoders (2026-12-30).

Wazuh 4.14 loads etc/rules/*.xml + etc/decoders/*.xml only (fix #41).
Ships the exact live files: local_rules (17101/17102,100100,100101,
100110,100700,100701,100001), sigma_rules, ssh_login_failed, zeek_rules,
local_decoder, zeek_decoders. Idempotent byte-compare; removes legacy
ct_rules.xml/ct_decoders.xml from older packages to avoid duplicate ids.
Usage: rules_place.py ASSETS_DIR [OSSEC_ETC]
"""
import grp, os, sys
def place(src, dst):
    data = open(src, "rb").read()
    if os.path.exists(dst) and open(dst, "rb").read() == data:
        print(f"rules_place: {dst} already current"); return
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    open(dst, "wb").write(data); os.chmod(dst, 0o640)
    try: os.chown(dst, 0, grp.getgrnam("wazuh").gr_gid)
    except Exception: pass
    print(f"rules_place: installed {dst} ({len(data)} bytes)")
def main():
    if len(sys.argv) < 2: print(__doc__); return 1
    assets, etc = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "/var/ossec/etc")
    for legacy in ("rules/ct_rules.xml", "decoders/ct_decoders.xml"):
        lp = os.path.join(etc, legacy)
        if os.path.exists(lp):
            os.rename(lp, lp + ".bak-oneshot20261230")
            print(f"rules_place: moved legacy {lp} aside (duplicate-id guard)")
    for sub in ("rules", "decoders"):
        d = os.path.join(assets, "wazuh", sub)
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".xml"): place(os.path.join(d, fn), os.path.join(etc, sub, fn))
    return 0
if __name__ == "__main__": sys.exit(main())
