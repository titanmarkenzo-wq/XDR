# YARA agent bundle

Manager-side pieces (rule 100700, the `ct-yara` decoders and the
`ct-yara-scan` command/binding) are installed by the deploy script.
The scanner itself is agent-side:

1. Install the engine: `sudo apt-get install -y python3-yara`
   (reference agent: python3-yara 4.3.1).
2. Copy the curation to the agent, e.g. `~/yara-rules/`:
   `index.yar`, `custom/`, `build_report.json`.
3. Copy `ct-yara-scan` and `ct-yara-scan0` into
   `/var/ossec/active-response/bin/` (owner root:wazuh, mode 0750).
4. Point the wrapper at the index: write the absolute index path as a
   single line into `/var/ossec/etc/ct-yara.conf`, e.g.
   `/home/<agent-user>/yara-rules/index.yar`.
5. `sudo systemctl restart wazuh-agent` (mandatory — see the bundle
   README).

**Provenance note:** `index.yar`, `custom/` and `build_report.json`
are byte-identical copies from the reference deployment.
`ct-yara-scan` and `ct-yara-scan0` are **reconstructions** written
from the documented contract in `docs/integrations/YARA.md` — the
originals exist only on the reference agent, which was unreachable
when this package was assembled. The Phase B rehearsal checklist
includes harvesting the originals from a live agent and diffing them
against these files; replace them if they differ.
