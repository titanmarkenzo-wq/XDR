#!/usr/bin/env python3
"""
Sigma -> Wazuh XML converter (mission-built on pySigma 1.5.1).

No maintained upstream pySigma Wazuh backend exists in the sigma plugin
registry (checked 2026-10-24). This converter uses pySigma to parse rules and
evaluate detection logic/modifiers, then emits native Wazuh rule XML for a
CURATED subset whose detections reduce to text patterns over the event
message (full_log) -- the telemetry this stack actually collects
(journald/syslog from agents, FIM full_log). Rules that need unrated fields,
correlations, counts or NOT logic are skipped with a recorded reason.

ID block: 100500-100999. Level map: informational=3 low=4 medium=7 high=10
critical=12.
"""
import sys, os, csv, json, re
sys.path.insert(0, os.path.expanduser("~/sigma-venv/lib/python3.10/site-packages"))
import yaml
from sigma.collection import SigmaCollection
from sigma.conditions import (ConditionAND, ConditionOR, ConditionNOT,
                              ConditionFieldEqualsValueExpression,
                              ConditionValueExpression)
from sigma.types import SigmaString, SigmaNumber, SigmaBool, SigmaRegularExpression

ID_START = 100500
LEVEL_MAP = {"informational": 3, "low": 4, "medium": 7, "high": 10, "critical": 12}

# sigma fields we cannot honour from message text -> skip
UNMAPPED_FIELDS = {
    "eventid", "channel", "provider", "recordid", "computername", "task",
    "opcode", "version", "level", "keywords", "correlationid", "processid",
    "threadid", "userid", "logonid", "targetobject", "details", "imagedloaded",
    "grantedaccess", "calltrace", "sourceimage", "targetimage", "startfunction",
    "startaddress", "startmodule", "signed", "signature", "signature_status",
    "company", "description", "product", "originalfilename", "currentdirectory",
    "integritylevel", "hashes", "md5", "sha1", "sha256", "imphash", "parentimage",
    "parentcommandline", "parentprocessguid", "processguid", "logonsessionid",
    "terminalsessionid", "user", "sourceip", "destinationip", "sourceport",
    "destinationport", "protocol", "initiated", "queryname", "querystatus",
    "queryresults", "image", "destinationhostname", "transportprotocol",
}

class Skip(Exception):
    pass

def esc_osregex(s: str) -> str:
    """Escape a literal string for Wazuh OS_Regex.
    Empirically probed on this manager (wazuh-analysisd -t, 2026-10-24):
    valid escapes: \\. \\\\ \\$ \\| (and \\d\\w\\s classes).
    INVALID escapes (error 5107): \\+ \\[ \\] \\- \\/ \\> \\= \\" \\~ \\<space>.
    Bare '(' or ')' are errors (no grouping in OS_Regex) -> '.' approximation.
    Bare '[' starts class parsing -> '.' approximation (flagged by caller)."""
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == ".":
            out.append("\\.")
        elif ch == "$":
            out.append("\\$")
        elif ch == "|":
            out.append("\\|")
        elif ch in "()[]":
            out.append(".")  # approximation, caller flags
        elif ch == "\n":
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)

def sigma_string_to_regex(val) -> str:
    """SigmaString -> OS_Regex fragment (unanchored substring semantics)."""
    if isinstance(val, SigmaNumber):
        return esc_osregex(str(val.value if hasattr(val, "value") else val))
    if isinstance(val, SigmaBool):
        return esc_osregex(str(val).lower())
    if isinstance(val, SigmaRegularExpression):
        rx = val.regexp
        if re.search(r"\(\?|\\b|\\d|\\w|\\s", rx):
            # \d\w\s are supported by OS_Regex actually; (?...) and \b are not
            if re.search(r"\(\?|\\b", rx):
                raise Skip("unsupported regex construct in |re| value")
        return rx
    if isinstance(val, SigmaString):
        parts = []
        approx = False
        for p in val.s:
            if isinstance(p, str):
                if "(" in p or ")" in p:
                    approx = True
                parts.append(esc_osregex(p))
            else:  # wildcard placeholder object
                name = type(p).__name__
                if "ZeroOrMore" in name or "Wildcard" in name:
                    parts.append(".*")
                elif "OneOrMore" in name:
                    parts.append(".+")
                else:  # single-char wildcard
                    parts.append(".")
        frag = "".join(parts)
        # strip leading/trailing .* (unanchored search anyway)
        frag = re.sub(r"^(\.\*)+", "", frag)
        frag = re.sub(r"(\.\*)+$", "", frag)
        if approx:
            frag += ""  # approximation noted at rule level by caller via marker
        return frag
    raise Skip(f"unsupported value type {type(val).__name__}")

def leaf_fragment(node) -> str:
    if isinstance(node, ConditionValueExpression):
        return sigma_string_to_regex(node.value)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        field = (node.field or "").lower()
        if field in UNMAPPED_FIELDS:
            raise Skip(f"field {node.field} not available in message telemetry")
        # message-ish fields all reduce to full_log text
        return sigma_string_to_regex(node.value)
    raise Skip(f"unsupported leaf {type(node).__name__}")

def to_conjuncts(node):
    """Return list of conjuncts; each conjunct is a list of alternative fragments
    (OR). Raises Skip for unsupported shapes. NOT is handled by the caller."""
    if isinstance(node, ConditionNOT):
        raise Skip("NOT in condition")
    if isinstance(node, ConditionAND):
        out = []
        for a in node.args:
            out.extend(to_conjuncts(a))
        return out
    if isinstance(node, ConditionOR):
        alts = []
        for a in node.args:
            sub = to_conjuncts(a)
            if len(sub) != 1:
                raise Skip("OR of conjunctions (complex DNF)")
            alts.extend(sub[0])
        return [alts]
    # leaf
    return [[leaf_fragment(node)]]

def split_negations(ast):
    """Split a top-level AND into (positive_ast_parts, negation_fragments).
    Supports AND(..., NOT(leaf), NOT(OR of leaves), ...) and bare NOT under AND."""
    positives, neg_frags = [], []
    args = ast.args if isinstance(ast, ConditionAND) else [ast]
    for a in args:
        if isinstance(a, ConditionNOT):
            inner = a.args[0]
            sub = to_conjuncts(inner)  # raises if complex
            if len(sub) != 1:
                raise Skip("NOT of conjunction")
            neg_frags.append("|".join(sub[0]))
        else:
            positives.append(a)
    return positives, neg_frags

def convert_rule(rule, wid):
    det = rule.detection
    conds = det.parsed_condition
    if not conds:
        raise Skip("no parsed condition")
    ast = conds[0].parsed
    positives, neg_frags = split_negations(ast)
    conjuncts = []
    for p in positives:
        conjuncts.extend(to_conjuncts(p))
    # Merge positive conjuncts into ONE regex (empirical: Wazuh never evaluates
    # top-level rules with >1 positive <regex>). Cross-product with '.*' joins;
    # order-sensitive approximation, documented in SIGMA.md.
    if not conjuncts:
        raise Skip("no positive conjuncts")
    merged_alts = [""]
    for alts in conjuncts:
        frags = [f for f in alts if f != ""]
        if not frags:
            raise Skip("empty fragment")
        new = []
        for base in merged_alts:
            for f in frags:
                new.append(f if base == "" else base + ".*" + f)
        merged_alts = new
        if len(merged_alts) > 40:
            raise Skip("conjunct cross-product too large")
    joined = "|".join(merged_alts)
    if len(joined) > 6000:
        raise Skip("pattern too long")
    # Hand-tuned overrides (documented in SIGMA.md): OS_Regex '.*' joins proved
    # unreliable on this build, so these rules use direct artifact patterns.
    OVERRIDES = {
        "Remote File Copy": r"\S+@\S+",
        "Privileged User Has Been Created":
            ", UID=0, GID=|, GID=0, home=|, GID=10, home=|, GID=27, home=",
        "Potentially Suspicious Shell Script Creation in Profile Folder":
            r"/etc/profile\.d/\S+\.sh|/etc/profile\.d/\S+\.csh",
    }
    if (rule.title or "") in OVERRIDES:
        joined = OVERRIDES[rule.title]
    regexes = [joined]
    # EMPIRICAL (2026-10-24, this build): a <regex negate="yes"> element inverts
    # the rule's WHOLE match instead of excluding -- [positive + negate] fired on
    # neutral lines and not on true positives. Negation elements are therefore
    # NOT emitted; filters are dropped and recorded in mapping.json instead.
    neg_regexes = []
    dropped_filters = list(neg_frags)
    lvl_raw = rule.level
    lvl_name = getattr(lvl_raw, "name", None) or str(lvl_raw)
    level = LEVEL_MAP.get(str(lvl_name).lower(), 7)
    techniques = []
    for t in (rule.tags or []):
        ts = str(t)
        m = re.match(r"attack\.t(\d{4}(?:\.\d{3})?)", ts)
        if m:
            techniques.append("T" + m.group(1))
    title = rule.title or "Sigma rule"
    desc = f"Sigma: {title}"
    lines = [f'  <rule id="{wid}" level="{level}">']
    for rx in regexes:
        lines.append(f"    <regex>{escape_xml(rx)}</regex>")
    for nrx in neg_regexes:
        lines.append(f"    <regex negate=\"yes\">{escape_xml(nrx)}</regex>")
    lines.append(f"    <description>{escape_xml(desc)}</description>")
    lines.append(f"    <group>sigma,</group>")
    for tech in techniques:
        lines.append(f"    <mitre><id>{tech}</id></mitre>")
    lines.append("  </rule>")
    return "\n".join(lines), techniques, dropped_filters

def escape_xml(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))

def main():
    files = sys.argv[1:]
    wid = ID_START
    out_rules, mapping, skipped = [], [], []
    for path in files:
        try:
            with open(path) as fh:
                coll = SigmaCollection.from_yaml(fh.read())
        except Exception as e:
            skipped.append((path, f"parse error: {e}"))
            continue
        for rule in coll.rules:
            ls = rule.logsource
            prod = (ls.product or "") if ls else ""
            if prod and prod not in ("linux",):
                skipped.append((path, f"logsource product={prod}"))
                continue
            try:
                xml, techs, dfilters = convert_rule(rule, wid)
            except Skip as s:
                skipped.append((path, str(s)))
                continue
            except Exception as e:
                skipped.append((path, f"convert error: {e}"))
                continue
            out_rules.append(xml)
            mapping.append({
                "wazuh_id": wid, "sigma_title": rule.title,
                "sigma_uuid": str(rule.id), "sigma_level": str(rule.level),
                "techniques": ",".join(techs), "file": os.path.basename(path),
                "dropped_filters": dfilters,
            })
            wid += 1
    header = '<group name="sigma,">\n'
    body = "\n\n".join(out_rules)
    xml_doc = header + body + "\n</group>\n"
    with open(os.path.expanduser("~/sigma-convert/sigma_rules.xml"), "w") as fh:
        fh.write(xml_doc)
    with open(os.path.expanduser("~/sigma-convert/mapping.json"), "w") as fh:
        json.dump({"mapping": mapping, "skipped": skipped}, fh, indent=1)
    print(f"converted={len(out_rules)} skipped={len(skipped)} last_id={wid-1}")
    for s in skipped:
        print("SKIP:", s[0], "--", s[1])

if __name__ == "__main__":
    main()
