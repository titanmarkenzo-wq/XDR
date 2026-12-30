rule cybertitan_int2_suspicious_dropper
{
    meta:
        author = "CyberTitan integrations-2"
        description = "TEST RULE: matches the synthetic marker string used by the integrations-2 verification"
        date = "2026-10-24"
    strings:
        $marker = "CT-INT2-YARA-TEST-MARKER-7f3a" ascii
    condition:
        $marker
}
