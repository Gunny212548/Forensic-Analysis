"""Vocabulary every rule set shares: which verdicts are a refusal, what an IPv4 address and a
non-public one look like.

Kept apart from rules.py so a product rule set (rules_firewall.py, rules_windows.py, ...) never
imports rules.py, which imports every rule set to register it: that cycle made importing a
product module before rules.py an AttributeError (the architecture check of 2026-11-30;
tests/check_products.py imports each one first). rules.py re-exports these names, so
`from .rules import DENY_VERDICTS` outside detection/ still works.
"""

DENY_VERDICTS = (
    "('deny', 'drop', 'block', 'blocked', 'reject', 'prevent', "
    "'reset-both', 'reset-client', 'reset-server', 'block-url')"
)

# What R2007 treats as a public IPv4 destination - the same two expressions
# written into its SQL, kept here so behaviour profiles (profiles.py)
# count "bytes to public addresses" over exactly the same ranges.
# tests/check_profiles.py fails if R2007's SQL stops containing them verbatim.
IPV4_RE = r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$"
NON_PUBLIC_IPV4_RE = (r"^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|"
                      r"100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|22[4-9]\.|23[0-9]\.|24[0-9]\.|25[0-5]\.)")
