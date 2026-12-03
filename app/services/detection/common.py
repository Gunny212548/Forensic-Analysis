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

# Shared web-exploit / traversal / SQLi regex fragments (OWASP / ATT&CK DET0080 AN0220).
# Single quotes are SQL-escaped ('') for direct interpolation into DuckDB string literals.
WEB_TRAVERSAL_RE = (
    r"\.\./|\.\.\\|%2e%2e|%252e%252e|"
    r"/etc/passwd|/etc/shadow|win\.ini|boot\.ini"
)
WEB_SQLI_RE = (
    r"union(\s|%20|\+|/\*[^*]*\*/)+(all(\s|%20|\+|/\*[^*]*\*/)+)?select|"
    r"(''|%27)(\s|%20|\+)*(or|and)(\s|%20|\+)*(''?1''?(=|%3d)''?1|true)|"
    r"(waitfor(\s|%20|\+)+delay|benchmark\s*\(|sleep\s*(?:\(|%28)\s*\d+\s*(?:\)|%29))|"
    r"xp_cmdshell"
)
WEB_EXPLOIT_RE = (
    f"({WEB_TRAVERSAL_RE}|{WEB_SQLI_RE}|"
    r"(\$\{|%24%7b)jndi:(ldap|rmi|dns|iiop)s?://|"
    r"(\?|&)(cmd|exec|command|shell)=[^&]*(?:whoami|\bid\b|uname|\bcat\b|\bcurl\b|\bwget\b|bash|\bsh\b|powershell|cmd\.exe|\bnc\b|python|perl|php|passwd|shadow|;|%3b|\||%7c|`|\$\(|%20|\+)|"
    r"/(?:\.env|\.git/(?:config|head)|wp-config\.php|actuator/env|phpinfo\.php)(?:$|\?))"
)
SUPA_EXPLOIT_URL_RE = (
    f"(?:{WEB_TRAVERSAL_RE}|{WEB_SQLI_RE}"
    r"|/\.env(?:\b|$|\?)|/\.git/"
    r"|wp-config\.php|wp-login\.php|/phpmyadmin|/actuator/"
    r"|(?:''|%27|\b)or(?:\+|%20|\s)+1(?:=|%3d)1"
    r"|\$\{jndi:|<script|%3cscript|(?:php|file|expect)://)"
)
