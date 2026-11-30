"""VMware ESXi rules (docs/specs/per_product_rules.md story 6, D18, D19).

The sign-in rules every product with sign-ins shares (rules_auth.py) on VMware ESXi's OpenSSH lines,
counted as attempts (rules_auth.sshd_attempts): "Invalid user" joined to its "Failed password", a
"message repeated N times" N attempts, pam_unix's duplicate report not one. They replace the generic
R2000 / R2005 / R2006 / R2008 / R2009 on VMware ESXi's rows, which counted over the whole file with fixed
numbers; the lines are the evidence's own (D16).
ESXi's auth.log is OpenSSH / PAM lines with an ISO 8601 UTC time (gotcha #42); its second PAM
report of a failure is pam_unix's, not an attempt (gotcha #57).
"""

from . import rules_auth

PRODUCT = "esxi"
_SIGN_IN = rules_auth.build(PRODUCT, "ESX", "esx", rules_auth.sshd_attempts("esx"))

RULES: list[tuple[str, str]] = list(_SIGN_IN["RULES"])
FROM_GENERIC: tuple = ()
PREPARE = _SIGN_IN["PREPARE"]
ENTITY = _SIGN_IN["ENTITY"]
LEVEL = _SIGN_IN["LEVEL"]
LABELS = _SIGN_IN["LABELS"]
FAMILY = _SIGN_IN["FAMILY"]
EQUIVALENT = _SIGN_IN["EQUIVALENT"]
SUPERSEDES = _SIGN_IN["SUPERSEDES"]
