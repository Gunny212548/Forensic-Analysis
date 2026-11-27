"""Microsoft Entra ID rules (docs/specs/per_product_rules.md story 6, D18, D19; gotcha #91).

The sign-in rules every product with sign-ins shares (rules_auth.py) on Entra's sign-in log, one row
per attempt (rules_auth.row_attempts). A failure is one only with a credential-check error code -
50126 InvalidUserNameOrPassword, 50034 UserAccountNotFound, 50053 IdsLocked, 50056, 50064 (Microsoft
Entra authentication and authorization error codes); a disabled account (50057), a Conditional
Access block (53003) or an interrupt (50140 keep-me-signed-in, 50074 MFA) is not a guess
(logsources: the CSV's Sign-in error code, the Azure Monitor export's status.errorCode). They replace
the generic R2000 / R2005 / R2006 / R2008 / R2009 on Entra's rows.

Not read yet: a correct password with MFA failing - Microsoft's password spray playbook says this
"indicates that the attacker is getting the password but not passing MFA"; it is an interrupt
here, so neither a failure nor a success.
"""

from . import rules_auth

PRODUCT = "entra"
_SIGN_IN = rules_auth.build(PRODUCT, "ENT", "ent", rules_auth.row_attempts("ent"))

RULES: list[tuple[str, str]] = list(_SIGN_IN["RULES"])
FROM_GENERIC: tuple = ()
PREPARE = _SIGN_IN["PREPARE"]
ENTITY = _SIGN_IN["ENTITY"]
LEVEL = _SIGN_IN["LEVEL"]
LABELS = _SIGN_IN["LABELS"]
FAMILY = _SIGN_IN["FAMILY"]
EQUIVALENT = _SIGN_IN["EQUIVALENT"]
# Not R2005 / R2006 (Q141): the customer's export (KM23) is one account guessed from rotating cloud
# addresses hours and days apart (Azure CLI, 50126, 2026-06-04..07) - B3 counts sources within an
# hour and B5 needs thousands of attempts, so only R2005 (5+ failing sources over the evidence) sees
# it; R2006 (successes from 4+ sources in an hour) has no twin here. Both keep running on Entra's rows.
SUPERSEDES = tuple(r for r in _SIGN_IN["SUPERSEDES"] if r not in ("R2005", "R2006"))
