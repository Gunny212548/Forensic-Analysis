"""Detection rules, expressed as SQL over the canonical raw_events table.

Each rule is one INSERT ... SELECT that writes matching rows into findings.
Correlation rules (repeated failures, port scans) are just a join against a
GROUP BY ... HAVING subquery, which is where SQL pays off: they run in
milliseconds over millions of rows instead of building dictionaries of every
event in Python.

A single row can match several rules and get several findings - that is
intentional (a login failure that is also part of a brute-force burst is
both).

Rules insert lvl as NULL. The level is declared once per rule in RULE_LEVEL
(a Sigma level) and written by apply_rules(), then raised by
severity.escalate() for findings on a successful attack path.

Rule id conventions:
  R2xxx  correlation / aggregate
  R3xxx  single-event, network/firewall

What is a rule and what is not (docs/specs/rules_review.md, the user's D12/D13 of
2026-10-20). A rule answers "does this fit a known attack pattern?" - layer B.
"What is this event?" (layer A) is the event's own `action` / `verdict`,
written by the log source profile; the former R1000-R1004 named exactly that
and made every login a finding to review, so they are gone. "Is it unusual
here?" (layer C) is a fact shown on the event (event_queries.list_raw), never a finding;
R2001 (refused repeatedly), R3000 (the vendor's app risk) and R3006 (a listed
scanner refused) moved there. Their metadata stays in rule_meta.py, status
`deprecated`, so cases processed before still show what their findings were.

Correlation rules use exact sliding time windows via `ASOF JOIN` / backward
`RANGE` windows (with untimed fallbacks where applicable).
"""

import duckdb

from ..ingest.products import PRODUCTS
from .common import DENY_VERDICTS, IPV4_RE, NON_PUBLIC_IPV4_RE  # noqa: F401 - re-exported
from .severity import WEIGHT

# IPV4_RE / NON_PUBLIC_IPV4_RE (common.py): what R2007 treats as a public IPv4 destination,
# written into its SQL below verbatim (tests/check_profiles.py checks it).
from . import rules_generic
from .common import WEB_EXPLOIT_RE as _WEB_EXPLOIT_RE  # noqa: F401 - re-exported
from .rules_generic import _CLOUD_IAM_OPS, _CLOUD_IMPAIR_OPS  # noqa: F401 - used by RULE_APPLIES

SPRAY_MIN_ACCOUNTS = rules_generic.SPRAY_MIN_ACCOUNTS
RULES: list[tuple[str, str]] = list(rules_generic.RULES)
RULE_LABELS: dict[str, str] = dict(rules_generic.LABELS)
RULE_LEVEL: dict[str, str] = dict(rules_generic.LEVEL)

# What a rule id looks like: a generic R-rule (R2000) or a product rule
# (PAN-SCAN-1, <PRODUCT>-<AREA>-<n>, docs/specs/per_product_rules.md). For checking
# the shape of input; whether the rule exists is rule_meta's to say.
# A SigmaHQ rule is SIGMA- and the rule's whole UUID (docs/specs/sigma_windows.md S-D6).
RULE_ID_PATTERN = (r"(?:R\d{4}|[A-Z]{2,4}-[A-Z]{3,5}-\d{1,3}"
                   r"|SIGMA-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")

# The product a rule is written for (docs/specs/per_product_rules.md, D11). Such a
# rule reads `product_events` - the rows of its product only - instead of
# raw_events, so it can never match another product's rows; it is skipped when
# the case holds none. A rule absent here is generic and reads every row: the
# R-rules, until story 4 retires them.
RULE_PRODUCT: dict[str, str] = {}

# A product whose log records one session more than once: the SQL (over raw_events) giving the
# row_id of one row per session, which is then that product's `product_events` - its rules, lines and TRW count
# sessions, not log lines. Every row stays in raw_events and on the Timeline; only what the rules
# count changes. FortiGate's statistics logs (logid 20) repeat a long session every ~2 minutes
# with its byte count so far (gotcha #90). A product absent here: product_events is its rows.
PRODUCT_CONNECTIONS: dict[str, str] = {}

# The rule family confidence counts (confidence.py, gotcha #20): an R-rule's is
# its first two characters (R2 correlation / R3 network). A product rule is in
# the family of the generic rule it matches the same behaviour as, so a scan
# flagged by both R2002 and PAN-SCAN-1 is one family, not two - until story 4
# retires the generic rules and re-bases families.
RULE_FAMILY: dict[str, str] = {}


def family_sql(rid: str) -> str:
    """SQL for the family of the rule id expression `rid`."""
    whens = " ".join(f"WHEN '{r}' THEN '{f}'" for r, f in sorted(RULE_FAMILY.items()))
    return f"CASE {rid} {whens} ELSE substr({rid}, 1, 2) END" if whens else f"substr({rid}, 1, 2)"


# Story 4 (D13): a generic rule no longer runs on the rows of a product whose
# own rules match the same behaviour - generic rule id -> those products. It
# still runs on every other row (Entra, Cisco; Windows', FortiGate's, Linux's and ESXi's
# for the behaviours their rules do not cover yet). Filled from the product modules below.
# Extended universal rules (R3007-R3009, R4001-R4005) operate on OCSF/ECS extended columns
# (`domain`, `url`, `http_status`, `file_hash`, `extras`) populated by Universal Ingest (`product IS NULL`);
# built-in non-matching product tables stay clean in products.matrix().
_EXT_SKIP_BUILTINS = {
    "paloalto", "checkpoint", "fortigate", "cisco", "windows",
    "linux", "esxi", "entra", "exchange", "supabase",
}
RULE_SUPERSEDED: dict[str, set[str]] = {
    "R3007": set(_EXT_SKIP_BUILTINS),
    "R3008": set(_EXT_SKIP_BUILTINS),
    "R3009": set(_EXT_SKIP_BUILTINS),
    "R4001": set(_EXT_SKIP_BUILTINS),
    "R4002": set(_EXT_SKIP_BUILTINS),
    "R4003": set(_EXT_SKIP_BUILTINS),
    "R4004": set(_EXT_SKIP_BUILTINS),
    "R4005": set(_EXT_SKIP_BUILTINS),
}

# A product rule -> the generic rule matching the same behaviour, for whatever
# counts behaviours rather than rule ids (escalation patterns, VERIS actions).
RULE_EQUIVALENT: dict[str, str] = {}


def generic_sql(rid: str) -> str:
    """SQL for the generic rule id that the rule id expression `rid` stands for."""
    whens = " ".join(f"WHEN '{r}' THEN '{g}'" for r, g in sorted(RULE_EQUIVALENT.items()))
    return f"CASE {rid} {whens} ELSE {rid} END" if whens else rid


# A rule that draws a line (lines.py, D16): run before its SQL, it returns the
# SQL's named parameters ($above, $minimum) and the line's record, which the
# case keeps (apply_rules' `lines`).
RULE_PREPARE: dict = {}
def _ext_applies(req_cols: tuple[str, ...], exists_sql: str, ioc_type: str | None = None):
    """Short-circuit extended universal rules on legacy 16-col DBs and non-matching cases."""
    def _check(con, _rid: str, cache: dict) -> bool:
        if "__raw_cols" not in cache:
            cache["__raw_cols"] = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
        cols = cache["__raw_cols"]
        if any(c not in cols for c in req_cols):
            return False
        if ioc_type:
            ik = f"__ioc_{ioc_type}"
            if ik not in cache:
                cache[ik] = bool(con.execute(
                    "SELECT EXISTS (SELECT 1 FROM ioc WHERE type = ?)", [ioc_type]
                ).fetchone()[0])
            if not cache[ik]:
                return False
        if exists_sql not in cache:
            cache[exists_sql] = bool(con.execute(f"SELECT EXISTS ({exists_sql})").fetchone()[0])
        return cache[exists_sql]
    return _check


# rid -> applies(con, rid, cache): False when the rule cannot match anything in this case, so it is
# not run (SigmaHQ's rules with no event of their logsource, and extended universal rules on cases
# without the required columns or non-null values).
RULE_APPLIES: dict = {
    "R3007": _ext_applies(("domain",), "SELECT 1 FROM raw_events WHERE domain IS NOT NULL", "domain"),
    "R3008": _ext_applies(("file_hash",), "SELECT 1 FROM raw_events WHERE file_hash IS NOT NULL", "hash"),
    "R3009": _ext_applies(("url", "domain"), "SELECT 1 FROM raw_events WHERE url IS NOT NULL", "url"),
    "R4001": _ext_applies(("url",), "SELECT 1 FROM raw_events WHERE url IS NOT NULL OR starts_with(coalesce(app, ''), '/')"),
    "R4002": _ext_applies(("http_status", "url"), "SELECT 1 FROM raw_events WHERE http_status IN (401, 403)"),
    "R4003": _ext_applies(("http_status", "url"), "SELECT 1 FROM raw_events WHERE http_status IN (403, 404) AND url IS NOT NULL"),
    "R4004": _ext_applies(("domain",), "SELECT 1 FROM raw_events WHERE domain IS NOT NULL"),
    "R4005": _ext_applies(
        ("extras",),
        f"SELECT 1 FROM raw_events WHERE extras IS NOT NULL "
        f"OR lower(coalesce(action, '')) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS}) "
        f"OR regexp_extract(lower(coalesce(action, '')), '[^.]+$', 0) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS}) "
        f"OR lower(coalesce(app, '')) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS}) "
        f"OR regexp_extract(lower(coalesce(app, '')), '[^.]+$', 0) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS})",
    ),
}
# Rules whose SQL writes the finding's entity (entity_src, entity_user) after mitre.
RULE_ENTITY: set = set()


def apply_rules(con: duckdb.DuckDBPyConnection, on_rule=None, rules=None,
                rule_product=None, lines: dict | None = None,
                rule_superseded=None, failures: dict | None = None) -> dict[str, int]:
    """Runs every rule against the case's raw_events, filling findings.
    Returns {rule_id: rows_matched} so the pipeline can log/report it.
    `on_rule(done, total)` is called after each rule, for progress (FR-2.5).
    `lines`, when given, receives each line-drawing rule's record.
    `failures`, when given, receives {rule_id: error} of the SigmaHQ rules that failed: one of
    SigmaHQ's rules failing is listed on the case and the others run (docs/specs/sigma_windows.md
    S-D9); one of ours failing is a bug and fails the case, as before.
    `rules` / `rule_product` / `rule_superseded` replace the module's (tests)."""
    rules = RULES if rules is None else rules
    rule_product = RULE_PRODUCT if rule_product is None else rule_product
    rule_superseded = RULE_SUPERSEDED if rule_superseded is None else rule_superseded
    present = _products_present(con)
    matched: dict[str, int] = {}
    sessions: set[str] = set()   # products whose one-row-per-session table this run built
    applies_cache: dict = {}
    raw_cols = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
    applies_cache["__raw_cols"] = raw_cols
    has_null_product = (
        True if "product" not in raw_cols else bool(con.execute(
            "SELECT EXISTS (SELECT 1 FROM raw_events WHERE product IS NULL)"
        ).fetchone()[0])
    )
    for i, (rid, sql) in enumerate(rules, 1):
        product = rule_product.get(rid)
        if product is not None:
            if product not in present or (rid in RULE_APPLIES
                                          and not RULE_APPLIES[rid](con, rid, applies_cache)):
                if on_rule:
                    on_rule(i, len(rules))
                continue
            # The value is one of products.PRODUCTS' ids (checked), never input.
            p = _product_id(product)
            if p in PRODUCT_CONNECTIONS:
                # Built once per run, not per rule: the windows over the product's rows are the
                # costly part. Only row ids are kept; the view reads the rows from raw_events.
                if p not in sessions:
                    con.execute(f"CREATE OR REPLACE TEMP TABLE product_sessions_{p} AS "
                                f"SELECT row_id FROM ({PRODUCT_CONNECTIONS[p]})")
                    sessions.add(p)
                con.execute(f"CREATE OR REPLACE TEMP VIEW product_events AS SELECT * FROM raw_events "
                            f"WHERE product = '{p}' AND row_id IN (SELECT row_id FROM product_sessions_{p})")
            else:
                con.execute(f"CREATE OR REPLACE TEMP VIEW product_events AS "
                            f"SELECT * FROM raw_events WHERE product = '{p}'")
        else:
            sup = rule_superseded.get(rid, set())
            if not has_null_product and present and present <= sup:
                if on_rule:
                    on_rule(i, len(rules))
                continue
            if rid in RULE_APPLIES and not RULE_APPLIES[rid](con, rid, applies_cache):
                if on_rule:
                    on_rule(i, len(rules))
                continue
            if present & sup:
                # A generic rule on every row but the superseding products' (story 4).
                out = ", ".join(f"'{_product_id(p)}'" for p in sorted(sup))
                con.execute("CREATE OR REPLACE TEMP VIEW generic_events AS SELECT * FROM raw_events "
                            f"WHERE product IS NULL OR product NOT IN ({out})")
                sql = sql.replace("raw_events", "generic_events")
        if rid not in RULE_ENTITY:
            # A rule that names no entity writes the five columns it always has; the row's own
            # srcip / username key its finding (docs/specs/finding_entities.md E-D1).
            sql = sql.replace("INSERT INTO findings", "INSERT INTO findings (row_id, rid, lvl, descr, mitre)", 1)
        params = None
        if rid in RULE_PREPARE:
            params, record = RULE_PREPARE[rid](con)
            # A preparation that draws no line (it builds tables) returns no record.
            if lines is not None and record is not None:
                lines[rid] = record
        before = con.execute("SELECT count(*) FROM findings").fetchone()[0]
        if rid.startswith("SIGMA-"):
            try:
                con.execute(sql)
            except duckdb.Error as e:
                if failures is not None:
                    failures[rid] = f"{type(e).__name__}: {str(e)[:200]}"
        else:
            con.execute(sql, params or None)
        after = con.execute("SELECT count(*) FROM findings").fetchone()[0]
        if after > before:
            matched[rid] = after - before
        if on_rule:
            on_rule(i, len(rules))

    whens = " ".join(f"WHEN '{rid}' THEN {WEIGHT[lvl]}" for rid, lvl in RULE_LEVEL.items())
    # A rule may write a lower weight when the event itself says so (WIN-MAL-2: Defender
    # remediated the threat); it can never raise its rule's declared level.
    con.execute(f"UPDATE findings SET lvl = least(coalesce(lvl, {WEIGHT['critical']}), "
                f"CASE rid {whens} ELSE {WEIGHT['low']} END)")
    # A refused connection never crossed the intrusion boundary (ODNI CTF:
    # Engagement, not Presence), so no rule can make it a prompt-review
    # alert - a C2 beacon denied every time is an attempt, not a channel.
    # For ECS/CEF/LEEF/WAF logs that carry `http_status` without setting an
    # explicit `verdict`, HTTP 4xx/5xx error responses are also capped to medium
    # (proxy-allowed egress with `verdict='allow'` to a C2 returning 404 keeps high).
    deny_cond = (
        f"(r.verdict IN {DENY_VERDICTS} OR (r.verdict IS NULL AND r.http_status >= 400))"
        if "http_status" in raw_cols
        else f"r.verdict IN {DENY_VERDICTS}"
    )
    con.execute(
        f"""
        UPDATE findings SET lvl = {WEIGHT['medium']}
        FROM raw_events r
        WHERE findings.row_id = r.row_id
          AND findings.lvl > {WEIGHT['medium']}
          AND {deny_cond}
        """
    )
    return matched


def _product_id(product: str) -> str:
    if product not in PRODUCTS:
        raise ValueError(f"unknown product {product!r}")
    return product


def _products_present(con: duckdb.DuckDBPyConnection) -> set[str]:
    """The products of the case's rows; empty for a store from before the
    product column (pipeline.mark_products)."""
    cols = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
    if "product" not in cols:
        return set()
    return {r[0] for r in con.execute(
        "SELECT DISTINCT product FROM raw_events WHERE product IS NOT NULL").fetchall()}


# Product rule sets (D11), registered below. They import nothing from this module - the
# vocabulary they share is common.py - so importing any of them first is safe. They run
# after the generic rules, which stay until story 4 retires them.
from . import (rules_checkpoint, rules_esxi, rules_firewall, rules_fortigate,  # noqa: E402
               rules_entra, rules_linux, rules_paloalto, rules_sigma, rules_sigma_generic,
               rules_supabase, rules_windows)

_GENERIC = dict(RULES)
# SigmaHQ's high / critical rules last: Windows then non-Windows generic (S-D9, Wave 4).
for _mod in (rules_paloalto, rules_checkpoint, rules_fortigate, rules_windows, rules_linux, rules_esxi,
             rules_entra, rules_supabase, rules_sigma, rules_sigma_generic):
    if getattr(_mod, "CONNECTIONS", None):
        PRODUCT_CONNECTIONS[_mod.PRODUCT] = _mod.CONNECTIONS
    for _rid, _sql in _mod.RULES + rules_firewall.from_generic(_mod.FROM_GENERIC, _GENERIC):
        RULES.append((_rid, _sql))
        if _mod.PRODUCT is not None:
            RULE_PRODUCT[_rid] = _mod.PRODUCT
    RULE_PREPARE.update(_mod.PREPARE)
    RULE_APPLIES.update(getattr(_mod, "APPLIES", {}))
    RULE_ENTITY.update(getattr(_mod, "ENTITY", ()))
    RULE_FAMILY.update(_mod.FAMILY)
    RULE_EQUIVALENT.update(_mod.EQUIVALENT)
    for _generic in _mod.SUPERSEDES:
        RULE_SUPERSEDED.setdefault(_generic, set()).add(_mod.PRODUCT)
    RULE_LEVEL.update(_mod.LEVEL)
    RULE_LABELS.update(_mod.LABELS)
