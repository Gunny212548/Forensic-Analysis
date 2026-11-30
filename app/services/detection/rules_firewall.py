"""The firewall rules every firewall product shares (docs/specs/per_product_rules.md, D11-D16).

A firewall log records connections and the decision on each, whatever the
product: the scanning, beaconing and feed-match behaviours of
docs/standards/detection-behaviours.md are read the same way from each. What
differs per product is the id prefix (`PAN`, `CP`, ...), how a destination
service is named (Palo Alto writes a port, a Check Point SmartConsole export a
service name - gotcha #8) and the product's own rules beside these
(rules_paloalto.py, rules_checkpoint.py).

Every rule reads `product_events` - its product's rows only (rules.apply_rules),
and for a product that logs one session more than once, one row per session
(the module's CONNECTIONS, rules.PRODUCT_CONNECTIONS: FortiGate's statistics
logs, gotcha #90). The lines and TRW read the same rows as the rules they serve.
A refusal is `verdict IN DENY_VERDICTS`; an allowed connection is `verdict =
'allow'`. Anything else - Check Point's Detect, a sign-in, an update log - is
neither, so it is no evidence of a scan either way.

Rules that draw a line take it from lines.py: `$above`, `$minimum` and `$note`
are bound when the rule runs, from PREPARE, and the line's record is kept on
the case.
"""

from . import lines
from .common import DENY_VERDICTS, IPV4_RE, NON_PUBLIC_IPV4_RE

# D1 data transfer (P6, Q70 - the user, 2026-11-27). A destination is rare when no more than this
# share of the product's internal hosts reach it - RITA's "prevalence <= 0.02" (default_config.hjson,
# docs/standards/siem-detection-methods.md §4); one host at least. The line is measured on the
# pairs to the other destinations (D16, Q70's legitimate members); on the Lotus quarter the planted
# exfiltration to MEGA reached one host and the 14 large uploads to OneDrive-like services 57-66.
RARE_SHARE = 0.02
# The floor: ATT&CK T1041 DET0348 AN0988's example ">1MB in <5min" - the source's illustration of a
# volume worth a look, not a threshold it sets (detection-behaviours.md D1).
DATA_MINIMUM = 1_000_000

_INTERNAL = f"regexp_matches(coalesce(e.srcip, ''), '{NON_PUBLIC_IPV4_RE}')"

# An internal host refused on the way out is the policy at work, not a scan of the site (Q139, the
# user, 2026-11-27): on a customer's FortiGate, 30 of SCAN-1's 101 sources were internal clients
# refused at public hosts on 443 / 80 / AnyDesk / TeamViewer. TRW leaves the same contacts out
# (lines.trw: "the paper tests accesses to the site's own addresses"). Only from what the scans
# flag: their lines keep the population they had - leaving those pairs out of it too dropped the
# line from 2 / 6 to 0 on the customer's files, and SCAN-1 flagged 260 / 379 external pairs with two
# refused ports instead of 102 / 58 (measured 2026-11-27; the line's population is Q139's open part).
_NOT_OUTBOUND = (f"AND NOT (regexp_matches(srcip, '{NON_PUBLIC_IPV4_RE}') "
                 f"AND NOT regexp_matches(dstip, '{NON_PUBLIC_IPV4_RE}'))")

_ONE_HOUR_SERVICES = """
    SELECT srcip, dstip, ts, row_id,
           count(DISTINCT {service}) OVER (PARTITION BY srcip, dstip ORDER BY ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS services
    FROM {table}
    WHERE verdict IN {deny} AND srcip IS NOT NULL AND dstip IS NOT NULL
      AND {service} IS NOT NULL AND ts IS NOT NULL {extra}
"""

_DENIALS_BEFORE = """
    SELECT srcip, dstip, ts, row_id, verdict IN {deny} AS denied,
           count(DISTINCT CASE WHEN verdict IN {deny} THEN {service} END) OVER (
               PARTITION BY srcip, dstip ORDER BY ts
               RANGE BETWEEN INTERVAL 1 HOUR PRECEDING AND CURRENT ROW) AS denials_before
    FROM {table}
    WHERE srcip IS NOT NULL AND dstip IS NOT NULL AND ts IS NOT NULL
      AND (verdict = 'allow' OR verdict IN {deny}) {extra}
"""


_HOUR_BYTES = """
    WITH b AS ({bytes_sql}),
    c AS (SELECT e.row_id, e.ts, e.srcip, e.dstip, b.bytes FROM product_events e JOIN b USING (row_id)
          WHERE e.ts IS NOT NULL AND b.bytes > 0
            AND regexp_matches(coalesce(e.srcip, ''), '{np}')
            AND regexp_matches(coalesce(e.dstip, ''), '{ipv4}') AND NOT regexp_matches(e.dstip, '{np}')),
    p AS (SELECT dstip, count(DISTINCT srcip) AS hosts FROM product_events
          WHERE regexp_matches(coalesce(srcip, ''), '{np}') AND dstip IS NOT NULL GROUP BY dstip),
    t AS (SELECT count(DISTINCT srcip) AS n FROM product_events WHERE regexp_matches(coalesce(srcip, ''), '{np}'))
    SELECT c.*, p.hosts, p.hosts <= greatest(1, floor({share} * t.n)) AS rare,
           sum(c.bytes) OVER (PARTITION BY c.srcip, c.dstip ORDER BY c.ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS sent
    FROM c JOIN p USING (dstip) CROSS JOIN t
"""


def prepare_common(product: str):
    """Q142 (the user, 2026-11-27, as Q105 for WIN-MAL-1): a destination more than half of the
    product's internal hosts reach is the organisation's - a shared service, not the rare destination
    a beacon goes to (ATT&CK AN0076 "rare domains"; Beehive whitelists destinations many hosts reach;
    RITA lowers a beacon's score at prevalence >= 0.5). MAL-1 leaves them out, named on the line
    record. Under lines.MIN_LEGIT internal hosts there is no fleet to call a destination common in:
    nothing is left out. Writes TEMP TABLE fw_common_<product> (dstip, hosts)."""
    def prepare(con):
        total = con.execute(f"SELECT count(DISTINCT srcip) FROM product_events "
                            f"WHERE regexp_matches(coalesce(srcip, ''), '{NON_PUBLIC_IPV4_RE}')").fetchone()[0]
        floor = "" if total >= lines.MIN_LEGIT else "AND false"
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE fw_common_{product} AS
            SELECT dstip, count(DISTINCT srcip) AS hosts FROM product_events
            WHERE regexp_matches(coalesce(srcip, ''), '{NON_PUBLIC_IPV4_RE}') AND dstip IS NOT NULL
            GROUP BY dstip HAVING count(DISTINCT srcip) > {total} / 2 {floor}""")
        left = con.execute(f"SELECT dstip, hosts FROM fw_common_{product} ORDER BY hosts DESC, dstip").fetchall()
        if total < lines.MIN_LEGIT:
            note = (f"{total} internal hosts - under {lines.MIN_LEGIT}, no destination can be called the "
                    "organisation's; every beacon is flagged")
        else:
            note = (f"{len(left)} destination(s) more than half of the {total} internal hosts reach left out "
                    "- a shared service, not a rare destination")
        return {}, {"method": "fleet-wide", "source": "ATT&CK T1071 DET0444 / AN0076 (beacons to rare "
                    "destinations; rare undefined - more than half the hosts, an internal method, Q142)",
                    "internal_hosts": total,
                    "left_out": [{"destination": d, "hosts": h} for d, h in left], "note": note}
    return prepare


def _params(rec: dict) -> dict:
    """The SQL's parameters, and the line in a few words for each finding."""
    if rec["method"] == "no-line":
        note = f"no line: {rec['members']} legitimate pairs, minimum {rec['minimum']:g}"
    else:
        note = (f"line above {rec['above']:g} and at least {rec['minimum']:g}, "
                f"from {rec['members']} legitimate pairs")
    return {"above": rec["above"], "minimum": rec["minimum"], "note": note}


def build(product: str, prefix: str, service: str = "dstport", unit: str = "ports",
          bytes_sql: str = "SELECT row_id, bytes_sent AS bytes FROM product_events") -> dict:
    """The shared rules of one firewall product: RULES, PREPARE, LEVEL, LABELS,
    FAMILY. `service` is the SQL naming a connection's destination service,
    `unit` what the finding text calls it, `bytes_sql` (row_id, bytes) the bytes each connection
    of `product_events` sent - its own column, unless the product writes them elsewhere."""
    hour_bytes = _HOUR_BYTES.format(bytes_sql=bytes_sql, np=NON_PUBLIC_IPV4_RE, ipv4=IPV4_RE, share=RARE_SHARE)
    # The preparations run while rules.apply_rules has `product_events` on this product.
    def trw(con) -> dict:
        return lines.trw(con, product, DENY_VERDICTS, NON_PUBLIC_IPV4_RE, rows="product_events")

    def benign_pairs(value_sql: str, value: str) -> str:
        """Every (source, host) pair of a TRW-benign source, with its value or 0."""
        return f"""
            SELECT coalesce(max(w.{value}), 0) AS v
            FROM (SELECT DISTINCT srcip, dstip FROM product_events
                  WHERE srcip IS NOT NULL AND dstip IS NOT NULL) p
            JOIN trw_{product} t ON t.srcip = p.srcip AND t.decision = 'benign'
            LEFT JOIN ({value_sql}) w ON w.srcip = p.srcip AND w.dstip = p.dstip
            GROUP BY p.srcip, p.dstip
        """

    def prepare_scan_2(con):
        return {}, trw(con)

    def prepare_scan_1(con):
        trw(con)
        value_sql = _ONE_HOUR_SERVICES.format(table="product_events", deny=DENY_VERDICTS,
                                              service=service, extra="")
        rec = lines.evidence_line(con, benign_pairs(value_sql, "services"), 2,
                                  "(source, host) pairs of the sources TRW decided benign; value = "
                                  f"most distinct refused {unit} in any hour")
        return _params(rec), rec

    def prepare_scan_3(con):
        trw(con)
        before = _DENIALS_BEFORE.format(table="product_events", deny=DENY_VERDICTS, service=service,
                                        extra="")
        value_sql = f"SELECT * FROM ({before}) WHERE NOT denied"
        rec = lines.evidence_line(con, benign_pairs(value_sql, "denials_before"), 2,
                                  "(source, host) pairs of the sources TRW decided benign; value = "
                                  f"most distinct {unit} refused in the hour before an allowed "
                                  "connection")
        return _params(rec), rec

    def prepare_data_1(con):
        value_sql = f"SELECT max(sent) AS v FROM ({hour_bytes}) WHERE NOT rare GROUP BY srcip, dstip"
        rec = lines.evidence_line(con, value_sql, DATA_MINIMUM,
                                  "(internal source, public destination) pairs to destinations more than "
                                  f"{RARE_SHARE:.0%} of the internal hosts reach; value = most bytes sent in any hour")
        return _params(rec), rec

    s1, s2, s3 = f"{prefix}-SCAN-1", f"{prefix}-SCAN-2", f"{prefix}-SCAN-3"
    d1 = f"{prefix}-DATA-1"
    rules = [
        # S2 horizontal scan / host sweep - TRW (Jung et al. 2004 §4). T1046 from
        # an internal source (discovery), T1595.001 from outside
        # (reconnaissance: "probing activity targeting multiple IP addresses",
        # DET0817 AN1949).
        (s2, f"""
            INSERT INTO findings
            SELECT e.row_id, '{s2}', NULL,
                   'Horizontal scan from ' || e.srcip || ': TRW decided scanner after ' ||
                   t.n_decided || ' new hosts from ' || strftime(t.episode_start, '%Y-%m-%d %H:%M') ||
                   ' (' || t.hosts || ' hosts tried in the evidence)',
                   CASE WHEN {_INTERNAL} THEN ['T1046'] ELSE ['T1595.001'] END
            FROM product_events e
            JOIN trw_{product} t ON t.srcip = e.srcip AND t.decision = 'scanner'
            -- The refusals of the scanning episode, not the source's whole history
            -- (TRW restarts after each benign decision - lines.trw).
            WHERE e.verdict IN {DENY_VERDICTS} AND e.ts >= t.episode_start
        """),
        # S1 vertical scan - one source, many refused services of one host in an
        # hour (T1046 DET0376 AN1057/AN1058; from outside T1595 DET0830).
        (s1, f"""
            INSERT INTO findings
            SELECT * FROM (
              WITH w AS ({_ONE_HOUR_SERVICES.format(table="product_events", deny=DENY_VERDICTS, service=service, extra=_NOT_OUTBOUND)}),
              a AS (SELECT * FROM w WHERE services > $above AND services >= $minimum)
              SELECT e.row_id, '{s1}', NULL,
                     'Vertical scan ' || e.srcip || ' -> ' || e.dstip || ' (' || max(a.services) ||
                     ' distinct {unit} refused within an hour; ' || $note || ')',
                     CASE WHEN {_INTERNAL} THEN ['T1046'] ELSE ['T1595'] END
              FROM w e
              JOIN a ON a.srcip = e.srcip AND a.dstip = e.dstip
                    AND e.ts BETWEEN a.ts AND a.ts + INTERVAL 1 HOUR
              GROUP BY e.row_id, e.srcip, e.dstip)
        """),
        # S5 allowed after probing - the same source refused on several services
        # of a host, then let through to it within an hour. Several services,
        # not one refusal: on the customer's Check Point export one dropped
        # packet before an accepted HTTPS session was 9 ordinary internal
        # clients (Q71). No ATT&CK analytic names it: an internal method (the
        # SOC benchmark's implied-rule bypass - a scan, then accepts), stated.
        (s3, f"""
            INSERT INTO findings
            SELECT * FROM (
              WITH w AS ({_DENIALS_BEFORE.format(table="product_events", deny=DENY_VERDICTS, service=service, extra=_NOT_OUTBOUND)})
              SELECT row_id, '{s3}', NULL,
                     'Allowed ' || srcip || ' -> ' || dstip || ' after ' || denials_before ||
                     ' distinct {unit} were refused in the hour before (possible policy gap; ' ||
                     $note || ')',
                     []::VARCHAR[]
              FROM w
              WHERE NOT denied AND denials_before > $above AND denials_before >= $minimum)
        """),
    ]
    rules.append(
        # D1 volume to a rare destination: bytes sent from an internal host to a public address within
        # an hour, above the line of the pairs to destinations many hosts reach, to a destination no more
        # than 2% of them reach (T1041 DET0348 AN0988; T1048 DET0131 AN0367 "uncommonly high volume").
        (d1, f"""
            INSERT INTO findings
            SELECT * FROM (
              WITH w AS ({hour_bytes}),
              hit AS (SELECT * FROM w WHERE rare AND sent > $above AND sent >= $minimum)
              SELECT e.row_id, '{d1}', NULL,
                     'Data sent ' || e.srcip || ' -> ' || e.dstip || ': ' || round(max(h.sent) / 1e6, 1) ||
                     ' MB within an hour, to a destination ' || any_value(h.hosts) ||
                     ' internal host(s) reach (' || $note || ')',
                     ['T1041']
              FROM w e JOIN hit h ON h.srcip = e.srcip AND h.dstip = e.dstip
                                 AND e.ts BETWEEN h.ts AND h.ts + INTERVAL 1 HOUR
              GROUP BY e.row_id, e.srcip, e.dstip)
        """))
    m1, i1, i2, i3 = f"{prefix}-MAL-1", f"{prefix}-INTEL-1", f"{prefix}-INTEL-2", f"{prefix}-INTEL-3"
    return {
        "RULES": rules,
        # Rules whose method is a generic rule's, on this product's rows only:
        # M1 beaconing is R2007's measured method (D16 table), T1-T3 are
        # R3003-R3005's feed matches. The SQL is the generic rule's own, so the
        # two cannot drift apart while both exist (story 4 retires the generic).
        "FROM_GENERIC": ((m1, "R2007", f"AND e.dstip NOT IN (SELECT dstip FROM fw_common_{product})"),
                         (i1, "R3003"), (i2, "R3004"), (i3, "R3005")),
        "PREPARE": {s1: prepare_scan_1, s2: prepare_scan_2, s3: prepare_scan_3, m1: prepare_common(product),
                    d1: prepare_data_1},
        "LEVEL": {s1: "low", s2: "low", s3: "high", m1: "high", i1: "high", i2: "medium",
                  i3: "medium", d1: "medium"},
        "LABELS": {s1: "vertical scan", s2: "horizontal scan", s3: "allowed after refusals",
                   m1: "beaconing", i1: "known-bad destination (allowed)",
                   i2: "known-bad source (allowed)", i3: "known-bad destination (blocked)",
                   d1: "data sent to a rare destination"},
        # The family each rule counts in for confidence (rules.RULE_FAMILY): that
        # of the generic rule matching the same behaviour (R2002 / R2004 / R2007
        # are R2, R3003-R3005 R3).
        "FAMILY": {s1: "R2", s2: "R2", s3: "R2", m1: "R2", i1: "R3", i2: "R3", i3: "R3", d1: "R3"},
        # The generic rule each one matches the same behaviour as (escalation
        # patterns and VERIS count behaviours, not ids)...
        "EQUIVALENT": {s1: "R2002", s2: "R2002", s3: "R2004", m1: "R2007", i1: "R3003",
                       i2: "R3004", i3: "R3005", d1: "R3001"},
        # ...and the generic rules that stop running on this product's rows
        # (story 4, D13). R2003 is R2002's count over service names - both scans
        # are SCAN-1 / SCAN-2 now. R3001 (one connection over 50 MB) goes with DATA-1 (the user,
        # 2026-11-27): on the Lotus quarter it flagged 13 large uploads to common services and the one
        # exfiltration, DATA-1 the exfiltration alone.
        "SUPERSEDES": ("R2002", "R2003", "R2004", "R2007", "R3003", "R3004", "R3005", "R3001"),
    }


# Where a generic rule's outer WHERE ends (R2007's), so a product rule can add its own condition.
_R2007_LAST = "AND e.srcip NOT IN ('0.0.0.0', '255.255.255.255')"


def from_generic(pairs, generic: dict[str, str]) -> list[tuple[str, str]]:
    """The generic rules' SQL, renamed and run on product_events; a third item is a condition added to
    the outer WHERE (MAL-1's common destinations, Q142)."""
    out = []
    for rid, src, *extra in pairs:
        sql = generic[src]
        assert sql.count(f"'{src}'") == 1, src
        sql = sql.replace("raw_events", "product_events").replace(f"'{src}'", f"'{rid}'")
        if extra:
            assert sql.count(_R2007_LAST) == 1, rid
            sql = sql.replace(_R2007_LAST, f"{_R2007_LAST} {extra[0]}")
        out.append((rid, sql))
    return out
