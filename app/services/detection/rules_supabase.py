"""Supabase HTTP / Storage access log detection rules (docs/specs/supabase_rules.md).

Reads `product_events` (`product = 'supabase'`), produced by the `supabase-access-csv`
profile (`ip, method, status, timestamp, url` -> `srcip, category, program+verdict, ts, app`).

Rules:
  SUPA-SCAN-1   Path / object enumeration (TRW sequential test over distinct URL paths)
  SUPA-SCAN-2   Probe-then-access on the same resource or Storage object within 1 hour
  SUPA-SCAN-3   Storage bucket listing burst (/object/list/<bucket>, single IP or /24 rotation)
  SUPA-AUTH-1   Repeated HTTP 401/403 responses followed by 2xx success within 1 hour
  SUPA-MAL-1    Web exploit, path traversal, or sensitive-path probe in URL
  SUPA-DATA-1   Bulk Supabase Storage object access (single IP or /24 rotation, distinct 2xx objects)
  SUPA-DATA-2   Private Storage bucket accessed via public endpoint (/object/public or /object/info/public)
  SUPA-INTEL-1  Allowed HTTP request from a known-bad IP on threat-intel feeds (R3004)
"""

from . import common, lines
from .common import DENY_VERDICTS

PRODUCT = "supabase"

# Minimum floors (never below the behaviour's own definition; evidence_line raises them when
# >= 20 benign sources exist in the evidence).
SCAN2_MIN_RESOURCES = 1
LIST_MIN_PER_HOUR = 10
LIST_SUBNET_MIN_IPS = 3
LIST_SUBNET_MIN_PER_HOUR = 20
AUTH_MIN_FAILS = 3
DATA_MIN_OBJECTS = 10
DATA_SUBNET_MIN_IPS = 3
PUBLIC_SUBNET_MIN_IPS = 3

_PATH_EXPR = "split_part(coalesce(app, ''), '?', 1)"

_NET24_EXPR = (
    "CASE WHEN regexp_matches(coalesce(srcip, ''), '^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$') "
    "THEN regexp_extract(srcip, '^([0-9]+\\.[0-9]+\\.[0-9]+)\\.', 1) || '.0/24' "
    "ELSE NULL END"
)

# Normalize Supabase Storage object paths onto `<bucket>/<object_path>`:
# - /object/(public|sign|authenticated|info/public|info/authenticated|info)/<bucket>/<path>
# - /render/image/(public|sign|authenticated)/<bucket>/<path>
# - direct /object/<bucket>/<path> (excluding reserved verbs list/info/sign/public/authenticated/move/copy)
# All with optional `/storage/v1` prefix.
_STORAGE_OBJ_EXPR = (
    "coalesce("
    "nullif(regexp_extract("
    "split_part(coalesce(app, ''), '?', 1), "
    "'^/(?:storage/v1/)?(?:object|render/image)/(?:info/public|info/authenticated|public|sign|authenticated|info)/(.+)$', "
    "1), ''), "
    "nullif(CASE WHEN regexp_matches("
    "split_part(coalesce(app, ''), '?', 1), "
    "'^/(?:storage/v1/)?object/([^/]+)/(.+)$') "
    "AND lower(regexp_extract(split_part(coalesce(app, ''), '?', 1), '^/(?:storage/v1/)?object/([^/]+)/', 1)) "
    "NOT IN ('list', 'info', 'sign', 'public', 'authenticated', 'move', 'copy') "
    "THEN regexp_extract(split_part(coalesce(app, ''), '?', 1), '^/(?:storage/v1/)?object/(.+)$', 1) "
    "ELSE NULL END, ''))"
)

_RESOURCE_EXPR = f"coalesce({_STORAGE_OBJ_EXPR}, {_PATH_EXPR})"
_IS_STORAGE_OBJECT = f"({_STORAGE_OBJ_EXPR} IS NOT NULL)"

_LIST_BUCKET_EXPR = (
    "nullif(regexp_extract("
    "split_part(coalesce(app, ''), '?', 1), "
    "'^/(?:storage/v1/)?object/list/([^/]+)', 1), '')"
)

_PUBLIC_BUCKET_EXPR = (
    "nullif(regexp_extract("
    "split_part(coalesce(app, ''), '?', 1), "
    "'^/(?:storage/v1/)?(?:object|render/image)/(?:info/public|public)/([^/]+)/.+', 1), '')"
)

_PRIVATE_MODE_BUCKET_EXPR = (
    "nullif(regexp_extract("
    "split_part(coalesce(app, ''), '?', 1), "
    "'^/(?:storage/v1/)?(?:object|render/image)/(?:info/authenticated|sign|authenticated)/([^/]+)/.+', 1), '')"
)

_EXPLOIT_URL_RE = common.SUPA_EXPLOIT_URL_RE

_PROBE_THEN_ACCESS_SQL = f"""
    WITH ev AS (
      SELECT row_id, srcip, ts, app, program, verdict,
             {_RESOURCE_EXPR} AS resource,
             program IN ('400', '401', '403', '404') AS is_probe,
             verdict = 'allow' AS is_ok
      FROM product_events
      WHERE srcip IS NOT NULL AND ts IS NOT NULL AND app IS NOT NULL AND app <> ''
        AND (program IN ('400', '401', '403', '404') OR verdict = 'allow')
    ),
    matched AS (
      SELECT ok.row_id, ok.srcip, ok.ts, ok.resource,
             count(*) AS probes_before,
             min(p.ts) AS first_probe
      FROM ev ok
      JOIN ev p
        ON p.srcip = ok.srcip
       AND p.resource = ok.resource
       AND p.is_probe
       AND p.ts >= ok.ts - INTERVAL 1 HOUR
       AND (p.ts < ok.ts OR (p.ts = ok.ts AND p.row_id < ok.row_id))
      WHERE ok.is_ok
      GROUP BY ok.row_id, ok.srcip, ok.ts, ok.resource
    ),
    per_src AS (
      SELECT srcip, count(DISTINCT resource) AS probed_resources
      FROM matched
      GROUP BY srcip
    )
    SELECT m.row_id, m.srcip, m.ts, m.resource, m.probes_before, s.probed_resources
    FROM matched m
    JOIN per_src s USING (srcip)
"""

_AUTH_FAIL_BEFORE_OK_SQL = """
    SELECT row_id, srcip, ts, app, program, verdict,
           count(*) FILTER (WHERE program IN ('401', '403')) OVER (
               PARTITION BY srcip ORDER BY ts
               RANGE BETWEEN INTERVAL 1 HOUR PRECEDING AND CURRENT ROW
           ) - count(*) FILTER (WHERE program IN ('401', '403')) OVER (
               PARTITION BY srcip, ts ORDER BY row_id
               ROWS BETWEEN 1 FOLLOWING AND UNBOUNDED FOLLOWING
           ) AS auth_fails_before
    FROM product_events
    WHERE srcip IS NOT NULL AND ts IS NOT NULL
      AND (program IN ('401', '403') OR verdict = 'allow')
"""

_LIST_HOUR_SQL = f"""
    WITH l AS (
      SELECT row_id, srcip, {_NET24_EXPR} AS net24, ts, {_LIST_BUCKET_EXPR} AS bucket
      FROM product_events
      WHERE srcip IS NOT NULL AND ts IS NOT NULL
        AND verdict = 'allow'
        AND {_LIST_BUCKET_EXPR} IS NOT NULL
    )
    SELECT row_id, srcip, net24, ts, bucket,
           count(*) OVER (
               PARTITION BY srcip, bucket ORDER BY ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING
           ) AS lists_1h,
           CASE WHEN net24 IS NOT NULL THEN count(*) OVER (
               PARTITION BY net24, bucket ORDER BY ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING
           ) ELSE 0 END AS net_lists_1h,
           CASE WHEN net24 IS NOT NULL THEN count(DISTINCT srcip) OVER (
               PARTITION BY net24, bucket ORDER BY ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING
           ) ELSE 0 END AS net_ips_1h
    FROM l
"""

_STORAGE_HOUR_SQL = f"""
    WITH s AS (
      SELECT row_id, srcip, {_NET24_EXPR} AS net24, ts,
             {_STORAGE_OBJ_EXPR} AS obj,
             split_part({_STORAGE_OBJ_EXPR}, '/', 1) AS bucket
      FROM product_events
      WHERE srcip IS NOT NULL AND ts IS NOT NULL
        AND verdict = 'allow'
        AND {_IS_STORAGE_OBJECT}
    )
    SELECT row_id, srcip, net24, ts, obj, bucket,
           count(DISTINCT obj) OVER (
               PARTITION BY srcip ORDER BY ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING
           ) AS objects_1h,
           CASE WHEN net24 IS NOT NULL THEN count(DISTINCT obj) OVER (
               PARTITION BY net24, bucket ORDER BY ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING
           ) ELSE 0 END AS net_objects_1h,
           CASE WHEN net24 IS NOT NULL THEN count(DISTINCT srcip) OVER (
               PARTITION BY net24, bucket ORDER BY ts
               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING
           ) ELSE 0 END AS net_ips_1h
    FROM s
"""


def _trw(con) -> dict:
    """TRW sequential test (Jung et al. 2004 §4) adapted from destination hosts to
    distinct normalized URL paths on Supabase HTTP access logs."""
    table = f"trw_{PRODUCT}"
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE {table}_walk AS
        WITH tried AS (
          SELECT srcip, {_PATH_EXPR} AS target, ts, row_id,
                 verdict IN {DENY_VERDICTS} AS failed,
                 row_number() OVER (
                     PARTITION BY srcip, {_PATH_EXPR} ORDER BY ts, row_id
                 ) AS k
          FROM product_events
          WHERE srcip IS NOT NULL AND app IS NOT NULL AND app <> ''
            AND ts IS NOT NULL
            AND (verdict = 'allow' OR verdict IN {DENY_VERDICTS})
        )
        SELECT srcip, target, ts, failed,
               row_number() OVER (PARTITION BY srcip ORDER BY ts, row_id) AS n
        FROM tried WHERE k = 1
    """)
    return lines.decide(con, table)


def _params(rec: dict, unit_label: str) -> dict:
    if rec["method"] == "no-line":
        note = f"no line: {rec['members']} legitimate {unit_label}, minimum {rec['minimum']:g}"
    else:
        note = (f"line above {rec['above']:g} and at least {rec['minimum']:g}, "
                f"from {rec['members']} legitimate {unit_label}")
    return {"above": rec["above"], "minimum": rec["minimum"], "note": note}


def _tukey_filtered(per_src_sql: str) -> str:
    """Exclude Tukey extreme outliers (above Q3 + 3*IQR, or 5*Q3 when IQR is 0) before
    measuring the 99th-percentile tail, so a single 2xx-only scraper in a 20-99 IP cohort
    cannot inflate p99 and hide itself while a genuinely busy fleet still raises the line."""
    return f"""
        WITH per_src AS ({per_src_sql}),
        q AS (
          SELECT quantile_cont(v, 0.25) AS q1, quantile_cont(v, 0.75) AS q3
          FROM per_src
        )
        SELECT p.v
        FROM per_src p CROSS JOIN q
        WHERE p.v <= CASE
          WHEN (q.q3 - q.q1) > 0 THEN q.q3 + 3.0 * (q.q3 - q.q1)
          ELSE greatest(q.q3, 1.0) * 5.0
        END
    """


def _prepare_scan_1(con):
    return {}, _trw(con)


def _prepare_scan_2(con):
    _trw(con)
    benign_sql = f"""
        SELECT coalesce(max(m.probed_resources), 0) AS v
        FROM trw_{PRODUCT} t
        LEFT JOIN ({_PROBE_THEN_ACCESS_SQL}) m ON m.srcip = t.srcip
        WHERE t.decision = 'benign'
        GROUP BY t.srcip
    """
    rec = lines.evidence_line(
        con, benign_sql, SCAN2_MIN_RESOURCES,
        "TRW-benign sources; value = distinct probed resources (400/401/403/404) followed by 2xx within 1 hour",
    )
    return _params(rec, "sources"), rec


def _prepare_scan_3(con):
    _trw(con)
    per_src_sql = f"""
        SELECT t.srcip, coalesce(max(w.lists_1h), 0) AS v
        FROM trw_{PRODUCT} t
        LEFT JOIN ({_LIST_HOUR_SQL}) w ON w.srcip = t.srcip
        WHERE t.decision = 'benign'
        GROUP BY t.srcip
    """
    rec = lines.evidence_line(
        con, _tukey_filtered(per_src_sql), LIST_MIN_PER_HOUR,
        "TRW-benign sources (excluding Tukey extreme outliers); "
        "value = most 2xx /object/list/<bucket> requests within 1 hour",
    )
    return _params(rec, "sources"), rec


def _prepare_auth_1(con):
    _trw(con)
    benign_sql = f"""
        SELECT coalesce(max(w.auth_fails_before), 0) AS v
        FROM trw_{PRODUCT} t
        LEFT JOIN ({_AUTH_FAIL_BEFORE_OK_SQL}) w
          ON w.srcip = t.srcip AND w.verdict = 'allow'
        WHERE t.decision = 'benign'
        GROUP BY t.srcip
    """
    rec = lines.evidence_line(
        con, benign_sql, AUTH_MIN_FAILS,
        "TRW-benign sources; value = most HTTP 401/403 responses in the hour before a 2xx response",
    )
    return _params(rec, "sources"), rec


def _prepare_data_1(con):
    _trw(con)
    per_src_sql = f"""
        SELECT t.srcip, coalesce(max(w.objects_1h), 0) AS v
        FROM trw_{PRODUCT} t
        LEFT JOIN ({_STORAGE_HOUR_SQL}) w ON w.srcip = t.srcip
        WHERE t.decision = 'benign'
          AND t.srcip NOT IN (SELECT DISTINCT srcip FROM ({_PROBE_THEN_ACCESS_SQL}))
        GROUP BY t.srcip
    """
    rec = lines.evidence_line(
        con, _tukey_filtered(per_src_sql), DATA_MIN_OBJECTS,
        "non-probing TRW-benign sources (excluding Tukey extreme outliers); "
        "value = most distinct 2xx Storage objects accessed within 1 hour",
    )
    return _params(rec, "sources"), rec


RULES: list[tuple[str, str]] = [
    ("SUPA-SCAN-1", f"""
        INSERT INTO findings
        SELECT e.row_id, 'SUPA-SCAN-1', NULL,
               'Path / object enumeration from ' || e.srcip || ': TRW decided scanner after ' ||
               t.n_decided || ' new paths from ' || strftime(t.episode_start, '%Y-%m-%d %H:%M') ||
               ' (' || t.hosts || ' distinct paths tried)',
               ['T1595']
        FROM product_events e
        JOIN trw_{PRODUCT} t ON t.srcip = e.srcip AND t.decision = 'scanner'
        WHERE e.verdict IN {DENY_VERDICTS} AND e.ts >= t.episode_start
    """),
    ("SUPA-SCAN-2", f"""
        INSERT INTO findings
        SELECT row_id, 'SUPA-SCAN-2', NULL,
               'Probe then 2xx access from ' || srcip || ' on ' || resource ||
               ' (' || probes_before || ' prior 4xx probe(s) within 1 hour; ' ||
               probed_resources || ' probed resource(s) total; ' || $note || ')',
               []::VARCHAR[]
        FROM ({_PROBE_THEN_ACCESS_SQL})
        WHERE probed_resources > $above AND probed_resources >= $minimum
    """),
    ("SUPA-SCAN-3", f"""
        INSERT INTO findings (row_id, rid, lvl, descr, mitre, entity_src, entity_user)
        SELECT row_id, 'SUPA-SCAN-3', NULL, descr, ['T1530'], entity_src, NULL FROM (
          WITH w AS ({_LIST_HOUR_SQL}),
          net_hit AS (
            SELECT * FROM w
            WHERE net24 IS NOT NULL
              AND net_ips_1h >= {LIST_SUBNET_MIN_IPS}
              AND net_lists_1h >= greatest({LIST_SUBNET_MIN_PER_HOUR}, cast(ceil(2 * greatest($above, 0)) AS BIGINT))
          ),
          net_rows AS (
            SELECT e.row_id, e.net24 AS entity_src, e.bucket,
                   max(h.net_lists_1h) AS cnt, max(h.net_ips_1h) AS ips
            FROM w e
            JOIN net_hit h
              ON h.net24 = e.net24 AND h.bucket = e.bucket
             AND e.ts BETWEEN h.ts AND h.ts + INTERVAL 1 HOUR
            GROUP BY e.row_id, e.net24, e.bucket
          ),
          ip_hit AS (
            SELECT * FROM w
            WHERE lists_1h > $above AND lists_1h >= $minimum
          ),
          ip_rows AS (
            SELECT e.row_id, e.srcip AS entity_src, e.bucket, max(h.lists_1h) AS cnt
            FROM w e
            JOIN ip_hit h
              ON h.srcip = e.srcip AND h.bucket = e.bucket
             AND e.ts BETWEEN h.ts AND h.ts + INTERVAL 1 HOUR
            WHERE e.row_id NOT IN (SELECT row_id FROM net_rows)
            GROUP BY e.row_id, e.srcip, e.bucket
          )
          SELECT row_id,
                 'Distributed bucket listing burst on ' || bucket || ' from ' || entity_src ||
                 ' (' || cnt || ' 2xx /object/list requests across ' || ips || ' IPs within 1 hour; ' || $note || ')' AS descr,
                 entity_src
          FROM net_rows
          UNION ALL
          SELECT row_id,
                 'Bucket listing burst on ' || bucket || ' from ' || entity_src ||
                 ' (' || cnt || ' 2xx /object/list requests within 1 hour; ' || $note || ')' AS descr,
                 entity_src
          FROM ip_rows
        )
    """),
    ("SUPA-AUTH-1", f"""
        INSERT INTO findings
        SELECT row_id, 'SUPA-AUTH-1', NULL,
               'HTTP 2xx access from ' || srcip || ' after ' || auth_fails_before ||
               ' HTTP 401/403 failure(s) within 1 hour (' || $note || ')',
               ['T1110']
        FROM ({_AUTH_FAIL_BEFORE_OK_SQL})
        WHERE verdict = 'allow'
          AND auth_fails_before > $above
          AND auth_fails_before >= $minimum
    """),
    ("SUPA-MAL-1", f"""
        INSERT INTO findings
        SELECT row_id, 'SUPA-MAL-1', NULL,
               'Web exploit / sensitive path probe from ' || coalesce(srcip, '?') ||
               ' (' || coalesce(category, '?') || ' ' || coalesce(program, '?') || ' ' ||
               substr(app, 1, 160) || ')',
               ['T1190']
        FROM product_events
        WHERE app IS NOT NULL
          AND regexp_matches(lower(app), '{_EXPLOIT_URL_RE}')
    """),
    ("SUPA-DATA-1", f"""
        INSERT INTO findings (row_id, rid, lvl, descr, mitre, entity_src, entity_user)
        SELECT row_id, 'SUPA-DATA-1', NULL, descr, ['T1530'], entity_src, NULL FROM (
          WITH w AS ({_STORAGE_HOUR_SQL}),
          net_hit AS (
            SELECT * FROM w
            WHERE net24 IS NOT NULL
              AND net_ips_1h >= {DATA_SUBNET_MIN_IPS}
              AND net_objects_1h > $above
              AND net_objects_1h >= $minimum
          ),
          net_rows AS (
            SELECT e.row_id, e.net24 AS entity_src, e.bucket,
                   max(h.net_objects_1h) AS cnt, max(h.net_ips_1h) AS ips
            FROM w e
            JOIN net_hit h
              ON h.net24 = e.net24 AND h.bucket = e.bucket
             AND e.ts BETWEEN h.ts AND h.ts + INTERVAL 1 HOUR
            GROUP BY e.row_id, e.net24, e.bucket
          ),
          ip_hit AS (
            SELECT * FROM w
            WHERE objects_1h > $above AND objects_1h >= $minimum
          ),
          ip_rows AS (
            SELECT e.row_id, e.srcip AS entity_src, max(h.objects_1h) AS cnt
            FROM w e
            JOIN ip_hit h
              ON h.srcip = e.srcip
             AND e.ts BETWEEN h.ts AND h.ts + INTERVAL 1 HOUR
            WHERE e.row_id NOT IN (SELECT row_id FROM net_rows)
            GROUP BY e.row_id, e.srcip
          )
          SELECT row_id,
                 'Distributed bulk Storage object access on ' || bucket || ' from ' || entity_src ||
                 ' (' || cnt || ' distinct 2xx objects across ' || ips || ' IPs within 1 hour; ' || $note || ')' AS descr,
                 entity_src
          FROM net_rows
          UNION ALL
          SELECT row_id,
                 'Bulk Storage object access from ' || entity_src || ' (' || cnt ||
                 ' distinct 2xx objects within 1 hour; ' || $note || ')' AS descr,
                 entity_src
          FROM ip_rows
        )
    """),
    ("SUPA-DATA-2", f"""
        INSERT INTO findings (row_id, rid, lvl, descr, mitre, entity_src, entity_user)
        SELECT * FROM (
          WITH private_buckets AS (
            -- A bucket is inferred private when it also uses /sign/ or /authenticated/ endpoints
            -- in the same evidence, or returned 401/403 on its /public/ endpoint (400 is excluded
            -- because Supabase returns 400 Object not found for missing files in public buckets).
            SELECT DISTINCT {_PRIVATE_MODE_BUCKET_EXPR} AS bucket
            FROM product_events
            WHERE {_PRIVATE_MODE_BUCKET_EXPR} IS NOT NULL
            UNION
            SELECT DISTINCT {_PUBLIC_BUCKET_EXPR} AS bucket
            FROM product_events
            WHERE {_PUBLIC_BUCKET_EXPR} IS NOT NULL
              AND program IN ('401', '403')
          ),
          pub_ok AS (
            SELECT row_id, srcip, {_NET24_EXPR} AS net24, app,
                   {_PUBLIC_BUCKET_EXPR} AS bucket
            FROM product_events
            WHERE srcip IS NOT NULL
              AND verdict = 'allow'
              AND {_PUBLIC_BUCKET_EXPR} IN (SELECT bucket FROM private_buckets)
          ),
          net_cnt AS (
            SELECT net24, bucket, count(DISTINCT srcip) AS ips, count(*) AS hits
            FROM pub_ok
            WHERE net24 IS NOT NULL
            GROUP BY net24, bucket
          )
          SELECT p.row_id, 'SUPA-DATA-2', NULL,
                 'Private Storage bucket ''' || p.bucket || ''' accessed via public endpoint (' ||
                 substr(p.app, 1, 140) || ')' ||
                 CASE WHEN coalesce(n.ips, 0) >= {PUBLIC_SUBNET_MIN_IPS}
                      THEN ' [' || n.hits || ' hits across ' || n.ips || ' IPs in ' || p.net24 || ']'
                      ELSE '' END,
                 ['T1530'],
                 CASE WHEN coalesce(n.ips, 0) >= {PUBLIC_SUBNET_MIN_IPS} THEN p.net24 ELSE p.srcip END,
                 NULL
          FROM pub_ok p
          LEFT JOIN net_cnt n ON n.net24 = p.net24 AND n.bucket = p.bucket
        )
    """),
]

FROM_GENERIC: tuple = (("SUPA-INTEL-1", "R3004"),)

ENTITY = ("SUPA-SCAN-3", "SUPA-DATA-1", "SUPA-DATA-2")

PREPARE = {
    "SUPA-SCAN-1": _prepare_scan_1,
    "SUPA-SCAN-2": _prepare_scan_2,
    "SUPA-SCAN-3": _prepare_scan_3,
    "SUPA-AUTH-1": _prepare_auth_1,
    "SUPA-DATA-1": _prepare_data_1,
}

LEVEL = {
    "SUPA-SCAN-1": "low",
    "SUPA-SCAN-2": "high",
    "SUPA-SCAN-3": "medium",
    "SUPA-AUTH-1": "high",
    "SUPA-MAL-1": "high",
    "SUPA-DATA-1": "medium",
    "SUPA-DATA-2": "high",
    "SUPA-INTEL-1": "medium",
}

LABELS = {
    "SUPA-SCAN-1": "path / object enumeration",
    "SUPA-SCAN-2": "probe then access",
    "SUPA-SCAN-3": "bucket listing burst",
    "SUPA-AUTH-1": "401/403 then access",
    "SUPA-MAL-1": "web exploit probe",
    "SUPA-DATA-1": "bulk storage access",
    "SUPA-DATA-2": "private bucket public access",
    "SUPA-INTEL-1": "known-bad source (allowed)",
}

FAMILY = {
    "SUPA-SCAN-1": "R2",
    "SUPA-SCAN-2": "R2",
    "SUPA-SCAN-3": "R2",
    "SUPA-AUTH-1": "R2",
    "SUPA-MAL-1": "R3",
    "SUPA-DATA-1": "R3",
    "SUPA-DATA-2": "R3",
    "SUPA-INTEL-1": "R3",
}

EQUIVALENT = {
    "SUPA-SCAN-1": "R2003",
    "SUPA-SCAN-2": "R2004",
    "SUPA-SCAN-3": "R2003",
    "SUPA-AUTH-1": "R2008",
    "SUPA-DATA-1": "R3001",
    "SUPA-DATA-2": "R3001",
    "SUPA-INTEL-1": "R3004",
}

# Generic rules superseded on Supabase rows: SUPA-* covers HTTP scanning, probe-then-access,
# bucket listing bursts, 401/403-then-2xx auth, exploit probes, bulk / exposed Storage access,
# and inbound threat-intel; account-based generic rules (R2000/R2005/R2006/R2008/R2009) cannot
# match the 5-column CSV (no username/JWT sub) and are superseded so they do not appear in the matrix.
SUPERSEDES = (
    "R2000", "R2002", "R2003", "R2004", "R2005", "R2006", "R2007", "R2008", "R2009",
    "R3001", "R3002", "R3003", "R3004", "R3005",
)
