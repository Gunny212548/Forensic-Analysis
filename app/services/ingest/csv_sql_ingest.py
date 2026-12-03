"""DuckDB SQL fast-path compiler for declarative CSV custom profiles (~170 MB/s)."""
from __future__ import annotations

import json
import logging
from pathlib import Path

from ... import config
from . import decode, parsers
from .field_cleaners import (
    CLOSED_VERDICT_MAP,
    MAX_EXTRAS_BYTES,
    _HTTP_METHODS,
    _PRIORITY_EXTRAS,
    _mapped_source_cols,
    field_columns,
)

log = logging.getLogger(__name__)

def _sql_q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _ingest_csv_sql_declarative(con, path: Path, start: int, clean: dict) -> int:
    """DuckDB SQL fast path for declarative CSV profiles (~170 MB/s). Returns row count or -1 to fall back."""
    if config.MAX_ROWS or clean.get("skip_rows") or clean.get("header_override") or clean.get("delimiter") == " ":
        # Preamble/W3C-comment/space-delimited CSVs or MAX_ROWS caps use streaming Python staging cleanly.
        return -1
    encoding = parsers.detect_encoding(path)
    enc_opt = ", encoding='utf-16'" if encoding == "utf-16" else ""
    delim = clean.get("delimiter") or ","
    header = [r[0] for r in con.execute(
        f"DESCRIBE SELECT * FROM read_csv(?, all_varchar=true, header=true, sample_size=20, "
        f"delim='{delim}'{enc_opt}, ignore_errors=true)",
        [str(path)],
    ).fetchall()]
    if not header:
        return -1
    header_map: dict[str, str] = {}
    for h in header:
        if h and h.strip() and h.strip() not in header_map:
            header_map[h.strip()] = h
    fmap = clean["field_map"]
    cts = clean.get("composite_ts")

    def resolve_col(name: str) -> str | None:
        if name in header:
            return name
        return header_map.get(name.strip())

    def clean_col_sql(col: str) -> str:
        q = _sql_q(col)
        return f"CASE WHEN lower(trim({q})) IN ('', '-', 'null', 'none', 'n/a') THEN NULL ELSE trim({q}) END"

    def coalesce_col(canon: str) -> str:
        cols = [rc for c in field_columns(fmap.get(canon)) if (rc := resolve_col(c)) is not None]
        if not cols:
            return "NULL"
        if len(cols) == 1:
            return clean_col_sql(cols[0])
        return "coalesce(" + ", ".join(clean_col_sql(c) for c in cols) + ")"

    def ts_parse_sql(expr: str) -> str:
        return (
            f"coalesce("
            f"CASE WHEN regexp_matches({expr}, '^\\d{{10}}(\\.\\d{{1,6}})?$') "
            f"  AND try_cast({expr} AS DOUBLE) BETWEEN 946684800 AND 2208988800 "
            f"  THEN to_timestamp(try_cast({expr} AS DOUBLE)) AT TIME ZONE '{config.EVENT_TZ_NAME}' END, "
            f"CASE WHEN regexp_matches({expr}, '^\\d{{13}}$') "
            f"  AND try_cast({expr} AS DOUBLE)/1000.0 BETWEEN 946684800 AND 2208988800 "
            f"  THEN to_timestamp(try_cast({expr} AS DOUBLE)/1000.0) AT TIME ZONE '{config.EVENT_TZ_NAME}' END, "
            f"CASE WHEN NOT regexp_matches({expr}, '^(\\d{{4}}[-/]\\d{{2}}[-/]\\d{{2}}|\\d{{8}})$') THEN coalesce("
            f"  try_cast({expr} AS TIMESTAMPTZ) AT TIME ZONE '{config.EVENT_TZ_NAME}', "
            f"  try_strptime({expr}, '%Y/%m/%d %H:%M:%S'), "
            f"  try_strptime({expr}, '%d/%m/%Y %H:%M:%S'), "
            f"  try_strptime({expr}, '%d/%m/%Y %H:%M'), "
            f"  try_strptime({expr}, '%b %d, %Y %I:%M:%S %p'), "
            f"  try_strptime({expr}, '%b %d, %Y %H:%M:%S')) END)"
        )

    cts0 = resolve_col(cts[0]) if cts else None
    cts1 = resolve_col(cts[1]) if cts else None
    if cts0 and cts1:
        d_sql, t_sql = clean_col_sql(cts0), clean_col_sql(cts1)
        ts_raw_expr = f"CASE WHEN {d_sql} IS NOT NULL AND {t_sql} IS NOT NULL THEN {d_sql} || ' ' || {t_sql} END"
    else:
        ts_raw_expr = coalesce_col("ts")
    ts_expr = "NULL" if ts_raw_expr == "NULL" else ts_parse_sql(ts_raw_expr)

    def ip_sql(canon: str) -> str:
        c = coalesce_col(canon)
        if c == "NULL":
            return "NULL"
        return f"coalesce(nullif(regexp_extract({c}, '[0-9]{{1,3}}(\\.[0-9]{{1,3}}){{3}}'), ''), {c})"

    # Verdict SQL (canonical firewall vocab or HTTP status fold)
    v_col = coalesce_col("verdict")
    if v_col == "NULL":
        verdict_expr = "NULL"
    elif clean.get("http_verdict"):
        verdict_expr = (
            f"CASE WHEN try_cast({v_col} AS INTEGER) BETWEEN 200 AND 399 THEN 'allow' "
            f"WHEN try_cast({v_col} AS INTEGER) BETWEEN 400 AND 599 THEN 'deny' ELSE NULL END"
        )
    else:
        v_whens = " ".join(
            f"WHEN '{k.replace(chr(39), chr(39)*2)}' THEN '{v.replace(chr(39), chr(39)*2)}'"
            for k, v in CLOSED_VERDICT_MAP.items()
        )
        auth_words = ", ".join(f"'{k}'" for k in list(decode.AUTH_STATUS) + ["interrupted"])
        verdict_expr = (
            f"NULLIF(CASE WHEN lower({v_col}) IN ({auth_words}) THEN '' "
            f"ELSE CASE lower({v_col}) {v_whens} ELSE substr(lower({v_col}), 1, 32) END END, '')"
        )

    # Action SQL (#11: AUTH_STATUS requires non-NULL username)
    a_col = coalesce_col("action")
    u_col = coalesce_col("username")
    if a_col == "NULL":
        action_expr = "NULL"
    else:
        a_whens = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in decode.AUTH_STATUS.items())
        auth_in = ", ".join(f"'{k}'" for k in decode.AUTH_STATUS)
        if u_col == "NULL":
            action_expr = (
                f"CASE WHEN lower({a_col}) IN ({auth_in}, 'interrupted') THEN NULL "
                f"ELSE substr({a_col}, 1, 120) END"
            )
        else:
            action_expr = (
                f"CASE WHEN lower({a_col}) = 'interrupted' THEN NULL "
                f"WHEN lower({a_col}) IN ({auth_in}) THEN "
                f"  CASE WHEN {u_col} IS NOT NULL THEN CASE lower({a_col}) {a_whens} END ELSE NULL END "
                f"ELSE substr({a_col}, 1, 120) END"
            )

    dp_col = coalesce_col("dstport")
    dp_expr = ("NULL" if dp_col == "NULL" else
               f"CASE WHEN try_cast({dp_col} AS INTEGER) BETWEEN 0 AND 65535 THEN {dp_col} END")

    # Extended canonical fields (Wave 1 OCSF/ECS alignment)
    dom_col = coalesce_col("domain")
    if dom_col == "NULL":
        domain_expr = "NULL"
    else:
        dom_norm = (
            f"rtrim(regexp_replace("
            f"split_part(regexp_replace(lower({dom_col}), '^[a-z][a-z0-9+.-]*://', ''), '/', 1), "
            f"':[0-9]+$', ''), '.')"
        )
        domain_expr = (
            f"CASE WHEN regexp_matches({dom_norm}, "
            f"'^([a-z0-9_]([a-z0-9\\-_]{{0,61}}[a-z0-9])?\\.)+([a-z]{{2,63}}|xn--[a-z0-9\\-]{{1,58}}[a-z0-9])$') "
            f"AND NOT regexp_matches({dom_norm}, '^\\d{{1,3}}(\\.\\d{{1,3}}){{3}}$') "
            f"THEN substr({dom_norm}, 1, 253) END"
        )
    curl = clean.get("composite_url")
    curl0 = resolve_col(curl[0]) if curl else None
    curl1 = resolve_col(curl[1]) if curl else None
    if curl0 and curl1:
        s_q = f"nullif(nullif(trim({_sql_q(curl0)}), ''), '-')"
        q_q = f"nullif(nullif(trim({_sql_q(curl1)}), ''), '-')"
        url_expr = (
            f"substr(CASE WHEN {s_q} IS NULL THEN NULL "
            f"WHEN {q_q} IS NOT NULL THEN {s_q} || CASE WHEN contains({s_q}, '?') THEN '&' ELSE '?' END || {q_q} "
            f"ELSE {s_q} END, 1, 1000)"
        )
    else:
        u_url = coalesce_col("url")
        url_expr = "NULL" if u_url == "NULL" else f"substr(nullif(nullif({u_url}, '-'), 'N/A'), 1, 1000)"

    hm_col = coalesce_col("http_method")
    hm_in = ", ".join(f"'{m}'" for m in sorted(_HTTP_METHODS))
    http_method_expr = (
        "NULL" if hm_col == "NULL" else
        f"CASE WHEN upper({hm_col}) IN ({hm_in}) THEN upper({hm_col}) END"
    )
    hs_col = coalesce_col("http_status")
    if hs_col == "NULL" and clean.get("http_verdict") and v_col != "NULL":
        hs_col = v_col
    http_status_expr = (
        "NULL" if hs_col == "NULL" else
        f"CASE WHEN try_cast({hs_col} AS INTEGER) BETWEEN 100 AND 599 THEN try_cast({hs_col} AS INTEGER) END"
    )
    ua_col = coalesce_col("user_agent")
    user_agent_expr = "NULL" if ua_col == "NULL" else f"substr(nullif(nullif({ua_col}, '-'), 'N/A'), 1, 400)"

    fh_col = coalesce_col("file_hash")
    if fh_col == "NULL":
        file_hash_expr = "NULL"
    else:
        fh_stripped = f"regexp_replace(lower({fh_col}), '^(sha256|sha-256|sha1|sha-1|md5):\\s*', '')"
        file_hash_expr = (
            f"CASE WHEN regexp_matches({fh_stripped}, '^([0-9a-f]{{32}}|[0-9a-f]{{40}}|[0-9a-f]{{64}})$') "
            f"AND NOT regexp_matches({fh_stripped}, '^[0-9]+$') THEN {fh_stripped} END"
        )

    # Pack unmapped CSV columns into bounded compact JSON (`extras`), prioritizing security-critical keys.
    mapped_raw = {
        rc for c in _mapped_source_cols(fmap, cts, curl)
        if (rc := resolve_col(c)) is not None
    }
    unmapped_all = [h for h in header if h and h.strip() and h not in mapped_raw]
    unmapped_all.sort(key=lambda h: (0 if h.strip().lower() in _PRIORITY_EXTRAS else 1))
    unmapped = unmapped_all[:32]
    if not unmapped:
        extras_expr = "NULL"
    else:
        per_cap = min(512, max(80, 3200 // len(unmapped)))
        kv_parts = []
        for h in unmapped:
            q = _sql_q(h)
            jk = json.dumps(h.strip(), ensure_ascii=False).replace("'", "''")
            kv_parts.append(
                f"CASE WHEN nullif(trim({q}), '') IS NOT NULL "
                f"AND lower(trim({q})) NOT IN ('-', 'null', 'none', 'n/a') "
                f"THEN '{jk}:' || CAST(to_json(substr(trim({q}), 1, {per_cap})) AS VARCHAR) END"
            )
        extras_expr = f"nullif('{{' || concat_ws(',', {', '.join(kv_parts)}) || '}}', '{{}}')"

    parts = []
    for name in header[:14]:
        if not name:
            continue
        q = _sql_q(name)
        label = name.replace("'", "''")
        parts.append(f"CASE WHEN {q} IS NOT NULL AND {q} <> '' THEN '{label}=' || {q} END")
    raw_expr = f"concat_ws(', ', {', '.join(parts)})" if parts else "''"

    con.execute(
        f"""
        INSERT INTO raw_events
            (row_id, ts, ts_raw, srcip, dstip, dstport, username, program, hostname,
             action, verdict, app, risk, bytes_sent, category, raw,
             bytes_recv, domain, url, http_method, http_status, user_agent, file_hash, extras)
        SELECT
            row_number() OVER () - 1 + {start},
            {ts_expr},
            {ts_raw_expr},
            {ip_sql('srcip')},
            {ip_sql('dstip')},
            {dp_expr},
            substr({u_col}, 1, 120),
            substr({coalesce_col('program')}, 1, 120),
            substr({coalesce_col('hostname')}, 1, 160),
            {action_expr},
            {verdict_expr},
            substr({coalesce_col('app')}, 1, 120),
            NULL,
            try_cast({coalesce_col('bytes_sent')} AS BIGINT),
            substr({coalesce_col('category')}, 1, 120),
            substr({raw_expr}, 1, 2000),
            try_cast({coalesce_col('bytes_recv')} AS BIGINT),
            {domain_expr},
            {url_expr},
            {http_method_expr},
            {http_status_expr},
            {user_agent_expr},
            {file_hash_expr},
            {extras_expr}
        FROM read_csv(?, all_varchar=true, header=true, sample_size=-1,
                      delim='{delim}'{enc_opt}, ignore_errors=true)
        """,
        [str(path)],
    )
    return con.execute("SELECT count(*) FROM raw_events WHERE row_id >= ?", [start]).fetchone()[0]
