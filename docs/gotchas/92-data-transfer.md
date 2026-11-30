# Gotcha #92

**92. Data transfer is volume to a rare destination, measured on the common ones (2026-11-27, P6, Q70
of `docs/specs/per_product_rules.md`).** `*-DATA-1` (`rules_firewall.build`, every firewall product)
sums the bytes an internal host sends to one public address within a sliding hour and flags it when
(1) no more than 2% of the product's internal hosts reach that destination (RITA's rare prevalence,
the user's choice), (2) it passes the line - twice the 99th percentile of the most any pair to a
destination *more* than 2% reach sent in an hour (D16; Q70's legitimate members) - and (3) 1 MB
(AN0988's example). R3001 (one connection over 50 MB, any destination) stops on these products'
rows.

Measured on the Lotus Check Point quarter (ground truth): the I2 exfiltration to MEGA, 4,989 MB in an
hour from the one host reaching it, flagged; none of the 14 large uploads to OneDrive-like services
(60-140 MB, 57-66 hosts reach them). R3001 had flagged all 15 - 13 of them benign. Every other incident
of the quarter scored as before. On the customer's FortiGate files (no ground truth): 54 and 26
suggestions against R3001's 14 and 5.

**Check Point writes a connection's bytes on its update logs** (Log Exporter, gotcha #59): the first
record has none, and Check Point's CONNECTIONS (gotcha #90) leaves the update rows out - so its
`bytes_sql` takes the most any record of the connection's `loguid` carries. A SmartConsole row has no
loguid: its own column.

**Internal transfers are no longer flagged on these products.** R3001 counted any direction: on the
customer's Palo Alto exports its 103 + 82 + 3 rows over 50 MB were all internal host -> internal host
(one destination, a backup server's shape) - not exfiltration, and DATA-1 reads public destinations
only. Data staged inside the network has no rule there now.

**A one-host export has no members:** `src10-8-3-215.csv` / `src10-8-2-37.csv` hold one internal source
(gotcha #9's filtered export), so every destination is rare and no line can be measured - the 1 MB floor
decides (5 and 1 pairs; 288 MB and 139 MB the largest). The customer's Check Point export (5 minutes,
54 hosts): a line of 3.4 MB from 297 members, 7 pairs (217 MB the largest).

Baseline re-taken (2026-11-27): nightfall-firewall.csv / .json R3001 2 -> PAN-DATA-1 3 (the planted
224 MB, its pair's rows within the hour); eventlog-analyzer-search-export.csv R3001 2 -> CP-DATA-1 1
(one connection's two update logs); the Check Point export R3001 2 -> CP-DATA-1 59; the Palo Alto
exports as above.

**A common destination is the line, not a blind spot by accident:** exfiltration to a service many hosts
use (T1567 to OneDrive / Google Drive) is not flagged, by design - say so on the rule card.

**DATA-1 counts as R3001's behaviour** (`RULE_EQUIVALENT`), so a host with a beacon *and* a transfer to a
rare destination escalates to compromised-host (critical) - on the FortiGate files more hosts than with
R3001 did (1,100 DATA-1 rows on the two-hour file). The pattern is unchanged; the behaviour is now seen.
