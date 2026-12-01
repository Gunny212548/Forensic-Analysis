# Gotcha #98

**98. AI Forensic Suite — SQL-first grounding, sentence-final IPv4 regex, and zero-impact custom parser opt-in (2026-12-01, branch `ai-forensic-suite`, `docs/specs/ai_forensic_suite.md`).** Built incrementally across three waves from lowest to highest system impact:

- **Sentence-final IPv4 regex trap (`json_call._IPV4_RE`).** Using `(?![\d.])` as the trailing lookahead silently fails to match an IPv4 address at the end of a sentence (`"invented 9.9.9.9."`), letting hallucinated IPs slip past grounding checks. Use `(?!\.\d|\d)` so `"9.9.9.9."` matches while `"1.2.3.4.5"` does not.
- **`tracking.open_task()` exposes `marks`, not `findings`.** Any cross-case SQL helper using `tracking.open_task()` (e.g. `command_analyzer.py`) checks `EXISTS (SELECT 1 FROM marks m WHERE m.row_id = r.row_id)` rather than querying a non-existent unified `findings` view.
- **Deterministic gates make every AI feature useful even while the LLM is off and provable when on.**
  - `#5 peer_review.py`: checks clock anomalies, unexplained credential switches, isolated host actions, and evidence gaps before fresh-context LLM critique; strips out-of-range step numbers and warns on ungrounded IPs.
  - `#2 command_analyzer.py`: deduplicates 7k+ process/sudo rows into ~30 rare templates in ~0.3s, decodes PowerShell UTF-16LE `-EncodedCommand` / `FromBase64String` deterministically, and surfaces unflagged commands (`/usr/bin/cat /etc/shadow`, `authorized_keys`) with exact `(case_id, row_id)` refs.
  - `#3 cluster_triage.py`: collapses 269 undecided suggestions on `chain-C` into 15 clusters (94.4% fewer LLM calls) while separating follow-on `auth_success` attackers from zero-success bots and scoping historical review context strictly to one customer (gotcha #40).
  - `#6 rule_optimizer.py`: declarative field/op filters only (no raw SQL), mandatory TP-preservation dry-run refusing (`safe=False`) any filter that hides an accepted attack group.
  - `#4 copilot.py`: bounded (`<= 8` steps) read-only tool loop with hash-chained audit log; drops any hop whose `(case_id, row_id)` was not returned by a tool call in the current run.
  - `#1 custom_profiles.py` + `parser_gen.py`: declarative CSV/JSON/regex only (ReDoS guard rejects nested quantifiers and backreferences), mandatory 1,000-line dry-run, runs in `pipeline.py` ONLY when `identify.identify()` returns unsupported AND the analyst explicitly approved a custom profile for that case (zero parity impact on built-in formats; Closed projects refused `409` under `PROJECT_LOCK`).
