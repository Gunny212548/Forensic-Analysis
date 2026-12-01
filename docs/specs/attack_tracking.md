# Following the attacker from a confirmed event - design (draft, 2026-11-30)

**Status:** approved by the user 2026-11-30 ("อนุมัติ ทำตาม spec ได้เลย") as drafted - AT-Q1 as read
below, AT-Q3 no AI on leads, AT-Q4 the screen as sketched. Being built on branch `attack-tracking`.
Sources: `docs/standards/attack-tracking.md` (read 2026-11-30), with SP 800-86 §6.4.2, the
Diamond Model §7-8 and Hopper read earlier.

## Why

The user, 2026-11-30: "ผมต้องการระบบที่นำไปใช้จริงได้ไม่ต้องมาแก้ทุกรอบที่เจอกับเหตุการณ์ใหม่" - the
system must reconstruct an attack it has no rule for, without anyone changing it.

A rule answers "does this fit a known attack pattern?" (gotcha #56). Three one-month mockups
(`D:/mockup-logs/chain-A|B|C`, written by `D:/mockup-logs/chain3/gen_chain3.py`, processed in the
dev container on 2026-11-30 with nothing changed) showed the rules finding the known behaviours of
each chain and missing the steps no rule describes. In set C, three steps had no in-house rule:
SSH from the DMZ web server to app01 at 03:41, RDP from app01 (a Linux server) to RDS01, and files
taken from FS01. Writing a rule for each such step is changing the system for each incident.

The literature does it the other way: start from one detection point and follow what is linked to
it, backward to the entry and forward to what the attacker did next (BackTracker; King et al. 2005;
the survey's Definitions 5-6). The rules are then needed only to find a starting point. In
practice the analyst chooses each step (Sentinel's investigation graph; SP 800-86 §6.4.2;
Diamond §7). That matches this product's rule that the system and the AI suggest and the analyst
decides (gotchas #54, #72).

## Decisions proposed

- **AT-D1 Detection point.** A walk starts from a confirmed event: the rows of an accepted
  suggestion, or any Timeline row the analyst marks "Start from here" (AT-Q2). BackTracker §1: the
  detection point may be any suspicious state, not only an alert.
- **AT-D2 Entities.** The entities of a detection point are what its rows observe: the source and
  destination address (an address tied to one computer is that host, `graph_queries._host_addresses`,
  gotcha #80), the computer that logged the row (`hostname`), the account (`username`). On a Windows
  row they also include the logon session (`TargetLogonId`) and the process (`ProcessGuid`), as the
  Windows rules already link them (gotcha #66). Every entity is shown as observed, never as an
  identity (`forensic-process.md` §3.4).
- **AT-D3 Links.** Four kinds, read from `raw_events` / `win_events` of every case of the task.
  "Forward" means after the detection point's time and "backward" means before it (BackTracker §2.3,
  King 2005 §3.1):

  | link | forward: the entity ... | backward: ... reached the entity |
  |---|---|---|
  | L1 connection | connected to X:port (its address as `srcip`) | X connected to it (its address as `dstip`) |
  | L2 sign-in | signed in on host H (a success whose source is its address) - H and that account become entities | who signed in on it |
  | L3 account | the same account succeeded or ran a process elsewhere | where that account came from |
  | L4 session / process (Windows) | processes of its logon session, their children, files they wrote (Sysmon 11), connections they made (Sysmon 3) | the parent process, the logon that opened the session |

  No time window of ours. The walk is bounded by the evidence, by the analyst choosing each step,
  and by the order of AT-D5. A window would be a number set on one dataset (D16), and King 2005 §3.3
  warns that any filter "may accidentally hide important sequences of events".
- **AT-D4 A lead is a group.** A lead is one (link kind, entity, peer, port or account) with its
  event count and its first and last time. "web01 -> app01:8443, 4,812 sessions, 1-31 Oct" is one
  line, not 4,812. Opening a lead lists its events. Nothing is remembered between visits.
- **AT-D5 Order: facts, counted, never weighted.** Each lead shows, in words, which of these
  facts hold. Every fact is computed from the task's own evidence. Leads are ordered by how many
  facts hold, then by earliest time. There are no weights and no thresholds of ours.

  | fact | source |
  |---|---|
  | F1 its events carry a finding or a SigmaHQ mark | King 2005 §3.3: links "related causally to another IDS alert ... should therefore be prioritized" |
  | F2 the pair is first seen at or after the detection point | Hopper, Elastic new terms (`siem-detection-methods.md` §3) |
  | F3 the pair occurs on one day of the evidence only | gotcha #77's measure; HOLMES §IV-E, benign activity that repeats is discounted |
  | F4 the account differs from the detection point's (a credential switch) | Hopper §6.1, attack property 1 |
  | F5 it happens outside the hours the same pair is seen on the other days of the evidence | SP 800-92 §5.2.2, "time of day" among the factors for prioritising entries (`forensic-process.md` §3.3) |

  Hopper also says newness alone is not enough (24,000 alerts), so F2 is never a finding and never
  shown alone as "suspicious". Every fact stays layer C (gotchas #56, #57).
- **AT-D6 A decision on a lead.** The analyst chooses "Attack event" or "Not related" on a lead, or
  on single events inside it. The decision is appended to the case's hash-chained review log as an
  event decision (key `event|<row_id>`). It records the actor from the session, the detection point
  it came from and the link kind (gotchas #19, #31). An event marked "Attack event" becomes a
  detection point itself, so the walk goes on from it (King 2005 §4.1: backward to the entry, then
  forward to the other hosts).
- **AT-D7 Where confirmed events go.** Confirmed events join the Attack timeline and the Attack path
  beside the confirmed suggestion groups (gotcha #10). An edge cites its events and names that the
  analyst chose it from a lead.
- **AT-D8 A lead is not a suggestion.** There is no report gate: an undecided lead never keeps a task
  open. There is no AI review (AT-Q3). It does not count among the suggestions on the Dashboard.
- **AT-D9 Limits stated on the screen.**
  - With no detection point there is no walk. SP 800-86 fn 107: an attack nothing pointed to is not
    shown as benign.
  - An address behind the perimeter's NAT shows SP 800-86 §6.4.4's caveat.

## What it would have done on the mockups (worked by hand, not measured)

Set C, starting from LNX-AUTH-1, "Signed in as deploy from 198.51.100.45", accepted:

1. Forward from web01 / deploy after Oct 15 03:22:
   - "web01 -> 198.51.100.46:443, refused 3x" holds F2 and F3.
   - "web01 -> app01:22 as deploy, 03:41" is the attacker's next step. It holds **F5 only**: the CI
     deploys use the same pair, as deploy, on every working day, so the pair is neither new (F2) nor
     on one day only (F3). Only the hour separates it.
   - "web01 -> app01:8443, every day" holds none.

   The true step is second here, behind the refused download. The attacker reused a path the
   company uses itself, which is the case HOLMES' benign discount (§IV-E) would bury. Without F5 it
   would rank with the noise.
2. Accept the SSH lead, then forward from app01 / deploy:
   - The firewall does not see app01 -> RDS01 (both in the server zone).
   - L2 from the RDS01 4624 type 10 whose source is 10.20.0.50, "signed in on RDS01 as adm.backup",
     holds F2 and F4. It is not F3: the attacker came back the next night.
3. Accept that, then from RDS01 / adm.backup:
   - L4 gives the robocopy / tar processes of that session.
   - L2 gives the FS01 network logon.
   - L1 gives "RDS01 -> 198.51.100.210:443, 1.8 GB", which holds F1 (CP-DATA-1), F2 and F3.

This is worked by hand from what the generator wrote, not measured. Whether the true next step is
near the top at every hop is what AT-D10 measures.

- **AT-D10 Measurement.** On chain-A / B / C, start from the first stage a rule caught. At each
  hop, report:
  - the rank of each true next stage among the leads,
  - the number of leads,
  - the stages no link reaches.

  The figures are reported as they come. The user decides what is good enough; no target is set
  before. Then the real corpora (`D:/forensic system/Logtest`, the Check Point quarter, the
  customer's FortiGate) give lead counts on real noise.

## Measured (2026-11-30, `D:/mockup-logs/chain3/track_in_dev.py`, dev container)

Each set was processed as one zip, the walk was started from the first stage a rule caught, and each
true next stage was followed with side "peer". The rank is the stage's place among the leads. Each
hop took 0.2-0.3 s.

| set | hop | rank of the true step | leads | ranked above it |
|---|---|---|---|---|
| A | WIN-AUTH-1 -> A5 download from 198.51.100.140:8080 | 10 | 41 | 9 attack steps (A4 discovery, A10's sign-in on SQL01) |
| A | -> A9 RDP RDS01 -> FS01 as adm.it | 6 | 24 | 3 attack, **2 ordinary** (adm.hd's helpdesk sign-ins to WS036, WS021) |
| A | -> A11 exfiltration FS01 -> 198.51.100.200 | 3 | 11 | 2 attack |
| B | Office child process -> B3 beacon to 203.0.113.77 | 22 | 43 | 21 attack steps (B1-B10 from WS023) |
| B | -> B6 svc_sql on SQL01 | 5 | 43 | 4 attack |
| B | -> B6 lsass dump on SQL01 | 2 | 6 | 1 attack |
| B | -> B7 pass-the-hash to DC01 | 1 | 43 | - |
| B | -> B8 ntdsutil on DC01 | 2 | 24 | 1 attack (PSEXESVC.exe) |
| C | LNX-AUTH-1 -> C4 SSH web01 -> app01 | 3 | 4 | 2 attack (the refused download; the same hop's connection) |
| C | -> C5 RDP app01 -> RDS01 as adm.backup | 2 | 3 | 1 attack (the RDP client download) |
| C | -> C8 exfiltration RDS01 -> 198.51.100.210 | 7 | 13 | 6 attack |

Every stage was reached. Across 11 hops, two ordinary leads ranked above a true step. The mockups
were written by the same hand as the code (gotcha #95), so these figures are not a blind score.
Real corpora for lead counts on real noise: not measured yet.

What building it changed in the design (gotcha #95):

- A lead on more than one day is decided event by event, and only the events marked attack are
  followed.
- A domain controller that only checked a credential is not an entity.
- L4 follows the process tree through a service installed in the session.
- Linux hosts are tied to their addresses by the firewall session's client port.

## Screen (least state; for the user's yes before code)

```
Attack events
+- FD-2026-0141  LNX-AUTH-1  Signed in as deploy from 198.51.100.45 ------ Accepted -+
|  Follow:  [ What happened next ]  [ How did it get here ]                         |
+-----------------------------------------------------------------------------------+
        panel from the right, as the evidence panel:
        +- After 15 Oct 03:22 - web01 / deploy / 198.51.100.45 -------------------+
        |  HTTPS web01 -> 198.51.100.46:443  refused 3x          15 Oct 03:27      |
        |       first seen after the start - one day only                          |
        |       [Attack event]  [Not related]   Events (3)                         |
        |  ---------------------------------------------------------------------  |
        |  SSH  web01 -> app01:22  as deploy        1 session   15 Oct 03:41       |
        |       outside the hours this pair is seen (10:02-16:58 on 22 days)       |
        |       [Attack event]  [Not related]   Events (1)                         |
        |  ---------------------------------------------------------------------  |
        |  web01 -> app01:8443                 4,812 sessions   1-31 Oct           |
        |       (no fact holds)                                                    |
        +--------------------------------------------------------------------------+
Timeline: each row has "Start from here" (AT-Q2).
```

The times and counts in the sketch are illustrative, taken from what the generator wrote.

## What it touches (when approved)

- `app/services/case/tracking.py` (new): the links and facts, in SQL over each case of the task.
- A route on the task: `GET /api/companies/{co}/projects/{pj}/leads?case=&row=&dir=forward|backward`.
  Event decisions go through the case's review route with an `event|` key.
- `findings/review.py`: the event key. `case/case_views.py` and `case/graph_queries.py`: confirmed
  events beside confirmed groups.
- `frontend/`: the Follow panel and "Start from here".
- `docs/STANDARDS.md`: the step's row.
- `tests/check_tracking.py`: a small synthetic chain in the repo. The mockups are measured outside it.

## Not in this story

- A walk that runs by itself, without the analyst.
- A score with weights.
- The AI on leads.
- A new rule for any step the mockups missed.

## Questions for the user

- **AT-Q1** The user said "ใช่" on 2026-11-30 to "lead = layer C, or into the attack timeline?". This
  draft reads that as both:
  - a lead stays a layer-C fact, with no gate,
  - an event the analyst confirms from a lead joins the Attack timeline and the Attack path
    (AT-D7).

  Is that the meaning?
- **AT-Q2** "Start from here" on any Timeline row - yes (the user, 2026-11-30, "ใช่").
- **AT-Q3** No AI review of leads (AT-D8): leads are many, and gotcha #71's "every suggestion" is about
  suggestions. Or should the AI explain a lead when the analyst opens it?
- **AT-Q4** Is the screen above right: Follow on an accepted card, opening a panel from the right?
