# Following the attacker from a confirmed event - backward and forward tracking

Review of 2026-11-30, at the user's request. The user's requirement, the same day: "ผมต้องการระบบที่นำไปใช้จริงได้ไม่ต้องมาแก้ทุกรอบที่เจอกับเหตุการณ์ใหม่"
(a system that works in real use without being changed every time a new kind of incident turns up).
Three mockups (`D:/mockup-logs/chain-A|B|C`, one month each, firewall and OS) showed that the rules
catch the known behaviours of a chain and miss the steps no rule describes - in set C an SSH hop
from the DMZ web server to app01 at 03:41, RDP from that Linux server to RDS01, files taken from
FS01. Writing a rule for each would be changing the system for each new incident. This file is
what the literature says about the other way: start from what is known and follow the links.

Every quote is from a document **read** (`SOURCES.md`, rows of 2026-11-30); the SP 800-86, Diamond
Model and Hopper passages were read earlier and are quoted in `forensic-process.md`,
`practitioner-methods.md` and `siem-detection-methods.md`.

## 1. Documents

| Document | What it is |
|---|---|
| King & Chen, *Backtracking Intrusions*, SOSP 2003 | BackTracker: from one detection point, the events that could have led to it |
| King, Mao, Lucchetti & Chen, *Enriching intrusion alerts through multi-host causality*, NDSS 2005 | Forward tracking, and tracking across hosts over the network |
| Milajerdi et al., *HOLMES*, IEEE S&P 2019 | Correlating suspicious steps by information flow, ordered by the kill chain |
| Li et al., *Threat Detection and Investigation with System-level Provenance Graphs: A Survey*, 2020 | The definitions, and the field's main problem (dependency explosion) |
| Microsoft Sentinel, *Investigate incidents (legacy)* | The same idea in a product: the investigation graph and its exploration queries |

## 2. What they say

### 2.1 Start from a detection point (BackTracker)

- Abstract: "Starting with a single detection point (e.g., a suspicious file), BackTracker
  identifies files and processes that could have affected that detection point and displays
  chains of events in a dependency graph." On real attacks against honeypots it "is able to
  highlight effectively the entry point used to gain access to the system and the sequence of
  steps from that entry point to the point at which we noticed the intrusion."
- §1, why logs alone do not tell the story: most sources "intermingle the actions of the intruder
  (or the state caused by those actions) with the actions/state of legitimate users", and
  "identifying the sequence of events from the initial compromise to the point of detection
  point is still largely a manual process."
- The detection point may come from anywhere - a modified file, "a process conducting a port
  scan", a program "making disallowed or unusual patterns of system calls" (§1).
- §2.3: each object in the graph carries a time threshold; an event is added only if it affects
  the object before that time - the walk goes back in time only.

### 2.2 Forward, and across hosts (King et al. 2005)

- Abstract: "Backward causal graphs can be used to find which host allowed a multi-hop attack
  (such as a worm) to enter a local network; forward causal graphs can be used to find the other
  hosts that were affected by the multi-hop attack."
- §3.1: forward tracking answers "What events and state were affected by the intrusion detection
  point?"; it "adds events to a graph if they were affected by an object after that object's time
  threshold."
- §3.2: across hosts, "If process 1 on machine A sends a packet to process 2 on machine B, this
  forms an inter-host causal dependency"; a send is matched to its receive by "the source and
  destination IP address, port number, and sequence number".
- §4.1, the order of work: "After an intrusion is detected on a single host, BDB tracks backward
  to determine what led to the intrusion on that host. Tracking back continues across nodes until
  it reaches the point at which the attack entered the intranet ... After backward tracking is
  complete, BDB performs forward tracking to find other compromised hosts."

### 2.3 The problem: too many links (BackTracker §4, King 2005 §3.3, the survey)

- Survey, Definition 4: two events are causally dependent "if v1 = u2 ∧ t1 < t2" - and "two
  events are causality dependent does not necessarily mean there are data or control flow between
  them. Thus ... the causality-based analysis will introduce more false dependencies and cause
  more severe explosion problems."
- Survey §2.3: coarse-grained provenance "has lots of false dependence and thus leads to the
  'dependence explosion' problem"; fine-grained collection fixes it at "2× to 10×" overhead
  (§2.2), and Challenge 1 (§7.2) is that such collection is "hard to be utilized in real-world
  scenarios".
- King 2005 §3.3, an example that fits a log investigation: an intruder logs in to A, compromises
  the SMB server B, browses the web server, launches a worm; the backward graph from the worm
  "will include the key link in the attack ... However, the graph will also include the
  irrelevant messages from the departmental web server."
- BackTracker §4, and King 2005 §3.3 again: "there is a tradeoff inherent to any filtering. Even
  objects or events that are unlikely to be important in understanding an intrusion may
  nevertheless be relevant, and filtering these out may accidentally hide important sequences of
  events."

### 2.4 What keeps it small - measured ways

- **Filter what is known to be noise.** BackTracker §4 ignores objects every process touches
  (`/var/run/utmp`, `.bash_history`) and filters event types; Table 1 (the bind attack):
  1,204,166 events in the log, 9,825 in the unfiltered graph, 28 after filtering.
- **Follow what leads to another alert.** King 2005 §3.3: "choose packets that are related
  causally to another IDS alert ... Messages that are malicious and effective are more likely to
  lead causally to other IDS alerts and should therefore be prioritized."
- **Learn the repeated pattern.** King 2005 §3.3: worms "perform the same activities on each host
  they compromise ... we can learn this pattern and use it to prioritize packets that cause
  similar patterns on other hosts."
- **Order by the kill chain.** HOLMES §I: the reconnaissance step "depends on a successful initial
  compromise and establishment of a foothold"; §III: "A TTP is matched and added to the HSG if all
  its prerequisites are satisfied" - five days, about 3M events, 86 suspicious steps (§I).
- **Discount what benign work does.** HOLMES §IV-E: "our system learns prerequisites that fired
  frequently when the system is run in a benign context. At runtime, when the prerequisites of a
  triggered TTP match the prerequisites that were encountered during training, we ignore the
  match."
- **Newness needs a second property.** Hopper (read earlier): a detector of new edges alone gave
  "over 24,000 alerts"; its alert needs a credential switch *and* a destination the causal user
  never reached; logins are chained within 24 hours.

### 2.5 The same in a product (Sentinel)

- The investigation graph "requires that your original incident includes entities".
- On an entity, exploration queries - "designed by our security experts and analysts per entity
  type" - answer predefined questions; "the resulting entitles [sic] are added back to the graph",
  each with its events and the query behind them; a parallel timeline shows when each item
  happened. The analyst chooses each step.

## 3. What this asks of the tool

| Need | Source | Here |
|---|---|---|
| A walk from a detection point, both ways in time | BackTracker; King 2005 §3.1, §4.1; survey Def. 5-6 | **gap** - related findings link findings through pivot hosts (gotcha #49), never raw events; `forensic-process.md` §3.3 already lists the pivot as partial |
| The detection point may be any event, not only an alert | BackTracker §1 | **gap** - only a suggestion can be decided |
| Links across hosts by the connection's own fields | King 2005 §3.2 | **partial** - the graph ties an address to its host (gotcha #80); a Windows session to its processes (gotcha #66) |
| A way to keep the walk small that is measured, with the risk of hiding a link stated | BackTracker §4; King 2005 §3.3; HOLMES §IV-E; Hopper | **gap** |
| The analyst chooses each step; the system only offers | Sentinel; SP 800-86 §6.4.2; Diamond §7; gotcha #72 | **consistent** with the product's rule that the analyst decides |
| No walk without a start: none of these finds an attack nothing pointed to | all four | a stated limit, as SP 800-86 fn 107 asks not to read silence as benign |
