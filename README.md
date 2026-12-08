# SIP Trace Analyzer

Give it a SIP capture; it tells you what is wrong with each call, and which RFC
section says so.

- **137 checks** covering SIP signalling, SDP offer/answer, RTP media, NAT,
  authentication, WebRTC (ICE, DTLS, BUNDLE), STIR/SHAKEN caller identity, and PSTN
  interworking.
- **A knowledge base of 303 RFCs** (SIP, SDP, RTP, WebRTC: 11,096 sections and
  18,229 MUST/SHOULD/MAY rules) plus the IANA SIP, SDP, RTP and event-package
  registries. **Every finding cites the sections behind it**, and every citation is
  checked against that text when the knowledge base loads.
- **Deterministic and local.** The same capture always gives the same findings. No AI
  model is involved in the analysis, and nothing leaves your computer unless you press
  the optional Consult button.

Reads pcap and pcapng captures (SIP over UDP and TCP, with RTP), text logs from
`tcpdump`, sngrep, Asterisk and Kamailio, and Oracle OCOM message-flow exports.

---

## Quick start

You need **Docker** (and `git` and `make`). Nothing else. The full walkthrough, with
what to do when a step fails, is in **[INSTALL.md](INSTALL.md)**.

```bash
git clone https://github.com/johandeclercqdemocon/sip-trace-analyzer.git
cd sip-trace-analyzer
make setup
```

Wait for `ready: http://localhost:8080` (a few minutes the first time), then open
**http://localhost:8080** and drag a capture onto the page.

No capture at hand? `make samples` writes about thirty example captures with known
faults to `tests/data/`. Try `tests/data/missing_ack.pcap` first.

**Something wrong? Run `make doctor`.** It checks Docker, the ports and the files,
and tells you what to fix.

| Read | For |
|---|---|
| [INSTALL.md](INSTALL.md) | installing, updating, settings, troubleshooting |
| [docs/configuration.md](docs/configuration.md) | every configuration file, and which ones to leave alone |
| [docs/checks.md](docs/checks.md) | all 137 checks: what each detects, its RFCs, where its code is, and how the set grew |
| [docs/candidates.md](docs/candidates.md) | where checks come from: the rules a capture can show, every candidate check, and what was decided |
| [CONTRIBUTING.md](CONTRIBUTING.md) | how the code works, adding checks and RFCs |
| [docs/corpus.md](docs/corpus.md) | which RFCs are in the knowledge base, and why |

---

## Reading a finding

```
[CRITICAL] 200 OK to INVITE never acknowledged  SIP-ACK-MISSING     <- severity, title, check id
  call: alice -> bob  at 1.000s                                     <- which call, when
  200 OK for INVITE (CSeq 1) was never acknowledged in dialog       <- what is wrong in THIS trace
  alice -> bob; the trace continues 7.500s after it, so the ACK
  is absent rather than merely outside the capture
    | 200 OK from 198.51.100.20:5060 to 203.0.113.10:5060           <- the evidence, quoted
    | Contact in the 200 OK: sip:bob@198.51.100.20
    frames: 3                                                       <- frame numbers in the capture
    RFC3261#13.2.2.4, RFC3261#17.1.1.3, RFC3261#17.2.1              <- the rules it breaks
```

| Severity | Means |
|---|---|
| **critical** | the call fails or has no audio because of this |
| **major** | something is broken and will cause failures, here or with other peers |
| **minor** | wrong, but usually tolerated |
| **info** | worth knowing, not a fault |

Read any cited section in full with `./.venv/bin/python kb.py section 3261 13.2.2.4`.
`analyze.py --verbose` adds the likely root causes and the fix for each finding.

---

## Everyday commands

| I want to… | Type |
|---|---|
| start it | `make up` |
| stop it (all data kept) | `make down` |
| update to the latest version | `git pull` then `make up` |
| check what is wrong | `make doctor` |
| see what it is doing | `make logs` |
| delete all traces and start clean | `make reset` |
| analyse from the command line | `./.venv/bin/python analyze.py capture.pcap` (after `make dev`) |
| run one check, from the logic in the database | `./.venv/bin/python kb.py run SIP-ACK-MISSING capture.pcap` |
| see where a check came from, or what could be added | `./.venv/bin/python kb.py candidates` |
| list every command | `make help` |

The command-line tool exits with **1** when it finds anything critical or major, so
it works as a check in CI. Options: `--verbose` (root causes and fixes), `--json`,
`--ladder` (message ladder per call), `--only CHECK-ID,...`.

---

## Privacy and who can reach it

- **Only this computer** can open the web page and the database. There is no login,
  and captures are usually customer data, so it stays that way unless you change
  `SIPTRACE_WEB_BIND` in `.env` (see INSTALL.md, *Who can reach it*).
- **Nothing leaves the machine** during install, analysis or export. The one
  exception is **Consult**, which you trigger yourself, after seeing exactly what will
  be sent: a summary of findings, never the capture.

---

## Input formats

| format | signalling | media |
|---|---|---|
| pcap / pcapng | UDP and TCP (with stream reassembly) | RTP and RTCP packets |
| text logs | `tcpdump -v`, sngrep/ngrep dumps, Asterisk and Kamailio debug logs, generic | not available |
| OCOM message-flow HTML | every leg of a correlated call, with the device that sent it | probe summaries: loss, jitter, MOS |

The format is detected from the file, so there is nothing to select.

Text logs work off the SIP start line as the anchor, taking timestamps, endpoints and
IP id/TTL from whatever preamble the tool wrote. Indentation is handled, so `tcpdump -v`
output — where SIP sits eight spaces under the IP line and endpoints are written
`10.1.0.150.5060 > 10.0.0.21.50210` — parses directly. RTP checks stay silent rather
than guess when there is no media layer.

### Correlated traces

An OCOM (Oracle Communications Operations Monitor) message-flow export is not a
capture at one point — it is the same call seen at every element it crossed, with the
Call-ID preserved and a fresh Via branch per hop. Two things follow, and both are why
this format needed more than a parser:

**A leg is its own view of the dialog.** An SBC that keeps the Call-ID and both tags
across its legs puts every hop's messages under one dialog. Merged, the offer on leg 0
pairs with the answer on leg 3 and every forwarded request reads as CSeq reuse. Legs
are the source's own numbering: how many a call has depends on how many elements it
crossed, the numbers need not start at zero or be contiguous, and two calls in one
export routinely disagree about both. Nothing counts them — a leg is only ever compared
for equality, and a capture, which has none, behaves exactly as it always did.

**Media arrives as a measurement, not as packets.** The probes report a stream as a
summary. That cannot answer "which sequence numbers" or "did the SSRC change", so the
per-packet checks stay silent and three checks read the probe's own figures instead
(`MEDIA-REPORTED-LOSS`, `-JITTER`, `-MOS-LOW`) at the same thresholds.

The export also names the device behind each address, which a capture cannot know. That
is what the flow view draws as columns, and what stops two legs of one SBC reading as
two unrelated hosts. The column order is the export's own, or first appearance where it
has none — neither of which always puts the caller on the left, so the device boxes at
the top can be dragged (or nudged with the ◀ ▶ on each box, or mirrored with **Reverse**)
until the opening INVITE points left to right. That reorders the picture only; the trace,
the checks and the exports are untouched.

VLAN-tagged and Linux cooked (`tcpdump -i any`) captures are read transparently, and a
file mixing link layers is reported — that usually means two capture points were merged.

## Query the knowledge base

```bash
./.venv/bin/python kb.py code 488
./.venv/bin/python kb.py check --category media
./.venv/bin/python kb.py rule "ACK for 2xx" --kw MUST
./.venv/bin/python kb.py section 3261 17.1.3
./.venv/bin/python kb.py headers INVITE          # what an INVITE must carry (also PRACK, SUBSCRIBE ...)
./.venv/bin/python kb.py timers
./.venv/bin/python kb.py attr ice-ufrag          # any SDP attribute: usage, mux category, RFCs
./.venv/bin/python kb.py iana rport              # every IANA SIP, SDP, RTP and event registry
./.venv/bin/python kb.py rfcs --area webrtc -v   # the corpus, and why each RFC is in it
./.venv/bin/python kb.py mining                  # how many RFC rules a capture can show
./.venv/bin/python kb.py candidates              # candidate checks found in them, and decisions
./.venv/bin/python kb.py run SIP-ACK-MISSING capture.pcap   # run checks from the database
./.venv/bin/python analyze.py capture.pcap --from-db       # the whole analysis, same
```

Postgres listens on `localhost:55432`, this computer only (`siptrace` / `siptrace` / db `siptrace`; `make shell-db` opens it).

| table | rows | source |
|---|---|---|
| `rfc` | 303 | bundled in `rfc/`; title, date and Obsoletes read from each RFC, area and relevance from `ingest/corpus.py` |
| `rfc_section` | 11 096 | parsed, de-paginated, full-text indexed; every table-of-contents entry resolves but one (`tests/test_corpus.py`) |
| `normative_rule` | 18 229 | every RFC 2119 MUST/SHOULD/MAY sentence, tagged by topic |
| `response_code` | 75 | IANA registry + RFC 3261 §21 verbatim + curated diagnostics |
| `header_field` | 134 | IANA registry + RFC 3261 §20 summaries |
| `header_usage` | 863 | the header applicability tables of RFC 3261 and of the RFCs defining PRACK, UPDATE, SUBSCRIBE, NOTIFY, MESSAGE, PUBLISH and INFO, each row with its RFC and section |
| `sip_method` | 14 | curated behavioural flags |
| `timer` | 14 | RFC 3261 Table 4 + what each timer causes in a trace |
| `diagnostic_check` | 137 | the failure catalog, all 137 implemented, each row with the check's code (module, function, line, source) |
| `check_module` | 12 | every module of `analyzer/checks/`, source and SHA-256: the copy `--from-db` and `kb.py run` execute |
| `kb_note` | 18 | interop lore that does not fit a single check, including the browser SDP no RFC defines |
| `iana_entry` | 2 010 | the IANA SIP, SDP, RTP and event-package registries as published (`iana/*.xml`) |
| `mining_rule` | 1 981 | the required rules a capture can show, as `ingest/mine_rules.py` selects them: where new checks are looked for |
| `check_candidate` | 46 | every candidate check a rule review produced, its rules, risks and decision (`ingest/candidates.py`, [docs/candidates.md](docs/candidates.md)) |

## Web UI

Three containers: Postgres, a FastAPI backend, and nginx serving a React build and
proxying `/api`. Upload by drag-and-drop, read the findings, walk the message
ladder, export as JSON / Markdown / CSV. Install steps are in [INSTALL.md](INSTALL.md).

### Calls versus Call-IDs

A Call-ID group is not a call. OPTIONS keepalives, REGISTERs and NOTIFYs each get
their own Call-ID, so a trunk capture yields far more Call-IDs than calls — one
real trace here holds 65 Call-IDs and 4 calls. Wireshark's *Telephony ▸ VoIP Calls*
window counts only the dialogs an INVITE started, and the report says both numbers
side by side, with a breakdown by kind whenever they differ:

| kind | what it is |
|---|---|
| `call` | a dialog-forming INVITE was captured — the VoIP-analyser count |
| `orphan` | in-dialog request only (BYE, re-INVITE): the call began before the capture |
| `registration` | REGISTER transactions |
| `subscription` | SUBSCRIBE, NOTIFY, PUBLISH or REFER |
| `keepalive` | OPTIONS ping only |
| `other` | no INVITE and no recognised non-call transaction |

The Call-ID table, the findings list and the ladder each filter by those kinds, by
severity and by method, with a free-text search; a call's **ladder** button opens
the ladder filtered to that Call-ID. **Re-analyse** re-runs the checks over a
stored capture, which is how an old report picks up new checks without a re-upload.
Exports always carry the whole trace, never the filtered view.

### Consult Anthropic — the one thing that leaves the machine

Everything else in SIP Trace Analyzer is local. **Consult** is a separate, explicitly-triggered
step behind a two-click confirmation:

1. *Prepare consult* shows exactly what would be sent, what would not, and a cost
   estimate. **This step makes no network request** — the estimate is computed
   locally, so nothing leaves the machine before you have seen the number.
2. *Send to Anthropic* makes **one** request to `claude-opus-5`.

It sends the diagnostic catalog, the knowledge-base notes, and this trace's
findings and call summaries. It does **not** send the capture file, message bodies,
or any other trace. The catalog half of the prompt is identical on every consult
and carries a cache breakpoint, so repeat consults are far cheaper.

Anything the model returns is **quarantined** in `kb_fact_candidate` — it never
touches the curated knowledge base directly. A candidate fact can only be promoted
to `kb_note` when a human approves it *and* every RFC citation on it resolves
against the local corpus. Citations are re-checked at approval time, so the same
invariant that governs the hand-written catalog governs LLM output too.

## Persistence

The data lives in the named volume `sip-trace-analyzer_siptrace-pgdata`, not in the container, so it
outlives the container itself.

| action | data |
|---|---|
| `docker compose restart` | survives |
| `docker compose down` then `up -d` (container destroyed and recreated) | survives |
| host reboot | survives |
| `make reset` (= `docker compose down -v`, then start) | **destroyed** |
| `make load` | volume kept; the loaders replace the generated knowledge, reviewed notes and uploads are untouched |
| `git pull` then `make up` | volume kept; if the update brought new RFCs, the knowledge base reloads itself |

**Changing the schema does not need a wipe.** `db/schema.sql` only runs on an empty
database, so every change after that is a migration in `db/migrations/`, applied once
at API start-up. See CONTRIBUTING.md, *Adding a knowledge-base column*.

The knowledge base costs nothing to lose: the RFCs and IANA registries are on disk under
`rfc/` and `iana/`, the curated knowledge lives in `ingest/curated.py` under version
control, and every one of those rows is regenerated from them. Three things exist only
in the volume: uploaded traces, consultations, and the review state of the Consult
facts — the candidates, and the notes you approved from them (`kb_note` rows with
`curated = FALSE`). A reload leaves all three alone; `down -v` does not.

## The check logic in the database

Each check has a description (title, severity, fix, citations) and code. **Both are in
the knowledge base.** The description comes from `ingest/curated.py`; the code is
copied from `analyzer/checks/` at every load: each module whole, with its SHA-256, into
`check_module`, and each check's function, file and line into its `diagnostic_check`
row.

**The Python files are the master.** The database holds a copy, refreshed by
`make load` and automatically by `make up` when the check code changed. To change a
check, edit the file; an edit made in the database is replaced at the next load.

The copy is runnable on its own. `kb.py run CHECK-ID… capture.pcap` runs chosen checks
and `analyze.py capture.pcap --from-db` runs all of them, rebuilt from the database
rather than imported from the files. Both say first whether the copy is identical to the
code; if not, which modules differ, since that is what will run. A test runs every
example capture both ways and requires identical findings.

```sql
SELECT id, logic_module, logic_function, logic_line FROM diagnostic_check ORDER BY id;
SELECT logic_source FROM diagnostic_check WHERE id = 'SIP-ACK-MISSING';
```

## Citation integrity

Every `rfc_refs` entry is checked against `rfc_section` when the knowledge base loads.
A citation that does not resolve fails the build rather than reaching a report.
Currently 0 unresolved. `test_every_check_id_exists_in_the_knowledge_base` closes the
loop from the other side: no check can report a finding the catalog cannot explain.

## What it checks

137 checks across capture quality, signalling, routing, NAT, auth, registration,
timers, SDP and RTP.
The ones that matter most in practice:

- **Capture quality** — the same frame recorded twice (mirrored port, merged taps),
  and the same packet recorded at two points on its path (either side of a NAT or
  SIP ALG). Both are excluded from transaction analysis, because otherwise one
  message counted twice reads as a retransmission, a doubled auth challenge, or a
  CSeq reuse. The capture-point check also reports the address translation map and
  whether an ALG rewrote the SIP itself.
- **Signalling** — unACKed 2xx and the Timer G/H retransmission ladder, INVITE
  retransmission into Timer B, missing 100 Trying, proxy Timer C cancellation, CANCEL
  racing a 200, 491 glare, branch reuse, merged requests, in-dialog 481, and any
  non-INVITE transaction (REGISTER, SUBSCRIBE, PUBLISH, BYE…) that ended in a 4xx/5xx
  refusal, with the response code's own catalog entry attached.
- **Dialog lifecycle** — a dialog-establishing 2xx with no Contact, so the ACK and
  every later BYE have no remote target; a re-INVITE sent while the first INVITE is
  still unanswered, where RFC 3311 requires UPDATE; UPDATE sent to a peer whose Allow
  never advertised it; a 420 naming the option tag the peer lacks; a 3xx nobody
  followed. Reliable provisionals are checked end to end: `Require: 100rel` with no
  RSeq, an RSeq that skips, and a PRACK whose RAck triple matches no response — RAck
  carries the RSeq plus the CSeq number and method of the response it acknowledges,
  and the method is case sensitive.
- **Routing and NAT** — Record-Route asymmetry between provisional and final, in-dialog
  requests with no Route set, private addresses in Contact / Via / SDP `c=`, missing
  `received=` and `rport`, Via loops, oversized UDP, and requests originated with no
  Max-Forwards — reported per sender, saying whether a proxy in the capture repaired it.
- **Auth and registration** — repeated challenges, stale nonces, credentials in the
  wrong authorization header, 423 loops, registration flapping, bindings that outlive
  the NAT mapping.
- **Media** — missing answers, offerless INVITE with no answer in the ACK, codec and
  transport-profile mismatches, non-complementary direction attributes, port 0,
  inconsistent hold, unbumped `o=` versions, DTMF mismatches, reordered `m=` lines.
- **RTP** — no stream despite a completed negotiation, one-way audio, unnegotiated
  payload types, SSRC changes, sequence gaps, timestamp jumps, absent RTCP, high jitter.

None of them reports ordinary network behaviour: a retransmission is one event, an SBC
keeping the Call-ID and tags on both legs is not CSeq reuse, NAT traversal that works
(latching, rport, outbound) is not a fault, a capture that ends early proves nothing,
and RTP is measured with wrap-around sequence numbers and the stream's own clock rate.
The full list of these rules is at the top of [docs/checks.md](docs/checks.md).

- **Registry** — values the IANA registries do not hold: SDP attributes (and attributes
  at a level their registration does not allow), m= protocols, b= types, rtcp-fb values,
  header-extension URIs, group semantics, SIP option tags, event packages and URI
  parameters. These are **major**: an unregistered value is treated as a configuration
  fault. Values real stacks send that the knowledge base documents (browser SDP such as
  `msid-semantic` and `transport-cc`, vendor event packages such as `check-sync`) are
  exempt; the list is `VENDOR` in `analyzer/registry.py`, each entry backed by a note.
  The checks read `iana/*.xml` directly, so they run without the database.
- **WebRTC** — ICE credentials missing or of illegal length, DTLS roles that cannot
  connect, DTLS without a fingerprint, BUNDLE groups naming absent media or answered
  against the rules, conflicting IDENTICAL-category attributes inside a bundle,
  rtcp-mux-only answered without rtcp-mux, reused header-extension IDs, rtx without a
  valid apt, simulcast layers with no rid, and data channels offered and answered in
  different SCTP syntaxes.
- **STIR/SHAKEN** — a PASSporT more than 60 s from its Date, one signing numbers the
  request does not carry (including national-versus-E.164), verification failures
  (428, 436, 437, 438, stale 403), and the SHAKEN attestation level as information.
- **Interworking** — a Q.850 cause in Reason that neither RFC 3398 table maps to the
  SIP response code.

`kb.py check --category media` lists any category in full; [docs/checks.md](docs/checks.md) lists every check with its citations and code.

## Tests

Eighteen synthetic traces, each planting a documented set of faults. The suite asserts
the analyser finds **exactly** those - missing findings and false positives both fail.
A clean call must produce silence.

```
./.venv/bin/python -m pytest tests/ -q      # 30 passed
```

The fixtures were written alongside the checks, so they prove internal consistency,
not real-world coverage. Running it against real captures is the next thing worth
doing.

## Layout

```
docker-compose.yml        db, api and web
Makefile                  make help lists every target
db/schema.sql             baseline schema; db/migrations/ for changes after that
rfc/  iana/               303 RFCs as text, IANA registries as CSV and XML (committed)
ingest/rfcparse.py        RFC text -> sections + normative rules
analyzer/headertables.py  every RFC's header applicability table -> rows
ingest/mine_rules.py      the required rules a capture can show
ingest/candidates.py      the rule reviews and every candidate check
ingest/curated.py         the curated diagnostic knowledge
ingest/load_*.py          loaders + citation validation
scripts/fetch-corpus.sh   refresh the bundled corpus (make corpus)
ingest/corpus.py          which RFCs, their area, and why (docs/corpus.md)
ingest/load_iana.py       IANA registries -> iana_registry, iana_entry
kb.py                     knowledge base CLI
analyze.py                trace analysis CLI
analyzer/message.py       SIP message parsing
analyzer/sdp.py           SDP parsing
analyzer/readers.py       pcap and text log readers, format detection
analyzer/ocom.py          OCOM message-flow HTML export reader
analyzer/model.py         transactions, dialogs, offer/answer, RTP streams
analyzer/checks/          the 137 checks
analyzer/registry.py      the IANA registries for the checks, read from iana/*.xml
analyzer/report.py        findings joined to the knowledge base
api/  web/                HTTP API and React UI
tests/                    builder, scenarios, assertions
```
