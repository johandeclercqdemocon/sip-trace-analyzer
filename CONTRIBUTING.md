# Working on SIP Trace Analyzer

Read [README.md](README.md) for what it does and [INSTALL.md](INSTALL.md) for how to
get it running. This file is about how the code is put together and the rules that
keep it honest.

```bash
make setup      # start db, api and web; builds the knowledge base on first run
make dev        # virtualenv for the test suite and the CLI tools
make test lint
```

`make help` lists everything.

---

## How it fits together

```
    trace file
        │
        ▼
 analyzer/readers.py ──── pcap (scapy), text log, or OCOM HTML export (ocom.py)
        │                 → Message objects; marks duplicates and capture points,
        │                 and carries devices, legs and media reports where the
        │                 source names them
        ▼
 analyzer/model.py ────── Call → Transaction → Dialog → SdpExchange
        │                 RTP packets → RtpStream
        ▼
 analyzer/checks/ ─────── 137 checks, each yielding Findings
        │
        ▼
 analyzer/report.py ───── joins findings to the knowledge base (severity,
        │                 title, remediation, RFC citations)
        ├──────────────▶ analyze.py         CLI
        └──────────────▶ api/ + web/        HTTP API and React UI
```

The knowledge base is built separately and read at report time:

```
 rfc/*.txt  iana/*.csv        ingest/curated.py
        │                            │
        ├── ingest/rfcparse.py       │   hand-written diagnostic knowledge
        ├── analyzer/headertables.py │
        ▼                            ▼
    ingest/load_rfcs.py      ingest/load_protocol.py
        │                            │
        └────────────┬───────────────┘
                     ▼
                  Postgres
```

### Three layers of knowledge, deliberately separated

1. **Extracted** — `rfc`, `rfc_section`, `normative_rule`. Mechanical, reproducible,
   no judgement. This is what lets a finding cite chapter and verse.
2. **Structured** — response codes, headers, methods, timers. Part IANA registry,
   part RFC text, part curated attributes.
3. **Diagnostic** — `diagnostic_check` and the curated columns on `response_code`.
   What a code means in a trace, what causes it, what to look at next.

Never let layer 3 leak into layer 1. If you find yourself editing `rfc_section`
contents, something has gone wrong.

---

## Rules that keep this honest

**Every citation must resolve.** `ingest/load_protocol.py` checks every `rfc_refs`
entry against `rfc_section` and reports unresolved ones. It must print
`0 unresolved citation(s)`. This is what stops a plausible-looking but invented
section number reaching a report.

**Every check needs a catalog entry.** `test_every_check_id_exists_in_the_knowledge_base`
fails if a check can emit a finding the catalog cannot explain.

**Fixtures assert exact sets.** `test_scenario_finds_exactly_the_seeded_faults` fails
on a missing finding *and* on a false positive. When you add a check, expect to
update the expected set of any fixture it now fires on — and think hard before
assuming the new firing is correct rather than a false positive.

**A leg is not a dialog, and neither count is fixed.** Sources that correlate a call
across hops (`analyzer/ocom.py`) set `Message.leg`, and `_dialog_key` includes it: each
hop is its own view of the dialog, because each negotiates and routes for itself. Leg
numbers are the source's — they need not start at zero, be contiguous, or agree between
two calls in one trace — so nothing may count them or assume a range. The same goes for
devices: `Call.legs` and `Call.devices` are derived per call, never per trace. A capture
has `leg is None` throughout, which is exactly the behaviour it had before any of this
existed; that is what makes it a safe extension rather than a change.

**Probe reports are not packets.** `Trace.media_reports` holds media a source measured
instead of capturing. `ctx.has_media` stays false for them, so the per-packet RTP checks
cannot run on a summary and silently conclude the call was fine. The `MEDIA-REPORTED-*`
checks read the summaries at the same thresholds as their packet-level counterparts.

**Duplicates never reach a check.** `call.messages` has capture duplicates removed;
they live in `call.duplicates` and `trace.messages`. Any check that counts messages
must iterate `call.messages`. This is what stops a doubled capture reading as a
retransmission or a doubled auth challenge.

**Model output is quarantined.** Nothing from `api/consult.py` writes to `kb_note`
directly. It lands in `kb_fact_candidate` and can only be promoted by an explicit
approval whose citations re-resolve at that moment.

---

## Adding a check

0. **Start from a candidate.** `./.venv/bin/python kb.py candidates --status proposed`
   lists checks a rule review found but nobody built yet, each with the RFC rules it
   rests on and its false-positive risk ([docs/candidates.md](docs/candidates.md)). A
   new idea goes into `ingest/candidates.py` first, quoting its rules; `make load`
   reports a quote it cannot find. When the check is built, set the candidate's
   `status` to `implemented` and its `check_ids` to the check. Mandatory header fields
   need no new check: `SIP-REQUEST-HEADER-MISSING` and `SIP-RESPONSE-HEADER-MISSING`
   read every 'm' row of the RFCs' own header tables (`analyzer/headertables.py`), so
   a method whose RFC is added to the corpus with a table is covered by adding it to
   `DEFINING` there.
1. **Write the catalog entry** in `ingest/curated.py` → `CHECKS`. Cite real RFC
   sections; verify each with `./.venv/bin/python kb.py section 3261 17.1.3`.
2. **Implement it** in `analyzer/checks/{signalling,routing,media}.py`:

   ```python
   @check("SIP-MY-NEW-CHECK")
   def my_new_check(ctx: Context) -> Iterable[Finding]:
       for call in ctx.calls:
           if ...:
               yield finding("SIP-MY-NEW-CHECK", call,
                             "what is wrong, with the actual numbers in it", msg)
   ```

   The `detail` string is the finding. Put the specific evidence in it — addresses,
   intervals, counts — not a restatement of the catalog title.
3. **Add a fixture** in `tests/scenarios.py` that plants the fault, and register it
   in `ALL`. Run `make test` and fix any *other* fixture it now fires on.
4. **Regenerate the checks pages**: `make docs` (`test_checks_doc_is_current` and
   `test_candidates_doc_is_current` fail until you do).
5. **Reload**: `make load`. This also copies the check's code into the knowledge base
   (`check_module`, and the function into its `diagnostic_check` row); `make up` does
   it by itself when the check code changed. The file stays the master: never edit the
   copy in the database. `test_database_copy_gives_identical_findings` runs every
   scenario from the code and from the database copy and requires the same findings.

## Adding an RFC to the corpus

1. Add it to `ingest/corpus.py` (`CORPUS`, with its area and why it matters when reading
   a trace) **and** to `RFCS=(...)` in `scripts/fetch-corpus.sh`.
   `test_corpus_matches_the_fetch_script` fails until both agree.
2. `make corpus` downloads it; commit the file under `rfc/`.
3. `make load`, then `make test`. `test_every_table_of_contents_entry_is_parsed` checks
   that every section the new RFC lists in its own table of contents was parsed, so a
   citation to it can resolve. If one cannot be, add it to `TOC_EXCEPTIONS` with the reason.

Titles, publication dates and Obsoletes come from the RFC text, never from a list.
The IANA registries (`iana/*.xml`) are refreshed the same way and loaded by
`ingest/load_iana.py`; `sdp_attribute` and `rtp_header_extension` are views over them.

## Registry checks and vendor values

The `registered.py` checks compare a trace with the IANA registries in `iana/*.xml`,
through `analyzer/registry.py`, and report anything unregistered as **major**. When a
real stack sends an unregistered value that is legitimate in practice, add it to
`VENDOR` in `analyzer/registry.py` **and** explain it in a `kb_note` in
`ingest/curated.py`; `test_every_vendor_value_is_documented_in_a_note` fails otherwise.
Never weaken the check itself. Where an RFC allows something its IANA entry has not
caught up with (`ice-options` at media level), use `USAGE_OVERRIDES` with the section.

## Adding a knowledge-base column

`db/schema.sql` is the baseline and only runs on an empty database. For a change to
reach a running deployment, add `db/migrations/NNN_name.sql` **and** make the same
change in `schema.sql` so a fresh install matches. Migrations run at API startup, in
filename order, recorded in `schema_migration` so they apply once. Write them
idempotently (`ADD COLUMN IF NOT EXISTS`).

---

## Layout

| Path | What lives there |
|---|---|
| `analyzer/message.py` | SIP parsing: compact forms, folding, header order, L3 fields |
| `analyzer/sdp.py` | SDP parsing and the offer/answer model |
| `analyzer/readers.py` | pcap and text-log readers, format detection, duplicate and capture-point detection |
| `analyzer/ocom.py` | the OCOM message-flow HTML export: devices, legs, probe media reports |
| `analyzer/model.py` | transactions, dialogs, offer/answer pairing, RTP streams |
| `analyzer/checks/base.py` | the `@check` registry, `Finding`, `Context`, RFC timer constants |
| `analyzer/checks/*.py` | the checks themselves |
| `analyzer/registry.py` | the IANA registries read for the registry checks, `VENDOR` exemptions, `USAGE_OVERRIDES` |
| `docs/configuration.md` | every configuration file and threshold, in one place |
| `analyzer/report.py` | findings joined to the knowledge base; text and JSON rendering |
| `ingest/` | RFC parsing and the loaders; `curated.py` is the hand-written knowledge |
| `api/` | FastAPI app; `consult.py` is the only file that calls Anthropic |
| `web/src/` | React UI |
| `db/` | `schema.sql` baseline plus `migrations/` |
| `tests/` | `builder.py` writes pcaps (UDP, and TCP for large SDP), `scenarios.py` and `scenarios_standards.py` plant faults |

---

## Things worth knowing before you change them

**Transaction matching** is branch + CSeq method only (RFC 3261 §17.1.3). It
deliberately ignores the Via sent-by, because a NATed peer's response carries a
rewritten one.

**`is_private()`** in `analyzer/sdp.py` is narrower than `ipaddress.is_private` on
purpose: the standard library also counts the documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which appear constantly in test
data and would silently disable every NAT check.

**Timestamps** use `Message.time_known`, not a non-zero test. A capture can start at
epoch 0, and a log can carry messages whose time was never recorded.

**The text reader** anchors on the SIP start line and strips whatever indentation it
carries, which is what makes `tcpdump -v` output work. Timestamps, endpoints, IP id
and TTL come from the preamble lines before it.

**Prompt caching** in `api/consult.py` depends on `knowledge_prefix()` being
byte-identical between consults. Anything trace-specific must go in the user
message, never the system prompt.

---

## Known gaps

- **No real-capture corpus.** The fixtures are synthetic and were written alongside
  the checks, so they agree with them by construction. Every genuine bug so far was
  found by running a real trace. Collect real captures and keep them (outside the
  repository — they are customer data).
- **The consult path has never run against the live API.** It was built without a key
  available. Expect to debug the first real call.
- **VLAN and Linux cooked captures are handled but untested** against a real capture
  of either.
- **The OCOM reader was built against one real export** (a four-leg call over six
  devices) plus synthetic fixtures. H.248/MEGACO and ISUP rows appear in the same
  format and are counted and noted, not parsed.
- **SIP over TLS** cannot be read without decryption; there is no key-log support.
- **IPv6** is parsed but thinly tested; the duplicate heuristic uses the flow label
  in place of the IPv4 identification field, which is weaker.
