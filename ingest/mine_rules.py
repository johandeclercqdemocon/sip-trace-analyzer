"""Narrow the corpus's normative rules to the ones a capture can show.

This is the first step of how new checks are found (docs/candidates.md). The RFC
loader extracts every sentence with an RFC 2119 keyword into normative_rule. Most
of them can never be seen in a trace: they are about what an implementation does
inside, what a user sees, how a registry is run, or what an XML body holds. This
filter keeps the required ones (MUST, MUST NOT, SHALL, REQUIRED ...) that state
something a message carries or does and name something a capture shows. A person
then reads what is left and decides which rules become checks; that review is
recorded in ingest/candidates.py.

The filter runs at every `make load` and stores its result in mining_run and
mining_rule, so `./kb.py mining` shows the funnel for the corpus as it is now, and
every surviving rule can be listed with what made it survive. It is deliberately
simple and textual; it errs on the side of keeping a rule.

    python ingest/mine_rules.py           print the funnel against the knowledge base
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys

NAME = "observable-required"
SCRIPT = "ingest/mine_rules.py"

METHODS = r"\b(INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|PRACK|UPDATE|SUBSCRIBE|NOTIFY|PUBLISH|REFER|MESSAGE|INFO)\b"
SKIP_SECTION = re.compile(
    r"IANA|Security Considerations|References|Acknowledg|Contributors|Privacy Considerations|"
    r"Changes from|Change Log|Terminology|Conventions|Requirements Language|ABNF|Grammar|Syntax|"
    r"Augmented BNF|Registration of|Registration Template|Appendix", re.I)
SKIP_AREAS = {"sdp-other"}          # RTSP, MRCP, ATM, T.38-over-SDP: never in a SIP capture
ACTION = re.compile(
    r"\b(MUST|SHALL|REQUIRED)\b(\s+NOT)?\s+(\w+\s+){0,4}?(include|contain|insert|add|carry|be present|"
    r"appear|send|respond|reply|reject|return|generate|be set|set|use|be equal|match|be identical|"
    r"be the same|copy|echo|exceed|be greater|be less|be unique|be removed|remove|be ignored|"
    r"ignore|be zero|be non-zero|be incremented|increment|be preserved|not change|change|"
    r"be placed|place|be in|be associated|associate|list|be listed|indicate)\b", re.I)

DESCRIPTION = (
    "Required normative rules (MUST, MUST NOT, SHALL, SHALL NOT, REQUIRED) from the corpus, "
    "outside the RTSP/MRCP area and outside IANA, security, grammar and similar sections, "
    "whose sentence says what a message must carry or do, and which name something a capture "
    "shows: a SIP method, a response code, an SDP element, a registered header field, a SIP "
    "element (URI, tag, branch, CSeq, Via, Contact ...), RTP/RTCP, or ICE/DTLS/BUNDLE. "
    "The survivors are what a person reads to find new checks.")


def signals(text: str, headers: list[str]) -> list[str]:
    """What in a capture the rule talks about; empty means a capture cannot show it."""
    hits = []
    if re.search(METHODS, text):
        hits.append("method")
    if (re.search(r"\b[1-6]\d\d\b(\s+\(|\s+[A-Z\"]|\s+response)", text)
            or re.search(r"\b[1-6]xx\b", text)):
        hits.append("response")
    if re.search(r"\b(a=[a-z]|m=|c=|b=|o=)|\battribute\b|\bSDP\b|\boffer\b|\banswer\b", text):
        hits.append("sdp")
    if any(re.search(rf"(\"{re.escape(h)}\"|\b{re.escape(h)}\b\s+header)", text) for h in headers):
        hits.append("header")
    if re.search(r"\bparameter\b|\bURI\b|\btag\b|\bbranch\b|\bCSeq\b|\bCall-ID\b|\bVia\b|\bContact\b", text):
        hits.append("sip-element")
    if re.search(r"\b(RTP|RTCP|SSRC|payload type|sequence number|timestamp)\b", text):
        hits.append("rtp")
    if re.search(r"\b(candidate|ufrag|STUN|DTLS|fingerprint|mid|BUNDLE)\b", text):
        hits.append("webrtc")
    return hits


def mine(cur) -> tuple[list[dict], list[dict]]:
    """(funnel, survivors) for the knowledge base as loaded now."""
    cur.execute("SELECT name FROM header_field")
    headers = [r[0] for r in cur.fetchall() if len(r[0]) > 4]
    cur.execute("SELECT DISTINCT unnest(rfc_refs) FROM diagnostic_check")
    cited = {r[0] for r in cur.fetchall()}
    cur.execute("SELECT n.id, n.rfc_number, n.section, n.section_title, n.text, r.area"
                " FROM normative_rule n JOIN rfc r ON r.number = n.rfc_number"
                " WHERE n.strength = 'required' ORDER BY n.rfc_number, n.id")
    rows = cur.fetchall()
    funnel = [("required rules (MUST, MUST NOT, SHALL, REQUIRED)", len(rows))]
    rows = [r for r in rows if r[5] not in SKIP_AREAS]
    funnel.append(("outside the RTSP/MRCP area", len(rows)))
    rows = [r for r in rows if not SKIP_SECTION.search(r[3] or "")]
    funnel.append(("outside IANA, security, grammar and similar sections", len(rows)))
    rows = [r for r in rows if ACTION.search(r[4])]
    funnel.append(("say what a message must carry or do", len(rows)))
    out = []
    for rid, rfc, section, _title, text, _area in rows:
        hits = signals(text, headers)
        if hits:
            out.append({"rule_id": rid, "signals": hits,
                        "section_cited": f"RFC{rfc}#{section}" in cited})
    funnel.append(("name something a capture shows", len(out)))
    funnel.append(("of which in a section a check already cites",
                   sum(o["section_cited"] for o in out)))
    return [{"step": s, "remaining": n} for s, n in funnel], out


ROOT = pathlib.Path(__file__).parent.parent
# The files whose content the provenance tables mirror; the API reloads when they change.
SOURCES = ("ingest/mine_rules.py", "ingest/candidates.py", "analyzer/headertables.py")


def script_sha256() -> str:
    return hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()


def sources_sha256(root: pathlib.Path = ROOT) -> str:
    h = hashlib.sha256()
    for name in SOURCES:
        h.update((root / name).read_bytes())
    return h.hexdigest()


def load(cur) -> list[dict]:
    """Recompute and store the funnel and the surviving rules. Returns the funnel."""
    funnel, survivors = mine(cur)
    cur.execute(
        "INSERT INTO mining_run (name, description, script, script_sha256, sources_sha256,"
        " funnel) VALUES (%s,%s,%s,%s,%s,%s)",
        (NAME, DESCRIPTION, SCRIPT, script_sha256(), sources_sha256(), json.dumps(funnel)))
    with cur.copy("COPY mining_rule (run_name, rule_id, signals, section_cited) FROM STDIN") as cp:
        for o in survivors:
            cp.write_row((NAME, o["rule_id"], o["signals"], o["section_cited"]))
    return funnel


def main() -> None:
    import psycopg
    sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
    from analyzer.report import DSN
    with psycopg.connect(os.environ.get("SIPTRACE_DSN", DSN)) as conn, conn.cursor() as cur:
        funnel, _ = mine(cur)
    for f in funnel:
        print(f"{f['remaining']:7,}  {f['step']}")


if __name__ == "__main__":
    main()
