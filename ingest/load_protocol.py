"""Load structured protocol facts and the curated diagnostic layer.

Run after load_rfcs.py: response codes, methods, headers, timers and the failure
catalog, plus a citation check that every RFC reference resolves to a real section.
"""
from __future__ import annotations

import csv
import os
import pathlib
import re
import sys

import psycopg

sys.path.insert(0, str(pathlib.Path(__file__).parent))
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))   # the analyzer package
import candidates  # noqa: E402
import curated  # noqa: E402
import mine_rules  # noqa: E402

from analyzer import headertables  # noqa: E402

DSN = os.environ.get("SIPTRACE_DSN",
                     "postgresql://siptrace:siptrace@localhost:55432/siptrace")
ROOT = pathlib.Path(__file__).parent.parent
IANA = ROOT / "iana"
RFC_DIR = ROOT / "rfc"

METHOD_ABBR = {"ACK": "ACK", "BYE": "BYE", "CAN": "CANCEL", "INV": "INVITE",
               "OPT": "OPTIONS", "REG": "REGISTER"}


def ref_rfc(value: str) -> tuple[int | None, str | None]:
    """'[RFC3515]' -> (3515, 'RFC3515'); empty means RFC 3261 in the IANA tables."""
    m = re.search(r"RFC(\d+)", value or "")
    if not m:
        return 3261, "RFC3261"
    return int(m.group(1)), f"RFC{m.group(1)}"


def load_response_codes(cur, corpus: set[int]) -> None:
    # RFC 3261 section 21 gives the verbatim prose; the IANA registry gives the
    # authoritative name and defining document for every code including extensions.
    cur.execute(
        "SELECT section, title, body FROM rfc_section"
        " WHERE rfc_number = 3261 AND section LIKE '21.%'"
    )
    rfc_text: dict[int, tuple[str, str]] = {}
    for section, title, body in cur.fetchall():
        m = re.match(r"^(\d{3})\s+(.+)$", title)
        if m:
            rfc_text[int(m.group(1))] = (section, body.strip())

    with (IANA / "sip-parameters-7.csv").open() as fh:
        rows = list(csv.DictReader(fh))

    for row in rows:
        code = int(row["Response Code"])
        num, ref = ref_rfc(row["Reference"])
        section, body = rfc_text.get(code, (None, None))
        d = curated.RESPONSE_DIAGNOSTICS.get(code)
        meaning, causes, checks, emits, sev, kills = d if d else (None, [], [], None, None, None)
        cur.execute(
            "INSERT INTO response_code (code, class, name, rfc_number, defining_rfc, section,"
            " rfc_text, is_final, terminates_dialog, meaning, likely_causes, next_checks,"
            " who_emits, severity) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (code, code // 100, row["Description"], num if num in corpus else None, ref,
             section, body, code >= 200, kills, meaning, causes, checks, emits, sev),
        )


def load_methods(cur, corpus: set[int]) -> None:
    with (IANA / "sip-parameters-6.csv").open() as fh:
        registry = {r["Methods"]: r["Reference"] for r in csv.DictReader(fh)}
    for name, (summary, dialog, indialog, refresh, inv, ack, cancellable) in curated.METHODS.items():
        num, ref = ref_rfc(registry.get(name, ""))
        cur.execute(
            "INSERT INTO sip_method (name, rfc_number, defining_rfc, summary, creates_dialog,"
            " within_dialog, target_refresh, is_invite_txn, ack_required, cancellable)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (name, num if num in corpus else None, ref, summary, dialog, indialog,
             refresh, inv, ack, cancellable),
        )


def load_headers(cur, corpus: set[int]) -> None:
    # Names and compact forms from IANA; one-line summaries from RFC 3261 section 20.
    cur.execute(
        "SELECT title, body FROM rfc_section WHERE rfc_number = 3261 AND section LIKE '20.%'"
    )
    summaries = {}
    for title, body in cur.fetchall():
        first = next((p.strip() for p in body.split("\n\n") if p.strip()), "")
        summaries[title.strip().lower()] = " ".join(first.split())[:400]

    dialog_id = {"call-id", "from", "to", "cseq"}
    routing = {"via", "route", "record-route", "contact", "path", "max-forwards"}

    with (IANA / "sip-parameters-2.csv").open() as fh:
        for row in csv.DictReader(fh):
            name = row["Header Name"].strip()
            if not name:
                continue
            num, ref = ref_rfc(row["Reference"])
            cur.execute(
                "INSERT INTO header_field (name, compact, rfc_number, defining_rfc, summary,"
                " is_dialog_id, is_routing) VALUES (%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (name) DO NOTHING",
                (name, row["compact"].strip() or None, num if num in corpus else None, ref,
                 summaries.get(name.lower()), name.lower() in dialog_id, name.lower() in routing),
            )


def load_header_usage(cur) -> None:
    """Each method's applicability table, from the RFC that defines the method.

    RFC 3261 Tables 2 and 3 for its six methods; RFC 3262, 3265, 3311, 3428, 3903 and
    6086 for PRACK, SUBSCRIBE, NOTIFY, UPDATE, MESSAGE, PUBLISH and INFO. The same
    rows drive SIP-REQUEST-HEADER-MISSING and SIP-RESPONSE-HEADER-MISSING.
    """
    cur.execute("SELECT lower(name), name FROM header_field")
    known = dict(cur.fetchall())
    for u in headertables.all_usage():
        if headertables.DEFINING.get(u.method) != u.rfc:
            continue
        name = known.get(u.header.lower())
        if name is None:
            # Table rows can name headers the IANA CSV spells differently.
            cur.execute("INSERT INTO header_field (name, defining_rfc) VALUES (%s,%s)",
                        (u.header, f"RFC{u.rfc}"))
            name = known[u.header.lower()] = u.header
        section = headertables.TABLE_SECTION.get(u.rfc) or headertables.section_of(u.rfc, u.line)
        cur.execute(
            "INSERT INTO header_usage (header, applies_to, method, requirement, proxy_flags,"
            " rfc_number, section) VALUES (%s,%s,%s,%s,%s,%s,%s)"
            " ON CONFLICT (header, applies_to, method) DO NOTHING",
            (name, u.where or "any", u.method, u.requirement, u.proxy or None, u.rfc, section),
        )


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def load_candidates(cur) -> list[str]:
    """Copy the rule reviews and candidate checks of ingest/candidates.py.

    Returns problems: a quote that matches no rule in its section, or a candidate
    naming a check that does not exist.
    """
    import json
    for r in candidates.REVIEWS:
        cur.execute("INSERT INTO review (id, run_name, held_on, requested, scope, outcome, counts)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (r["id"], r["run_name"], r["held_on"], r["requested"], r["scope"],
                     r["outcome"], json.dumps(r["counts"])))
    cur.execute("SELECT id FROM diagnostic_check")
    checks = {row[0] for row in cur.fetchall()}
    problems = []
    for c in candidates.CANDIDATES:
        cur.execute(
            "INSERT INTO check_candidate (id, review_id, kind, tier, status, category, severity,"
            " title, catches, rationale, false_positives, check_ids, decided_on, decision)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (c["id"], c["review_id"], c["kind"], c["tier"], c["status"], c["category"],
             c["severity"], c["title"], c["catches"], c["rationale"] or None,
             c["false_positives"] or None, c["check_ids"], c["decided_on"],
             c["decision"] or None))
        wanted = set(c["check_ids"]) if c["status"] == "implemented" or c["kind"] == "fix" else set()
        problems += [f"candidate: {c['id']} names check {cid}, which does not exist"
                     for cid in sorted(wanted - checks)]
        for rfc, section, quote in c["rules"]:
            cur.execute("SELECT id, text FROM normative_rule WHERE rfc_number = %s"
                        " AND section = %s ORDER BY id", (rfc, section))
            rule_id = next((rid for rid, text in cur.fetchall()
                            if _norm(quote) in _norm(text)), None)
            if rule_id is None:
                problems.append(f"candidate: {c['id']} quotes RFC{rfc}#{section} "
                                f"\"{quote}\", which no rule there contains")
            cur.execute("INSERT INTO check_candidate_rule (candidate_id, rfc_number, section,"
                        " quote, rule_id) VALUES (%s,%s,%s,%s,%s)",
                        (c["id"], rfc, section, quote, rule_id))
    return problems


def load_timers(cur) -> None:
    for name, (default, secs, section, meaning, applies, transport) in curated.TIMERS.items():
        cur.execute(
            "INSERT INTO timer (name, default_value, seconds, rfc_number, section, meaning,"
            " applies_to, transport) VALUES (%s,%s,%s,3261,%s,%s,%s,%s)",
            (name, default, secs, section, meaning, applies, transport),
        )


def load_checks(cur) -> None:
    for (cid, cat, sev, title, symptom, detection, causes, remedy, refs, conf) in curated.CHECKS:
        cur.execute(
            "INSERT INTO diagnostic_check (id, category, severity, title, symptom, detection,"
            " root_causes, remediation, rfc_refs, confidence)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (cid, cat, sev, title, symptom, detection, causes, remedy, refs, conf),
        )
    for topic, note, refs, source in curated.NOTES:
        cur.execute(
            "INSERT INTO kb_note (topic, note, rfc_refs, source, curated)"
            " VALUES (%s,%s,%s,%s,TRUE)",
            (topic, note, refs, source),
        )


def load_logic(cur) -> list[str]:
    """Copy analyzer/checks/ into check_module, and each check's function into its row.

    Returns problems: a check with code but no catalog entry, or the reverse.
    """
    import inspect

    from analyzer import dblogic
    from analyzer.checks import REGISTRY

    cur.execute("TRUNCATE check_module")
    for name, source in dblogic.code_modules().items():
        cur.execute("INSERT INTO check_module (name, path, source, sha256) VALUES (%s,%s,%s,%s)",
                    (name, f"analyzer/checks/{name}.py", source, dblogic.sha256(source)))
    problems = []
    for check_id, fn in REGISTRY.items():
        lines, first = inspect.getsourcelines(fn)
        cur.execute("UPDATE diagnostic_check SET logic_module=%s, logic_function=%s,"
                    " logic_line=%s, logic_source=%s WHERE id=%s",
                    (fn.__module__.rsplit(".", 1)[-1], fn.__name__, first, "".join(lines), check_id))
        if cur.rowcount == 0:
            problems.append(f"logic: {check_id} has code in analyzer/checks/ but no catalog entry")
    cur.execute("SELECT id FROM diagnostic_check WHERE logic_function IS NULL")
    problems += [f"logic: {row[0]} has a catalog entry but no code" for row in cur.fetchall()]
    return problems


def validate_citations(cur) -> list[str]:
    """Every 'RFC#####section' reference must resolve to a section we actually hold."""
    cur.execute("SELECT id, rfc_refs FROM diagnostic_check")
    refs = [(cid, r) for cid, rs in cur.fetchall() for r in rs]
    cur.execute("SELECT id, rfc_refs FROM kb_note")
    refs += [(f"note:{nid}", r) for nid, rs in cur.fetchall() for r in rs]

    cur.execute("SELECT rfc_number, section FROM rfc_section")
    have = {(n, s) for n, s in cur.fetchall()}
    bad = []
    for owner, ref in refs:
        m = re.match(r"RFC(\d+)#(.+)$", ref)
        if not m:
            bad.append(f"{owner}: malformed ref {ref!r}")
            continue
        key = (int(m.group(1)), m.group(2))
        if key not in have:
            bad.append(f"{owner}: {ref} does not resolve")
    return bad


TABLES = ("response_code", "sip_method", "header_field", "header_usage", "timer",
          "diagnostic_check", "kb_note", "mining_rule", "check_candidate", "check_candidate_rule")


def load(cur) -> list[str]:
    """Replace everything this loader owns, in the caller's transaction.

    Returns the unresolved citations. kb_note is not truncated: it also holds the
    notes a human approved from kb_fact_candidate, which exist nowhere else, and a
    TRUNCATE ... CASCADE on it would empty kb_fact_candidate too. Only the curated
    rows are replaced.
    """
    cur.execute("TRUNCATE response_code, sip_method, header_field, header_usage,"
                " timer, diagnostic_check, mining_run, mining_rule, review, check_candidate,"
                " check_candidate_rule RESTART IDENTITY CASCADE")
    cur.execute("DELETE FROM kb_note WHERE curated")
    cur.execute("SELECT number FROM rfc")
    corpus = {r[0] for r in cur.fetchall()}
    if not corpus:
        sys.exit("rfc table is empty - run load_rfcs.py first")

    load_response_codes(cur, corpus)
    load_methods(cur, corpus)
    load_headers(cur, corpus)
    load_header_usage(cur)
    load_timers(cur)
    load_checks(cur)
    problems = load_logic(cur) + validate_citations(cur)
    mine_rules.load(cur)                  # needs header_field and the checks' citations
    return problems + load_candidates(cur)


def main() -> None:
    with psycopg.connect(DSN) as conn, conn.cursor() as cur:
        bad = load(cur)
        for line in bad:
            print(f"  UNRESOLVED  {line}")
        conn.commit()

        for table in TABLES:
            cur.execute(f"SELECT count(*) FROM {table}")
            print(f"{table:<18} {cur.fetchone()[0]:>5}")
        cur.execute("SELECT count(*) FROM kb_note WHERE NOT curated")
        print(f"{'  of which reviewed':<18} {cur.fetchone()[0]:>5}")
        cur.execute("SELECT count(*), count(logic_source) FROM diagnostic_check")
        total, with_logic = cur.fetchone()
        cur.execute("SELECT count(*) FROM check_module")
        print(f"{'check logic':<18} {with_logic:>5} of {total} checks, "
              f"{cur.fetchone()[0]} modules")
        cur.execute("SELECT funnel FROM mining_run")
        funnel = cur.fetchone()[0]
        cur.execute("SELECT status, count(*) FROM check_candidate GROUP BY 1 ORDER BY 1")
        print(f"{'rule mining':<18} {funnel[-2]['remaining']:>5} of {funnel[0]['remaining']} "
              f"required rules a capture can show")
        print(f"{'candidate checks':<18} " + ", ".join(f"{n} {s}" for s, n in cur.fetchall()))
        logic = [b for b in bad if b.startswith("logic: ")]
        cand = [b for b in bad if b.startswith("candidate: ")]
        print(f"\n{len(bad) - len(logic) - len(cand)} unresolved citation(s)")
        print(f"{len(logic)} check(s) without code or without a catalog entry")
        print(f"{len(cand)} candidate problem(s)")


if __name__ == "__main__":
    main()
