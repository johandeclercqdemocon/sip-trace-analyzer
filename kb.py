#!/usr/bin/env python3
"""Query the SIP knowledge base.

  ./kb.py code 488                 what a response code means, and what to check next
  ./kb.py check --category media   failure-mode catalog
  ./kb.py check SDP-ANSWER-MISSING
  ./kb.py rule "ACK for 2xx"       full-text search over RFC 2119 normative statements
  ./kb.py rule --topic ack --kw MUST
  ./kb.py section 3261 17.1.1.3    read an RFC section verbatim
  ./kb.py headers INVITE           mandatory/optional headers for a method
  ./kb.py timers                   RFC 3261 timer table with what each one causes
  ./kb.py methods
  ./kb.py notes nat
  ./kb.py attr ice-ufrag           an SDP attribute: usage level, mux category, defining RFCs
  ./kb.py attr 'rtcp%'             (% matches anything)
  ./kb.py iana rport               search every IANA registry: SIP, SDP, RTP, event packages
  ./kb.py rfcs --area webrtc       the RFC corpus, with why each RFC is in it
  ./kb.py mining                   how many RFC rules a capture can show, and the reviews of them
  ./kb.py candidates               every candidate check the reviews produced, and its status
  ./kb.py candidates --status proposed --tier A
  ./kb.py candidates SIP-ACK-MISMATCH
                                   one candidate: why, risks, decision, and its rules verbatim
  ./kb.py run SIP-ACK-MISSING capture.pcap
                                   run checks on a capture, from the logic stored here
  ./kb.py run SDP-DTLS-SETUP-INVALID SDP-DTLS-FINGERPRINT-MISSING capture.pcap -v
"""
from __future__ import annotations

import argparse
import sys
import textwrap

import psycopg

from analyzer.report import DSN  # noqa: E402  (SIPTRACE_DSN, or the port in .env)

BOLD, DIM, RESET = "\033[1m", "\033[2m", "\033[0m"
SEV = {"critical": "\033[31m", "major": "\033[33m", "minor": "\033[36m", "info": "\033[32m",
       "error": "\033[31m", "warning": "\033[33m"}


def wrap(text: str, indent: str = "  ") -> str:
    return "\n".join(textwrap.fill(p, 96, initial_indent=indent, subsequent_indent=indent)
                     for p in (text or "").split("\n"))


def bullets(items, indent: str = "    ") -> str:
    return "\n".join(textwrap.fill(f"- {i}", 96, initial_indent=indent,
                                   subsequent_indent=indent + "  ") for i in (items or []))


def cmd_code(cur, args) -> None:
    cur.execute(
        "SELECT code, name, defining_rfc, section, meaning, likely_causes, next_checks,"
        " who_emits, severity, rfc_text FROM response_code WHERE code = %s", (args.code,))
    row = cur.fetchone()
    if not row:
        sys.exit(f"no such response code: {args.code}")
    code, name, ref, section, meaning, causes, checks, emits, sev, rfc_text = row
    colour = SEV.get(sev or "", "")
    print(f"\n{BOLD}{colour}{code} {name}{RESET}  {DIM}{ref}"
          f"{' §' + section if section else ''} | emitted by {emits or '?'}{RESET}\n")
    if meaning:
        print(wrap(meaning))
    if causes:
        print(f"\n  {BOLD}Likely causes{RESET}")
        print(bullets(causes))
    if checks:
        print(f"\n  {BOLD}Check next{RESET}")
        print(bullets(checks))
    if args.verbatim and rfc_text:
        print(f"\n  {BOLD}RFC text{RESET}\n{DIM}{rfc_text}{RESET}")
    print()


def cmd_check(cur, args) -> None:
    if args.id:
        cur.execute(
            "SELECT id, category, severity, title, symptom, detection, root_causes,"
            " remediation, rfc_refs, confidence FROM diagnostic_check WHERE id ILIKE %s"
            " ORDER BY id", (args.id,))
    else:
        sql = ("SELECT id, category, severity, title, symptom, detection, root_causes,"
               " remediation, rfc_refs, confidence FROM diagnostic_check")
        params: list = []
        if args.category:
            sql += " WHERE category = %s"
            params.append(args.category)
        sql += (" ORDER BY array_position(ARRAY['critical','major','minor','info'], severity), id")
        cur.execute(sql, params)
    rows = cur.fetchall()
    if not rows:
        sys.exit("no matching checks")
    for (cid, cat, sev, title, symptom, detection, causes, remedy, refs, conf) in rows:
        colour = SEV.get(sev, "")
        print(f"\n{BOLD}{colour}[{sev.upper()}]{RESET} {BOLD}{cid}{RESET}  {DIM}{cat} | "
              f"confidence {conf}{RESET}")
        print(wrap(title))
        if args.id or len(rows) == 1:
            print(f"\n  {BOLD}Symptom{RESET}\n{wrap(symptom, '    ')}")
            print(f"\n  {BOLD}Detection{RESET}\n{wrap(detection, '    ')}")
            print(f"\n  {BOLD}Root causes{RESET}\n{bullets(causes)}")
            print(f"\n  {BOLD}Remediation{RESET}\n{wrap(remedy or '-', '    ')}")
            print(f"\n  {DIM}{', '.join(refs)}{RESET}")
    print(f"\n{len(rows)} check(s)\n")


def cmd_rule(cur, args) -> None:
    sql = ("SELECT citation, keyword, section_title, text FROM v_rule_search WHERE TRUE")
    params: list = []
    if args.query:
        sql += " AND to_tsvector('english', text) @@ plainto_tsquery('english', %s)"
        params.append(args.query)
    if args.topic:
        sql += " AND %s = ANY(topics)"
        params.append(args.topic)
    if args.kw:
        sql += " AND keyword = %s"
        params.append(args.kw.upper())
    if args.rfc:
        sql += " AND rfc_number = %s"
        params.append(args.rfc)
    sql += " ORDER BY rfc_number, section LIMIT %s"
    params.append(args.limit)
    cur.execute(sql, params)
    rows = cur.fetchall()
    for citation, kw, stitle, text in rows:
        print(f"\n{BOLD}{citation}{RESET} {DIM}{stitle}{RESET}  [{kw}]")
        print(wrap(text))
    print(f"\n{len(rows)} rule(s)\n")


def cmd_section(cur, args) -> None:
    cur.execute("SELECT title, body FROM rfc_section WHERE rfc_number=%s AND section=%s",
                (args.rfc, args.section))
    row = cur.fetchone()
    if not row:
        cur.execute("SELECT section, title FROM rfc_section WHERE rfc_number=%s"
                    " AND section LIKE %s ORDER BY section", (args.rfc, args.section + "%"))
        near = cur.fetchall()
        sys.exit("not found. nearby:\n" + "\n".join(f"  {s}  {t}" for s, t in near[:20]))
    print(f"\n{BOLD}RFC{args.rfc} §{args.section}  {row[0]}{RESET}\n")
    print(row[1])
    print()


def cmd_headers(cur, args) -> None:
    cur.execute(
        "SELECT u.applies_to, u.header, u.requirement, h.compact, u.proxy_flags"
        " FROM header_usage u JOIN header_field h ON h.name = u.header"
        " WHERE u.method = %s AND u.requirement <> '-'"
        " ORDER BY array_position(ARRAY['m','m*','c','t','*','o'], u.requirement),"
        " u.applies_to, u.header", (args.method.upper(),))
    rows = cur.fetchall()
    legend = {"m": "mandatory", "m*": "mandatory unless body absent/other cond.",
              "c": "conditional", "t": "required if body may be non-zero",
              "*": "required if body non-empty", "o": "optional"}
    cur_req = None
    for applies, header, req, compact, proxy in rows:
        if req != cur_req:
            cur_req = req
            print(f"\n{BOLD}{req}{RESET}  {DIM}{legend.get(req,'')}{RESET}")
        c = f" ({compact})" if compact else ""
        p = f" {DIM}proxy:{proxy}{RESET}" if proxy else ""
        print(f"    {applies:<18} {header}{c}{p}")
    cur.execute("SELECT DISTINCT 'RFC ' || rfc_number || ' §' || section FROM header_usage"
                " WHERE method = %s AND rfc_number IS NOT NULL ORDER BY 1", (args.method.upper(),))
    sources = ", ".join(r[0] for r in cur.fetchall())
    print(f"\n{len(rows)} entries for {args.method.upper()}"
          f"{f'   {DIM}from the table in {sources}{RESET}' if sources else ''}\n")


def cmd_timers(cur, _args) -> None:
    cur.execute("SELECT name, default_value, seconds, section, applies_to, transport, meaning"
                " FROM timer ORDER BY name")
    for name, default, secs, section, applies, transport, meaning in cur.fetchall():
        print(f"\n{BOLD}{name}{RESET}  {default}"
              f"{f' = {secs:g}s' if secs else ''}  {DIM}§{section} | {applies} | {transport}{RESET}")
        print(wrap(meaning))
    print()


def cmd_methods(cur, _args) -> None:
    cur.execute("SELECT name, defining_rfc, summary, creates_dialog, target_refresh,"
                " is_invite_txn, cancellable FROM sip_method ORDER BY name")
    for name, ref, summary, dialog, refresh, inv, canc in cur.fetchall():
        flags = ", ".join(f for f, on in [("creates dialog", dialog), ("target refresh", refresh),
                                          ("INVITE txn", inv), ("cancellable", canc)] if on)
        print(f"\n{BOLD}{name}{RESET}  {DIM}{ref}{' | ' + flags if flags else ''}{RESET}")
        print(wrap(summary))
    print()


def cmd_notes(cur, args) -> None:
    sql = "SELECT topic, note, rfc_refs FROM kb_note"
    params: list = []
    if args.topic:
        sql += " WHERE topic = %s"
        params.append(args.topic)
    cur.execute(sql + " ORDER BY topic", params)
    for topic, note, refs in cur.fetchall():
        print(f"\n{BOLD}{topic}{RESET}")
        print(wrap(note))
        if refs:
            print(f"  {DIM}{', '.join(refs)}{RESET}")
    print()


def _refs(rfc_refs, other_refs) -> str:
    parts = [f"RFC {n}" for n in rfc_refs or []] + list(other_refs or [])
    return ", ".join(parts) if parts else "no reference"


def cmd_attr(cur, args) -> None:
    pattern = args.name if "%" in args.name else args.name.removeprefix("a=")
    cur.execute("SELECT name, usage, mux_category, rfc_refs, other_refs, rfc_refs_not_in_corpus"
                " FROM sdp_attribute WHERE name ILIKE %s ORDER BY lower(name)", (pattern,))
    rows = cur.fetchall()
    if not rows:
        print(f"no SDP attribute matches {args.name!r} in the IANA registry")
        cur.execute("SELECT topic, note FROM kb_note WHERE note ILIKE %s",
                    (f"%{args.name.removeprefix('a=')}%",))
        for topic, note in cur.fetchall():
            print(f"\n{BOLD}{topic}{RESET}\n{wrap(note)}")
        return
    for name, usage, mux, rfcs, other, missing in rows:
        print(f"\n{BOLD}a={name}{RESET}  {DIM}usage: {usage}  mux: {mux}{RESET}")
        print(f"  {_refs(rfcs, other)}")
        if missing:
            print(f"  {DIM}not in the local corpus: {', '.join(f'RFC {n}' for n in missing)}{RESET}")
    print()


def cmd_iana(cur, args) -> None:
    cur.execute(
        "SELECT r.source, r.title, e.value, e.fields, e.rfc_refs, e.other_refs"
        " FROM iana_entry e JOIN iana_registry r ON r.id = e.registry"
        " WHERE e.value ILIKE %s OR e.fields::text ILIKE %s"
        " ORDER BY r.source, r.title, lower(e.value) LIMIT %s",
        (f"%{args.query}%", f"%{args.query}%", args.limit))
    for source, title, value, fields, rfcs, other in cur.fetchall():
        extra = {k: v for k, v in fields.items() if k not in ("name", "value") and v}
        detail = "  ".join(f"{k}={v}" for k, v in extra.items())
        print(f"{BOLD}{value}{RESET}  {DIM}{source} / {title}{RESET}")
        if detail:
            print(wrap(detail))
        print(f"  {_refs(rfcs, other)}")


def cmd_rfcs(cur, args) -> None:
    sql = "SELECT number, title, area, published, obsoleted_by, relevance FROM rfc"
    params: list = []
    if args.area:
        sql += " WHERE area = %s"
        params.append(args.area)
    cur.execute(sql + " ORDER BY area NULLS LAST, number", params)
    rows = cur.fetchall()
    for number, title, area, published, obsoleted_by, relevance in rows:
        old = f"  {DIM}obsoleted by RFC {obsoleted_by}{RESET}" if obsoleted_by else ""
        print(f"{BOLD}RFC {number}{RESET}  {title}  {DIM}[{area or '-'}] {published or ''}{RESET}{old}")
        if args.verbose and relevance:
            print(wrap(relevance, "      "))
    print(f"\n{len(rows)} RFC(s)")


def cmd_mining(cur, _args) -> None:
    cur.execute("SELECT name, description, script, funnel, loaded_at FROM mining_run")
    for name, desc, script, funnel, loaded in cur.fetchall():
        print(f"\n{BOLD}{name}{RESET}  {DIM}{script}, computed {loaded:%Y-%m-%d %H:%M}{RESET}")
        print(wrap(desc))
        print()
        for f in funnel:
            print(f"  {f['remaining']:>7,}  {f['step']}")
    cur.execute("SELECT id, held_on, requested, scope, outcome, counts FROM review ORDER BY held_on")
    for rid, held, requested, scope, outcome, counts in cur.fetchall():
        cur.execute("SELECT status, count(*) FROM check_candidate WHERE review_id = %s"
                    " GROUP BY 1 ORDER BY 1", (rid,))
        tally = ", ".join(f"{n} {st}" for st, n in cur.fetchall())
        print(f"\n{BOLD}Review {rid}{RESET}  {DIM}{held}{RESET}")
        print(f"  {DIM}asked:{RESET} {requested}")
        print(f"\n  {BOLD}Read{RESET}\n{wrap(scope, '    ')}")
        print(f"\n  {BOLD}Outcome{RESET}\n{wrap(outcome, '    ')}")
        print(f"\n  {BOLD}Counts that day{RESET}")
        for c in counts:
            print(f"    {c['remaining']:>7,}  {c['step']}")
        print(f"\n  {BOLD}Candidates{RESET}  {tally}   {DIM}(./kb.py candidates){RESET}")
    print()


def cmd_candidates(cur, args) -> None:
    if args.id:
        cur.execute("SELECT id, kind, tier, status, category, severity, title, catches, rationale,"
                    " false_positives, check_ids, decided_on, decision, review_id"
                    " FROM check_candidate WHERE id ILIKE %s", (args.id,))
        row = cur.fetchone()
        if not row:
            sys.exit(f"no such candidate: {args.id}")
        (cid, kind, tier, status, cat, sev, title, catches, why, fps, checks, decided,
         decision, review) = row
        print(f"\n{BOLD}{cid}{RESET}  {DIM}{kind}"
              f"{' | tier ' + tier if tier else ''} | {status}"
              f"{' | ' + cat if cat else ''}{' | ' + sev if sev else ''} | review {review}{RESET}")
        print(wrap(title))
        print(f"\n  {BOLD}Catches{RESET}\n{wrap(catches, '    ')}")
        if why:
            print(f"\n  {BOLD}Why{RESET}\n{wrap(why, '    ')}")
        if fps:
            print(f"\n  {BOLD}False positives{RESET}\n{wrap(fps, '    ')}")
        if checks:
            print(f"\n  {BOLD}Checks{RESET}  {', '.join(checks)}")
        if decision:
            print(f"\n  {BOLD}Decision{RESET} {DIM}{decided or ''}{RESET}\n{wrap(decision, '    ')}")
        cur.execute("SELECT citation, keyword, text, resolved FROM v_candidate_rule"
                    " WHERE candidate = %s ORDER BY citation", (cid,))
        print(f"\n  {BOLD}Rules{RESET}")
        for citation, kw, text, ok in cur.fetchall():
            mark = "" if ok else f" {SEV['warning']}(quote not found){RESET}"
            print(f"    {BOLD}{citation}{RESET} [{kw or '?'}]{mark}")
            print(wrap(text, "      "))
        print()
        return
    sql = ("SELECT id, kind, tier, status, severity, title FROM check_candidate WHERE TRUE")
    params: list = []
    for col in ("status", "tier", "kind"):
        if getattr(args, col):
            sql += f" AND {col} = %s"
            params.append(getattr(args, col))
    sql += (" ORDER BY array_position(ARRAY['new','fix','excluded'], kind), tier NULLS LAST,"
            " array_position(ARRAY['critical','major','minor','info'], severity), id")
    cur.execute(sql, params)
    rows = cur.fetchall()
    for cid, kind, tier, status, sev, title in rows:
        colour = SEV.get(sev or "", "")
        tag = f"{tier or kind[:3]:<3}"
        print(f"  {DIM}{tag}{RESET} {status:<11} {colour}{(sev or ''):<6}{RESET} {BOLD}{cid}{RESET}  "
              f"{DIM}{title}{RESET}")
    print(f"\n{len(rows)} candidate(s)   {DIM}./kb.py candidates ID for the rules behind one{RESET}\n")


def cmd_run(args) -> int:
    """Run the named checks on a trace, from the copy of their code in the database."""
    import analyze
    ids = {i.strip().upper() for i in args.ids}
    return analyze.analyse(args.trace, only=ids, from_db=True, verbose=args.verbose,
                           as_json=args.json, colour=not args.no_colour)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("code")
    s.add_argument("code", type=int)
    s.add_argument("-v", "--verbatim", action="store_true", help="include the RFC text")
    s.set_defaults(fn=cmd_code)

    s = sub.add_parser("check")
    s.add_argument("id", nargs="?")
    s.add_argument("-c", "--category")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("rule")
    s.add_argument("query", nargs="?")
    s.add_argument("-t", "--topic")
    s.add_argument("-k", "--kw")
    s.add_argument("-r", "--rfc", type=int)
    s.add_argument("-n", "--limit", type=int, default=15)
    s.set_defaults(fn=cmd_rule)

    s = sub.add_parser("section")
    s.add_argument("rfc", type=int)
    s.add_argument("section")
    s.set_defaults(fn=cmd_section)

    s = sub.add_parser("headers")
    s.add_argument("method")
    s.set_defaults(fn=cmd_headers)

    sub.add_parser("timers").set_defaults(fn=cmd_timers)
    sub.add_parser("methods").set_defaults(fn=cmd_methods)

    s = sub.add_parser("notes")
    s.add_argument("topic", nargs="?")
    s.set_defaults(fn=cmd_notes)

    s = sub.add_parser("attr", help="look up an SDP attribute in the IANA registry")
    s.add_argument("name")
    s.set_defaults(fn=cmd_attr)

    s = sub.add_parser("iana", help="search every IANA registry")
    s.add_argument("query")
    s.add_argument("-n", "--limit", type=int, default=25)
    s.set_defaults(fn=cmd_iana)

    s = sub.add_parser("run", help="run checks on a trace, using the logic in the database")
    s.add_argument("ids", nargs="+", metavar="CHECK-ID", help="one or more check ids")
    s.add_argument("trace", help="pcap, pcapng, text log or OCOM export")
    s.add_argument("-v", "--verbose", action="store_true", help="root causes and fixes")
    s.add_argument("--json", action="store_true")
    s.add_argument("--no-colour", action="store_true")
    s.set_defaults(fn=None)

    sub.add_parser("mining", help="the rule funnel and the reviews of it").set_defaults(
        fn=cmd_mining)

    s = sub.add_parser("candidates", help="candidate checks and the rules behind them")
    s.add_argument("id", nargs="?")
    s.add_argument("-s", "--status", choices=["proposed", "accepted", "implemented", "rejected"])
    s.add_argument("-t", "--tier", choices=["A", "B", "C"])
    s.add_argument("-k", "--kind", choices=["new", "fix", "excluded"])
    s.set_defaults(fn=cmd_candidates)

    s = sub.add_parser("rfcs", help="list the RFC corpus")
    s.add_argument("-a", "--area")
    s.add_argument("-v", "--verbose", action="store_true", help="say why each RFC is included")
    s.set_defaults(fn=cmd_rfcs)

    args = p.parse_args()
    if args.cmd == "run":                 # opens its own connections, returns an exit code
        sys.exit(cmd_run(args))
    try:
        conn = psycopg.connect(DSN, connect_timeout=5)
    except psycopg.OperationalError:
        sys.exit("The knowledge base is not reachable. Start it with: make up\n"
                 "(still failing? run: make doctor)")
    with conn, conn.cursor() as cur:
        args.fn(cur, args)


if __name__ == "__main__":
    main()
