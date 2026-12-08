"""The header applicability tables, the mandatory-header checks, and check provenance.

The scenarios prove SIP-REQUEST-HEADER-MISSING and SIP-RESPONSE-HEADER-MISSING fire
where planted and nowhere else; these pin what analyzer/headertables.py reads out of
the RFCs, and that ingest/candidates.py stays consistent with the rules and checks.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "ingest"))

import candidates  # noqa: E402
import curated  # noqa: E402

from analyzer import headertables as ht  # noqa: E402
from analyzer.checks import headers  # noqa: E402
from analyzer.message import parse as parse_message  # noqa: E402


def _req(rows, method, header):
    return [r for r in rows if r.method == method and r.header == header]


def test_rfc3261_tables_parse_completely():
    rows = [u for u in ht.all_usage() if u.rfc == 3261]
    assert len(rows) == 390                      # 65 rows x 6 methods in Tables 2 and 3
    assert {u.method for u in rows} == {"ACK", "BYE", "CANCEL", "INVITE", "OPTIONS", "REGISTER"}
    retry = {u.where for u in rows if u.header == "Retry-After"}
    assert retry == {"404,413,480,486", "500,503", "600,603"}


def test_every_defining_rfc_has_a_table_for_its_method():
    found = {(u.rfc, u.method) for u in ht.all_usage()}
    for method, rfc in ht.DEFINING.items():
        assert (rfc, method) in found, f"no {method} column in RFC {rfc}"


def test_long_header_names_do_not_bleed_into_where():
    def wheres(rfc, header, method):
        return {u.where for u in ht.all_usage()
                if (u.rfc, u.header, u.method) == (rfc, header, method)}
    assert wheres(3265, "Subscription-State", "NOTIFY") == {"R"}
    assert wheres(3428, "Proxy-Authenticate", "MESSAGE") == {"401", "407"}


def test_required_rows_cover_the_extension_methods():
    rows = ht.required()
    assert _req(rows, "PRACK", "RAck")[0].in_request
    assert _req(rows, "NOTIFY", "Subscription-State")[0].citation == "RFC3265#7.2"
    assert {r.codes for r in _req(rows, "PUBLISH", "SIP-ETag")} == {"2xx"}
    assert _req(rows, "REFER", "Refer-To")[0].citation == "RFC3515#2.4.1"
    # Recv-Info is 'm' in INVITE only when INFO packages are used: not a requirement.
    assert not _req(rows, "INVITE", "Recv-Info")


def test_every_requirement_cites_a_real_section():
    sections = {(c.split("#")[0], c.split("#")[1]) for c in (r.citation for r in ht.required())}
    for rfc, section in sections:
        text = (ROOT / "rfc" / f"{rfc.lower()}.txt").read_text(errors="replace")
        assert f"\n{section}" in text, f"{rfc} has no section {section}"


@pytest.mark.parametrize("spec,status,expected", [
    ("", 404, True), ("2xx", 202, True), ("2xx", 302, False), ("18x,2xx", 183, True),
    ("3xx-6xx", 404, True), ("300-699", 700, False), ("401", 407, False), ("421,494", 494, True),
])
def test_code_matches(spec, status, expected):
    assert ht.code_matches(spec, status) is expected


def _msg(raw: str, transport: str = "UDP"):
    m = parse_message(raw.replace("\n", "\r\n"))
    m.transport = transport
    return m


def test_missing_lists_what_is_absent_and_nothing_else():
    sub = _msg("SUBSCRIBE sip:bob@example.net SIP/2.0\n"
               "Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\nMax-Forwards: 70\n"
               "From: <sip:a@example.net>;tag=1\nTo: <sip:bob@example.net>\n"
               "Call-ID: x\nCSeq: 1 SUBSCRIBE\nContact: <sip:a@192.0.2.1>\n"
               "Content-Length: 0\n\n")
    assert [r.header for r in headers.missing(sub)] == ["Event"]


def test_content_length_only_on_stream_transports():
    raw = ("OPTIONS sip:bob@example.net SIP/2.0\n"
           "Via: SIP/2.0/TCP 192.0.2.1;branch=z9hG4bK1\nMax-Forwards: 70\n"
           "From: <sip:a@example.net>;tag=1\nTo: <sip:bob@example.net>\n"
           "Call-ID: x\nCSeq: 1 OPTIONS\n\n")
    assert [r.header for r in headers.missing(_msg(raw, "TCP"))] == ["Content-Length"]
    assert headers.missing(_msg(raw, "UDP")) == []


def test_checks_left_to_more_specific_checks_are_not_repeated():
    ok = _msg("SIP/2.0 200 OK\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\n"
              "From: <sip:a@example.net>;tag=1\nTo: <sip:bob@example.net>;tag=2\n"
              "Call-ID: x\nCSeq: 1 INVITE\nContent-Length: 0\n\n")
    assert headers.missing(ok) == []             # Contact: SIP-2XX-NO-CONTACT reports it


# ------------------------------------------------------------------ candidates
def test_candidate_ids_are_unique_and_well_formed():
    ids = [c["id"] for c in candidates.CANDIDATES]
    assert len(ids) == len(set(ids))
    reviews = {r["id"] for r in candidates.REVIEWS}
    checks = {c[0] for c in curated.CHECKS}
    for c in candidates.CANDIDATES:
        assert c["review_id"] in reviews
        assert c["kind"] in {"new", "fix", "excluded"}
        assert c["status"] in {"proposed", "accepted", "implemented", "rejected"}
        assert c["rules"], f"{c['id']} rests on no rule"
        if c["kind"] == "new":
            assert c["tier"] in {"A", "B", "C"}
        if c["kind"] == "excluded":
            assert c["status"] == "rejected"
        if c["status"] == "implemented" or c["kind"] == "fix":
            assert c["check_ids"] and set(c["check_ids"]) <= checks, c["id"]
        if c["kind"] == "new" and c["status"] == "proposed":
            assert c["id"] not in checks, f"{c['id']} already exists as a check"


def test_candidates_are_loaded_with_every_quote_found():
    import psycopg

    from analyzer.report import DSN
    try:
        conn = psycopg.connect(DSN, connect_timeout=5)
    except Exception as exc:                                    # noqa: BLE001
        pytest.skip(f"knowledge base unreachable ({type(exc).__name__}); start it with 'make up'")
    with conn, conn.cursor() as cur:
        if cur.execute("SELECT to_regclass('check_candidate')").fetchone()[0] is None:
            pytest.skip("provenance tables missing; restart the API or run make load")
        cur.execute("SELECT count(*) FROM check_candidate")
        if cur.fetchone()[0] == 0:
            pytest.skip("candidates not loaded; run make load")
        cur.execute("SELECT count(*) FROM check_candidate")
        assert cur.fetchone()[0] == len(candidates.CANDIDATES)
        cur.execute("SELECT candidate_id, rfc_number, section, quote FROM check_candidate_rule"
                    " WHERE rule_id IS NULL")
        assert cur.fetchall() == []
        cur.execute("SELECT funnel FROM mining_run")
        funnel = cur.fetchone()[0]
        assert funnel[0]["remaining"] > funnel[-2]["remaining"] > 0
        cur.execute("SELECT count(*) FROM mining_rule")
        assert cur.fetchone()[0] == funnel[-2]["remaining"]
