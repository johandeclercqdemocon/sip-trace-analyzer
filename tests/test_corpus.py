"""The RFC corpus and the IANA registries: what is on disk, how it parses, and coverage.

All but the last test read files only, so they run without the database.
"""
from __future__ import annotations

import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "ingest"))

from corpus import CORPUS, OPTIONAL  # noqa: E402
from rfcparse import parse_sections, rfc_header, rfc_title  # noqa: E402

RFC_DIR = ROOT / "rfc"
RFC_FILES = sorted(RFC_DIR.glob("rfc*.txt"), key=lambda p: int(p.stem.removeprefix("rfc")))

# A TOC entry the parser cannot see, and why. Keep this short: each one is a
# section a citation cannot resolve to.
TOC_EXCEPTIONS = {
    (3428, "15"): "printed as '15.Normative References', with no space after the number",
}


def _number(path: pathlib.Path) -> int:
    return int(path.stem.removeprefix("rfc"))


def _bash_array(script: str, name: str) -> set[int]:
    m = re.search(rf"^{name}=\(([^)]*)\)", script, re.M)
    assert m, f"{name}=( ... ) not found in fetch-corpus.sh"
    return {int(n) for n in m.group(1).split()}


def _toc_numbers(raw: str) -> list[str]:
    """Section numbers listed in an RFC's own table of contents."""
    lines = raw.replace("\f", "").splitlines()
    start = next((i for i, line in enumerate(lines)
                  if re.match(r"^\s*Table of Contents", line)), None)
    if start is None:
        return []
    entry = re.compile(r"^\s{2,}(?:Appendix\s+)?(\d+(?:\.\d+)*|[A-Z](?:\.\d+)*)\.?\s+\S")
    numbers = []
    for line in lines[start + 1:]:
        if re.match(r"^\S", line) and not line.startswith("RFC "):
            break                                  # the first column-0 line ends the TOC
        if m := entry.match(line):
            numbers.append(m.group(1))
    return numbers


def test_corpus_matches_the_fetch_script():
    """corpus.py and fetch-corpus.sh name the same RFCs, and every file is accounted for."""
    script = (ROOT / "scripts" / "fetch-corpus.sh").read_text()
    required, optional = _bash_array(script, "RFCS"), _bash_array(script, "OPTIONAL")
    assert required | optional == set(CORPUS)
    assert optional == set(OPTIONAL)
    on_disk = {_number(p) for p in RFC_FILES}
    assert not on_disk - set(CORPUS), f"RFC files corpus.py does not list: {sorted(on_disk - set(CORPUS))}"
    assert not required - on_disk, f"required RFCs missing: {sorted(required - on_disk)}; run make corpus"


@pytest.mark.parametrize("path", RFC_FILES, ids=lambda p: p.stem)
def test_every_table_of_contents_entry_is_parsed(path):
    """Each section an RFC lists in its TOC exists as a parsed section, so it can be cited."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    parsed = {s.number for s in parse_sections(raw)}
    missing = [n for n in _toc_numbers(raw)
               if n not in parsed and (_number(path), n) not in TOC_EXCEPTIONS]
    assert not missing, f"TOC sections not parsed: {missing}"


@pytest.mark.parametrize("path", RFC_FILES, ids=lambda p: p.stem)
def test_every_rfc_has_a_title_and_date(path):
    raw = path.read_text(encoding="utf-8", errors="replace")
    title = rfc_title(raw)
    assert title and len(title) < 200 and not title.startswith(("Abstract", "Status"))
    assert rfc_header(raw)["published"]


def test_titles_and_obsoletes_come_from_the_rfc_itself():
    def raw(n: int) -> str:
        return (RFC_DIR / f"rfc{n}.txt").read_text(encoding="utf-8", errors="replace")

    assert rfc_title(raw(3261)) == "SIP: Session Initiation Protocol"
    assert rfc_title(raw(8866)) == "SDP: Session Description Protocol"
    # Headers with a blank line inside the author block.
    assert rfc_title(raw(7826)) == "Real-Time Streaming Protocol Version 2.0"
    assert rfc_title(raw(8876)) == "Non-interactive Emergency Calls"
    assert rfc_header(raw(8866)) == {"published": "January 2021", "obsoletes": [4566],
                                     "updates": []}


def test_parent_headings_and_appendices_are_sections():
    """A heading with no text before its first subsection still resolves, and so does
    'Appendix A.'; back matter is cut off instead of padding the last section."""
    text = "\n".join([
        "Table of Contents", "",
        "   1.  Overview . . . 2", "",
        "1.  Overview", "",
        "1.1.  Detail", "",
        "   The detail MUST be read.", "",
        "Appendix A.  Examples", "",
        "   An example.", "",
        "Authors' Addresses", "",
        "   Someone", "   Somewhere", "",
    ])
    sections = {s.number: s for s in parse_sections(text)}
    assert set(sections) == {"1", "1.1", "A"}
    assert sections["1"].body == ""
    assert sections["A"].title == "Examples"
    assert "Someone" not in sections["A"].body


def test_every_sdp_attribute_has_its_rfcs_in_the_corpus():
    """Every RFC the IANA attribute registry cites is in the corpus, except by decision."""
    import psycopg

    from analyzer.report import DSN
    try:
        conn = psycopg.connect(DSN, connect_timeout=5)
    except Exception as exc:                                    # noqa: BLE001
        pytest.skip(f"knowledge base unreachable ({type(exc).__name__}); start it with 'make up'")
    excluded = {"zrtp-hash": "RFC 6189 (ZRTP) left out of the corpus by decision"}
    with conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM sdp_attribute")
        if cur.fetchone()[0] == 0:
            pytest.skip("IANA registries not loaded; run make load")
        cur.execute("SELECT name, rfc_refs_not_in_corpus FROM sdp_attribute"
                    " WHERE rfc_refs_not_in_corpus <> '{}'")
        gaps = {name: refs for name, refs in cur.fetchall() if name not in excluded}
    assert not gaps, f"SDP attributes citing RFCs outside the corpus: {gaps}"


def test_checks_doc_is_current():
    """docs/checks.md is generated; run `make docs` after changing a check or the catalog."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen_checks_doc", ROOT / "scripts" / "gen-checks-doc.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    current = (ROOT / "docs" / "checks.md").read_text(encoding="utf-8")
    assert current == gen.render(), "docs/checks.md is out of date: run make docs"


def test_candidates_doc_is_current():
    """docs/candidates.md is generated; run `make docs` after changing ingest/candidates.py."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen_checks_doc", ROOT / "scripts" / "gen-checks-doc.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    current = (ROOT / "docs" / "candidates.md").read_text(encoding="utf-8")
    assert current == gen.render_candidates(), "docs/candidates.md is out of date: run make docs"
