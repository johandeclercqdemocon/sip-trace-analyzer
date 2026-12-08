"""Load the IANA registries (iana/*.xml): iana_registry, iana_entry.

Each XML file holds every sub-registry of one IANA registry. A record becomes one
row: its registered name or value, all other fields as JSON, and its references
split into RFC numbers and everything else (3GPP and ITU-T specs, drafts, URLs).
Nothing is interpreted here; the views in db/schema.sql give the useful shapes.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import xml.etree.ElementTree as ET

import psycopg

DSN = os.environ.get("SIPTRACE_DSN",
                     "postgresql://siptrace:siptrace@localhost:55432/siptrace")
IANA_DIR = pathlib.Path(__file__).parent.parent / "iana"
SOURCES = ("sip-parameters", "sdp-parameters", "rtp-parameters", "sip-events", "media-types")
NS = "{http://www.iana.org/assignments}"

# The field that names a record, in order of preference. Registries differ:
# header fields use <value>, SDP attributes <name>, event packages <package_name>.
KEY_FIELDS = ("name", "value", "package_name", "description")


def _text(el: ET.Element) -> str:
    return re.sub(r"\s+", " ", "".join(el.itertext())).strip()


def _refs(record: ET.Element) -> tuple[list[int], list[str]]:
    rfcs: list[int] = []
    other: list[str] = []
    for x in record.iter(NS + "xref"):
        kind, data = x.get("type", ""), x.get("data", "")
        if kind == "rfc" and (m := re.fullmatch(r"rfc(\d+)", data, re.I)):
            if int(m.group(1)) not in rfcs:
                rfcs.append(int(m.group(1)))
        elif kind not in ("person", "registry") and (data or _text(x)):
            label = _text(x) or data
            if label not in other:
                other.append(label)
    return rfcs, other


def records(source: str):
    """Yield (registry id, registry title, value, fields, rfc refs, other refs)."""
    root = ET.parse(IANA_DIR / f"{source}.xml").getroot()
    for reg in root.iter(NS + "registry"):
        if reg is root:
            continue
        title = _text(reg.find(NS + "title")) if reg.find(NS + "title") is not None else reg.get("id")
        for rec in reg.findall(NS + "record"):
            fields = {child.tag.removeprefix(NS): _text(child) for child in rec
                      if child.tag not in (NS + "xref",)}
            if "type" in fields and "subtype" in fields:          # media types: audio/PCMU
                value = f"{fields['type']}/{fields['subtype']}"
            elif source == "media-types" and fields.get("name"):  # the full registry
                value = f"{reg.get('id')}/{fields['name']}"
            else:
                value = next((fields[k] for k in KEY_FIELDS if fields.get(k)), "")
            if not value:
                continue
            rfcs, other = _refs(rec)
            yield reg.get("id"), title, value, fields, rfcs, other


def load(cur) -> dict[str, int]:
    cur.execute("TRUNCATE iana_registry RESTART IDENTITY CASCADE")
    counts: dict[str, int] = {}
    seen: set[str] = set()
    for source in SOURCES:
        path = IANA_DIR / f"{source}.xml"
        if not path.exists():
            print(f"  {path.name} missing - run scripts/fetch-corpus.sh")
            continue
        for reg_id, title, value, fields, rfcs, other in records(source):
            if reg_id not in seen:
                cur.execute("INSERT INTO iana_registry (id, source, title) VALUES (%s,%s,%s)",
                            (reg_id, source, title))
                seen.add(reg_id)
            cur.execute(
                "INSERT INTO iana_entry (registry, value, fields, rfc_refs, other_refs)"
                " VALUES (%s,%s,%s,%s,%s)",
                (reg_id, value, json.dumps(fields), rfcs, other),
            )
            counts[source] = counts.get(source, 0) + 1
    return counts


def main() -> None:
    with psycopg.connect(DSN) as conn, conn.cursor() as cur:
        counts = load(cur)
        conn.commit()
        for source, n in counts.items():
            print(f"{source:<16} {n:>5} entries")
        cur.execute("SELECT count(*), count(*) FILTER (WHERE rfc_refs_not_in_corpus <> '{}')"
                    " FROM sdp_attribute")
        total, outside = cur.fetchone()
        print(f"\n{total} SDP attributes, {total - outside} with every cited RFC in the corpus")


if __name__ == "__main__":
    main()
