"""Load the RFC corpus: rfc, rfc_section, normative_rule."""
from __future__ import annotations

import os
import pathlib
import sys

import psycopg

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from corpus import CORPUS  # noqa: E402
from rfcparse import extract_rules, parse_sections, rfc_header, rfc_title  # noqa: E402

DSN = os.environ.get("SIPTRACE_DSN",
                     "postgresql://siptrace:siptrace@localhost:55432/siptrace")
RFC_DIR = pathlib.Path(__file__).parent.parent / "rfc"


def main() -> None:
    with psycopg.connect(DSN) as conn, conn.cursor() as cur:
        cur.execute("TRUNCATE rfc RESTART IDENTITY CASCADE")
        n_sec = n_rule = 0
        for path in sorted(RFC_DIR.glob("rfc*.txt")):
            num = int(path.stem.removeprefix("rfc"))
            raw = path.read_text(encoding="utf-8", errors="replace")
            # The title comes from the RFC itself; why it is here comes from corpus.py.
            # A file on disk that corpus.py does not list still loads, untagged.
            area, relevance = CORPUS.get(num, (None, None))
            title = rfc_title(raw) or path.stem
            head = rfc_header(raw)
            cur.execute(
                "INSERT INTO rfc (number, title, relevance, area, published, obsoletes,"
                " local_path, line_count) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (num, title, relevance, area, head["published"],
                 ", ".join(map(str, head["obsoletes"])) or None, str(path),
                 raw.count("\n") + 1),
            )
            sections = parse_sections(raw)
            for s in sections:
                cur.execute(
                    "INSERT INTO rfc_section (rfc_number, section, title, depth,"
                    " start_line, end_line, body) VALUES (%s,%s,%s,%s,%s,%s,%s)"
                    " ON CONFLICT (rfc_number, section) DO NOTHING",
                    (num, s.number, s.title, s.depth, s.start_line, s.end_line, s.body),
                )
                n_sec += cur.rowcount
                seen: set[tuple[str, str]] = set()
                for r in extract_rules(s):
                    key = (r["keyword"], r["text"])
                    if key in seen:
                        continue
                    seen.add(key)
                    cur.execute(
                        "INSERT INTO normative_rule (rfc_number, section, section_title,"
                        " keyword, strength, text, topics) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                        (num, s.number, s.title, r["keyword"], r["strength"],
                         r["text"], r["topics"]),
                    )
                    n_rule += 1
            print(f"RFC {num}: {len(sections):4d} sections", flush=True)
        # Within the corpus, "obsoleted by" is the inverse of each header's Obsoletes.
        cur.execute("""
            UPDATE rfc r SET obsoleted_by = s.by
            FROM (SELECT old::int AS number, string_agg(n.number::text, ', ' ORDER BY n.number) AS by
                  FROM rfc n, unnest(string_to_array(n.obsoletes, ', ')) AS old
                  GROUP BY old) s
            WHERE r.number = s.number""")
        conn.commit()
        print(f"\nloaded {n_sec} sections, {n_rule} normative rules")


if __name__ == "__main__":
    main()
