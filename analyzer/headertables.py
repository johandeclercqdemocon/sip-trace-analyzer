"""Header field applicability tables, read from the RFC texts in rfc/.

RFC 3261 Tables 2 and 3 say, per method, which header fields a request or a response
must, should or may carry. Every RFC that adds a method or a header field repeats the
exercise with its own table: RFC 3262 for PRACK, RFC 3311 for UPDATE, RFC 3265 for
SUBSCRIBE and NOTIFY, RFC 3428 for MESSAGE, RFC 3903 for PUBLISH, RFC 6086 for INFO,
and RFCs 3891, 3892, 4488, 4538 and others for the header fields they define.

This module finds those tables wherever they are and turns them into rows. Like
analyzer/registry.py it reads the files rather than the database, so a trace is
analysed the same way with or without Postgres. ingest/load_protocol.py loads the
same rows into header_usage for kb.py.

The codes in a table (RFC 3261 section 20):
  m   mandatory          m*  should be sent, but clients/servers must cope without
  o   optional           c   conditional (the text says when)
  t   should be sent, but may be absent over UDP (Content-Length)
  *   needed if the message body is not empty
  -   not applicable
'where': R request, r response, c copied from the request into the response,
2xx / 415 / 401 / 1xx / 300-699 a response class or code, empty = request and response.
"""
from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass
from functools import cache, lru_cache

RFC_DIR = pathlib.Path(__file__).parent.parent / "rfc"

METHOD_NAMES = {
    "ACK": "ACK", "BYE": "BYE", "CAN": "CANCEL", "INV": "INVITE", "OPT": "OPTIONS",
    "REG": "REGISTER", "PRA": "PRACK", "PRK": "PRACK", "PRACK": "PRACK",
    "SUB": "SUBSCRIBE", "NOT": "NOTIFY", "RFR": "REFER", "REF": "REFER",
    "INF": "INFO", "IFO": "INFO", "INFO": "INFO", "MSG": "MESSAGE", "MESSAGE": "MESSAGE",
    "UPD": "UPDATE", "UPDATE": "UPDATE", "PUB": "PUBLISH", "PUBLISH": "PUBLISH",
}

HEADER_LINE = re.compile(r"^\s*\|?\s*Header(?:\s+field)?\s*\|?\s*where\b(?P<rest>.*)$", re.I)
CELL = r"(?:m\*|[mocte*\-])(?:\s?\(\d+\))?"
SECTION_HEADING = re.compile(r"^\d+(\.\d+)*\.?\s+[A-Z]")


@dataclass(frozen=True)
class Usage:
    rfc: int
    line: int            # 1-based line of the row in rfc/rfcNNNN.txt
    header: str
    where: str           # '' means request and response
    proxy: str
    method: str          # full method name
    requirement: str     # m m* o c t * -

    @property
    def citation(self) -> str:
        return f"RFC{self.rfc}"


def _columns(rest: str) -> tuple[bool, list[str]]:
    toks = [t for t in re.split(r"[\s|]+", rest) if t]
    has_proxy = bool(toks) and toks[0].lower() == "proxy"
    methods = toks[1:] if has_proxy else toks
    if not methods or any(t.upper() not in METHOD_NAMES for t in methods):
        return has_proxy, []
    return has_proxy, [METHOD_NAMES[t.upper()] for t in methods]


def _norm(cell: str) -> str:
    return re.sub(r"\s*\(\d+\)", "", cell.strip())


def parse(text: str, rfc: int) -> list[Usage]:
    lines = text.split("\n")
    out: list[Usage] = []
    for i, line in enumerate(lines):
        m = HEADER_LINE.match(line)
        if not m:
            continue
        has_proxy, methods = _columns(m.group("rest"))
        if not methods:
            continue
        piped = "|" in line
        where_col = line.lower().index("where") - 2
        proxy_col = line.lower().index("proxy") - 2 if has_proxy else None
        tail = re.compile(r"\s(" + CELL + r"(?:\s+" + CELL + r"){" + str(len(methods) - 1)
                          + r"})\s*$")
        last_header, misses = None, 0
        for j in range(i + 1, len(lines)):
            body = lines[j]
            s = body.strip()
            if s.startswith("Table ") or SECTION_HEADING.match(s) or HEADER_LINE.match(body):
                break
            if piped:
                cells = [c.strip() for c in s.strip("|").split("|")] if s.startswith("|") else []
                want = 2 + has_proxy + len(methods)
                if len(cells) != want or not all(re.fullmatch(CELL, c) for c in cells[-len(methods):]):
                    misses += 1
                    if misses > 40 and out:
                        break
                    continue
                name, where = cells[0], cells[1]
                proxy = cells[2] if has_proxy else ""
                reqs = cells[-len(methods):]
            else:
                tm = tail.search(body)
                if not tm or s.startswith(("___", "---")):
                    misses += 1
                    if misses > 40 and last_header:
                        break
                    continue
                reqs = re.findall(CELL, tm.group(1))
                prefix = body[:tm.start()].rstrip()
                prefix = prefix.ljust(max(where_col, proxy_col or 0) + 1)
                # The proxy column is found by position: its 'r' (may reorder) looks
                # like the where column's 'r' (response). Name and where are split
                # by token instead, because long names (Subscription-State) and long
                # where lists (Retry-After) run into the neighbouring column.
                left = prefix[:proxy_col] if proxy_col is not None else prefix
                proxy = prefix[proxy_col:].strip() if proxy_col is not None else ""
                if proxy and not re.fullmatch(r"[admr-]+", proxy):
                    left, proxy = prefix, ""            # a code list ran into 'proxy'
                toks = left.split()
                if toks and body[:1].isspace() and len(body) - len(body.lstrip()) >= where_col:
                    name, where = "", " ".join(toks)       # a continuation row
                else:
                    name, where = (toks[0], " ".join(toks[1:])) if toks else ("", "")
            misses = 0
            if name:
                last_header = name
            elif last_header is None:
                continue
            for method, req in zip(methods, reqs, strict=True):
                out.append(Usage(rfc, j + 1, last_header, where, proxy, method, _norm(req)))
    return out


@lru_cache(maxsize=1)
def all_usage() -> tuple[Usage, ...]:
    rows: list[Usage] = []
    for path in sorted(RFC_DIR.glob("rfc*.txt")):
        num = int(path.stem.removeprefix("rfc"))
        text = path.read_text(errors="replace")
        if re.search(r"Header(\s+field)?\s*\|?\s*where", text, re.I):
            rows += parse(text, num)
    return tuple(rows)


# ---------------------------------------------------------------------- required
# Each method's own table is authoritative for it: the defining RFC lists every header
# field for its method. Rows that a header-defining RFC adds for other methods (RFC
# 6086 puts Recv-Info 'm' in INVITE) apply only when that extension is in use, which
# a trace cannot always tell, so they are not turned into requirements.
DEFINING = {"ACK": 3261, "BYE": 3261, "CANCEL": 3261, "INVITE": 3261, "OPTIONS": 3261,
            "REGISTER": 3261, "PRACK": 3262, "UPDATE": 3311, "SUBSCRIBE": 3265,
            "NOTIFY": 3265, "MESSAGE": 3428, "PUBLISH": 3903, "INFO": 6086}

ALL = "*"          # any method, extension methods included


@dataclass(frozen=True)
class Required:
    """One header field a message must carry."""
    method: str              # method name, or ALL
    header: str
    in_request: bool         # True: the request; False: responses matching `codes`
    codes: str               # responses only: '' = every response, else '2xx', '423', '18x,2xx'
    rfc: int
    section: str
    source: str              # 'table' (an applicability table) or 'text' (a MUST sentence)
    when: str = ""           # '' always | 'body' body not empty | 'stream' TCP/TLS/WS

    @property
    def citation(self) -> str:
        return f"RFC{self.rfc}#{self.section}"


# MUST sentences that no table expresses, or that hold for every method.
TEXT_RULES: tuple[Required, ...] = (
    # "A valid SIP request formulated by a UAC MUST, at a minimum, contain ..."
    *(Required(ALL, h, True, "", 3261, "8.1.1", "text")
      for h in ("To", "From", "CSeq", "Call-ID", "Max-Forwards", "Via")),
    # The UAS copies these from the request into every response.
    *(Required(ALL, h, False, "", 3261, "8.2.6.2", "text")
      for h in ("From", "Call-ID", "CSeq", "Via", "To")),
    Required(ALL, "Content-Type", True, "", 3261, "20.15", "text", "body"),
    Required(ALL, "Content-Type", False, "", 3261, "20.15", "text", "body"),
    Required(ALL, "Content-Length", True, "", 3261, "20.14", "text", "stream"),
    Required(ALL, "Content-Length", False, "", 3261, "20.14", "text", "stream"),
    Required(ALL, "WWW-Authenticate", False, "401", 3261, "22.2", "text"),
    Required(ALL, "Proxy-Authenticate", False, "407", 3261, "22.3", "text"),
    Required(ALL, "Allow", False, "405", 3261, "21.4.6", "text"),
    Required(ALL, "Accept", False, "415", 3261, "8.2.3", "text"),
    Required(ALL, "Unsupported", False, "420", 3261, "21.4.15", "text"),
    Required(ALL, "Require", False, "421", 3261, "21.4.16", "text"),
    Required(ALL, "Min-SE", False, "422", 4028, "6", "text"),
    Required(ALL, "Security-Server", False, "494", 3329, "2.3.1", "text"),
    # REFER sets up a dialog, so it and its 2xx carry the dialog target. RFC 3515
    # has no applicability table for REFER; INVITE, SUBSCRIBE and UPDATE get the
    # same rows from their own tables.
    Required("REFER", "Contact", True, "", 3515, "2", "text"),
    Required("REFER", "Contact", False, "2xx", 3261, "12.1.1", "text"),
    Required("REFER", "Refer-To", True, "", 3515, "2.4.1", "text"),
)

# The page layout of three RFCs puts the method's table inside a neighbouring
# section; the text that introduces the table is in these sections.
TABLE_SECTION = {3261: "20", 3262: "6", 3311: "7"}

HEADING = re.compile(r"^(?P<num>(?:\d+|[A-Z])(?:\.\d+)*)\.?\s+\S")


@cache
def _headings(rfc: int) -> tuple[tuple[int, str], ...]:
    lines = (RFC_DIR / f"rfc{rfc}.txt").read_text(errors="replace").split("\n")
    return tuple((i + 1, m.group("num")) for i, line in enumerate(lines)
                 if (m := HEADING.match(line)) and not line.startswith("RFC "))


def section_of(rfc: int, line: int) -> str:
    """The section a line of rfc/rfcNNNN.txt is in."""
    found = ""
    for no, num in _headings(rfc):
        if no > line:
            break
        found = num
    return found


def _from_table(u: Usage) -> list[Required]:
    where = u.where.replace(" ", "")
    sec = TABLE_SECTION.get(u.rfc) or section_of(u.rfc, u.line)
    mk = lambda req, codes: Required(u.method, u.header, req, codes, u.rfc, sec, "table")  # noqa: E731
    if where == "R":
        return [mk(True, "")]
    if where in ("c", "c(1)", ""):
        return [mk(True, ""), mk(False, "")]
    if where in ("r", "rc"):
        return [mk(False, "")]
    if where.startswith("R,"):
        return [mk(True, ""), mk(False, where[2:])]
    if re.fullmatch(r"[\dx,\-]+", where):
        return [mk(False, where)]
    return []


@lru_cache(maxsize=1)
def required() -> tuple[Required, ...]:
    """Every header a message must carry: table rows marked 'm', then the text rules.

    A requirement already stated for every method (TEXT_RULES with ALL) is not
    repeated per method, so a missing header is reported once, with the general rule.
    """
    general = {(r.header.lower(), r.in_request, r.codes) for r in TEXT_RULES if r.method == ALL}
    seen, out = set(), []
    for u in all_usage():
        if u.requirement != "m" or DEFINING.get(u.method) != u.rfc:
            continue
        for r in _from_table(u):
            key = (r.method, r.header.lower(), r.in_request, r.codes)
            if (r.header.lower(), r.in_request, r.codes) in general or key in seen:
                continue
            seen.add(key)
            out.append(r)
    return tuple(out) + TEXT_RULES


def code_matches(spec: str, status: int) -> bool:
    """'' matches every response; '2xx', '18x', '3xx-6xx', '300-699', '401' as written."""
    if not spec:
        return True
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = (p.replace("xx", "00") for p in part.split("-"))
            hi = hi if not part.split("-")[1].endswith("xx") else str(int(hi) + 99)
            if lo.isdigit() and hi.isdigit() and int(lo) <= status <= int(hi):
                return True
        elif re.fullmatch(r"\d(xx|\dx)", part):
            if str(status).startswith(part.rstrip("x")):
                return True
        elif part.isdigit() and int(part) == status:
            return True
    return False
