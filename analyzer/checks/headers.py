"""Mandatory header fields: every request and response against its method's table.

The requirements come from analyzer/headertables.py, which reads them out of the
header applicability tables of the RFCs themselves (RFC 3261 Tables 2 and 3, and
the tables of RFCs 3262, 3265, 3311, 3428, 3903 and 6086 for the methods they
define), plus the MUST sentences that hold for every method (RFC 3261 sections
8.1.1 and 8.2.6.2) or that no table states (REFER, 415, 421, 422, 494, bodies and
stream transports). Only 'm' counts: 'm*', 'c' and 'o' are not violations.

Two absences have their own, more specific check and are left to it:
Max-Forwards in a request (SIP-MAX-FORWARDS-MISSING) and Contact in a 2xx to
INVITE (SIP-2XX-NO-CONTACT).

One finding per call and direction, listing each kind of message and what it lacks.
"""
from __future__ import annotations

from collections.abc import Iterable

from .. import headertables
from ..message import Message
from ..model import Call
from .base import Context, Finding, _request_of, check, finding

STREAM = {"TCP", "TLS", "WS", "WSS", "SCTP"}

COVERED = {
    ("max-forwards", True, ""): "SIP-MAX-FORWARDS-MISSING",
    ("contact", False, "2xx", "INVITE"): "SIP-2XX-NO-CONTACT",
}


def _covered(r: headertables.Required, method: str) -> bool:
    return ((r.header.lower(), r.in_request, r.codes) in COVERED
            or (r.header.lower(), r.in_request, r.codes, method) in COVERED)


def missing(m: Message, request: Message | None = None) -> list[headertables.Required]:
    """The requirements this message breaks, without the ones other checks report.

    request: for a response, the request it answers, where the capture has it.
    """
    method = (m.method if m.is_request else m.cseq[1] or m.method or "").upper()
    out = []
    for r in headertables.required():
        if r.in_request != m.is_request:
            continue
        if r.method != headertables.ALL and r.method != method:
            continue
        if not m.is_request and not headertables.code_matches(r.codes, m.status or 0):
            continue
        if r.when == "body" and not m.body.strip():
            continue
        if r.when == "stream" and m.transport.upper() not in STREAM:
            continue
        if m.has(r.header) or _covered(r, method):
            continue
        # A 2xx to a REFER inside a dialog forms no dialog, so it owes no Contact.
        if (
            not m.is_request
            and r.header == "Contact"
            and r.method == "REFER"
            and request is not None
            and request.to.tag
        ):
            continue
        # A 415 refusing an encoding or a language lists those instead of Accept.
        if (
            r.header == "Accept"
            and r.codes == "415"
            and (m.has("accept-encoding") or m.has("accept-language"))
        ):
            continue
        out.append(r)
    return out


def _describe(m: Message) -> str:
    if m.is_request:
        return f"{m.method} request"
    return f"{m.status} response to {m.cseq[1] or '?'}"


def _report(check_id: str, call: Call, requests: bool) -> Iterable[Finding]:
    seen: dict[tuple[str, str], tuple[Message, headertables.Required]] = {}
    for m in call.messages:
        if m.is_request != requests or m.is_duplicate:
            continue
        for r in missing(m, None if m.is_request else _request_of(call, m)):
            seen.setdefault((_describe(m), r.header), (m, r))
    if not seen:
        return
    by_kind: dict[str, list[str]] = {}
    for (kind, header), (_, r) in seen.items():
        by_kind.setdefault(kind, []).append(f"{header} ({r.citation})")
    detail = "; ".join(f"{kind} without {', '.join(items)}" for kind, items in by_kind.items())
    msgs = sorted({id(m): m for m, _ in seen.values()}.values(),
                  key=lambda m: (m.timestamp, m.frame))
    yield finding(check_id, call, detail, *msgs[:3])


@check("SIP-REQUEST-HEADER-MISSING")
def request_header_missing(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        yield from _report("SIP-REQUEST-HEADER-MISSING", call, requests=True)


@check("SIP-RESPONSE-HEADER-MISSING")
def response_header_missing(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        yield from _report("SIP-RESPONSE-HEADER-MISSING", call, requests=False)
