"""SIP message and transaction rules a capture can verify directly.

Each check here comes from a candidate in ingest/candidates.py: a MUST or MUST NOT
from the corpus that one message, or one request with its responses, shows broken.
They are deliberately narrow: where a rule has an exception the trace cannot see,
the check stays silent rather than guess.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from ..message import Message, parse_nameaddr
from ..model import _sdp_of
from .base import (
    TIMER_H,
    Context,
    Finding,
    _report,
    _request_of,
    _tokens,
    check,
)


def _is_reliable(r: Message) -> bool:
    """A provisional sent reliably: 101-199 with Require: 100rel (RFC 3262 section 3)."""
    return (r.is_provisional and r.status != 100
            and "100rel" in (r.get("require") or "").lower())


def _uri(value: str) -> str:
    return parse_nameaddr(value).uri


def _norm_uri(uri: str) -> str:
    return uri.strip().strip("<>").lower()


# ---------------------------------------------------------------- ACK and CANCEL
def _same_via(a: str, b: str) -> bool:
    return re.sub(r"\s+", "", a).lower() == re.sub(r"\s+", "", b).lower()


@check("SIP-ACK-MISMATCH")
def ack_mismatch(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 section 17.1.1.3: a non-2xx ACK copies its INVITE; section 8.2.2.3 for Require."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        invites = [t for t in call.invite_transactions if t.request is not None]
        for t in invites:
            inv = t.request
            failed = next((r for r in t.finals if (r.status or 0) >= 300), None)
            for ack in t.acks:
                if failed is None:
                    continue
                diffs = []
                if ack.call_id != inv.call_id:
                    diffs.append("Call-ID")
                if _norm_uri(ack.request_uri) != _norm_uri(inv.request_uri):
                    diffs.append(f"Request-URI ({ack.request_uri} vs {inv.request_uri})")
                if (_norm_uri(ack.from_.uri), ack.from_.tag) != (_norm_uri(inv.from_.uri),
                                                                 inv.from_.tag):
                    diffs.append("From")
                if ack.cseq_number != inv.cseq_number:
                    diffs.append(f"CSeq number ({ack.cseq_number} vs {inv.cseq_number})")
                vias, inv_vias = ack.all("via"), inv.all("via")
                if len(vias) != 1 or not inv_vias or not _same_via(vias[0], inv_vias[0]):
                    diffs.append(f"Via ({len(vias)} value(s), must be the INVITE's top Via "
                                 "and nothing else)")
                if ack.to.tag != failed.to.tag:
                    diffs.append(f"To tag ({ack.to.tag or 'none'} vs the {failed.status}'s "
                                 f"{failed.to.tag or 'none'})")
                if ack.all("require") or ack.all("proxy-require"):
                    diffs.append("Require/Proxy-Require, which an ACK for a non-2xx must not carry")
                if diffs:
                    problems.append((f"the ACK for {failed.status} {failed.reason} differs from "
                                     f"its INVITE in {', '.join(diffs)}", [inv, failed, ack]))
        # An ACK whose branch matches no INVITE, but whose CSeq does: the branch changed.
        for t in call.transactions:
            if t.method != "INVITE" or t.requests or not t.acks:
                continue
            for ack in t.acks:
                # The INVITE whose final this ACK answers: same CSeq and From tag, and a
                # final with the ACK's To tag. Without the To tag a 2xx ACK in a forked
                # call would be matched to the fork that failed.
                inv_t = next(
                    (
                        i
                        for i in invites
                        if i.request.cseq_number == ack.cseq_number
                        and i.request.from_.tag == ack.from_.tag
                        and any(r.to.tag == ack.to.tag for r in i.finals)
                    ),
                    None,
                )
                if inv_t is None:
                    continue
                failed = next(
                    (
                        r
                        for r in inv_t.finals
                        if (r.status or 0) >= 300 and r.to.tag == ack.to.tag
                    ),
                    None,
                )
                ok = next(
                    (
                        r
                        for r in inv_t.finals
                        if r.status and r.status < 300 and r.to.tag == ack.to.tag
                    ),
                    None,
                )
                if failed is not None and ok is None:
                    problems.append((f"the ACK for {failed.status} {failed.reason} carries branch "
                                     f"{ack.branch or 'none'}, not the INVITE's "
                                     f"{inv_t.branch or 'none'}, so it matches no transaction",
                                     [inv_t.request, failed, ack]))
                elif ok is not None:
                    extra = ((_tokens(ack, "require") - _tokens(inv_t.request, "require"))
                             | (_tokens(ack, "proxy-require")
                                - _tokens(inv_t.request, "proxy-require")))
                    if extra:
                        problems.append((f"the ACK for {ok.status} adds {', '.join(sorted(extra))} "
                                         "to Require/Proxy-Require, which the INVITE did not have",
                                         [inv_t.request, ack]))
        yield from _report("SIP-ACK-MISMATCH", call, problems,
                           "The server cannot match the ACK, so it keeps retransmitting the "
                           "final response until Timer H")


@check("SIP-CANCEL-MISMATCH")
def cancel_mismatch(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 section 9.1: a CANCEL copies the INVITE it cancels, and adds no Require."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        invites = [t for t in call.invite_transactions if t.request is not None]
        for t in call.transactions_of("CANCEL"):
            can = t.request
            if can is None:
                continue
            inv_t = next((i for i in invites if i.branch == t.branch), None)
            if inv_t is None:
                inv_t = next((i for i in invites if i.request.cseq_number == can.cseq_number
                              and i.request.from_.tag == can.from_.tag), None)
                if inv_t is not None:
                    problems.append((f"the CANCEL carries branch {t.branch or 'none'}, not the "
                                     f"INVITE's {inv_t.branch or 'none'}, so it matches no "
                                     "transaction", [inv_t.request, can]))
                continue
            inv = inv_t.request
            diffs = []
            if _norm_uri(can.request_uri) != _norm_uri(inv.request_uri):
                diffs.append(f"Request-URI ({can.request_uri} vs {inv.request_uri})")
            if can.call_id != inv.call_id:
                diffs.append("Call-ID")
            if (_norm_uri(can.from_.uri), can.from_.tag) != (_norm_uri(inv.from_.uri), inv.from_.tag):
                diffs.append("From")
            if (_norm_uri(can.to.uri), can.to.tag) != (_norm_uri(inv.to.uri), inv.to.tag):
                diffs.append("To")
            if can.cseq_number != inv.cseq_number:
                diffs.append(f"CSeq number ({can.cseq_number} vs {inv.cseq_number})")
            vias, inv_vias = can.all("via"), inv.all("via")
            if len(vias) != 1 or not inv_vias or not _same_via(vias[0], inv_vias[0]):
                diffs.append("Via (must be the INVITE's top Via and nothing else)")
            if [r.strip() for r in can.all("route")] != [r.strip() for r in inv.all("route")]:
                diffs.append("Route")
            if can.all("require") or can.all("proxy-require"):
                diffs.append("Require/Proxy-Require, which a CANCEL must not carry")
            if diffs:
                problems.append((f"the CANCEL differs from the INVITE it cancels in "
                                 f"{', '.join(diffs)}", [inv, can]))
        yield from _report("SIP-CANCEL-MISMATCH", call, problems,
                           "A CANCEL that does not match is answered 481 and the call keeps "
                           "ringing")


# ---------------------------------------------------------------- SIPS and REGISTER
def _sips_target(m: Message) -> bool:
    if m.request_uri.lower().startswith("sips:"):
        return True
    routes = m.all("route")
    return bool(routes) and _uri(routes[0]).lower().startswith("sips:")


_DIALOG_FORMING = ("INVITE", "SUBSCRIBE", "REFER", "NOTIFY")


@check("SIP-SIPS-CONTACT-DOWNGRADE")
def sips_contact_downgrade(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 sections 8.1.1.8, 12.1.1, 12.1.2: SIPS in, SIPS Contact out."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for t in call.transactions:
            req = t.request
            # REGISTER's Contact is a binding, not a target for this request's dialog,
            # and only dialog-forming responses carry the dialog's remote target.
            if req is None or not _sips_target(req) or req.method == "REGISTER":
                continue
            plain = [c.uri for c in req.contacts if not c.uri.lower().startswith("sips:")]
            if plain:
                problems.append((f"{req.method} to {req.request_uri} carries Contact "
                                 f"{plain[0]}, not a SIPS URI", [req]))
            for r in t.responses:
                if not (
                    r.to.tag
                    and r.status
                    and r.status < 300
                    and r.status != 100
                    and req.method in _DIALOG_FORMING
                    and not req.to.tag
                ):
                    continue
                plain = [c.uri for c in r.contacts if not c.uri.lower().startswith("sips:")]
                if plain:
                    problems.append((f"{r.status} to {req.method} {req.request_uri} carries "
                                     f"Contact {plain[0]}, not a SIPS URI", [req, r]))
                    break
        yield from _report("SIP-SIPS-CONTACT-DOWNGRADE", call, problems,
                           "Requests later in the dialog go to that Contact without TLS")


@check("SIP-REGISTER-MALFORMED")
def register_malformed(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 sections 10.2, 10.2.2 and 10.3."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for t in call.transactions_of("REGISTER"):
            req = t.request
            if req is None:
                continue
            if "@" in req.request_uri.split(";")[0]:
                problems.append((f"REGISTER Request-URI {req.request_uri} has a user part; it "
                                 "must name the registrar's domain only", [req]))
            contacts = req.all("contact")
            star = [c for c in contacts if c.strip() == "*"]
            expires = (req.get("expires") or "").strip()
            if star and (len(contacts) > 1 or expires != "0"):
                why = (
                    "with other Contact values"
                    if len(contacts) > 1
                    else f"with Expires {expires or 'absent'}"
                )
                problems.append(
                    (
                        f"REGISTER uses Contact: * {why}; * is only allowed alone "
                        "with Expires: 0",
                        [req],
                    )
                )
            # A contact's expiry is its own expires parameter, else the Expires header,
            # else the registrar's default (non-zero): a binding is added unless 0.
            wants = not star and any(
                (c.params.get("expires") or expires or "1").strip() != "0"
                for c in req.contacts
            )
            for r in t.responses:
                if r.all("record-route"):
                    problems.append((f"{r.status} to REGISTER carries Record-Route, which a "
                                     "registrar must never include", [req, r]))
                if r.status == 200 and wants:
                    if not r.contacts:
                        problems.append(("200 to a REGISTER that added a binding lists no "
                                         "Contact; it must list every current binding", [req, r]))
                    elif bare := [c.uri for c in r.contacts if "expires" not in c.params]:
                        problems.append((f"200 to REGISTER lists Contact {bare[0]} without an "
                                         "expires parameter", [req, r]))
        yield from _report("SIP-REGISTER-MALFORMED", call, problems)


# ---------------------------------------------------------------- parameters
_PARAM_HEADERS = ("from", "to", "contact", "via", "route", "record-route", "refer-to",
                  "p-asserted-identity", "path", "service-route")


def _dup_params(value: str) -> list[str]:
    """Parameter names repeated in the URI or in the header parameters of one value."""
    out = []
    v = value.strip()
    if "<" in v and ">" in v:
        uri, rest = v[v.index("<") + 1:v.index(">")], v[v.index(">") + 1:]
        parts = [uri.split("?")[0].split(";")[1:], rest.split(";")[1:]]
    else:
        parts = [v.split(";")[1:]]
    for params in parts:
        names = [p.split("=")[0].strip().lower() for p in params if p.strip()]
        out += sorted({n for n in names if names.count(n) > 1})
    return out


@check("SIP-DUPLICATE-PARAMETER")
def duplicate_parameter(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 sections 7.3.1 and 19.1.1: no parameter name twice in one URI or value."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for m in call.messages:
            where = []
            if m.is_request and (d := _dup_params(m.request_uri)):
                where.append(f"Request-URI ({', '.join(d)})")
            for name in _PARAM_HEADERS:
                for value in m.all(name):
                    if d := _dup_params(value):
                        where.append(f"{name.title()} ({', '.join(d)})")
            if where:
                problems.append((f"{m.summary()} repeats a parameter in "
                                 f"{', '.join(dict.fromkeys(where))}", [m]))
        yield from _report("SIP-DUPLICATE-PARAMETER", call, problems,
                           "Which copy an element uses is implementation-defined")


# ---------------------------------------------------------------- dialogs and transactions
def _int(value: str | None) -> int | None:
    v = (value or "").split(";")[0].strip()
    return int(v) if v.isdigit() else None


@check("SIP-SESSION-TIMER-INVALID")
def session_timer_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 4028 sections 8.1 and 9: the values a UAS and a 422 may send."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for t in call.transactions:
            req = t.request
            if req is None or req.method not in ("INVITE", "UPDATE"):
                continue
            req_se = _int(req.get("session-expires"))
            min_se = _int(req.get("min-se")) or 90
            for r in t.responses:
                if r.status == 422:
                    v = _int(r.get("min-se"))
                    if v is not None and v < 90:
                        problems.append((f"422 gives Min-SE {v}, below the 90-second floor",
                                         [req, r]))
                if not (r.status and 200 <= r.status < 300):
                    continue
                se_raw = r.get("session-expires")
                se = _int(se_raw)
                if se is None:
                    continue
                if se < min_se:
                    problems.append((f"{r.status} to {req.method} sets Session-Expires {se}, "
                                     f"below the request's minimum of {min_se}", [req, r]))
                if req_se is not None and se > req_se:
                    problems.append((f"{r.status} to {req.method} raises Session-Expires from "
                                     f"{req_se} to {se}; the UAS may only lower it", [req, r]))
                if "refresher=" not in (se_raw or "").lower():
                    problems.append((f"{r.status} to {req.method} has Session-Expires without "
                                     "a refresher parameter, so neither side knows who "
                                     "refreshes", [req, r]))
                break
        yield from _report("SIP-SESSION-TIMER-INVALID", call, problems)


@check("SIP-BYE-STATE-INVALID")
def bye_state_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 section 15: the callee may not BYE an early dialog, or before the ACK."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for d in call.dialogs:
            if d.invite is None or d.invite.to.tag:
                continue  # the forming INVITE is not in the capture
            callee_tag = next((t for t in d.tags if t != d.invite.from_.tag), None)
            if not callee_tag:
                continue
            for bye in (m for m in d.messages if m.is_request and m.method == "BYE"):
                if bye.from_.tag != callee_tag:
                    continue
                ok = d.establishing
                if ok is None or ok.timestamp > bye.timestamp:
                    problems.append(("the callee sent BYE on an early dialog, before any 2xx; "
                                     "it must answer the INVITE with a final response instead",
                                     [d.invite, bye]))
                    break
                acks = [m for m in call.messages if m.is_request and m.method == "ACK"
                        and m.cseq_number == ok.cseq_number and m.to.tag == callee_tag]
                acked_before = any(a.timestamp <= bye.timestamp for a in acks)
                waited = bye.timestamp - ok.timestamp >= TIMER_H - 1.0
                if not acked_before and (acks or not waited):
                    problems.append((f"the callee sent BYE {bye.timestamp - ok.timestamp:.1f}s "
                                     "after its 2xx, before the ACK arrived and before the 2xx "
                                     "transaction timed out", [ok, bye] + acks[:1]))
                    break
        yield from _report("SIP-BYE-STATE-INVALID", call, problems)


@check("SIP-NON-INVITE-PROVISIONAL")
def non_invite_provisional(ctx: Context) -> Iterable[Finding]:
    """RFC 4320 section 4.1: a non-INVITE request gets no provisional other than 100."""
    for call in ctx.calls:
        problems = [(f"{r.status} {r.reason} to {r.method}", [r]) for r in call.messages
                    if not r.is_request and r.is_provisional and r.status != 100
                    and r.method and r.method != "INVITE"]
        yield from _report("SIP-NON-INVITE-PROVISIONAL", call, problems,
                           "Only INVITE transactions have provisional responses beyond 100")


@check("SIP-100REL-UNSOLICITED")
def rel100_unsolicited(ctx: Context) -> Iterable[Finding]:
    """RFC 3262 section 3: no reliable provisional unless the INVITE offered 100rel."""
    for call in ctx.calls:
        problems = []
        for t in call.invite_transactions:
            inv = t.request
            if inv is None:
                continue
            if "100rel" in _tokens(inv, "supported") | _tokens(inv, "require"):
                continue
            rel = next((r for r in t.responses if _is_reliable(r)), None)
            if rel is not None:
                problems.append((f"{rel.status} {rel.reason} is sent reliably (Require: 100rel) "
                                 "although the INVITE listed 100rel in neither Supported nor "
                                 "Require", [inv, rel]))
        yield from _report("SIP-100REL-UNSOLICITED", call, problems,
                           "A UAC that does not support PRACK cannot acknowledge it")


@check("SIP-OPTION-TAG-MISPLACED")
def option_tag_misplaced(ctx: Context) -> Iterable[Finding]:
    """RFC 3262 section 4, RFC 6228 section 5, RFC 7614 section 6."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for m in call.messages:
            req_tags = _tokens(m, "require")
            if m.is_request and m.method != "INVITE" and "100rel" in req_tags:
                problems.append((f"{m.method} has Require: 100rel, which only INVITE may carry",
                                 [m]))
            if m.is_request and m.method != "REFER" and req_tags & {"explicitsub", "nosub"}:
                problems.append((f"{m.method} has Require: {'/'.join(sorted(req_tags & {'explicitsub', 'nosub'}))}, "
                                 "allowed only in REFER", [m]))
            if (not m.is_request and req_tags & {"explicitsub", "nosub"}
                    and not (m.method == "REFER" and m.status in (200, 421))):
                problems.append((f"{m.status} to {m.method} has Require: explicitsub/nosub, "
                                 "allowed only in a 200 or 421 to REFER", [m]))
            if m.status == 199:
                if "199" in (_tokens(m, "supported") | req_tags | _tokens(m, "proxy-require")):
                    problems.append(("a 199 response lists the 199 option tag itself", [m]))
                inv = _request_of(call, m)
                if inv is not None and "199" not in _tokens(inv, "supported"):
                    problems.append(("199 sent although the INVITE did not list 199 in "
                                     "Supported", [inv, m]))
        yield from _report("SIP-OPTION-TAG-MISPLACED", call, problems)


@check("SIP-OVERLAP-500-NO-RETRY-AFTER")
def overlap_500_no_retry_after(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 section 14.2 and RFC 3311 section 5.2: an overlap 500 says when to retry."""
    for call in ctx.calls:
        problems = []
        txns = [t for t in call.transactions
                if t.request is not None and t.request.method in ("INVITE", "UPDATE")
                and t.request.to.tag]
        for t in txns:
            r500 = next((r for r in t.finals if r.status == 500), None)
            if r500 is None or r500.has("retry-after"):
                continue
            req = t.request
            tags = {req.from_.tag, req.to.tag}

            # The overlaps that oblige a 500 with Retry-After: INVITE during INVITE
            # (RFC 3261 14.2), UPDATE during UPDATE, and an offer while an offer is
            # pending (RFC 3311 5.2). An UPDATE without SDP during a re-INVITE is legal.
            def bound(o, req=req) -> bool:
                return o.request.method == req.method or (
                    _sdp_of(req) is not None and _sdp_of(o.request) is not None
                )

            overlap = any(
                o is not t
                and {o.request.from_.tag, o.request.to.tag} == tags
                and o.start < req.timestamp
                and (o.final is None or o.final.timestamp > req.timestamp)
                and bound(o)
                for o in txns
            )
            if overlap:
                problems.append((f"500 to an overlapping {req.method} has no Retry-After; "
                                 "it must carry a random value of 0 to 10 seconds", [req, r500]))
        yield from _report("SIP-OVERLAP-500-NO-RETRY-AFTER", call, problems)


# ---------------------------------------------------------------- PUBLISH, Replaces, Join
@check("SIP-PUBLISH-INVALID")
def publish_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 3903 sections 4.1, 4.2 and 4.5."""
    for call in ctx.calls:
        problems = []
        for m in call.messages:
            if not (m.is_request and m.method == "PUBLISH"):
                continue
            etags = m.all("sip-if-match")
            body = bool(m.body.strip())
            if len(etags) > 1:
                problems.append((f"PUBLISH carries {len(etags)} SIP-If-Match values; one "
                                 "entity-tag only", [m]))
            if not etags and not body:
                problems.append(("an initial PUBLISH (no SIP-If-Match) has no body; it must "
                                 "carry the event state", [m]))
            if etags and (m.get("expires") or "").strip() == "0" and body:
                problems.append(("a PUBLISH removing state (Expires: 0) carries a body", [m]))
        yield from _report("SIP-PUBLISH-INVALID", call, problems)


@check("SIP-REPLACES-INVALID")
def replaces_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 3891 sections 3 and 6.1; RFC 3911 section 4."""
    for call in ctx.calls:
        problems = []
        for m in call.messages:
            if not m.is_request:
                continue
            for name in ("replaces", "join"):
                values = [v for raw in m.all(name) for v in raw.split(",") if v.strip()]
                if not values:
                    continue
                label = name.title()
                if m.method != "INVITE":
                    problems.append((f"{label} in a {m.method}; only INVITE may carry it", [m]))
                if len(values) > 1:
                    problems.append((f"{m.method} carries {len(values)} {label} values", [m]))
                for v in values:
                    params = [p.split("=")[0].strip().lower() for p in v.split(";")[1:]]
                    if params.count("to-tag") != 1 or params.count("from-tag") != 1:
                        problems.append((f"{label}: {v.strip()} lacks exactly one to-tag and one "
                                         "from-tag, so it cannot match a dialog", [m]))
        yield from _report("SIP-REPLACES-INVALID", call, problems)


# ---------------------------------------------------------------- tier C
@check("SIP-INFO-PACKAGE-INVALID")
def info_package_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 6086 sections 4.2.1 and 5.2.3."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for t in call.transactions:
            req = t.request
            if req is None:
                continue
            if not req.has("recv-info"):
                for r in t.responses:
                    if r.has("recv-info"):
                        problems.append((f"{r.status} to {req.method} carries Recv-Info although "
                                         "the request had none", [req, r]))
                        break
        for d in call.dialogs:
            if d.invite is None or not d.invite.has("recv-info"):
                continue
            for info in (m for m in d.messages if m.is_request and m.method == "INFO"):
                pkg = (info.get("info-package") or "").split(";")[0].strip().lower()
                if not pkg:
                    continue
                peer = info.to.tag
                offered: set[str] = set()
                for m in d.messages + [d.invite]:
                    sent_by_peer = (m.from_.tag == peer) if m.is_request else (m.to.tag == peer)
                    if sent_by_peer and m.timestamp <= info.timestamp:
                        offered |= _tokens(m, "recv-info")
                if pkg not in offered:
                    problems.append((f"INFO for package '{pkg}', which the receiver never listed "
                                     f"in Recv-Info ({', '.join(sorted(offered)) or 'nothing'})",
                                     [info]))
        yield from _report("SIP-INFO-PACKAGE-INVALID", call, problems)


@check("SIP-MESSAGE-INVALID")
def message_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 3428 sections 4, 7 and 8."""
    for call in ctx.calls:
        problems = []
        for t in call.transactions_of("MESSAGE"):
            req = t.request
            if req is None:
                continue
            if req.has("contact"):
                problems.append(("MESSAGE carries a Contact header field", [req]))
            if not req.to.tag and req.transport.upper() == "UDP" and req.size > 1300:
                problems.append((f"out-of-dialog MESSAGE of {req.size} bytes over UDP; the "
                                 "limit is 1300", [req]))
            for r in t.responses:
                if not (r.status and 200 <= r.status < 300):
                    continue
                if r.body.strip():
                    problems.append((f"{r.status} to MESSAGE carries a body", [req, r]))
                if r.has("contact"):
                    problems.append((f"{r.status} to MESSAGE carries a Contact", [req, r]))
        yield from _report("SIP-MESSAGE-INVALID", call, problems)


@check("SIP-SUBSCRIBE-202")
def subscribe_202(ctx: Context) -> Iterable[Finding]:
    """RFC 6665 section 8.3.1: a notifier answers SUBSCRIBE with 200, never 202."""
    for call in ctx.calls:
        problems = [("SUBSCRIBE answered with 202 Accepted", [r]) for r in call.messages
                    if not r.is_request and r.status == 202 and r.method == "SUBSCRIBE"]
        yield from _report("SIP-SUBSCRIBE-202", call, problems[:1],
                           "RFC 6665 notifiers send 200; a 202 marks an RFC 3265-era stack")


@check("SIP-PN-PARAM-MISPLACED")
def pn_param_misplaced(ctx: Context) -> Iterable[Finding]:
    """RFC 8599 section 4.1: pn-* URI parameters (except pn-purr) only in REGISTER."""
    for call in ctx.calls:
        problems = []
        for m in call.messages:
            if not m.is_request or m.method == "REGISTER":
                continue
            for c in m.contacts:
                names = {p for p in re.findall(r";(pn-[a-z-]+)", c.uri, re.I)
                         if p.lower() != "pn-purr"}
                if names:
                    problems.append((f"{m.method} Contact carries {', '.join(sorted(names))}, "
                                     "which may only be sent in REGISTER", [m]))
        yield from _report("SIP-PN-PARAM-MISPLACED", call, problems,
                           "It leaks the device's push token to the other party")


@check("SIP-BNC-MISUSE")
def bnc_misuse(ctx: Context) -> Iterable[Finding]:
    """RFC 6140 sections 5.1 and 5.3: a bnc Contact has no user part and no user parameter."""
    for call in ctx.calls:
        problems = []
        for m in call.messages:
            if not (m.is_request and m.method == "REGISTER"):
                continue
            for c in m.contacts:
                if not re.search(r";bnc(\b|=|;|$)", c.uri, re.I):
                    continue
                if "@" in c.uri.split(";")[0]:
                    problems.append((f"bnc Contact {c.uri} has a user part", [m]))
                if re.search(r";user=", c.uri, re.I):
                    problems.append((f"bnc Contact {c.uri} has a user parameter", [m]))
        yield from _report("SIP-BNC-MISUSE", call, problems,
                           "The registrar must not accept the registration")


@check("SIP-TRANSPORT-TLS-PARAM")
def transport_tls_param(ctx: Context) -> Iterable[Finding]:
    """RFC 5630 section 5: TLS is chosen with a SIPS URI, never with transport=tls."""
    for call in ctx.calls:
        problems = []
        for m in call.messages:
            where = []
            if m.is_request and re.search(r";transport=tls\b", m.request_uri, re.I):
                where.append("Request-URI")
            for name in ("contact", "route", "record-route"):
                if any(re.search(r";transport=tls\b", v, re.I) for v in m.all(name)):
                    where.append(name.title())
            if where:
                problems.append((f"{m.summary()} uses transport=tls in {', '.join(where)}", [m]))
        yield from _report("SIP-TRANSPORT-TLS-PARAM", call, problems[:3],
                           "transport=tls was deprecated; use sips: with transport=tcp")


@check("SIP-IMS-HEADER-MISUSE")
def ims_header_misuse(ctx: Context) -> Iterable[Finding]:
    """RFC 7315 section 4.2.2 and RFC 8498 section 5."""
    for call in ctx.calls:
        problems = []
        for m in call.messages:
            if m.is_request and m.method == "REGISTER" and m.has("p-called-party-id"):
                problems.append(("REGISTER carries P-Called-Party-ID", [m]))
            psu = [v for raw in m.all("p-served-user") for v in raw.split(",") if v.strip()]
            if len(psu) > 1:
                problems.append((f"{m.summary()} carries {len(psu)} P-Served-User values; only "
                                 "one is allowed", [m]))
        yield from _report("SIP-IMS-HEADER-MISUSE", call, problems)


@check("SIP-GEOLOCATION-ROUTING-INVALID")
def geolocation_routing_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 6442 section 4.2.1: one Geolocation-Routing, with a value."""
    for call in ctx.calls:
        problems = []
        for m in call.messages:
            if not m.is_request:
                continue
            values = m.all("geolocation-routing")
            if len(values) > 1:
                problems.append((f"{m.method} carries Geolocation-Routing {len(values)} times",
                                 [m]))
            elif values and not values[0].strip():
                problems.append((f"{m.method} carries an empty Geolocation-Routing", [m]))
        yield from _report("SIP-GEOLOCATION-ROUTING-INVALID", call, problems)


@check("SIP-CSEQ-NOT-CONTIGUOUS")
def cseq_not_contiguous(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 section 12.2.1.1: in-dialog CSeq goes up by exactly one per request."""
    for call in ctx.calls:
        problems = []
        for d in call.dialogs:
            by_sender: dict[str, list[Message]] = {}
            for m in d.messages:
                if m.is_request and m.method not in ("ACK", "CANCEL") and m.to.tag:
                    by_sender.setdefault(m.from_.tag, []).append(m)
            for reqs in by_sender.values():
                nums = sorted({m.cseq_number for m in reqs if m.cseq_number is not None})
                for a, b in zip(nums, nums[1:], strict=False):
                    if b - a > 1:
                        later = next(m for m in reqs if m.cseq_number == b)
                        problems.append((f"in-dialog CSeq jumps from {a} to {b} "
                                         f"({later.method})", [later]))
                        break
        yield from _report("SIP-CSEQ-NOT-CONTIGUOUS", call, problems,
                           "Either the sender skipped numbers or the capture misses requests")
