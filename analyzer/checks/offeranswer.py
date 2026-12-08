"""SDP offer/answer rules beyond codecs and direction: RFC 3264 and the payload formats.

The dialog model pairs each SDP with the next one (analyzer/model.py). That pairing
is right for INVITE/200 and UPDATE/200, but a 200 repeating the answer of a reliable
183, or a re-INVITE arriving after it, would be paired as a new offer and answer.
_exchanges() keeps only pairs that can be a real offer and answer: the answer comes
from the other side, in a response, an ACK or a PRACK, and an offer in a response
only counts when its INVITE carried no SDP.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from .. import registry
from ..message import Message
from ..model import Call, SdpExchange, _sdp_of
from ..sdp import STATIC_PAYLOADS, Media, Sdp, is_unspecified
from .base import Context, Finding, _report, _tokens, _txn_of, check


def _exchanges(call: Call) -> Iterable[SdpExchange]:
    for d in call.dialogs:
        for ex in d.exchanges:
            if ex.answer is None or ex.answer_sdp is None:
                continue
            ans = ex.answer
            if ans.is_request and ans.method not in ("ACK", "PRACK"):
                continue
            if ans.src == ex.offer.src and ans.dst == ex.offer.dst:
                continue
            if ex.offer.is_request and not ans.is_request and (
                    ans.cseq_number, ans.method) != (ex.offer.cseq_number, ex.offer.method):
                continue                       # a response answers its own request only
            if ans.method == "ACK" and ans.cseq_number != ex.offer.cseq_number:
                continue
            if not ex.offer.is_request:
                t = _txn_of(call, ex.offer)
                if t is not None and t.request is not None and _sdp_of(t.request) is not None:
                    continue
            yield ex


def _sdps(call: Call) -> Iterable[tuple[Message, Sdp]]:
    """Every distinct SDP body in the call, with the first message that carried it."""
    seen: set[tuple] = set()
    for m in call.messages:
        sdp = _sdp_of(m)
        if sdp is None:
            continue
        key = (m.src, m.dst, sdp.raw)
        if key in seen:
            continue
        seen.add(key)
        yield m, sdp


def _label(md: Media, i: int) -> str:
    return f"m={md.kind} (section {i + 1})"


def _codec(md: Media, pt: int) -> tuple[str, int] | None:
    if pt in md.rtpmap:
        name, rate = md.rtpmap[pt]
        return name.upper(), rate
    if pt in STATIC_PAYLOADS:
        return STATIC_PAYLOADS[pt]
    return None


def _fmtp(md: Media, pt: int) -> dict[str, str]:
    out = {}
    for part in md.fmtp.get(pt, "").split(";"):
        k, _, v = part.partition("=")
        if k.strip():
            out[k.strip().lower()] = v.strip()
    return out


# ---------------------------------------------------------------- offer/answer state
@check("SDP-OFFER-WHILE-PENDING")
def offer_while_pending(ctx: Context) -> Iterable[Finding]:
    """RFC 3264 section 4, RFC 6337 section 4, RFC 3311 section 5.2.

    An offer in an INVITE or UPDATE is pending from the request until its answer:
    the first reliable provisional with SDP, or the final response. A second
    INVITE or UPDATE with SDP in that window, from either side, is a new offer
    while one is outstanding - unless it was refused with 491 or 500, which is
    the prescribed handling and reported elsewhere.
    """
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        offers = []
        for t in call.transactions:
            req = t.request
            if req is None or req.method not in ("INVITE", "UPDATE") or _sdp_of(req) is None:
                continue
            answered = [r.timestamp for r in t.responses
                        if r.is_final or (_sdp_of(r) is not None and "100rel" in _tokens(r, "require"))]
            offers.append((t, req, min(answered) if answered else float("inf")))
        for t, req, _ in offers:
            if any(r.status in (491, 500) for r in t.finals):
                continue
            tags = {req.from_.tag} | ({req.to.tag} if req.to.tag else set())
            for o, oreq, until in offers:
                if o is t or not (oreq.timestamp < req.timestamp < until):
                    continue
                if (oreq.cseq_number, oreq.method, oreq.from_.tag) == (
                        req.cseq_number, req.method, req.from_.tag):
                    continue                   # the same request, forwarded on another hop
                if not tags & {oreq.from_.tag, oreq.to.tag}:
                    continue
                problems.append((f"{req.method} at {req.timestamp:.3f}s carries a new offer "
                                 f"while the offer in {oreq.method} (CSeq {oreq.cseq_number}) "
                                 "is still unanswered", [oreq, req]))
                break
        yield from _report("SDP-OFFER-WHILE-PENDING", call, problems,
                           "The peer cannot know which offer an answer belongs to")


@check("SDP-PAYLOAD-MAPPING-CHANGED")
def payload_mapping_changed(ctx: Context) -> Iterable[Finding]:
    """RFC 3264 section 8.3.2: a dynamic payload type keeps its codec for the session."""
    for call in ctx.calls:
        problems = []
        for d in call.dialogs:
            bound: dict[tuple[int, int], tuple[str, int, Message]] = {}
            kinds: dict[int, str] = {}
            bodies = []
            if d.invite is not None and _sdp_of(d.invite) is not None:
                bodies.append(d.invite)
            bodies += [m for m in d.messages if m is not d.invite and _sdp_of(m) is not None]
            for m in sorted(bodies, key=lambda x: (x.timestamp, x.frame)):
                for i, md in enumerate(_sdp_of(m).media):
                    if kinds.get(i) != md.kind:               # a reused m= line starts afresh
                        kinds[i] = md.kind
                        for k in [k for k in bound if k[0] == i]:
                            del bound[k]
                    for pt, (name, rate) in md.rtpmap.items():
                        if pt < 96:
                            continue
                        prev = bound.setdefault((i, pt), (name.upper(), rate, m))
                        if prev[:2] != (name.upper(), rate):
                            problems.append((f"{_label(md, i)}: payload type {pt} was "
                                             f"{prev[0]}/{prev[1]} and is now {name}/{rate}",
                                             [prev[2], m]))
                            bound[(i, pt)] = (name.upper(), rate, m)
        yield from _report("SDP-PAYLOAD-MAPPING-CHANGED", call, problems,
                           "Packets with that number are decoded with the wrong codec")


@check("SDP-MLINE-REMOVED")
def mline_removed(ctx: Context) -> Iterable[Finding]:
    """RFC 3264 section 8: a new SDP keeps every m= line of the previous one."""
    for call in ctx.calls:
        problems = []
        for d in call.dialogs:
            last: dict[tuple, tuple[int, Message]] = {}
            bodies = ([d.invite] if d.invite is not None and _sdp_of(d.invite) else [])
            bodies += [m for m in d.messages if m is not d.invite and _sdp_of(m) is not None]
            for m in sorted(bodies, key=lambda x: (x.timestamp, x.frame)):
                sdp = _sdp_of(m)
                author = sdp.origin_identity
                n = len(sdp.media)
                if author in last and n < last[author][0]:
                    problems.append((f"{m.summary()} has {n} m= line(s) where the previous SDP "
                                     f"from the same origin had {last[author][0]}; a removed "
                                     "stream must stay with port 0", [last[author][1], m]))
                last[author] = (n, m)
        yield from _report("SDP-MLINE-REMOVED", call, problems)


@check("SDP-ANSWER-FORMAT-NOT-OFFERED")
def answer_format_not_offered(ctx: Context) -> Iterable[Finding]:
    """RFC 3264 section 6.1: an answer lists formats from the offer, with rtpmap for dynamic ones."""
    for call in ctx.calls:
        problems = []
        for ex in _exchanges(call):
            for i, (om, am) in enumerate(zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)):
                if am.is_disabled or om.kind != am.kind:
                    continue
                if not am.payload_types:                   # non-RTP formats: compare tokens
                    if om.proto != am.proto:               # SDP-SCTP-SYNTAX-MISMATCH's case
                        continue
                    extra = [f for f in am.formats if f not in om.formats]
                    if extra:
                        problems.append((f"{_label(am, i)}: the answer lists {', '.join(extra)}, "
                                         "which the offer did not", [ex.offer, ex.answer]))
                    continue
                offered = {_codec(om, pt) for pt in om.payload_types}
                for pt in am.payload_types:
                    if pt >= 96 and pt not in am.rtpmap:
                        problems.append((f"{_label(am, i)}: dynamic payload type {pt} in the "
                                         "answer has no a=rtpmap", [ex.answer]))
                        continue
                    codec = _codec(am, pt)
                    if codec is not None and codec not in offered:
                        problems.append((f"{_label(am, i)}: the answer offers {codec[0]}/{codec[1]} "
                                         f"(payload type {pt}), which the offer did not list",
                                         [ex.offer, ex.answer]))
        yield from _report("SDP-ANSWER-FORMAT-NOT-OFFERED", call, problems)


# ---------------------------------------------------------------- payload formats
# RFC 4867 section 8.3.1: these define the bit layout and must come back unmodified.
# mode-change-period/-capability/-neighbor and max-red are declarative: each side
# states its own, so an answer may differ.
_AMR_FIXED = ("octet-align", "crc", "robust-sorting", "interleaving")
_AMR_DEFAULT = {"octet-align": "0", "crc": "0", "robust-sorting": "0"}


def _channels(md: Media, pt: int) -> str:
    for v in md.attrs("rtpmap"):
        num, _, enc = v.partition(" ")
        if num.strip() == str(pt):
            parts = enc.strip().split("/")
            return parts[2] if len(parts) > 2 else "1"
    return "1"


@check("SDP-AMR-PARAMS-CHANGED")
def amr_params_changed(ctx: Context) -> Iterable[Finding]:
    """RFC 4867 section 8.3.1: an answer keeps the offer's AMR framing parameters."""
    for call in ctx.calls:
        problems = []
        for ex in _exchanges(call):
            for i, (om, am) in enumerate(zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)):
                if am.is_disabled:
                    continue
                for pt in am.payload_types:
                    codec = _codec(am, pt)
                    if (codec is None or codec[0] not in ("AMR", "AMR-WB")
                            or pt not in om.payload_types or _codec(om, pt) != codec):
                        continue
                    o, a = _fmtp(om, pt), _fmtp(am, pt)
                    changed = []
                    for key in _AMR_FIXED:
                        ov, av = (o.get(key, _AMR_DEFAULT.get(key)),
                                  a.get(key, _AMR_DEFAULT.get(key)))
                        if ov != av:
                            changed.append(f"{key} {ov or 'absent'} -> {av or 'absent'}")
                    if _channels(om, pt) != _channels(am, pt):
                        changed.append(f"channels {_channels(om, pt)} -> {_channels(am, pt)}")
                    if "mode-set" in o and a.get("mode-set") not in (None, o["mode-set"]):
                        changed.append(f"mode-set {o['mode-set']} -> {a['mode-set']}")
                    if (
                        a.get("mode-change-period") == "2"
                        and o.get("mode-change-period") != "2"
                        and o.get("mode-change-capability") != "2"
                    ):
                        changed.append(
                            "mode-change-period=2 required by the answer although the "
                            "offer supports neither mode-change-capability=2 nor "
                            "mode-change-period=2 (the payload type must be rejected)"
                        )
                    if changed:
                        problems.append((f"{_label(am, i)} {codec[0]} payload type {pt}: "
                                         + ", ".join(changed), [ex.offer, ex.answer]))
        yield from _report("SDP-AMR-PARAMS-CHANGED", call, problems,
                           "The two ends frame AMR differently and the audio is lost or garbled")


@check("SDP-CRYPTO-INVALID")
def crypto_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 4568 sections 5.1.1, 5.1.2 and 7.5."""
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for m, sdp in _sdps(call):
            for i, md in enumerate(sdp.media):
                tags = [c.split()[0] for c in md.crypto if c.split()]
                if dup := sorted({t for t in tags if tags.count(t) > 1}):
                    problems.append(
                        (
                            f"{m.summary()} {_label(md, i)} repeats crypto tag "
                            f"{', '.join(dup)}",
                            [m],
                        )
                    )
        for ex in _exchanges(call):
            keyfield = bool(re.search(r"(?m)^k=", ex.answer_sdp.raw))
            for i, (om, am) in enumerate(
                zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)
            ):
                # An offer may carry SDES next to k= or a=keymgt as alternatives; the
                # answer has to pick one (RFC 4568 section 7.5).
                if am.crypto and (
                    keyfield or am.has_attr("keymgt") or ex.answer_sdp.session_attrs("keymgt")
                ):
                    problems.append(
                        (
                            f"{_label(am, i)}: the answer carries a=crypto together "
                            "with k= or a=keymgt; it must choose one",
                            [ex.offer, ex.answer],
                        )
                    )
                if am.is_disabled or not om.crypto:
                    continue
                offered = {c.split()[0]: c.split()[1] for c in om.crypto if len(c.split()) > 1}
                if len(am.crypto) > 1:
                    problems.append((f"{_label(am, i)}: the answer carries {len(am.crypto)} crypto "
                                     "lines; it must accept exactly one", [ex.offer, ex.answer]))
                for c in am.crypto:
                    parts = c.split()
                    if len(parts) < 2:
                        continue
                    if parts[0] not in offered:
                        problems.append((f"{_label(am, i)}: answer crypto tag {parts[0]} is not "
                                         "one the offer used", [ex.offer, ex.answer]))
                    elif offered[parts[0]] != parts[1]:
                        problems.append((f"{_label(am, i)}: answer tag {parts[0]} uses "
                                         f"{parts[1]}, the offer's tag {parts[0]} was "
                                         f"{offered[parts[0]]}", [ex.offer, ex.answer]))
        yield from _report("SDP-CRYPTO-INVALID", call, problems,
                           "Without one agreed key and suite, SRTP cannot start")


# Clock rates a payload format's own specification fixes. The IANA registry's rates
# are "normal values" (its own note says so): G7221 runs at 16000 or 32000 (RFC 5577),
# L16 at any rate. Only these are held to one rate.
FIXED_RATES = {
    # RFC 3551 section 6, Table 4 (G.722's 8000 is the RFC's own historical quirk).
    "audio/pcmu": 8000,
    "audio/pcma": 8000,
    "audio/g722": 8000,
    "audio/g729": 8000,
    "audio/g723": 8000,
    "audio/gsm": 8000,
    "audio/g728": 8000,
    "audio/amr": 8000,
    "audio/amr-wb": 16000,  # RFC 4867 sections 8.1 and 8.2
    "audio/ilbc": 8000,  # RFC 3952
    "audio/evs": 16000,  # 3GPP TS 26.445, Annex A
}


@check("SDP-CODEC-UNREGISTERED")
def codec_unregistered(ctx: Context) -> Iterable[Finding]:
    """RFC 8866 section 6.6, RFC 3551 section 3, RFC 7587 section 7.

    An a=rtpmap encoding name is a registered media subtype of the m= line's type,
    at the clock rate the registry gives when it gives one; opus is always
    opus/48000/2. Names real stacks use without a registration are listed in
    analyzer.registry VENDOR and documented by a kb_note.
    """
    reg = registry.get()
    if not reg.loaded:
        return
    for call in ctx.calls:
        problems: list[tuple[str, list[Message]]] = []
        for m, sdp in _sdps(call):
            for md in sdp.media:
                if md.kind not in ("audio", "video", "text", "application") or md.is_disabled:
                    continue
                for value in md.attrs("rtpmap"):
                    pt, _, enc = value.partition(" ")
                    parts = enc.strip().split("/")
                    name = parts[0]
                    rate = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
                    if not name:
                        continue
                    if not reg.codec_known(md.kind, name):
                        problems.append((f"{md.kind}/{name} (a=rtpmap:{pt}) is not a registered "
                                         "media type", [m]))
                        continue
                    fixed = FIXED_RATES.get(f"{md.kind}/{name}".lower())
                    if (
                        md.kind == "video"
                        and fixed is None
                        and rate is not None
                        and name.lower() not in ("rtx", "red", "ulpfec", "flexfec")
                    ):
                        fixed = 90000  # RFC 3551 section 5: video uses 90 kHz
                    if fixed is not None and rate is not None and fixed != rate:
                        problems.append((f"{md.kind}/{name} is registered at {fixed} Hz; "
                                         f"a=rtpmap:{pt} says {rate}", [m]))
                    elif name.lower() == "opus" and (rate != 48000 or parts[2:3] != ["2"]):
                        problems.append((f"a=rtpmap:{pt} {enc.strip()}: opus must be written "
                                         "opus/48000/2 whatever the actual rate and channels", [m]))
        yield from _report("SDP-CODEC-UNREGISTERED", call, problems,
                           "A peer that matches codecs by registered name or rate will not "
                           "recognise it")


# ---------------------------------------------------------------- WebRTC answer rules
def _in_bundle(sdp: Sdp, md: Media) -> bool:
    mid = md.attr("mid")
    if not mid:
        return False
    return any(g.split()[:1] and g.split()[0].upper() == "BUNDLE" and mid in g.split()[1:]
               for g in sdp.session_attrs("group"))


@check("SDP-RTCP-MUX-UNOFFERED")
def rtcp_mux_unoffered(ctx: Context) -> Iterable[Finding]:
    """RFC 5761 section 5.1.1 and RFC 8035 section 3.1."""
    for call in ctx.calls:
        problems = []
        for ex in _exchanges(call):
            offer_bundle_mux = any(m.has_attr("rtcp-mux") for m in ex.offer_sdp.media)
            for i, (om, am) in enumerate(zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)):
                if am.is_disabled or not am.has_attr("rtcp-mux") or om.has_attr("rtcp-mux"):
                    continue
                if offer_bundle_mux and _in_bundle(ex.offer_sdp, om):
                    continue
                problems.append((f"{_label(am, i)}: the answer has a=rtcp-mux but the offer did "
                                 "not ask for it", [ex.offer, ex.answer]))
        yield from _report("SDP-RTCP-MUX-UNOFFERED", call, problems,
                           "The offerer keeps expecting RTCP on its own port")


def _simulcast(value: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    toks = value.split()
    for direction, ids in zip(toks[::2], toks[1::2], strict=False):
        out[direction.lower()] = {i.lstrip("~") for i in re.split(r"[;,]", ids) if i}
    return out


@check("SDP-SIMULCAST-ANSWER-INVALID")
def simulcast_answer_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 8853 section 5.3.2 and RFC 8851 section 6.3."""
    flip = {"send": "recv", "recv": "send"}
    for call in ctx.calls:
        problems = []
        for ex in _exchanges(call):
            for i, (om, am) in enumerate(zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)):
                if am.is_disabled:
                    continue
                offered_rid = {v.split()[0]: v.split()[1].lower() for v in om.attrs("rid")
                               if len(v.split()) > 1}
                for v in am.attrs("rid"):
                    parts = v.split()
                    if len(parts) < 2:
                        continue
                    if parts[0] not in offered_rid:
                        problems.append((f"{_label(am, i)}: answer a=rid:{parts[0]} was not in "
                                         "the offer", [ex.offer, ex.answer]))
                    elif parts[1].lower() != flip.get(offered_rid[parts[0]]):
                        problems.append((f"{_label(am, i)}: a=rid:{parts[0]} is "
                                         f"{offered_rid[parts[0]]} in the offer and {parts[1]} in "
                                         "the answer; the answer must reverse it",
                                         [ex.offer, ex.answer]))
                osc, asc = om.attrs("simulcast"), am.attrs("simulcast")
                if asc and not osc:
                    problems.append((f"{_label(am, i)}: the answer has a=simulcast and the offer "
                                     "did not", [ex.offer, ex.answer]))
                    continue
                if not (osc and asc):
                    continue
                o, a = _simulcast(osc[0]), _simulcast(asc[0])
                for direction, ids in a.items():
                    back = flip.get(direction)
                    if back not in o:
                        problems.append((f"{_label(am, i)}: the answer's simulcast {direction} has "
                                         f"no {back} in the offer to reverse",
                                         [ex.offer, ex.answer]))
                    elif extra := ids - o[back]:
                        problems.append((f"{_label(am, i)}: the answer's simulcast {direction} "
                                         f"adds {', '.join(sorted(extra))}", [ex.offer, ex.answer]))
        yield from _report("SDP-SIMULCAST-ANSWER-INVALID", call, problems)


@check("SDP-RTT-MIXER-UNOFFERED")
def rtt_mixer_unoffered(ctx: Context) -> Iterable[Finding]:
    """RFC 9071 section 2.3.2: rtt-mixer appears in an answer only if offered."""
    for call in ctx.calls:
        problems = []
        for ex in _exchanges(call):
            for i, (om, am) in enumerate(zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)):
                if (am.has_attr("rtt-mixer") or ex.answer_sdp.session_attrs("rtt-mixer")) and not (
                        om.has_attr("rtt-mixer") or ex.offer_sdp.session_attrs("rtt-mixer")):
                    problems.append((f"{_label(am, i)}: the answer has a=rtt-mixer, the offer did "
                                     "not", [ex.offer, ex.answer]))
        yield from _report("SDP-RTT-MIXER-UNOFFERED", call, problems)


# ---------------------------------------------------------------- one SDP at a time
@check("SDP-PORT-ZERO-CANDIDATES")
def port_zero_candidates(ctx: Context) -> Iterable[Finding]:
    """RFC 8839 section 4.4.1.1.2 and RFC 9429 section 5.2.1."""
    for call in ctx.calls:
        problems = []
        for m, sdp in _sdps(call):
            for i, md in enumerate(sdp.media):
                bundle_only = md.has_attr("bundle-only")
                if md.is_disabled and not bundle_only and md.attrs("candidate"):
                    problems.append((f"{m.summary()} {_label(md, i)} is rejected (port 0) but "
                                     "still lists ICE candidates", [m]))
                if bundle_only and (md.has_attr("ice-ufrag") or md.has_attr("ice-pwd")):
                    problems.append((f"{m.summary()} {_label(md, i)} is bundle-only but carries "
                                     "its own ICE credentials", [m]))
        yield from _report("SDP-PORT-ZERO-CANDIDATES", call, problems)


@check("SDP-ICE-ZERO-ADDRESS-HOLD")
def ice_zero_address_hold(ctx: Context) -> Iterable[Finding]:
    """RFC 8839 section 4.4.1.1.1: ICE agents hold with sendonly/inactive, never c=0.0.0.0."""
    for call in ctx.calls:
        problems = []
        for d in call.dialogs:
            last: dict[tuple, Sdp] = {}
            bodies = ([d.invite] if d.invite is not None and _sdp_of(d.invite) else [])
            bodies += [m for m in d.messages if m is not d.invite and _sdp_of(m) is not None]
            for m in sorted(bodies, key=lambda x: (x.timestamp, x.frame)):
                sdp = _sdp_of(m)
                prev = last.get(sdp.origin_identity)
                last[sdp.origin_identity] = sdp
                if prev is None:
                    continue
                for i, md in enumerate(sdp.media):
                    if md.is_disabled or sdp.attr_for(md, "ice-ufrag") is None:
                        continue
                    addr = sdp.address_for(md)
                    if not (addr and is_unspecified(addr)) or md.port == 9:
                        continue
                    if i < len(prev.media) and not is_unspecified(prev.address_for(prev.media[i]) or "x"):
                        problems.append((f"{m.summary()} {_label(md, i)} moves an ICE stream to "
                                         f"c={addr} port {md.port}: hold by address, which ICE "
                                         "agents must not use", [m]))
        yield from _report("SDP-ICE-ZERO-ADDRESS-HOLD", call, problems,
                           "Use a=sendonly or a=inactive; the ICE session is torn down otherwise")


@check("SDP-PRECONDITION-NO-REQUIRE")
def precondition_no_require(ctx: Context) -> Iterable[Finding]:
    """RFC 3312 section 11: mandatory preconditions need Require: precondition."""
    for call in ctx.calls:
        problems = []
        for m, sdp in _sdps(call):
            if not (m.is_request and m.method in ("INVITE", "UPDATE")):
                continue  # the offerer is bound; answers are not
            mandatory = any(
                "mandatory" in v.lower().split() for md in sdp.media for v in md.attrs("des")
            )
            if mandatory and "precondition" not in _tokens(m, "require"):
                problems.append((f"{m.method} offers a mandatory precondition (a=des ... mandatory) "
                                 "without Require: precondition", [m]))
        yield from _report("SDP-PRECONDITION-NO-REQUIRE", call, problems,
                           "A UAS without precondition support accepts the call and ignores them")


@check("SDP-GROUP-PORT-ZERO")
def group_port_zero(ctx: Context) -> Iterable[Finding]:
    """RFC 5888 section 9.2: a group names no m= line whose port is zero."""
    for call in ctx.calls:
        problems = []
        for m, sdp in _sdps(call):
            disabled = {md.attr("mid") for md in sdp.media if md.is_disabled and md.attr("mid")}
            for value in sdp.session_attrs("group"):
                parts = value.split()
                if not parts or parts[0].upper() == "BUNDLE":
                    continue
                if dead := [t for t in parts[1:] if t in disabled]:
                    problems.append((f"{m.summary()} a=group:{value} names {', '.join(dead)}, "
                                     "whose m= line has port 0", [m]))
        yield from _report("SDP-GROUP-PORT-ZERO", call, problems)


@check("SDP-OBSOLETE-FIELDS")
def obsolete_fields(ctx: Context) -> Iterable[Finding]:
    """RFC 8866 sections 5.3 and 5.12: no k= line, no empty s= line."""
    for call in ctx.calls:
        problems = []
        for m, sdp in _sdps(call):
            lines = [line.strip() for line in sdp.raw.replace("\r\n", "\n").split("\n")]
            if any(line.startswith("k=") for line in lines):
                problems.append((f"{m.summary()} carries a k= line", [m]))
            if any(line == "s=" for line in lines):
                problems.append((f"{m.summary()} has an empty s= line; use s=-", [m]))
        yield from _report("SDP-OBSOLETE-FIELDS", call, problems[:3],
                           "Strict parsers reject the SDP")


@check("SDP-DCMAP-INVALID")
def dcmap_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 8864 section 6.2: max-retr and max-time exclude each other."""
    for call in ctx.calls:
        problems = []
        for m, sdp in _sdps(call):
            for md in sdp.media:
                for v in md.attrs("dcmap"):
                    if "max-retr" in v and "max-time" in v:
                        problems.append((f"{m.summary()} a=dcmap:{v} sets both max-retr and "
                                         "max-time", [m]))
        yield from _report("SDP-DCMAP-INVALID", call, problems,
                           "The receiver must reject the SDP")
