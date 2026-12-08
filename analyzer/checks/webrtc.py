"""ICE, DTLS-SRTP, BUNDLE and the rest of the WebRTC offer/answer rules.

Each check reads one SDP, or one offer with its answer, and reports what makes the
media fail to come up: missing ICE credentials, DTLS roles that cannot connect, a
BUNDLE group the far end must ignore. SIP gateways to WebRTC produce most of these.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from .. import registry
from ..message import Message
from ..model import Call, SdpExchange
from ..sdp import Media, Sdp
from .base import Context, Finding, check, finding


def _exchanges(call: Call) -> Iterable[SdpExchange]:
    for d in call.dialogs:
        yield from d.exchanges


def _bodies(call: Call) -> Iterable[tuple[Message, Sdp, str]]:
    """Every SDP the dialogs carried, once each, with whether it was an offer or answer."""
    seen: set[int] = set()
    for ex in _exchanges(call):
        for msg, sdp, role in ((ex.offer, ex.offer_sdp, "offer"),
                               (ex.answer, ex.answer_sdp, "answer")):
            if msg is not None and sdp is not None and id(msg) not in seen:
                seen.add(id(msg))
                yield msg, sdp, role


def _who(msg: Message) -> str:
    return f"{'request' if msg.is_request else 'response'} {msg.summary()}"


def _is_dtls(md: Media) -> bool:
    """TLS or DTLS media: UDP/TLS/RTP/SAVPF, TCP/TLS/..., UDP/DTLS/SCTP, DTLS/SCTP."""
    proto = md.proto.upper()
    return ("TLS" in proto and "SCTP" not in proto) or "DTLS/SCTP" in proto


def _mid(md: Media) -> str | None:
    return md.attr("mid")


def _bundle_tags(sdp: Sdp) -> list[str] | None:
    for value in sdp.session_attrs("group"):
        parts = value.split()
        if parts and parts[0].upper() == "BUNDLE":
            return parts[1:]
    return None


def _bundled_attr(sdp: Sdp, md: Media, name: str) -> str | None:
    """A TRANSPORT-category attribute of an m= section: its own, the session's, or -
    for a bundled section - the one the BUNDLE group's sections share (RFC 9143
    section 7.1.3 puts them in the tagged section only)."""
    value = sdp.attr_for(md, name)
    if value is not None:
        return value
    tags = _bundle_tags(sdp) or []
    if _mid(md) in tags:
        for other in sdp.media:
            if _mid(other) in tags and other.attr(name) is not None:
                return other.attr(name)
    return None


# ---------------------------------------------------------------- ICE
@check("SDP-ICE-CREDENTIALS-MISSING")
def ice_credentials_missing(ctx: Context) -> Iterable[Finding]:
    """RFC 8839 section 5.4: ufrag 4-256 and pwd 22-256 ice-chars, present for every stream."""
    for call in ctx.calls:
        for msg, sdp, role in _bodies(call):
            problems = []
            for i, md in enumerate(sdp.media):
                if md.is_disabled or not md.attrs("candidate"):
                    continue
                ufrag, pwd = sdp.attr_for(md, "ice-ufrag"), sdp.attr_for(md, "ice-pwd")
                label = f"m={md.kind} (section {i + 1})"
                if ufrag is None or pwd is None:
                    missing = " and ".join(n for n, v in (("ice-ufrag", ufrag), ("ice-pwd", pwd))
                                           if v is None)
                    problems.append(f"{label} has candidates but no {missing}")
                    continue
                if not 4 <= len(ufrag) <= 256:
                    problems.append(f"{label}: ice-ufrag is {len(ufrag)} characters (4-256 allowed)")
                if not 22 <= len(pwd) <= 256:
                    problems.append(f"{label}: ice-pwd is {len(pwd)} characters (22-256 allowed)")
            if problems:
                yield finding("SDP-ICE-CREDENTIALS-MISSING", call,
                              f"the {role} ({_who(msg)}) cannot be used for ICE: "
                              + "; ".join(problems)
                              + ". Connectivity checks need both credentials, so ICE fails.", msg)


# ---------------------------------------------------------------- DTLS
# RFC 4145 lets a TCP answer say holdconn; RFC 8842 section 5.1 forbids holdconn for a
# DTLS association, in an offer or an answer, so it is never a valid DTLS role.
_VALID_ANSWER = {"active": {"passive"}, "passive": {"active"},
                 "actpass": {"active", "passive"}, "holdconn": set()}


@check("SDP-DTLS-SETUP-INVALID")
def dtls_setup_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 4145 section 4.1: the answer picks a role that complements the offer."""
    for call in ctx.calls:
        for ex in _exchanges(call):
            if ex.answer_sdp is None:
                continue
            bad: dict[tuple[str, str], list[str]] = {}
            for i, (om, am) in enumerate(zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)):
                if am.is_disabled or not (_is_dtls(om) or _is_dtls(am)):
                    continue
                offered = (_bundled_attr(ex.offer_sdp, om, "setup") or "active").lower()
                answered = (_bundled_attr(ex.answer_sdp, am, "setup") or "passive").lower()
                if answered not in _VALID_ANSWER.get(offered, {answered}):
                    bad.setdefault((offered, answered), []).append(f"m={am.kind} (section {i + 1})")
            for (offered, answered), sections in bad.items():
                why = ("RFC 8842 section 5.1 forbids holdconn for DTLS; to pause media "
                       "use a direction attribute instead"
                       if "holdconn" in (offered, answered) else
                       "an answer must choose a role, and actpass is not one"
                       if answered == "actpass" else
                       "both ends now wait for, or both start, the DTLS handshake")
                yield finding("SDP-DTLS-SETUP-INVALID", call,
                              f"offer a=setup:{offered}, answer a=setup:{answered} for "
                              f"{', '.join(sections)} - {why}, so no DTLS association and no "
                              "SRTP keys.", ex.offer, ex.answer)


@check("SDP-DTLS-FINGERPRINT-MISSING")
def dtls_fingerprint_missing(ctx: Context) -> Iterable[Finding]:
    """RFC 8122 section 5: endpoints MUST provide a certificate fingerprint for TLS/DTLS media."""
    for call in ctx.calls:
        for msg, sdp, role in _bodies(call):
            bare = [
                f"m={md.kind} {md.proto}"
                for md in sdp.media
                if not md.is_disabled
                and _is_dtls(md)
                and _bundled_attr(sdp, md, "fingerprint") is None
            ]
            if bare:
                yield finding("SDP-DTLS-FINGERPRINT-MISSING", call,
                              f"the {role} ({_who(msg)}) uses DTLS but carries no a=fingerprint "
                              f"for {', '.join(bare)}: the peer cannot authenticate the DTLS "
                              "handshake and must not send media.", msg)


# ---------------------------------------------------------------- BUNDLE and grouping
@check("SDP-BUNDLE-MID-MISSING")
def bundle_mid_missing(ctx: Context) -> Iterable[Finding]:
    """RFC 5888 section 6: with a=group, every m= line needs a mid, and every tag must exist."""
    for call in ctx.calls:
        for msg, sdp, role in _bodies(call):
            groups = sdp.session_attrs("group")
            if not groups:
                continue
            mids = [_mid(md) for md in sdp.media]
            problems = []
            unnamed = [f"m={md.kind} (section {i + 1})" for i, (md, mid) in
                       enumerate(zip(sdp.media, mids, strict=True)) if mid is None]
            if unnamed:
                problems.append(f"{', '.join(unnamed)} has no a=mid, so no grouping may be applied")
            bundled = [t for v in groups if v.split()[:1] and v.split()[0].upper() == "BUNDLE"
                       for t in v.split()[1:]]
            if twice := sorted({t for t in bundled if bundled.count(t) > 1}):
                problems.append(f"mid {', '.join(twice)} is in more than one BUNDLE group, which "
                                "RFC 9143 section 5 forbids")
            for value in groups:
                parts = value.split()
                dangling = [t for t in parts[1:] if t not in mids]
                if dangling:
                    problems.append(f"a=group:{value} names {', '.join(dangling)}, which no m= "
                                    "line carries, so the group must be ignored")
            if problems:
                yield finding("SDP-BUNDLE-MID-MISSING", call,
                              f"the {role} ({_who(msg)}): " + "; ".join(problems) + ".", msg)


@check("SDP-BUNDLE-ANSWER-INCONSISTENT")
def bundle_answer_inconsistent(ctx: Context) -> Iterable[Finding]:
    """RFC 9143 sections 7.3.1 and 7.3.3: what an answer may put in its BUNDLE group."""
    for call in ctx.calls:
        for ex in _exchanges(call):
            if ex.answer_sdp is None:
                continue
            answer_tags = _bundle_tags(ex.answer_sdp)
            if answer_tags is None:
                continue
            offer_tags = _bundle_tags(ex.offer_sdp) or []
            by_mid = {_mid(md): md for md in ex.answer_sdp.media}
            problems = [f"mid {t} was not in the offer's BUNDLE group"
                        for t in answer_tags if t not in offer_tags]
            problems += [f"mid {t} is in the group but its m= line is rejected (port 0)"
                         for t in answer_tags if t in by_mid and by_mid[t].is_disabled]
            problems += [f"mid {_mid(md)} carries a=bundle-only, which an answer must never include"
                         for md in ex.answer_sdp.media if md.has_attr("bundle-only")]
            problems += [f"mid {_mid(md)} is bundled but carries a=rtcp, which no bundled m= "
                         "section of an answer may include (RFC 9143 section 9.3.1.2)"
                         for md in ex.answer_sdp.media
                         if _mid(md) in answer_tags and not md.is_disabled and md.has_attr("rtcp")]
            if problems:
                yield finding("SDP-BUNDLE-ANSWER-INCONSISTENT", call,
                              "the answer's BUNDLE group breaks the answer rules: "
                              + "; ".join(problems) + ".", ex.offer, ex.answer)


@check("SDP-BUNDLE-MUX-VIOLATION")
def bundle_mux_violation(ctx: Context) -> Iterable[Finding]:
    """RFC 8859 section 4.3: IDENTICAL attributes must have one value across a BUNDLE group.

    Only a conflicting value is reported. Browsers repeat these attributes in every
    bundled section, which RFC 8843 allowed, and RFC 9143 only moved them to the
    tagged section, so repetition alone is not a fault.
    """
    reg = registry.get()
    if not reg.loaded:
        return
    for call in ctx.calls:
        for msg, sdp, role in _bodies(call):
            tags = _bundle_tags(sdp)
            if not tags:
                continue
            bundled = [md for md in sdp.media if _mid(md) in tags]
            values: dict[str, dict[str, set[str]]] = {}
            for md in bundled:
                for name, value in md.attributes:
                    attr = reg.sdp_attribute(name)
                    if attr is not None and attr.mux == "IDENTICAL":
                        values.setdefault(name, {}).setdefault(value, set()).add(_mid(md))
            conflicts = [f"a={name} is " + " vs ".join(
                             f"'{v or '(no value)'}' in mid {','.join(sorted(m))}"
                             for v, m in sorted(vals.items()))
                         for name, vals in sorted(values.items()) if len(vals) > 1]
            if conflicts:
                yield finding("SDP-BUNDLE-MUX-VIOLATION", call,
                              f"the {role} ({_who(msg)}) bundles media whose IDENTICAL-category "
                              "attributes disagree: " + "; ".join(conflicts)
                              + ". One transport cannot honour both values.", msg)


@check("SDP-RTCP-MUX-ONLY-REJECTED")
def rtcp_mux_only_rejected(ctx: Context) -> Iterable[Finding]:
    """RFC 8858 section 4.3: accept with a=rtcp-mux, or reject with port 0."""
    for call in ctx.calls:
        for ex in _exchanges(call):
            if ex.answer_sdp is None:
                continue
            for i, (om, am) in enumerate(zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False)):
                if not om.has_attr("rtcp-mux-only") or am.is_disabled:
                    continue
                if not am.has_attr("rtcp-mux"):
                    yield finding("SDP-RTCP-MUX-ONLY-REJECTED", call,
                                  f"m={om.kind} (section {i + 1}): the offer requires RTP/RTCP "
                                  "multiplexing (a=rtcp-mux-only) and the answer accepts the "
                                  "media without a=rtcp-mux; the offerer has no RTCP port to "
                                  "fall back to and must disable the media.", ex.offer, ex.answer)
                elif am.has_attr("rtcp-mux-only"):
                    yield finding("SDP-RTCP-MUX-ONLY-REJECTED", call,
                                  f"m={om.kind} (section {i + 1}): the answer carries "
                                  "a=rtcp-mux-only, which only an offer may contain.",
                                  ex.offer, ex.answer)


# ---------------------------------------------------------------- RTP details
@check("SDP-EXTMAP-ID-CONFLICT")
def extmap_id_conflict(ctx: Context) -> Iterable[Finding]:
    """RFC 8285 section 5: each extension ID is used once per media section."""
    for call in ctx.calls:
        for msg, sdp, role in _bodies(call):
            problems = []
            scopes = [("session level", sdp.session_attrs("extmap"))]
            scopes += [(f"m={md.kind} (section {i + 1})", sdp.session_attrs("extmap") + md.attrs("extmap"))
                       for i, md in enumerate(sdp.media)]
            for label, values in scopes:
                by_id: dict[str, set[str]] = {}
                for value in values:
                    parts = value.split()
                    if len(parts) >= 2:
                        by_id.setdefault(parts[0].split("/")[0], set()).add(parts[1])
                problems += [f"{label}: id {i} maps to {' and '.join(sorted(uris))}"
                             for i, uris in sorted(by_id.items()) if len(uris) > 1]
            if problems:
                yield finding("SDP-EXTMAP-ID-CONFLICT", call,
                              f"the {role} ({_who(msg)}) reuses RTP header extension IDs: "
                              + "; ".join(dict.fromkeys(problems))
                              + ". A receiver cannot tell which extension a packet carries.", msg)


_APT = re.compile(r"(?:^|;)\s*apt=(\d+)")


@check("SDP-RTX-APT-INVALID")
def rtx_apt_invalid(ctx: Context) -> Iterable[Finding]:
    """RFC 4588 section 8.6: an rtx payload type's apt names the payload type it repairs."""
    for call in ctx.calls:
        for msg, sdp, role in _bodies(call):
            problems = []
            for md in sdp.media:
                pts = set(md.payload_types)
                for pt, (name, _) in md.rtpmap.items():
                    if name.lower() != "rtx":
                        continue
                    apt = _APT.search(md.fmtp.get(pt, ""))
                    if apt is None:
                        problems.append(f"m={md.kind}: rtx payload {pt} has no apt=")
                    elif int(apt.group(1)) not in pts:
                        problems.append(f"m={md.kind}: rtx payload {pt} repairs apt={apt.group(1)}, "
                                        "which is not on the m= line")
            if problems:
                yield finding("SDP-RTX-APT-INVALID", call,
                              f"the {role} ({_who(msg)}): " + "; ".join(problems)
                              + ". Retransmissions for that stream cannot be decoded.", msg)


@check("SDP-SIMULCAST-RID-UNDECLARED")
def simulcast_rid_undeclared(ctx: Context) -> Iterable[Finding]:
    """RFC 8853 section 5.1: every stream in a=simulcast is a rid-id declared with a=rid."""
    for call in ctx.calls:
        for msg, sdp, role in _bodies(call):
            problems = []
            for md in sdp.media:
                declared = {v.split()[0] for v in md.attrs("rid") if v.split()}
                for value in md.attrs("simulcast"):
                    ids = {t.lstrip("~") for t in re.split(r"[\s;,]+", value)
                           if t and t not in ("send", "recv")}
                    if missing := sorted(ids - declared):
                        problems.append(f"m={md.kind}: simulcast names {', '.join(missing)} "
                                        "with no matching a=rid")
            if problems:
                yield finding("SDP-SIMULCAST-RID-UNDECLARED", call,
                              f"the {role} ({_who(msg)}): " + "; ".join(problems)
                              + ". Those simulcast layers cannot be negotiated.", msg)


# ---------------------------------------------------------------- data channels
def _sctp_syntax(md: Media) -> str | None:
    if md.has_attr("sctpmap") or md.proto.upper() == "DTLS/SCTP":
        return "legacy (a=sctpmap, DTLS/SCTP)"
    if md.has_attr("sctp-port") or md.proto.upper() in ("UDP/DTLS/SCTP", "TCP/DTLS/SCTP"):
        return "RFC 8841 (a=sctp-port, UDP/DTLS/SCTP)"
    return None


@check("SDP-SCTP-SYNTAX-MISMATCH")
def sctp_syntax_mismatch(ctx: Context) -> Iterable[Finding]:
    """The pre-RFC 8841 data-channel syntax answered in the current one, or the reverse."""
    for call in ctx.calls:
        for ex in _exchanges(call):
            if ex.answer_sdp is None:
                continue
            for om, am in zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False):
                if om.kind != "application" or am.is_disabled:
                    continue
                offered, answered = _sctp_syntax(om), _sctp_syntax(am)
                if offered and answered and offered != answered:
                    yield finding("SDP-SCTP-SYNTAX-MISMATCH", call,
                                  f"the data channel was offered in the {offered} syntax and "
                                  f"answered in the {answered} syntax; the two ends disagree "
                                  "on the SCTP port, so the data channel does not open.",
                                  ex.offer, ex.answer)
