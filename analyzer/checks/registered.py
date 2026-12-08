"""Registry checks: values in the trace that no IANA registry holds.

A value missing from the registry is either a typo, a vendor extension or a draft
that never became standard; any of them can make the far end ignore or refuse it.
Values that real stacks send and the knowledge base documents (analyzer.registry
VENDOR) are not reported. One finding per call and kind of value, listing them all.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from .. import registry
from ..message import Message
from ..model import Call, _sdp_of
from ..sdp import Sdp
from .base import Context, Finding, check, finding


def _sdps(call: Call) -> Iterable[tuple[Message, Sdp]]:
    for m in call.messages:
        sdp = _sdp_of(m)
        if sdp is not None:
            yield m, sdp


def _report(check_id: str, call: Call, what: str, seen: dict[str, Message],
            why: str) -> Iterable[Finding]:
    if not seen:
        return
    names = ", ".join(sorted(seen))
    first = sorted(seen.values(), key=lambda m: (m.timestamp, m.frame))
    yield finding(check_id, call, f"{what} not in the IANA registry: {names}. {why}",
                  *first[:3])


def _registry() -> registry.Registry | None:
    reg = registry.get()
    return reg if reg.loaded else None


# ---------------------------------------------------------------- SDP
@check("SDP-ATTR-UNREGISTERED")
def sdp_attr_unregistered(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m, sdp in _sdps(call):
            names = [k for k, _ in sdp.attributes] + [k for md in sdp.media for k, _ in md.attributes]
            for name in names:
                if name and not reg.sdp_attribute_known(name):
                    seen.setdefault(f"a={name}", m)
        yield from _report("SDP-ATTR-UNREGISTERED", call, "SDP attribute(s)", seen,
                           "A receiver ignores an attribute it does not understand, so whatever "
                           "it was meant to negotiate did not happen.")


@check("SDP-ATTR-WRONG-LEVEL")
def sdp_attr_wrong_level(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m, sdp in _sdps(call):
            placed = [(k, "session") for k, _ in sdp.attributes]
            placed += [(k, "media") for md in sdp.media for k, _ in md.attributes]
            for name, level in placed:
                attr = reg.sdp_attribute(name)
                if attr is None or not ({"session", "media"} & attr.usage):
                    continue                    # unknown, or source/dcsa-only: not this check
                if level not in attr.usage:
                    allowed = " or ".join(sorted({"session", "media"} & attr.usage))
                    seen.setdefault(f"a={attr.name} at {level} level (registered for {allowed})", m)
        if seen:
            first = sorted(seen.values(), key=lambda m: (m.timestamp, m.frame))
            yield finding("SDP-ATTR-WRONG-LEVEL", call,
                          "attribute(s) placed where the registry does not allow them: "
                          + "; ".join(sorted(seen)), *first[:3])


@check("SDP-PROTO-UNREGISTERED")
def sdp_proto_unregistered(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen = {f"m={md.kind} ... {md.proto}": m for m, sdp in _sdps(call)
                for md in sdp.media if md.proto and md.proto not in reg.protos}
        yield from _report("SDP-PROTO-UNREGISTERED", call, "media transport protocol(s)", seen,
                           "The answerer cannot match a protocol it does not know and has to "
                           "reject that media line.")


@check("SDP-BWTYPE-UNREGISTERED")
def sdp_bwtype_unregistered(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m, sdp in _sdps(call):
            for bwtype, _ in sdp.bandwidth + [b for md in sdp.media for b in md.bandwidth]:
                # 'X-' bandwidth types are experimental by definition (RFC 8866 section 5.8).
                if bwtype and not bwtype.upper().startswith("X-") and bwtype.upper() not in reg.bwtypes:
                    seen.setdefault(f"b={bwtype}", m)
        yield from _report("SDP-BWTYPE-UNREGISTERED", call, "bandwidth type(s)", seen,
                           "An unknown b= line is ignored, so the bandwidth it states was not applied.")


@check("SDP-RTCP-FB-UNKNOWN")
def sdp_rtcp_fb_unknown(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m, sdp in _sdps(call):
            for md in sdp.media:
                for value in md.attrs("rtcp-fb"):
                    parts = value.split(None, 2)          # <pt|*> <type> [<param>]
                    if len(parts) < 2:
                        continue
                    fb_type, param = parts[1], parts[2] if len(parts) > 2 else ""
                    if not reg.rtcp_fb_known(fb_type, param):
                        seen.setdefault(f"rtcp-fb {fb_type}{' ' + param if param else ''}", m)
        yield from _report("SDP-RTCP-FB-UNKNOWN", call, "RTCP feedback value(s)", seen,
                           "Feedback a receiver does not understand is ignored, so this "
                           "feedback (loss recovery, picture requests) is not in effect.")


@check("SDP-EXTMAP-URI-UNKNOWN")
def sdp_extmap_uri_unknown(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m, sdp in _sdps(call):
            values = sdp.session_attrs("extmap") + [v for md in sdp.media for v in md.attrs("extmap")]
            for value in values:
                parts = value.split()
                if len(parts) >= 2 and not reg.extmap_known(parts[1]):
                    seen.setdefault(parts[1], m)
        yield from _report("SDP-EXTMAP-URI-UNKNOWN", call, "RTP header extension URI(s)", seen,
                           "An answerer that does not understand an extension drops it from "
                           "the answer, so it is not used on the media.")


@check("SDP-GROUP-SEMANTICS-UNKNOWN")
def sdp_group_semantics_unknown(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m, sdp in _sdps(call):
            for value in sdp.session_attrs("group"):
                semantics = value.split()[0] if value.split() else ""
                if semantics and semantics.upper() not in reg.group_semantics:
                    seen.setdefault(f"a=group:{semantics}", m)
        yield from _report("SDP-GROUP-SEMANTICS-UNKNOWN", call, "media grouping semantics", seen,
                           "An answerer that does not know the semantics leaves the grouping "
                           "out of the answer, so the media lines are not grouped.")


# ---------------------------------------------------------------- SIP
@check("SIP-OPTION-TAG-UNKNOWN")
def sip_option_tag_unknown(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m in call.messages:
            for header in ("Require", "Proxy-Require", "Supported", "Unsupported"):
                for tag in m.all(header):
                    tag = tag.strip()
                    if tag and tag.lower() not in reg.option_tags:
                        seen.setdefault(f"{tag} ({header})", m)
        yield from _report("SIP-OPTION-TAG-UNKNOWN", call, "option tag(s)", seen,
                           "In Require or Proxy-Require an unknown tag gets the request refused "
                           "with 420; in Supported it advertises an extension no peer can match.")


@check("SIP-EVENT-PACKAGE-UNKNOWN")
def sip_event_package_unknown(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m in call.messages:
            values = [m.get("Event") or ""] + list(m.all("Allow-Events"))
            for value in values:
                name = value.split(";")[0].strip()
                if name and not reg.event_known(name):
                    seen.setdefault(name, m)
        yield from _report("SIP-EVENT-PACKAGE-UNKNOWN", call, "event package(s)", seen,
                           "A notifier answers a SUBSCRIBE for a package it does not support "
                           "with 489 Bad Event.")


_URI_PARAMS = re.compile(r";([^;=?>\s]+)")


def uri_params(uri: str) -> list[str]:
    """URI parameter names of a sip:/sips: URI: after the host, never the user part."""
    uri = uri.strip().strip("<>")
    if not re.match(r"sips?:", uri, re.I):
        return []
    rest = uri.split(":", 1)[1].split("?", 1)[0]
    hostpart = rest.rsplit("@", 1)[1] if "@" in rest else rest
    return [p.lower() for p in _URI_PARAMS.findall(hostpart)]


@check("SIP-URI-PARAM-UNREGISTERED")
def sip_uri_param_unregistered(ctx: Context) -> Iterable[Finding]:
    if (reg := _registry()) is None:
        return
    known = reg.uri_params | registry.VENDOR["uri_param"]
    for call in ctx.calls:
        seen: dict[str, Message] = {}
        for m in call.messages:
            uris = [m.request_uri] if m.is_request else []
            for header in ("From", "To", "Contact", "Route", "Record-Route"):
                for value in m.all(header):
                    if (inner := re.search(r"<([^>]+)>", value)):
                        uris.append(inner.group(1))
                    elif header in ("From", "To", "Contact"):
                        uris.append(value.split(";", 1)[0])   # no <>: the rest are header params
            for uri in uris:
                for name in uri_params(uri):
                    if name not in known:
                        seen.setdefault(f";{name}", m)
        yield from _report("SIP-URI-PARAM-UNREGISTERED", call, "SIP URI parameter(s)", seen,
                           "Elements that do not know a URI parameter ignore it; if routing or "
                           "a feature depends on it, it is lost at the first such hop.")
