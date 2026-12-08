"""The IANA registries, read straight from iana/*.xml for the checks.

The analyser reads the files rather than the database so that a trace analyses the
same way with or without Postgres running, and offline. ingest/load_iana.py loads
the same files into the knowledge base for kb.py and the API.

VENDOR lists values that real stacks send but no registry holds. Each group is
documented by a kb_note (topic in the comment), so a finding is never raised for
something the knowledge base already explains. Add to it, with a note, rather than
weakening a check.
"""
from __future__ import annotations

import pathlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import lru_cache

IANA_DIR = pathlib.Path(__file__).parent.parent / "iana"
NS = "{http://www.iana.org/assignments}"

# Known unregistered values. kb_note topic "webrtc-sdp" / "vendor-sip" explains each.
VENDOR = {
    "sdp_attribute": {"msid-semantic", "sctpmap"},
    "rtcp_fb": {"transport-cc", "goog-remb", "goog-lntf"},
    "extmap_prefix": (
        "http://www.webrtc.org/experiments/rtp-hdrext/",
        "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions",
        "https://aomediacodec.github.io/av1-rtp-spec/",
        "http://tools.ietf.org/html/draft-ietf-avtext-framemarking",
    ),
    "event_package": {"check-sync", "as-feature-event", "keep-alive", "talk", "hold", "line-seize"},
    "uri_param": {"rinstance", "line"},
    # Codec names in a=rtpmap that no IANA media type has: Google's and Skype's own
    # codecs and Chrome's surround Opus. kb_note topic "codecs" explains them.
    "codec": {"audio/isac", "audio/silk", "audio/multiopus"},
}

# RTP payload formats registered as IANA media types but missing from the RTP
# Payload Format Media Types registry, which IANA closed (RFC 9751) because the
# Media Types registry is the authoritative list. Used only until iana/media-types.xml
# is fetched (make corpus), which holds them all.
MEDIA_TYPES_AFTER_CLOSURE = {
    "audio/evs",        # 3GPP TS 26.445, the VoLTE/VoNR codec
    "video/h265",       # RFC 7798
    "video/h266",       # RFC 9328
}


# Where an RFC's text allows a level its IANA entry does not list. The RFC is
# normative; the registry row lags. Each override cites the section that says so.
USAGE_OVERRIDES = {
    # RFC 8839 section 5.6: "a session-level and media-level attribute"; browsers send it
    # per media section. The registry still lists session only.
    "ice-options": frozenset({"session", "media"}),
}


@dataclass(frozen=True)
class SdpAttribute:
    name: str
    usage: frozenset[str]          # session, media, source, dcsa (...)
    mux: str                       # RFC 8859 category: IDENTICAL, TRANSPORT, NORMAL ...
    rfcs: tuple[int, ...]


@dataclass
class Registry:
    sdp_attributes: dict[str, SdpAttribute] = field(default_factory=dict)   # by lower name
    protos: set[str] = field(default_factory=set)
    bwtypes: set[str] = field(default_factory=set)
    group_semantics: set[str] = field(default_factory=set)
    rtcp_fb_types: set[str] = field(default_factory=set)
    rtcp_fb_params: dict[str, set[str]] = field(default_factory=dict)       # type -> params
    extmap_uris: set[str] = field(default_factory=set)
    option_tags: set[str] = field(default_factory=set)
    event_packages: set[str] = field(default_factory=set)
    event_templates: set[str] = field(default_factory=set)
    uri_params: set[str] = field(default_factory=set)
    media_types: dict[str, str] = field(default_factory=dict)   # 'audio/opus' -> clock rate or ''

    @property
    def loaded(self) -> bool:
        return bool(self.sdp_attributes)

    # ---- questions the checks ask ----------------------------------------
    def sdp_attribute(self, name: str) -> SdpAttribute | None:
        return self.sdp_attributes.get(name.lower())

    def sdp_attribute_known(self, name: str) -> bool:
        return name.lower() in self.sdp_attributes or name.lower() in VENDOR["sdp_attribute"]

    def extmap_known(self, uri: str) -> bool:
        if uri in self.extmap_uris or uri.startswith(VENDOR["extmap_prefix"]):
            return True
        # urn:ietf:params:rtp-hdrext:sdes:<item> is registered per SDES item.
        return uri.lower() in {u.lower() for u in self.extmap_uris}

    def rtcp_fb_known(self, fb_type: str, param: str = "") -> bool:
        t = fb_type.lower()
        if t in VENDOR["rtcp_fb"]:
            return True
        if t not in self.rtcp_fb_types:
            return False
        if not param or t not in self.rtcp_fb_params:
            return True                   # app, trr-int and 3gpp-* take free-form values
        return param.split()[0].lower() in self.rtcp_fb_params[t]

    def codec_known(self, kind: str, name: str) -> bool:
        """An a=rtpmap encoding name, under the media type of its m= line."""
        key = f"{kind.lower()}/{name.lower()}"
        return (key in self.media_types or key in VENDOR["codec"]
                or key in MEDIA_TYPES_AFTER_CLOSURE)

    def codec_rate(self, kind: str, name: str) -> int | None:
        """The one clock rate the registry gives for a codec, or None when it allows any."""
        rate = self.media_types.get(f"{kind.lower()}/{name.lower()}", "")
        return int(rate) if rate.isdigit() else None

    def event_known(self, event: str) -> bool:
        """'presence', 'presence.winfo': the package and every template must be registered."""
        name = event.split(";")[0].strip()
        if name.lower() in VENDOR["event_package"]:
            return True
        package, *templates = name.split(".")
        return (package.lower() in self.event_packages
                and all(t.lower() in self.event_templates for t in templates))


def _text(el: ET.Element | None) -> str:
    return " ".join("".join(el.itertext()).split()) if el is not None else ""


def _records(source: str):
    path = IANA_DIR / f"{source}.xml"
    if not path.exists():
        return
    for reg in ET.parse(path).getroot().iter(NS + "registry"):
        for rec in reg.findall(NS + "record"):
            yield reg.get("id"), rec


def _rfcs(rec: ET.Element) -> tuple[int, ...]:
    return tuple(int(x.get("data")[3:]) for x in rec.iter(NS + "xref")
                 if x.get("type") == "rfc" and (x.get("data") or "")[3:].isdigit())


@lru_cache(maxsize=1)
def get() -> Registry:
    """The registries, parsed once. Empty (loaded == False) when iana/ has no XML."""
    r = Registry()
    fb_params = {"ack": "sdp-parameters-15", "nack": "sdp-parameters-15", "ccm": "sdp-parameters-19"}
    params_by_registry: dict[str, set[str]] = {}
    for rid, rec in _records("sdp-parameters"):
        name = _text(rec.find(NS + "name")) or _text(rec.find(NS + "value"))
        if not name:
            continue
        if rid == "sdp-att-field" and ":" not in name:          # 'orient:portrait' is a value
            usage = USAGE_OVERRIDES.get(name.lower()) or frozenset(
                u.strip().lower() for u in _text(rec.find(NS + "usage")).split(","))
            r.sdp_attributes[name.lower()] = SdpAttribute(
                name, usage, _text(rec.find(NS + "mux")), _rfcs(rec))
        elif rid == "sdp-parameters-2":
            r.protos.add(name)
        elif rid == "sdp-parameters-3":
            r.bwtypes.add(name.upper())
        elif rid == "sdp-parameters-13":
            r.group_semantics.add(name.upper())
        elif rid == "sdp-parameters-14":
            r.rtcp_fb_types.add(name.lower())
        elif rid in ("sdp-parameters-15", "sdp-parameters-19"):
            params_by_registry.setdefault(rid, set()).add(name.lower())
    for fb_type, rid in fb_params.items():
        r.rtcp_fb_params[fb_type] = params_by_registry.get(rid, set())
    for rid, rec in _records("rtp-parameters"):
        if rid in ("rtp-parameters-10", "sdes-compact-header-extensions"):
            r.extmap_uris.add(_text(rec.find(NS + "name")))
        elif rid == "rtp-parameters-2":
            key = f"{_text(rec.find(NS + 'type'))}/{_text(rec.find(NS + 'subtype'))}".lower()
            r.media_types[key] = _text(rec.find(NS + "clock_rate"))
    # The full Media Types registry, when fetched, adds every format registered since.
    for rid, rec in _records("media-types"):
        name = _text(rec.find(NS + "name"))
        if rid in ("audio", "video", "text", "application") and name:
            r.media_types.setdefault(f"{rid}/{name}".lower(), "")
    for rid, rec in _records("sip-parameters"):
        value = _text(rec.find(NS + "value"))
        if rid == "sip-parameters-4":
            r.option_tags.add(value.lower())
        elif rid == "sip-parameters-11":
            r.uri_params.add(value.lower())
    for _rid, rec in _records("sip-events"):
        name = _text(rec.find(NS + "package_name")).lower()
        kind = _text(rec.find(NS + "type")).lower()
        (r.event_templates if "template" in kind else r.event_packages).add(name)
    return r
