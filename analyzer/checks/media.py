"""SDP offer/answer and RTP media-plane checks."""
from __future__ import annotations

from collections.abc import Iterable

from ..model import Call, Dialog, RtpStream
from ..sdp import Sdp, is_private, is_unspecified
from .base import Context, Finding, check, finding


def _endpoints(d: Dialog) -> list[tuple[str, int, Sdp, str]]:
    """(address, port, sdp, who) for every audio stream the dialog negotiated."""
    out = []
    ex = d.negotiated
    if ex is None:
        return out
    for sdp, who in ((ex.offer_sdp, "offerer"), (ex.answer_sdp, "answerer")):
        if sdp is None:
            continue
        m = sdp.audio()
        if m is None or m.is_disabled:
            continue
        addr = sdp.address_for(m)
        if addr and not is_unspecified(addr):
            out.append((addr, m.port, sdp, who))
    return out


# ---------------------------------------------------------------- offer/answer
@check("SDP-ANSWER-MISSING")
def answer_missing(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for d in call.dialogs:
            if d.establishing is None:
                continue
            for ex in d.exchanges:
                if ex.complete or ex.offer is not d.invite:
                    continue
                txn = next(
                    (t for t in call.invite_transactions if t.request is d.invite), None
                )
                if txn is None or not any(200 <= (r.status or 0) < 300 for r in txn.finals):
                    continue  # refused or challenged: no answer is owed
                yield finding(
                    "SDP-ANSWER-MISSING", call,
                    "the INVITE carried an offer but no SDP answer appears anywhere in the "
                    "dialog, including the 2xx", d.invite, d.establishing)


@check("SDP-OFFERLESS-INVITE-NO-ACK-ANSWER")
def offerless_no_ack_answer(ctx: Context) -> Iterable[Finding]:
    """RFC 3261 section 13.2.1: an offer in the 2xx is answered in the ACK.

    Only when the 2xx itself carried the offer. When a reliable 18x carried it, the
    PRACK answered it (RFC 3262 section 5) and the 2xx merely repeats it.
    """
    for call in ctx.calls:
        for d in call.dialogs:
            inv, ok = d.invite, d.establishing
            if inv is None or ok is None:
                continue
            ex = next((e for e in d.exchanges if e.offer is ok), None)
            if ex is None or ex.complete:
                continue
            yield finding(
                "SDP-OFFERLESS-INVITE-NO-ACK-ANSWER", call,
                "the INVITE had no offer, so the 2xx carried it - but the ACK contains no SDP "
                "answer, leaving the negotiation incomplete", inv, ok)


@check("SDP-CODEC-MISMATCH")
def codec_mismatch(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        seen = set()
        for txn in call.invite_transactions:
            rej = next((r for r in txn.finals if r.status in (488, 606)), None)
            req = txn.request
            if rej is None or req is None:
                continue
            offered = ""
            if (s := _sdp(req)) and (m := s.audio()):
                offered = ", ".join(sorted(m.codec_set()))
            # One rejection relayed hop by hop (proxy, SBC) is one fault, not one per hop.
            if (rej.status, offered) in seen:
                continue
            seen.add((rej.status, offered))
            yield finding(
                "SDP-CODEC-MISMATCH", call,
                f"{rej.status} {rej.reason} rejecting the offer"
                + (f" (offered {offered})" if offered else ""), req, rej)

        for d in call.dialogs:
            ex = d.negotiated
            if ex is None or ex.answer_sdp is None:
                continue
            om, am = ex.offer_sdp.audio(), ex.answer_sdp.audio()
            if om is None or am is None or am.is_disabled:
                continue
            common = om.codec_set() & am.codec_set() - {"TELEPHONE-EVENT", "CN"}
            if not common:
                yield finding(
                    "SDP-CODEC-MISMATCH", call,
                    f"the answer shares no audio codec with the offer: offered "
                    f"{sorted(om.codec_set())}, answered {sorted(am.codec_set())}",
                    ex.offer, ex.answer)


def _sdp(m) -> Sdp | None:
    from ..model import _sdp_of
    return _sdp_of(m)


@check("SDP-TRANSPORT-PROFILE-MISMATCH")
def transport_profile_mismatch(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for d in call.dialogs:
            ex = d.negotiated
            if ex is None or ex.answer_sdp is None:
                continue
            om, am = ex.offer_sdp.audio(), ex.answer_sdp.audio()
            if om is None or am is None or am.is_disabled:
                continue
            if om.proto != am.proto:
                yield finding(
                    "SDP-TRANSPORT-PROFILE-MISMATCH", call,
                    f"media transport profile differs: offer m= uses {om.proto}, answer uses "
                    f"{am.proto}", ex.offer, ex.answer)
            # DTLS-SRTP (UDP/TLS/RTP/SAVP...) keys in the handshake, not a=crypto; an offer
            # carrying both lets the answer pick DTLS. SDP-DTLS-* cover that path.
            elif om.is_secure and "TLS" not in om.proto.upper() and bool(om.crypto) != bool(am.crypto):
                side = "answer" if om.crypto else "offer"
                yield finding(
                    "SDP-TRANSPORT-PROFILE-MISMATCH", call,
                    f"both sides negotiated {om.proto} but the {side} carries no a=crypto line, "
                    f"so no SRTP key was exchanged", ex.offer, ex.answer)


@check("SDP-DIRECTION-MISMATCH")
def direction_mismatch(ctx: Context) -> Iterable[Finding]:
    complement = {"sendonly": "recvonly", "recvonly": "sendonly",
                  "sendrecv": "sendrecv", "inactive": "inactive"}
    for call in ctx.calls:
        for d in call.dialogs:
            for ex in d.exchanges:
                if not ex.complete or ex.answer_sdp is None:
                    continue
                om, am = ex.offer_sdp.audio(), ex.answer_sdp.audio()
                if om is None or am is None or am.is_disabled:
                    continue
                od = ex.offer_sdp.direction_for(om)
                ad = ex.answer_sdp.direction_for(am)
                # sendrecv may legitimately be answered with a narrower direction.
                if od == "sendrecv" and ad in ("sendonly", "recvonly", "inactive", "sendrecv"):
                    continue
                # RFC 3264 section 6.1: the complement, or inactive, for any offer.
                if ad == complement[od] or ad == "inactive":
                    continue
                yield finding(
                    "SDP-DIRECTION-MISMATCH", call,
                    f"offer is a={od} but the answer is a={ad}; the complement of {od} is "
                    f"{complement[od]}, so the two ends disagree about who may send",
                    ex.offer, ex.answer)


@check("SDP-PRIVATE-MEDIA-ADDRESS")
def private_media_address(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        reported: set[str] = set()
        for d in call.dialogs:
            for ex in d.exchanges:
                for sdp, msg in ((ex.offer_sdp, ex.offer), (ex.answer_sdp, ex.answer)):
                    if sdp is None or msg is None:
                        continue
                    peer = (msg.dst or "").rsplit(":", 1)[0]
                    if peer and is_private(peer):
                        continue
                    for m in sdp.media:
                        addr = sdp.address_for(m)
                        if not addr or not is_private(addr) or addr in reported:
                            continue
                        # The finding predicts that media sent there will not
                        # arrive. Where the trace carries a probe report saying it
                        # did, the prediction is simply wrong: the two ends are on
                        # a private interconnect that the address class cannot see.
                        if _reported_traffic_on(ctx, addr, m.port):
                            continue
                        if _latched(ctx, ex, sdp):
                            continue
                        reported.add(addr)
                        yield finding(
                            "SDP-PRIVATE-MEDIA-ADDRESS", call,
                            f"{msg.summary()} offers {m.kind} media at private address "
                            f"{addr}:{m.port} to a public peer ({peer or 'unknown'}); "
                            f"media sent there will not arrive", msg)


def _latched(ctx: Context, ex, sdp: Sdp) -> bool:
    """True when the peer's media is flowing both ways with whatever address the
    private endpoint's packets really come from: an SBC or media server that learns
    the source and sends back to it (latching, symmetric RTP) has worked around
    the private address, so nothing is lost."""
    other = ex.answer_sdp if sdp is ex.offer_sdp else ex.offer_sdp
    if other is None:
        return False
    om = other.audio()
    if om is None or om.is_disabled:
        return False
    peer = f"{other.address_for(om)}:{om.port}"
    sources = {s.src for s in ctx.streams if s.dst == peer}
    return any(s.src == peer and s.dst in sources for s in ctx.streams)


@check("SDP-PORT-ZERO")
def port_zero(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for d in call.dialogs:
            ex = d.negotiated
            if ex is None or ex.answer_sdp is None:
                continue
            for om, am in zip(ex.offer_sdp.media, ex.answer_sdp.media, strict=False):
                if am.is_disabled and not om.is_disabled:
                    yield finding(
                        "SDP-PORT-ZERO", call,
                        f"the {am.kind} stream offered on port {om.port} was declined with "
                        f"port 0 in the answer", ex.answer)


@check("SDP-VERSION-NOT-INCREMENTED")
def version_not_incremented(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for d in call.dialogs:
            by_origin: dict[str, list] = {}
            for ex in d.exchanges:
                for sdp, msg in ((ex.offer_sdp, ex.offer), (ex.answer_sdp, ex.answer)):
                    if sdp is None or msg is None or not sdp.origin:
                        continue
                    by_origin.setdefault(sdp.origin_identity, []).append((sdp, msg))
            for ident, items in by_origin.items():
                sid = ident[1] if len(ident) > 1 else "?"
                for (a, ma), (b, mb) in zip(items, items[1:], strict=False):
                    if a.origin_version == b.origin_version and a.raw.strip() != b.raw.strip():
                        yield finding(
                            "SDP-VERSION-NOT-INCREMENTED", call,
                            f"session {sid} kept o= version {a.origin_version} while the body "
                            f"changed; the peer is entitled to ignore the change", ma, mb)


@check("SDP-HOLD-INCONSISTENT")
def hold_inconsistent(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for d in call.dialogs:
            legacy, modern = [], []
            # Hold is signalled by the side that offers it; an answer to a c=0.0.0.0
            # hold that says a=inactive is not a second style.
            for ex in d.exchanges:
                for sdp, msg in ((ex.offer_sdp, ex.offer),):
                    if sdp is None or msg is None:
                        continue
                    m = sdp.audio()
                    if m is None:
                        continue
                    addr = sdp.address_for(m)
                    # With ICE, c=0.0.0.0 is the placeholder of RFC 9429 section 5.2.1
                    # and RFC 8839 section 5.1, not hold: RFC 8839 section 4.4.1.1.1
                    # has ICE agents hold with sendonly/inactive only.
                    ice = sdp.attr_for(m, "ice-ufrag") is not None or bool(m.attrs("candidate"))
                    if addr and is_unspecified(addr) and not ice:
                        legacy.append(msg)
                    elif sdp.direction_for(m) in ("sendonly", "inactive"):
                        modern.append(msg)
            if legacy and modern:
                yield finding(
                    "SDP-HOLD-INCONSISTENT", call,
                    "hold is signalled two different ways in one dialog: c=0.0.0.0 in "
                    f"{len(legacy)} message(s) and a=sendonly/inactive in {len(modern)}",
                    *(legacy[:1] + modern[:1]))


@check("SDP-DTMF-MISMATCH")
def dtmf_mismatch(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for d in call.dialogs:
            ex = d.negotiated
            if ex is None or ex.answer_sdp is None:
                continue
            om, am = ex.offer_sdp.audio(), ex.answer_sdp.audio()
            if om is None or am is None or am.is_disabled:
                continue
            op, ap = om.telephone_event_pts, am.telephone_event_pts
            if op and not ap:
                yield finding(
                    "SDP-DTMF-MISMATCH", call,
                    f"the offer negotiates RFC 4733 DTMF (telephone-event payload "
                    f"{', '.join(str(p) for p in sorted(op))}) but the answer does not; "
                    f"DTMF will have to go inband or via INFO",
                    ex.offer,
                    ex.answer,
                )
            # Different numbers on the two sides are not a disagreement: each end sends
            # with the number the other declared (RFC 3264 section 6.1), and both
            # have an rtpmap for it.


@check("SDP-MULTIPLE-STREAMS-REORDERED")
def streams_reordered(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for d in call.dialogs:
            ex = d.negotiated
            if ex is None or ex.answer_sdp is None:
                continue
            okinds = [m.kind for m in ex.offer_sdp.media]
            akinds = [m.kind for m in ex.answer_sdp.media]
            if okinds != akinds:
                yield finding(
                    "SDP-MULTIPLE-STREAMS-REORDERED", call,
                    f"the answer's m= lines ({', '.join(akinds) or 'none'}) do not match the "
                    f"offer's ({', '.join(okinds) or 'none'}) in count or order",
                    ex.offer, ex.answer)


# ---------------------------------------------------------------- RTP
def _call_for(ctx: Context, *endpoints: str) -> Call | None:
    """Find the call whose negotiated media addresses include any of these endpoints.

    Compared as (host, port) rather than as text: an SDP c= line writes an IPv6
    address bare while an endpoint brackets it, and the two never match as strings.
    """
    wanted = {_bare(e) for e in endpoints}
    for call in ctx.calls:
        for d in call.dialogs:
            if any((a.strip("[]"), str(p)) in wanted for a, p, _, _ in _endpoints(d)):
                return call
    return None


def _stream_finding(ctx: Context, check_id: str, stream: RtpStream, detail: str,
                    evidence: list[str] | None = None) -> Finding:
    call = _call_for(ctx, stream.src, stream.dst)
    return Finding(check_id=check_id, detail=detail, at=stream.start,
                   call_id=call.call_id if call else "",
                   call_label=call.label() if call else "",
                   evidence=evidence or [])


def _streams_to(streams: list[RtpStream], addr: str, port: int) -> list[RtpStream]:
    want = f"{addr}:{port}"
    return [s for s in streams if s.dst == want]


def _streams_from(streams: list[RtpStream], addr: str, port: int) -> list[RtpStream]:
    want = f"{addr}:{port}"
    return [s for s in streams if s.src == want]


@check("RTP-NO-STREAM")
def rtp_no_stream(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    for call in ctx.calls:
        for d in call.dialogs:
            if d.establishing is None:
                continue
            eps = _endpoints(d)
            if not eps:
                continue
            if any(_streams_to(ctx.streams, a, p) or _streams_from(ctx.streams, a, p)
                   for a, p, _, _ in eps):
                continue
            where = ", ".join(f"{a}:{p} ({who})" for a, p, _, who in eps)
            yield finding(
                "RTP-NO-STREAM", call,
                f"the dialog was answered and media negotiated at {where}, but the capture "
                f"contains no RTP to or from those addresses", d.establishing)


@check("RTP-ONE-WAY")
def rtp_one_way(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    for call in ctx.calls:
        for d in call.dialogs:
            eps = _endpoints(d)
            if len(eps) < 2:
                continue
            ex = d.negotiated
            om, am = ex.offer_sdp.audio(), ex.answer_sdp.audio()
            if (
                ex.offer_sdp.direction_for(om) != "sendrecv"
                or ex.answer_sdp.direction_for(am) != "sendrecv"
            ):
                continue  # on hold or one-way by agreement
            # A side speaks if RTP comes from its address, or if RTP reaches the other
            # side at all: senders behind NAT, SBCs that latch and gateways that send
            # from another port than they receive on never appear as the SDP address.
            speaking, silent = [], []
            for i, (a, p, _, who) in enumerate(eps):
                b, q = eps[1 - i][0], eps[1 - i][1]
                talks = _streams_from(ctx.streams, a, p) or _streams_to(ctx.streams, b, q)
                (speaking if talks else silent).append((a, p, who))
            if silent and speaking:
                sa, sp, swho = silent[0]
                ta, tp, twho = speaking[0]
                yield finding(
                    "RTP-ONE-WAY", call,
                    f"RTP flows from {ta}:{tp} ({twho}) but nothing is sent from {sa}:{sp} "
                    f"({swho}); audio will be one-way", d.establishing or d.invite)


@check("RTP-PAYLOAD-NOT-NEGOTIATED")
def rtp_payload_not_negotiated(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    for call in ctx.calls:
        for d in call.dialogs:
            ex = d.negotiated
            if ex is None or ex.answer_sdp is None:
                continue
            am = ex.answer_sdp.audio()
            if am is None or am.is_disabled:
                continue
            # Every payload type either side declared in any offer or answer of the
            # dialog, on any m= line: the answerer sends with the offer's numbers and
            # the offerer with the answer's (RFC 3264 section 6.1), the codec may have
            # changed in a re-INVITE, and BUNDLE carries every m= line on one port.
            allowed = {
                pt
                for e in d.exchanges
                for sdp in (e.offer_sdp, e.answer_sdp)
                if sdp is not None
                for md in sdp.media
                for pt in md.payload_types
            }
            if not allowed:
                continue
            for a, p, _, who in _endpoints(d):
                for s in _streams_from(ctx.streams, a, p):
                    extra = s.payload_types - allowed - {13}     # 13 is comfort noise
                    if extra:
                        yield finding(
                            "RTP-PAYLOAD-NOT-NEGOTIATED", call,
                            f"the stream from {a}:{p} ({who}) carries payload type(s) "
                            f"{sorted(extra)} that the answer did not accept "
                            f"(negotiated {sorted(allowed)})", d.establishing or d.invite)


@check("RTP-SSRC-CHANGE")
def rtp_ssrc_change(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    by_path: dict[tuple, list[RtpStream]] = {}
    for s in ctx.streams:
        by_path.setdefault((s.src, s.dst), []).append(s)
    for (src, dst), streams in by_path.items():
        if len(streams) < 2:
            continue
        streams.sort(key=lambda s: s.start)
        # A change is one stream ending and another taking over within a moment.
        # Overlapping SSRCs are multiplexing (BUNDLE carries audio and video on one
        # 5-tuple); a long pause between them is another call reusing the ports.
        handover = [
            (a, b)
            for a, b in zip(streams, streams[1:], strict=False)
            if a.end - 0.1 <= b.start <= a.end + 2.0
        ]
        if not handover:
            continue
        streams = [handover[0][0]] + [b for _, b in handover]
        ssrcs = ", ".join(f"0x{s.ssrc:08x}" for s in streams)
        f = _stream_finding(
            ctx, "RTP-SSRC-CHANGE", streams[0],
            f"the media path {src} -> {dst} carries {len(streams)} SSRCs ({ssrcs}); the "
            f"source changed mid-stream",
            [f"{s.src} -> {s.dst} ssrc 0x{s.ssrc:08x} {len(s.packets)} packets over "
             f"{s.duration:.1f}s" for s in streams])
        f.at = streams[1].start
        yield f


@check("RTP-SEQUENCE-GAP")
def rtp_sequence_gap(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    for s in ctx.streams:
        if len(s.packets) < 20 or s.lost == 0:
            continue
        ratio = s.loss_ratio
        if ratio < LOSS_THRESHOLD:
            continue
        gaps = s.sequence_gaps()
        biggest = max(n for _, n in gaps)
        yield _stream_finding(
            ctx, "RTP-SEQUENCE-GAP", s,
            f"{s.src} -> {s.dst} (ssrc 0x{s.ssrc:08x}) lost {s.lost} of {s.expected} "
            f"packets ({ratio * 100:.1f}%) in {len(gaps)} gap(s), largest {biggest}",
            [f"{len(s.packets)} packets received over {s.duration:.1f}s"])


@check("RTP-TIMESTAMP-JUMP")
def rtp_timestamp_jump(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    for s in ctx.streams:
        if len(s.packets) < 20:
            continue
        # Consecutive packets of the main payload type only: an RFC 4733 event holds
        # its timestamp for the whole digit, and differences are taken modulo 2^32.
        pt = s.main_payload_type
        pkts = [p for p in s.packets if p.payload_type == pt]
        steps = []
        for a, b in zip(pkts, pkts[1:], strict=False):
            if (b.seq - a.seq) & 0xFFFF != 1:
                continue
            d = (b.rtp_ts - a.rtp_ts) & 0xFFFFFFFF
            steps.append((d - 0x100000000 if d >= 0x80000000 else d, b.marker))
        if len(steps) < 10:
            continue
        typical = sorted(d for d, _ in steps)[len(steps) // 2]
        if typical <= 0:
            continue
        # A packet with the marker bit set starts a talkspurt, and RFC 3550
        # section 5.1 has the timestamp jump by the silence it replaces. Counting
        # those made every capture of a UA doing silence suppression look broken.
        jumps = [d for d, marker in steps if (d > typical * 5 or d < 0) and not marker]
        silenced = sum(1 for d, marker in steps if (d > typical * 5 or d < 0) and marker)
        if jumps:
            yield _stream_finding(
                ctx, "RTP-TIMESTAMP-JUMP", s,
                f"{s.src} -> {s.dst} (ssrc 0x{s.ssrc:08x}) has {len(jumps)} timestamp "
                f"step(s) inconsistent with the {typical}-unit packet interval "
                f"(largest {max(jumps)})"
                + (f"; {silenced} further step(s) begin a marked talkspurt and were "
                   f"not counted" if silenced else ""))


@check("RTCP-ABSENT")
def rtcp_absent(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    rtcp_ports = {p.src for p in ctx.trace.rtp if p.is_rtcp} | \
                 {p.dst for p in ctx.trace.rtp if p.is_rtcp}
    for s in ctx.streams:
        if s.duration < 30:
            continue
        host, _, port = s.src.rpartition(":")
        if not port.isdigit():
            continue
        paired = f"{host}:{int(port) + 1}"
        if paired in rtcp_ports or s.src in rtcp_ports:
            continue
        yield _stream_finding(
            ctx, "RTCP-ABSENT", s,
            f"{s.src} -> {s.dst} ran for {s.duration:.0f}s with no RTCP on {paired} "
            f"and no rtcp-mux traffic on the RTP port")


@check("RTP-JITTER-HIGH")
def rtp_jitter_high(ctx: Context) -> Iterable[Finding]:
    if not ctx.has_media:
        return
    for s in ctx.streams:
        if len(s.packets) < 50:
            continue
        j = s.jitter()
        if j > JITTER_THRESHOLD_MS:
            yield _stream_finding(
                ctx, "RTP-JITTER-HIGH", s,
                f"{s.src} -> {s.dst} (ssrc 0x{s.ssrc:08x}) shows {j:.1f} ms interarrival "
                f"jitter over {len(s.packets)} packets")


# ---------------------------------------------------------------- reported media
# What an external probe measured, for sources that summarise media instead of
# capturing it. The thresholds match the packet-level checks above so that the same
# call reads the same way whichever form its media arrived in - what changes is the
# evidence line, which names the probe rather than a packet count.
LOSS_THRESHOLD = 0.005          # RTP-SEQUENCE-GAP and MEDIA-REPORTED-LOSS
JITTER_THRESHOLD_MS = 30.0      # RTP-JITTER-HIGH and MEDIA-REPORTED-JITTER
MOS_THRESHOLD = 3.6             # below 'satisfied' on the ITU-T P.800 scale


def _bare(host_port: str) -> tuple[str, str]:
    """('host', 'port') from an endpoint, with any IPv6 brackets removed."""
    if host_port.startswith("["):
        host, _, port = host_port.partition("]")
        return host[1:], port.lstrip(":")
    host, _, port = host_port.rpartition(":")
    return (host, port) if host else (host_port, "")


def _reported_traffic_on(ctx: Context, address: str, port: int) -> bool:
    want = (address.strip("[]"), str(port))
    return any(_bare(r.src) == want or _bare(r.dst) == want
               for r in ctx.media_reports if (r.packets or 0) > 0)


def _final_reports(ctx: Context) -> list:
    """One report per stream: the closing summary where the probe sent one.

    A stream appears twice, as a START row and an END row, and the END row carries
    the totals. Reporting both would double every finding.
    """
    latest: dict[tuple, object] = {}
    for r in sorted(ctx.media_reports, key=lambda r: (r.at, r.frame)):
        latest[(r.src, r.dst, r.reporter)] = r
    return list(latest.values())


def _report_finding(ctx: Context, check_id: str, report, detail: str) -> Finding:
    call = _call_for(ctx, report.src, report.dst)
    where = " -> ".join(x for x in (report.src_device, report.dst_device) if x)
    return Finding(
        check_id=check_id, detail=detail, at=report.at, frames=[report.frame],
        call_id=call.call_id if call else "", call_label=call.label() if call else "",
        evidence=[f"{report.path}" + (f"  ({where})" if where else "") +
                  (f"  reported by {report.reporter}" if report.reporter else "")])


@check("MEDIA-REPORTED-LOSS")
def media_reported_loss(ctx: Context) -> Iterable[Finding]:
    for r in _final_reports(ctx):
        if r.loss_ratio is None or r.loss_ratio <= LOSS_THRESHOLD:
            continue
        counted = (f"{r.lost:.0f} of {r.packets + r.lost:.0f} packets"
                   if r.lost is not None and r.packets is not None else "packets")
        yield _report_finding(
            ctx, "MEDIA-REPORTED-LOSS", r,
            f"the probe on {r.path} reports {r.loss_ratio * 100:.2f}% packet loss "
            f"({counted})"
            + (f", plus {r.discarded:.0f} discarded by the jitter buffer"
               if r.discarded else ""))


@check("MEDIA-REPORTED-JITTER")
def media_reported_jitter(ctx: Context) -> Iterable[Finding]:
    for r in _final_reports(ctx):
        if r.jitter_avg_ms is None or r.jitter_avg_ms <= JITTER_THRESHOLD_MS:
            continue
        yield _report_finding(
            ctx, "MEDIA-REPORTED-JITTER", r,
            f"the probe on {r.path} reports {r.jitter_avg_ms:.1f} ms average jitter"
            + (f", peaking at {r.jitter_max_ms:.1f} ms" if r.jitter_max_ms else "")
            + f", above the {JITTER_THRESHOLD_MS:.0f} ms a jitter buffer absorbs")


@check("MEDIA-REPORTED-MOS-LOW")
def media_reported_mos_low(ctx: Context) -> Iterable[Finding]:
    for r in _final_reports(ctx):
        if r.mos is None or r.mos >= MOS_THRESHOLD:
            continue
        yield _report_finding(
            ctx, "MEDIA-REPORTED-MOS-LOW", r,
            f"the probe scores {r.path} at MOS {r.mos:.1f}, below the {MOS_THRESHOLD} at "
            f"which listeners start reporting the call as poor"
            + (f" (loss {r.loss_ratio * 100:.2f}%" if r.loss_ratio is not None else "")
            + (f", jitter {r.jitter_avg_ms:.1f} ms)" if r.jitter_avg_ms is not None
               else ")" if r.loss_ratio is not None else ""))
