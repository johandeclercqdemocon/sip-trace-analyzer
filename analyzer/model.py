"""Reconstruct transactions, dialogs and calls from a flat list of messages."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import sdp as sdpmod
from .message import Message, NameAddr
from .readers import RtpPacket, Trace


@dataclass
class Transaction:
    branch: str
    method: str
    key: tuple
    requests: list[Message] = field(default_factory=list)     # [0] is the original
    responses: list[Message] = field(default_factory=list)
    acks: list[Message] = field(default_factory=list)         # non-2xx ACK only

    @property
    def request(self) -> Message | None:
        return self.requests[0] if self.requests else None

    @property
    def retransmissions(self) -> list[Message]:
        return self.requests[1:]

    @property
    def final(self) -> Message | None:
        return next((r for r in self.responses if r.is_final), None)

    @property
    def finals(self) -> list[Message]:
        return [r for r in self.responses if r.is_final]

    @property
    def provisionals(self) -> list[Message]:
        return [r for r in self.responses if r.is_provisional]

    @property
    def start(self) -> float:
        return self.requests[0].timestamp if self.requests else 0.0

    @property
    def end(self) -> float:
        stamps = [m.timestamp for m in self.requests + self.responses + self.acks]
        return max(stamps) if stamps else 0.0

    def response_retransmissions(self) -> list[list[Message]]:
        """Groups of identical final responses (same status and to-tag), size > 1."""
        groups: dict[tuple, list[Message]] = {}
        for r in self.finals:
            groups.setdefault((r.status, r.to.tag), []).append(r)
        return [g for g in groups.values() if len(g) > 1]


@dataclass
class SdpExchange:
    """One offer/answer pair, with where each half was carried."""
    offer: Message
    offer_sdp: sdpmod.Sdp
    answer: Message | None = None
    answer_sdp: sdpmod.Sdp | None = None

    @property
    def complete(self) -> bool:
        return self.answer_sdp is not None


@dataclass
class Dialog:
    call_id: str
    tags: frozenset
    leg: int | None = None      # which hop this is the view from; None for a capture
    caller: str = ""            # 'ip:port' that sent the dialog-forming request
    callee: str = ""
    messages: list[Message] = field(default_factory=list)
    early_responses: list[Message] = field(default_factory=list)
    establishing: Message | None = None      # the 2xx that confirmed it
    invite: Message | None = None
    terminator: Message | None = None        # BYE, or the final that killed it
    record_route_early: list[str] = field(default_factory=list)
    record_route_final: list[str] = field(default_factory=list)
    remote_contacts: dict[str, NameAddr] = field(default_factory=dict)  # tag -> Contact
    exchanges: list[SdpExchange] = field(default_factory=list)

    @property
    def confirmed(self) -> bool:
        return self.establishing is not None

    @property
    def start(self) -> float:
        return self.messages[0].timestamp if self.messages else 0.0

    @property
    def answered_at(self) -> float | None:
        return self.establishing.timestamp if self.establishing else None

    @property
    def end(self) -> float:
        return self.messages[-1].timestamp if self.messages else 0.0

    @property
    def negotiated(self) -> SdpExchange | None:
        """The most recent completed offer/answer."""
        return next((e for e in reversed(self.exchanges) if e.complete), None)

    def label(self) -> str:
        base = (f"{self.invite.from_.user or '?'} -> {self.invite.to.user or '?'}"
                if self.invite else self.call_id[:24])
        return f"{base} (leg {self.leg})" if self.leg is not None else base


@dataclass
class Call:
    call_id: str
    messages: list[Message] = field(default_factory=list)      # duplicates excluded
    duplicates: list[Message] = field(default_factory=list)    # kept for reporting
    transactions: list[Transaction] = field(default_factory=list)
    dialogs: list[Dialog] = field(default_factory=list)

    @property
    def start(self) -> float:
        return self.messages[0].timestamp if self.messages else 0.0

    @property
    def end(self) -> float:
        return self.messages[-1].timestamp if self.messages else 0.0

    @property
    def invite_transactions(self) -> list[Transaction]:
        return [t for t in self.transactions if t.method == "INVITE"]

    @property
    def initial_invite(self) -> Transaction | None:
        inv = [t for t in self.invite_transactions if t.request and not t.request.to.tag]
        return inv[0] if inv else (self.invite_transactions[0]
                                   if self.invite_transactions else None)

    def transactions_of(self, method: str) -> list[Transaction]:
        return [t for t in self.transactions if t.method == method]

    @property
    def legs(self) -> list[int]:
        """The hops this call was seen on, as the source numbered them.

        Derived per call, never assumed: two calls in one trace routinely cross a
        different number of elements, and the numbers are the source's own. Empty
        for a capture, which has no idea what a hop is.
        """
        return sorted({m.leg for m in self.messages if m.leg is not None})

    @property
    def devices(self) -> list[str]:
        """The named elements this call touched, in the order it reached them."""
        out: list[str] = []
        for m in self.messages:
            for name in (m.src_device, m.dst_device):
                if name and name not in out:
                    out.append(name)
        return out

    def label(self) -> str:
        # The call spans every leg, so it is never named after one of them.
        for d in self.dialogs:
            if d.invite:
                return f"{d.invite.from_.user or '?'} -> {d.invite.to.user or '?'}"
        first = self.messages[0] if self.messages else None
        return f"{first.method} {first.from_.user}" if first else self.call_id[:24]

    @property
    def kind(self) -> str:
        """What this Call-ID actually is.

        A Call-ID group is not the same thing as a call. Wireshark's VoIP Calls
        window lists only the INVITE dialogs; a busy trunk capture is mostly
        OPTIONS keepalives and REGISTERs, which share nothing with a call but the
        grouping mechanism. Splitting them here is what lets the two counts be
        reconciled instead of silently disagreeing.
        """
        methods = {t.method for t in self.transactions}
        if "INVITE" in methods:
            # A capture that starts mid-call sees only in-dialog requests: every
            # INVITE carries a to-tag, so the session began before frame one.
            # (request is None means we caught responses only — the INVITE was
            # still sent, so it is a call.)
            starting = [t for t in self.invite_transactions
                        if t.request is None or not t.request.to.tag]
            return "call" if starting else "orphan"
        if "REGISTER" in methods:
            return "registration"
        if methods & {"SUBSCRIBE", "NOTIFY", "PUBLISH", "REFER"}:
            return "subscription"
        if methods and methods <= {"OPTIONS"}:
            return "keepalive"
        if methods & {"BYE", "ACK", "CANCEL", "UPDATE", "INFO", "PRACK"}:
            return "orphan"
        return "other"

    @property
    def is_call(self) -> bool:
        """True for the Call-IDs a VoIP analyser would count as calls."""
        return self.kind == "call"

    @property
    def outcome(self) -> str:
        inv = self.initial_invite
        if inv is None:
            return "no INVITE"
        finals = inv.finals
        if not finals:
            return "no final response"
        best = min(f.status for f in finals)
        if best < 300:
            return "answered"
        return f"failed {best}"


# RTP clock rates in use (RFC 3551 section 6 and the payload format RFCs).
STANDARD_CLOCKS = (8000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 90000)


@dataclass
class RtpStream:
    src: str
    dst: str
    ssrc: int
    packets: list[RtpPacket] = field(default_factory=list)

    @property
    def payload_types(self) -> set[int]:
        return {p.payload_type for p in self.packets}

    @property
    def start(self) -> float:
        return self.packets[0].timestamp if self.packets else 0.0

    @property
    def end(self) -> float:
        return self.packets[-1].timestamp if self.packets else 0.0

    @property
    def duration(self) -> float:
        return self.end - self.start

    def extended_seqs(self) -> list[int]:
        """Sequence numbers in arrival order, extended past 16 bits (RFC 3550 A.1).

        The 16-bit number wraps every 65 536 packets - under 22 minutes at 50 packets
        a second, and at any moment for a stream that starts near the top. Each
        number is placed in the cycle that puts it closest to the previous one.
        """
        out: list[int] = []
        for p in self.packets:
            if not out:
                out.append(p.seq)
                continue
            prev = out[-1]
            base = prev - (prev & 0xFFFF)
            cands = (base - 0x10000 + p.seq, base + p.seq, base + 0x10000 + p.seq)
            out.append(min(cands, key=lambda c: abs(c - prev)))
        return out

    def sequence_gaps(self) -> list[tuple[int, int]]:
        """(after_seq, missing_count) for each gap, tolerating reordering and wrap."""
        seqs = sorted(set(self.extended_seqs()))
        gaps = []
        for a, b in zip(seqs, seqs[1:], strict=False):
            if b - a > 1:
                gaps.append((a & 0xFFFF, b - a - 1))
        return gaps

    @property
    def lost(self) -> int:
        return sum(n for _, n in self.sequence_gaps())

    @property
    def expected(self) -> int:
        seqs = self.extended_seqs()
        return (max(seqs) - min(seqs) + 1) if seqs else 0

    @property
    def loss_ratio(self) -> float:
        return self.lost / self.expected if self.expected else 0.0

    @property
    def main_payload_type(self) -> int | None:
        """The payload type most packets carry: the codec, not RFC 4733 events or CN."""
        counts: dict[int, int] = {}
        for p in self.packets:
            counts[p.payload_type] = counts.get(p.payload_type, 0) + 1
        return max(counts, key=counts.get) if counts else None

    def clock_rate(self) -> int:
        """The RTP clock, inferred from how fast the timestamp advances against arrival.

        RTP carries no clock rate: it comes from the codec (8000 for G.711, 48000
        for opus, 90000 for video). The median ratio of timestamp to wall-clock
        steps between consecutive packets is snapped to the nearest standard rate.
        """
        pt = self.main_payload_type
        ratios = []
        pkts = [p for p in self.packets if p.payload_type == pt]
        for a, b in zip(pkts, pkts[1:], strict=False):
            dt = b.timestamp - a.timestamp
            dts = (b.rtp_ts - a.rtp_ts) & 0xFFFFFFFF
            if 0.005 < dt < 0.2 and 0 < dts < 0x80000000 and (b.seq - a.seq) & 0xFFFF == 1:
                ratios.append(dts / dt)
        if not ratios:
            return 8000
        ratios.sort()
        mid = ratios[len(ratios) // 2]
        return min(STANDARD_CLOCKS, key=lambda c: abs(c - mid))

    def jitter(self) -> float:
        """Interarrival jitter in milliseconds, as defined in RFC 3550 section 6.4.1.

        Computed on the main payload type only (an RFC 4733 event holds its
        timestamp for the whole digit), at the stream's own clock rate, with the
        32-bit timestamp difference taken modulo 2^32.
        """
        clock = float(self.clock_rate())
        pt = self.main_payload_type
        j = 0.0
        prev = None
        for p in self.packets:
            if p.payload_type != pt:
                continue
            if prev is not None:
                dts = (p.rtp_ts - prev.rtp_ts) & 0xFFFFFFFF
                if dts >= 0x80000000:
                    dts -= 0x100000000
                d = (p.timestamp - prev.timestamp) - dts / clock
                j += (abs(d) - j) / 16.0
            prev = p
        return j * 1000.0


def _transaction_key(m: Message) -> tuple:
    """Match by Via branch where possible; fall back for RFC 2543 style traces."""
    branch = m.branch
    method = m.method
    # A 2xx ACK is its own transaction; a non-2xx ACK belongs to the INVITE's.
    if m.is_request and method == "ACK":
        method = "INVITE"
    if branch and branch.startswith("z9hG4bK"):
        # Branch plus CSeq method, per RFC 3261 section 17.1.3. The Via sent-by is
        # deliberately excluded: a NATed UA's response carries a rewritten sent-by.
        # The Call-ID is included: no transaction spans two calls, and a UA that
        # reuses a constant branch would otherwise merge unrelated calls.
        return ("b", m.call_id, branch, method)
    num, _ = m.cseq
    return ("l", m.call_id, num, method, m.from_.tag)


def build(trace: Trace) -> tuple[list[Call], list[RtpStream]]:
    calls: dict[str, Call] = {}
    txns: dict[tuple, Transaction] = {}

    for m in trace.messages:
        call = calls.setdefault(m.call_id, Call(call_id=m.call_id))

        # A frame the capture recorded twice is not a second message. Keeping it
        # out of the call entirely is what makes every check correct by default:
        # otherwise anything counting messages (auth challenges, 491s, CSeq reuse)
        # sees each one twice. The ladder reads trace.messages, so it still shows
        # them, and the duplicate checks read trace.messages too.
        if m.is_duplicate:
            call.duplicates.append(m)
            continue
        call.messages.append(m)

        key = _transaction_key(m)
        txn = txns.get(key)
        if txn is None:
            txn = Transaction(
                branch=m.branch or "", method=key[-2] if key[0] == "l" else key[3], key=key
            )
            txns[key] = txn
            call.transactions.append(txn)
        if m.is_request:
            if m.method == "ACK" and txn.method == "INVITE":
                txn.acks.append(m)
            else:
                txn.requests.append(m)
        else:
            txn.responses.append(m)

    for call in calls.values():
        _build_dialogs(call)

    return list(calls.values()), _build_streams(trace.rtp)


def _dialog_key(m: Message) -> tuple | None:
    """Tags plus the leg the message was seen on.

    A B2BUA chain that keeps the Call-ID and both tags across its legs — the norm
    for an SBC, and what a correlated trace shows — puts four hops' worth of
    messages under one set of tags. Merging them makes every pairwise test in the
    dialog compare one hop against another: the offer on leg 0 against the answer
    on leg 3, hop 1's Record-Route against hop 2's Route. Each hop negotiates and
    routes for itself, so each is its own view of the dialog.

    A capture has no leg information, so the leg is None throughout and this is
    exactly the tag pair it has always been.
    """
    ft, tt = m.from_.tag, m.to.tag
    return (frozenset({ft, tt}), m.leg) if ft and tt else None


def _build_dialogs(call: Call) -> None:
    dialogs: dict[tuple, Dialog] = {}
    for m in call.messages:
        if m.is_duplicate:
            continue
        key = _dialog_key(m)
        if key is None:
            continue
        d = dialogs.get(key)
        if d is None:
            d = Dialog(call_id=call.call_id, tags=key[0], leg=key[1])
            dialogs[key] = d
            call.dialogs.append(d)
        d.messages.append(m)

        # The dialog-forming INVITE has no to-tag, so it is attached below. One met
        # here is a re-INVITE: it stands in only when the forming INVITE was not
        # captured, and it must not displace it (its SDP is a later offer).
        if m.is_request and m.method == "INVITE" and d.invite is None and not m.to.tag:
            d.invite = m
            d.caller, d.callee = m.src, m.dst
        if m.is_provisional and m.method == "INVITE":
            d.early_responses.append(m)
            if not d.record_route_early:
                d.record_route_early = m.all("record-route")
            if not d.caller:
                d.caller, d.callee = m.dst, m.src
        if m.status is not None and 200 <= m.status < 300 and m.method == "INVITE":
            if d.establishing is None:
                d.establishing = m
                d.record_route_final = m.all("record-route")
            if not d.caller:
                d.caller, d.callee = m.dst, m.src
        if m.is_request and m.method == "BYE":
            d.terminator = m
        for c in m.contacts:
            tag = m.from_.tag
            if tag:
                d.remote_contacts.setdefault(tag, c)

    # The initial INVITE carries no to-tag, so attach it to every dialog it forked
    # into — matching the leg, so a hop's dialog never adopts another hop's INVITE.
    for d in call.dialogs:
        if d.invite is not None:
            continue
        # Of the INVITEs that could have formed it (a challenged INVITE and its
        # credentialed retry share the From tag), prefer the one answered 2xx with
        # this dialog's To tag, then one with any response carrying that tag.
        cands = [
            t
            for t in call.invite_transactions
            if t.request is not None
            and not t.request.to.tag
            and t.request.leg == d.leg
            and t.request.from_.tag in d.tags
        ]
        inv = (
            min(cands, key=lambda t, tags=d.tags: _forming_rank(t, tags)).request
            if cands
            else None
        )
        if inv is None:
            inv = next((m for m in d.messages if m.is_request and m.method == "INVITE"), None)
        if inv is not None:
            d.invite = inv
            d.caller, d.callee = inv.src, inv.dst

    for d in call.dialogs:
        _track_offer_answer(d, call)


def _forming_rank(t: Transaction, tags: frozenset) -> int:
    """0: answered 2xx with one of the dialog's tags; 1: any such response; 2: neither."""
    mine = [r for r in t.responses if r.to.tag in tags]
    return 0 if any(r.status and 200 <= r.status < 300 for r in mine) else 1 if mine else 2


def _sdp_of(m: Message) -> sdpmod.Sdp | None:
    if m.content_type == "application/sdp" and m.body.strip():
        return sdpmod.parse(m.body)
    if m.content_type.startswith("multipart/") and "v=0" in m.body:
        # Pull the SDP part out of a multipart body (SIP-I and friends).
        for part in m.body.split("--"):
            if "application/sdp" in part.lower() and "v=0" in part:
                _, _, chunk = part.partition("\n\n")
                return sdpmod.parse(chunk or part)
    return None


def _track_offer_answer(d: Dialog, call: Call) -> None:
    """Walk the dialog in time order pairing offers with answers (RFC 3264)."""
    seen = [m for m in d.messages if _sdp_of(m) is not None]
    # The dialog-forming INVITE predates the to-tag, so include it explicitly.
    if d.invite is not None and d.invite not in seen and _sdp_of(d.invite) is not None:
        seen.insert(0, d.invite)
    # A 2xx ACK is a separate transaction and may not carry both tags in older stacks.
    for t in call.transactions_of("INVITE"):
        for a in t.acks:
            if _dialog_key(a) == (d.tags, d.leg) and a not in seen:
                seen.append(a)
    seen.sort(key=lambda m: (m.timestamp, m.frame))

    # Drop retransmissions: a repeated 200 OK is not a fresh offer.
    unique: list[Message] = []
    seen_ids: set[tuple] = set()
    for m in seen:
        ident = ((m.status, m.cseq_number, m.to.tag) if not m.is_request
                 else (m.method, m.branch, m.cseq_number))
        if ident in seen_ids:
            continue
        seen_ids.add(ident)
        unique.append(m)

    # Pair each answer with the offer it answers (RFC 3264, RFC 3261 section 13.2.1):
    # an offer in a request is answered in a response to that same request; an offer
    # in a response (offerless INVITE) is answered in the ACK or a PRACK. Several
    # offers can be open at once - the same INVITE on two hops, or a second offer
    # sent too early - so each answer goes to the latest open offer it can answer.
    # A response whose own request carried SDP and that answers nothing open is a
    # repeat of an answer already given (the 200 after a 183), not a new offer.
    open_: list[SdpExchange] = []
    for m in unique:
        body = _sdp_of(m)
        if body is None:
            continue
        target = next((ex for ex in reversed(open_) if _answers(ex.offer, m)), None)
        if target is not None:
            # An identical retransmitted offer is not an answer.
            if not (m.is_request and target.offer.is_request
                    and body.raw == target.offer_sdp.raw):
                target.answer, target.answer_sdp = m, body
                open_.remove(target)
            continue
        if m.is_request and m.method == "ACK":
            continue
        if not m.is_request:
            txn = next((t for t in call.transactions if m in t.responses), None)
            req = txn.request if txn is not None else None
            if req is not None and _sdp_of(req) is not None:
                continue
            # Offerless INVITE: the offer went out in the first response with SDP
            # (a reliable 18x); a later response repeating it is not a second offer.
            if txn is not None and any(ex.offer in txn.responses for ex in d.exchanges):
                continue
        ex = SdpExchange(offer=m, offer_sdp=body)
        d.exchanges.append(ex)
        open_.append(ex)


def _answers(offer: Message, m: Message) -> bool:
    """Whether m can carry the answer to the offer in `offer`."""
    if offer.is_request:
        return (not m.is_request and m.cseq_number == offer.cseq_number
                and m.method == offer.method and m.status != 100)
    return (m.is_request and m.method in ("ACK", "PRACK")
            and (m.method == "PRACK" or m.cseq_number == offer.cseq_number))


def _build_streams(packets: list[RtpPacket]) -> list[RtpStream]:
    streams: dict[tuple, RtpStream] = {}
    for p in packets:
        if p.is_rtcp:
            continue
        key = (p.src, p.dst, p.ssrc)
        s = streams.get(key)
        if s is None:
            s = RtpStream(src=p.src, dst=p.dst, ssrc=p.ssrc)
            streams[key] = s
        s.packets.append(p)
    return list(streams.values())
