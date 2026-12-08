"""STIR/SHAKEN: the Identity header (RFC 8224), its PASSporT (RFC 8225, 8588).

The analyser cannot verify a signature: it has no certificates. It checks what a
verifier would check before that and what explains a rejection: the token's age
against the Date header, whether it signs the numbers the request actually carries,
and the response codes a verification service answers with.
"""
from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable
from email.utils import parsedate_to_datetime

from ..message import Message
from .base import Context, Finding, check, finding

FRESHNESS = 60          # seconds; RFC 8224 section 6.2 step 4 RECOMMENDS sixty
ATTESTATION = {"A": "full attestation: the signer knows the caller and their right to the number",
               "B": "partial attestation: the signer knows the caller, not their right to the number",
               "C": "gateway attestation: the signer only knows where the call entered its network"}
REJECTIONS = {
    428: "the verifier requires a signed request and this one had none it accepts",
    436: "the verifier could not fetch the certificate named in info=",
    437: "the verifier does not accept the signer's certificate",
    438: "no Identity header in the request held a valid PASSporT",
}


def passport(value: str) -> dict | None:
    """The full-form PASSporT in one Identity header value, decoded; None for compact form."""
    token = value.split(";", 1)[0].strip().strip('"')
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    params = dict(p.strip().partition("=")[::2] for p in value.split(";")[1:] if "=" in p)
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    payload["_ppt"] = params.get("ppt", "").strip('"')
    return payload


def digits(identity: str) -> str:
    """The telephone number in a URI or tn claim, as digits only (RFC 8224 section 8.3)."""
    user = re.sub(r"^.*?(?:sips?|tel):", "", identity.strip().strip("<>"))
    user = re.split(r"[@;>]", user, maxsplit=1)[0]
    return re.sub(r"[^\d]", "", user) if re.fullmatch(r"\+?[\d\-.()\s]+", user) else ""


def _tns(claim) -> list[str]:
    items = claim.get("tn", []) if isinstance(claim, dict) else []
    return [digits(t) for t in ([items] if isinstance(items, str) else items) if digits(t)]


def _signed(ctx: Context):
    for call in ctx.calls:
        seen: set[tuple] = set()
        for m in call.messages:
            if not m.is_request:
                continue
            # A retransmission carries the same token: one request, one finding.
            if (key := (m.method, m.cseq_number, m.branch)) in seen:
                continue
            seen.add(key)
            for value in m.all("Identity"):
                if (pp := passport(value)) is not None:
                    yield call, m, pp


def _date(m: Message) -> float | None:
    try:
        return parsedate_to_datetime(m.get("Date") or "").timestamp()
    except (TypeError, ValueError, IndexError):
        return None


@check("SIP-IDENTITY-STALE")
def identity_stale(ctx: Context) -> Iterable[Finding]:
    for call, m, pp in _signed(ctx):
        iat, date = pp.get("iat"), _date(m)
        problems = []
        if isinstance(iat, (int, float)) and date is not None and abs(iat - date) > FRESHNESS:
            problems.append(f"the PASSporT was issued (iat) {abs(iat - date):.0f}s "
                            f"{'before' if iat < date else 'after'} the request's Date")
        # Wall-clock capture times only: synthetic or relative timestamps say nothing.
        sent = date if date is not None else iat if isinstance(iat, (int, float)) else None
        if sent is not None and m.time_known and m.timestamp > 1e9 and m.timestamp - sent > FRESHNESS:
            problems.append(f"the request was captured {m.timestamp - sent:.0f}s after the "
                            f"{'Date' if date is not None else 'iat'} it carries")
        if problems:
            yield finding("SIP-IDENTITY-STALE", call,
                          "; ".join(problems) + f". Verifiers treat more than {FRESHNESS}s as "
                          "stale and may reject the call with 403.", m)


@check("SIP-IDENTITY-TN-MISMATCH")
def identity_tn_mismatch(ctx: Context) -> Iterable[Finding]:
    for call, m, pp in _signed(ctx):
        problems = []
        orig = _tns(pp.get("orig"))
        callers = [d for d in [digits(m.from_.uri)] + [digits(v) for v in m.all("P-Asserted-Identity")] if d]
        if orig and callers and not set(orig) & set(callers):
            problems.append(_describe("orig", orig[0], "From/P-Asserted-Identity", callers))
        dest = _tns(pp.get("dest"))
        callees = [d for d in (digits(m.to.uri), digits(m.request_uri)) if d]
        if dest and callees and not set(dest) & set(callees):
            problems.append(_describe("dest", dest[0], "To/Request-URI", callees))
        if problems:
            yield finding("SIP-IDENTITY-TN-MISMATCH", call,
                          "; ".join(problems) + ". The signature covers numbers this request "
                          "does not carry, so verification fails.", m)


def _describe(claim: str, signed: str, where: str, carried: list[str]) -> str:
    text = f"PASSporT {claim} is {signed} but the {where} number is {' / '.join(dict.fromkeys(carried))}"
    # 0471... signed against 32471...: the national form, trunk prefix 0 included.
    national = signed.lstrip("0")
    if any(c.endswith(national) or national.endswith(c.lstrip("0")) for c in carried):
        text += " - the same number with a different prefix, i.e. not canonicalized to E.164"
    return text


@check("SIP-IDENTITY-REJECTED")
def identity_rejected(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        seen: set[tuple] = set()
        for m in call.messages:
            if m.is_request or m.status is None:
                continue
            if (key := (m.status, m.method, m.cseq_number, m.to.tag)) in seen:
                continue  # retransmitted, or the same response on two hops
            seen.add(key)
            meaning = REJECTIONS.get(m.status)
            if meaning is None and m.status == 403 and "stale" in m.reason.lower():
                meaning = "the Date is older than the verifier's freshness policy allows"
            if meaning:
                yield finding("SIP-IDENTITY-REJECTED", call,
                              f"{m.status} {m.reason} to {m.method}: {meaning}.", m,
                              response_code=m.status)


@check("SIP-IDENTITY-ATTESTATION")
def identity_attestation(ctx: Context) -> Iterable[Finding]:
    reported: set[tuple[str, str]] = set()
    for call, m, pp in _signed(ctx):
        level = str(pp.get("attest", "")).upper()
        if pp.get("_ppt") != "shaken" or (call.call_id, level) in reported:
            continue
        reported.add((call.call_id, level))
        meaning = ATTESTATION.get(level, "not one of the levels A, B or C RFC 8588 defines")
        origid = f", origid {pp['origid']}" if pp.get("origid") else ""
        yield finding("SIP-IDENTITY-ATTESTATION", call,
                      f"SHAKEN attestation {level or '(missing)'}: {meaning}{origid}.", m)
