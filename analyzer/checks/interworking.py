"""PSTN interworking: Q.850 causes in Reason headers against the SIP response code."""
from __future__ import annotations

import re
from collections.abc import Iterable

from .base import Context, Finding, check, finding

# RFC 3398 section 7.2.4.1: ISUP cause received -> SIP response sent (RECOMMENDED).
# tests/test_checks_new.py re-reads both tables from rfc/rfc3398.txt to keep these honest.
CAUSE_TO_STATUS: dict[int, set[int]] = {
    1: {404}, 2: {404}, 3: {404}, 17: {486}, 18: {408}, 19: {480}, 20: {480},
    21: {403}, 22: {410, 301}, 23: {410}, 26: {404}, 27: {502}, 28: {484}, 29: {501},
    31: {480}, 34: {503}, 38: {503}, 41: {503}, 42: {503}, 47: {503}, 55: {403}, 57: {403},
    58: {503}, 65: {488}, 70: {488}, 79: {501}, 87: {403}, 88: {503}, 102: {504}, 111: {500},
    127: {500},
}
# RFC 3398 section 8.2.6.1: SIP response received -> ISUP cause sent (RECOMMENDED).
STATUS_TO_CAUSE: dict[int, int] = {
    400: 41, 401: 21, 402: 21, 403: 21, 404: 1, 405: 63, 406: 79, 407: 21, 408: 102, 410: 22,
    413: 127, 414: 127, 415: 79, 416: 127, 420: 127, 421: 127, 423: 127, 480: 18, 481: 41,
    482: 25, 483: 25, 484: 28, 485: 1, 486: 17, 500: 41, 501: 79, 502: 38, 503: 41, 504: 102,
    505: 127, 513: 127, 600: 17, 603: 21, 604: 1,
}
# RFC 3398's (+) note: with a 'user' cause location the 6xx form may replace the 4xx one.
GLOBAL_FORM = {403: 603, 486: 600, 404: 604, 488: 606}
NORMAL_CLEARING = 16

_CAUSE = re.compile(r"^\s*Q\.850\s*;.*?\bcause\s*=\s*(\d+)", re.I)


def q850_cause(reason: str) -> int | None:
    m = _CAUSE.search(reason)
    return int(m.group(1)) if m else None


def consistent(status: int, cause: int) -> bool:
    allowed = CAUSE_TO_STATUS.get(cause, set())
    allowed = allowed | {GLOBAL_FORM[s] for s in allowed if s in GLOBAL_FORM}
    return status in allowed or STATUS_TO_CAUSE.get(status) == cause


@check("SIP-REASON-CAUSE-MISMATCH")
def reason_cause_mismatch(ctx: Context) -> Iterable[Finding]:
    for call in ctx.calls:
        for m in call.messages:
            if m.is_request or m.status is None or m.status < 300 or m.status == 487:
                continue                      # 487 follows a CANCEL; RFC 3398 maps it to nothing
            for reason in m.all("Reason"):
                cause = q850_cause(reason)
                if cause is None:
                    continue
                if cause == NORMAL_CLEARING:
                    detail = (f"{m.status} {m.reason} carries Q.850 cause 16 (normal call "
                              "clearing), which ends answered calls with BYE, not failed ones")
                elif cause in CAUSE_TO_STATUS or m.status in STATUS_TO_CAUSE:
                    if consistent(m.status, cause):
                        continue
                    expected = sorted(CAUSE_TO_STATUS.get(cause, set()))
                    want = f"cause {cause} maps to {' or '.join(map(str, expected))}" if expected \
                        else f"{m.status} maps to cause {STATUS_TO_CAUSE[m.status]}"
                    detail = f"{m.status} {m.reason} carries Q.850 cause {cause}, but {want}"
                else:
                    continue
                yield finding("SIP-REASON-CAUSE-MISMATCH", call,
                              detail + ". The SIP code and the PSTN cause tell different stories; "
                              "one of the gateways mapped it wrongly.", m, response_code=m.status)
