#!/usr/bin/env bash
# Download the RFC corpus and IANA registries the knowledge base is built from.
# Idempotent: existing files are kept, so re-running only fetches what is missing.
set -euo pipefail
cd "$(dirname "$0")/.."

# The SIP, SDP and WebRTC corpus. The reasoning behind each RFC is in
# docs/corpus.md.
RFCS=(2198 2326 2848 3108 3204 3261 3262 3263 3264 3265 3310 3311 3312 3313 3323
      3325 3326 3327 3329 3372 3389 3398 3407 3420 3428 3459 3486 3515 3524 3550
      3551 3556 3581 3605 3608 3611 3665 3666 3680 3711 3725 3830 3840 3841 3842
      3856 3857 3890 3891 3892 3903 3911 3959 3960 3966 4028 4032 4145 4168 4235
      4240 4317 4320 4321 4353 4411 4412 4457 4458 4488 4538 4566 4567 4568 4570
      4571 4574 4575 4579 4585 4588 4662 4694 4730 4733 4796 4867 4904 4916 4964
      4967 4975 4976 5002 5009 5031 5049 5104 5124 5159 5318 5359 5360 5362 5365
      5366 5367 5368 5373 5393 5407 5411 5432 5450 5502 5503 5506 5547 5552 5576
      5583 5621 5626 5627 5628 5630 5658 5760 5761 5762 5763 5764 5768 5806 5839
      5853 5876 5888 5922 5923 5939 5954 5956 5989 6011 6026 6035 6050 6064 6072
      6080 6086 6116 6128 6140 6141 6157 6184 6193 6223 6228 6230 6236 6263 6284
      6285 6314 6337 6347 6364 6432 6442 6446 6464 6465 6642 6665 6679 6714 6773
      6787 6794 6809 6849 6871 6878 6881 6910 6947 7006 7044 7064 7065 7090 7092
      7104 7118 7195 7197 7200 7245 7266 7272 7273 7315 7316 7339 7362 7415 7433
      7434 7463 7549 7587 7614 7616 7675 7701 7728 7741 7742 7825 7826 7852 7865
      7866 7874 7875 7984 7989 8035 8055 8119 8122 8124 8197 8224 8225 8226 8262
      8285 8373 8445 8489 8496 8497 8498 8588 8599 8606 8656 8688 8760 8787 8825
      8826 8827 8828 8830 8831 8832 8833 8834 8835 8836 8837 8838 8839 8840 8841
      8842 8844 8851 8852 8853 8854 8856 8858 8859 8860 8861 8862 8863 8864 8865
      8866 8872 8873 8876 8888 8898 8946 9071 9143 9335 9410 9429)

# Cited in the IANA registries but not confirmed: fetched if they exist, and a
# missing one is reported, not fatal.
OPTIONAL=(9248 9627 9725 9796 9993 10034)

# IANA sip-parameters as CSV: 2=headers 3=reason 4=option-tags 5=warn 6=methods
# 7=response codes 8=privacy 9=sec-mech 10=compression 11=uri-params
IANA=(2 3 4 5 6 7 8 9 10 11)

# Whole registries as XML: every sub-registry in one file, with references.
IANA_XML=(sip-parameters sdp-parameters rtp-parameters sip-events media-types)

mkdir -p rfc iana
missing=()

fetch_rfc() {
    local n=$1
    [ -s "rfc/rfc$n.txt" ] && return 0
    echo "fetching RFC $n"
    curl -fsS -o "rfc/rfc$n.txt.part" "https://www.rfc-editor.org/rfc/rfc$n.txt" \
        && mv "rfc/rfc$n.txt.part" "rfc/rfc$n.txt" \
        || { rm -f "rfc/rfc$n.txt.part"; return 1; }
}

for n in "${RFCS[@]}"; do
    fetch_rfc "$n" || missing+=("$n")
done
for n in "${OPTIONAL[@]}"; do
    fetch_rfc "$n" || echo "  optional RFC $n not available - skipped"
done

for f in "${IANA[@]}"; do
    [ -s "iana/sip-parameters-$f.csv" ] && continue
    echo "fetching IANA sip-parameters-$f"
    curl -fsS -o "iana/sip-parameters-$f.csv" \
        "https://www.iana.org/assignments/sip-parameters/sip-parameters-$f.csv"
done
for r in "${IANA_XML[@]}"; do
    [ -s "iana/$r.xml" ] && continue
    echo "fetching IANA $r.xml"
    curl -fsS -o "iana/$r.xml" "https://www.iana.org/assignments/$r/$r.xml"
done

if [ "${#missing[@]}" -gt 0 ]; then
    echo "could not fetch required RFC(s): ${missing[*]}" >&2
    exit 1
fi

# BSD wc (macOS) pads its output with spaces; tr keeps the arithmetic and the
# message clean on both platforms.
count=$(find rfc -name '*.txt' | wc -l | tr -d '[:space:]')
registries=$(find iana -name '*.csv' -o -name '*.xml' | wc -l | tr -d '[:space:]')
echo "corpus complete: $count RFCs (${#RFCS[@]} required), $registries registry files"
