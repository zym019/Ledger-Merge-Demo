#!/usr/bin/env python3

import os

_VARIANT = (os.environ.get("POC_BLS_VARIANT") or "minsig").strip().lower()

if _VARIANT in ("minsig", "g1sig", "min_sig", "g1"):
    VARIANT = "minsig"
    from bls_min_sig import (
        AVAILABLE, DST, PK_LEN, SIG_LEN, aggregate, is_pk, is_pk48,
        keygen, pk_from_sk, sign, verify, verify_registered, _selftest,
    )
elif _VARIANT in ("g2sig", "minpk", "g2"):
    VARIANT = "g2sig"
    from bls_multisig_g2 import (
        AVAILABLE, PK_LEN, SIG_LEN, aggregate, is_pk48, keygen,
        pk_from_sk, sign, verify, verify_registered, _selftest,
        aggregate_pks,
    )
else:
    raise RuntimeError(f"unknown POC_BLS_VARIANT: {_VARIANT!r}"
                       f" (allowed: minsig / g2sig)")

from bls_multisig_g2 import bft_params

is_pk = globals().get("is_pk") or is_pk48
