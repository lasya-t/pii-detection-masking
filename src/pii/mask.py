"""Mask detected values: redact, keep the last 4, or replace with a keyed token that still joins."""
from __future__ import annotations

import hashlib
import hmac
import os
import warnings

import pandas as pd
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig, RecognizerResult

from pii.detect import detect

_DEV_KEY = "dev-only-key-do-not-use"


def token_key() -> bytes:
    key = os.getenv("PII_TOKEN_KEY")
    if not key:
        warnings.warn("PII_TOKEN_KEY not set: using a development key; tokens are not secret", stacklevel=2)
        key = _DEV_KEY
    return key.encode()


def tokenize(value: str, entity: str, key: bytes | None = None) -> str:
    """Same input + same key -> same token, so masked tables still join. Without the key it can't be reversed
    or recomputed (a plain hash of an email could be found by hashing a list of emails)."""
    norm = value.strip().lower()
    digest = hmac.new(key or token_key(), f"{entity}:{norm}".encode(), hashlib.sha256).hexdigest()[:12]
    return f"<{entity}:{digest}>"


def last4(value: str) -> str:
    digits = [c for c in value if c.isdigit()]
    return "*" * (len(digits) - 4) + "".join(digits[-4:])


POLICY = {  # what each type turns into
    "PERSON": "redact", "ADDRESS": "redact", "US_SSN": "redact", "IP_ADDRESS": "redact",
    "CREDIT_CARD": "last4", "PHONE_NUMBER": "last4", "IMEI": "last4",
    "EMAIL_ADDRESS": "token", "ACCOUNT_NUMBER": "token",
}


def mask_text(text: str, key: bytes | None = None) -> str:
    key = key or token_key()
    results = [RecognizerResult(e, s, t, sc) for s, t, e, sc in detect(text)]
    ops = {}
    for entity, how in POLICY.items():
        if how == "redact":
            ops[entity] = OperatorConfig("replace", {"new_value": f"<{entity}>"})
        elif how == "last4":
            ops[entity] = OperatorConfig("custom", {"lambda": last4})
        else:
            ops[entity] = OperatorConfig("custom", {"lambda": lambda v, e=entity: tokenize(v, e, key)})
    return AnonymizerEngine().anonymize(text=text, analyzer_results=results, operators=ops).text


def mask_frame(df: pd.DataFrame, text_cols: list[str], token_cols: dict[str, str],
               key: bytes | None = None) -> pd.DataFrame:
    """Structured columns with a known type are tokenized directly; free text goes through detection."""
    key = key or token_key()
    out = df.copy()
    for col, entity in token_cols.items():
        out[col] = out[col].map(lambda v: tokenize(v, entity, key) if isinstance(v, str) else v)
    for col in text_cols:
        out[col] = out[col].map(lambda v: mask_text(v, key) if isinstance(v, str) else v)
    return out
