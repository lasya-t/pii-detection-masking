"""Masked tables should still join, and tokens shouldn't be guessable."""
from __future__ import annotations

import hashlib
import re

import pandas as pd

from pii.data import FIRST, LAST, make_tickets
from pii.mask import mask_frame, tokenize

EMAIL_RX = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"  # no trailing dot: emails often end a sentence


def tables(n: int = 300) -> tuple[pd.DataFrame, pd.DataFrame]:
    tickets = pd.DataFrame(make_tickets(n))[["ticket_id", "text"]]
    emails = sorted({m for t in tickets.text for m in re.findall(EMAIL_RX, t)})
    customers = pd.DataFrame({"customer_id": [f"CU{i:04d}" for i in range(len(emails))], "email": emails,
                              "plan": ["Unlimited" if i % 2 else "Basic" for i in range(len(emails))]})
    return customers, tickets


def masked_join(key: bytes) -> dict:
    customers, tickets = tables()
    before = sum(1 for t in tickets.text for e in re.findall(EMAIL_RX, t) if e in set(customers.email))
    mc = mask_frame(customers, text_cols=[], token_cols={"email": "EMAIL_ADDRESS"}, key=key)
    mt = mask_frame(tickets, text_cols=["text"], token_cols={}, key=key)
    tokens = mt.text.str.extractall(r"(<EMAIL_ADDRESS:[0-9a-f]{12}>)")[0].reset_index(level=1, drop=True)
    joined = mt.join(tokens.rename("email")).merge(mc, on="email")
    leaked = int(mt.text.str.contains(EMAIL_RX).sum())
    return {"ticket_email_mentions": before, "joined_after_masking": len(joined), "raw_emails_left": leaked}


def dictionary_attack(key: bytes) -> dict:
    """An attacker with a list of likely emails tries to reverse the 'anonymised' column."""
    customers, _ = tables()
    guesses = {f"{f.lower()}.{l.lower()}{n}@{d}" for f in FIRST for l in LAST for n in range(1, 100)
               for d in ("gmail.com", "yahoo.com", "outlook.com")}
    sha = {hashlib.sha256(g.encode()).hexdigest(): g for g in guesses}
    plain_hashes = [hashlib.sha256(e.encode()).hexdigest() for e in customers.email]
    keyed = {tokenize(g, "EMAIL_ADDRESS", b"attacker-guess") for g in guesses}
    real_tokens = [tokenize(e, "EMAIL_ADDRESS", key) for e in customers.email]
    return {"emails": len(customers), "guess_list": len(guesses),
            "recovered_from_plain_sha256": sum(h in sha for h in plain_hashes),
            "recovered_from_keyed_tokens_without_key": sum(t in keyed for t in real_tokens)}
