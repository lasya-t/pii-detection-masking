"""Synthetic support-ticket notes with planted personal data and their exact character spans."""
from __future__ import annotations

import random

FIRST = ["Maria", "James", "Priya", "Wei", "Fatima", "Carlos", "Olivia", "Noah", "Aisha", "Dmitri", "Grace", "Luis"]
LAST = ["Garcia", "Johnson", "Patel", "Chen", "Khan", "Rodriguez", "Smith", "Nguyen", "Okafor", "Ivanov"]
STREETS = ["Market St", "Walnut St", "Broad St", "Chestnut St", "Spruce St"]


def luhn_digit(digits: str) -> str:
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d)
        if i % 2 == 0:
            n *= 2
            n -= 9 if n > 9 else 0
        total += n
    return str((10 - total % 10) % 10)


def imei(rng) -> str:
    body = "35" + "".join(rng.choice("0123456789") for _ in range(12))
    return body + luhn_digit(body)


def card(rng) -> str:
    body = "4" + "".join(rng.choice("0123456789") for _ in range(14))
    d = body + luhn_digit(body)
    return " ".join(d[i:i + 4] for i in range(0, 16, 4))


AREA_CODES = [215, 267, 445, 610, 484, 856, 302, 717, 412, 609]  # real, assigned codes around Philadelphia


def phone(rng) -> str:
    # random area codes are mostly unassigned, and libphonenumber (behind presidio) rightly rejects them
    a, b, c = rng.choice(AREA_CODES), rng.randint(201, 989), rng.randint(1000, 9999)
    return rng.choice([f"({a}) {b}-{c}", f"{a}-{b}-{c}", f"+1 {a} {b} {c}"])


# each template: text with {slots}; the slot name is the entity type
TEMPLATES = [
    "Customer {PERSON} called about a dropped call issue. Callback number {PHONE_NUMBER}.",
    "Spoke with {PERSON}, confirmed email {EMAIL_ADDRESS} for the e-bill.",
    "Device swap: old IMEI {IMEI}, customer {PERSON} will return it in store.",
    "Account {ACCOUNT_NUMBER} has a past due balance; {PERSON} paid by card {CREDIT_CARD}.",
    "Port-in request for {PHONE_NUMBER}, account holder {PERSON}, verified last 4 of SSN only.",
    "Identity check failed. Customer read out SSN {US_SSN}, flagged for fraud review.",
    "Shipping new SIM to {PERSON} at {ADDRESS}. Contact {EMAIL_ADDRESS}.",
    "Login attempts from {IP_ADDRESS} on account {ACCOUNT_NUMBER}, password reset sent.",
    "Customer says the phone number {PHONE_NUMBER} was ported without consent.",
    "No personal data in this note: tower 4471 outage, ETA 2 hours, ticket escalated to tier 2.",
    "Plan changed to Unlimited Plus, order 88213 shipped, tracking pending.",
    "{PERSON} asked whether model 2024 supports eSIM; sent the help article.",
]


def make_tickets(n: int = 600, seed: int = 4) -> list[dict]:
    rng = random.Random(seed)
    out = []
    for i in range(n):
        tpl = rng.choice(TEMPLATES)
        text, spans, pos = "", [], 0
        for part in tpl.replace("}", "{").split("{"):
            pos += 1
            if pos % 2 == 1:  # literal text
                text += part
                continue
            name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
            value = {
                "PERSON": name,
                "PHONE_NUMBER": phone(rng),
                "EMAIL_ADDRESS": f"{name.split()[0].lower()}.{name.split()[1].lower()}{rng.randint(1, 99)}@"
                                 f"{rng.choice(['gmail.com', 'yahoo.com', 'outlook.com'])}",
                "IMEI": imei(rng),
                "ACCOUNT_NUMBER": f"XM-{rng.randint(10000000, 99999999)}",
                "CREDIT_CARD": card(rng),
                "US_SSN": f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}",
                "ADDRESS": f"{rng.randint(10, 2999)} {rng.choice(STREETS)}, Philadelphia, PA 191{rng.randint(10, 54)}",
                "IP_ADDRESS": f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
            }[part]
            spans.append((len(text), len(text) + len(value), part))
            text += value
        out.append({"ticket_id": f"T{i:05d}", "text": text, "spans": spans})
    return out
