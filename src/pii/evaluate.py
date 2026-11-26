"""Score detectors against the planted spans."""
from __future__ import annotations

from collections import Counter

import pandas as pd

from pii.detect import ENTITIES


def overlap(a: tuple, b: tuple) -> float:
    inter = max(0, min(a[1], b[1]) - max(a[0], b[0]))
    return inter / (a[1] - a[0])


def score(tickets: list[dict], detect, min_overlap: float = 0.5) -> tuple[pd.DataFrame, Counter]:
    """Per entity type: a gold span is found if a prediction of the same type covers >= half of it.

    Predictions of types we don't act on (DATE_TIME, URL, ...) are counted separately as noise.
    """
    tp, fn, fp = Counter(), Counter(), Counter()
    noise = Counter()
    for t in tickets:
        preds = detect(t["text"])
        ours = [p for p in preds if p[2] in ENTITIES]
        noise.update(p[2] for p in preds if p[2] not in ENTITIES)
        for g in t["spans"]:
            if any(p[2] == g[2] and overlap(g, p) >= min_overlap for p in ours):
                tp[g[2]] += 1
            else:
                fn[g[2]] += 1
        for p in ours:
            if not any(p[2] == g[2] and overlap(g, p) >= min_overlap for g in t["spans"]):
                fp[p[2]] += 1
    rows = []
    for e in ENTITIES:
        found, missed, wrong = tp[e], fn[e], fp[e]
        rows.append({"entity": e, "gold": found + missed, "recall": round(found / max(found + missed, 1), 3),
                     "precision": round(found / max(found + wrong, 1), 3) if found + wrong else None,
                     "false_pos": wrong})
    return pd.DataFrame(rows), noise


def leaked_tickets(tickets: list[dict], detect) -> int:
    """Tickets where at least one planted value would survive masking."""
    df_count = 0
    for t in tickets:
        preds = [p for p in detect(t["text"]) if p[2] in ENTITIES]
        if any(not any(overlap(g, p) >= 0.5 for p in preds) for g in t["spans"]):
            df_count += 1
    return df_count


def person_recall_by_surname(tickets: list[dict], detect) -> pd.DataFrame:
    """NER models are better at some names than others: check recall per surname."""
    found, total = Counter(), Counter()
    for t in tickets:
        preds = [p for p in detect(t["text"]) if p[2] == "PERSON"]
        for g in t["spans"]:
            if g[2] == "PERSON":
                last = t["text"][g[0]:g[1]].split()[-1]
                total[last] += 1
                found[last] += any(overlap(g, p) >= 0.5 for p in preds)
    return pd.DataFrame([{"surname": k, "names": total[k], "recall": round(found[k] / total[k], 3)}
                         for k in total]).sort_values("recall").reset_index(drop=True)
