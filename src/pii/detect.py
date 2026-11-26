"""Three detectors with one interface: text -> list of (start, end, entity_type, score)."""
from __future__ import annotations

import logging
import os
import re
from functools import lru_cache

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider

from pii.data import luhn_digit

ENTITIES = ["PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS", "CREDIT_CARD", "US_SSN", "IP_ADDRESS", "IMEI",
            "ACCOUNT_NUMBER", "ADDRESS"]

REGEXES = {
    "EMAIL_ADDRESS": r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+",
    "PHONE_NUMBER": r"(?:\+1 )?\(?\b\d{3}\)?[ -]\d{3}[ -]\d{4}\b",
    "US_SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "CREDIT_CARD": r"\b(?:\d{4}[ -]?){3}\d{4}\b",
    "IP_ADDRESS": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
}


def regex_detect(text: str) -> list[tuple]:
    """Baseline most teams start with: a handful of regular expressions, no names or context."""
    return [(m.start(), m.end(), ent, 1.0) for ent, rx in REGEXES.items() for m in re.finditer(rx, text)]


class ImeiRecognizer(PatternRecognizer):
    """15 digits whose last digit is a valid Luhn check digit; 'IMEI' or 'device' nearby raises the score."""

    def __init__(self):
        super().__init__(supported_entity="IMEI", patterns=[Pattern("imei", r"\b\d{15}\b", 0.3)],
                         context=["imei", "device", "handset"])

    def validate_result(self, pattern_text: str) -> bool:
        return luhn_digit(pattern_text[:-1]) == pattern_text[-1]


def custom_recognizers() -> list:
    account = PatternRecognizer(supported_entity="ACCOUNT_NUMBER",
                                patterns=[Pattern("xm_account", r"\bXM-\d{8}\b", 0.6)], context=["account"])
    address = PatternRecognizer(
        supported_entity="ADDRESS",
        patterns=[Pattern("us_street_address",
                          r"\b\d{1,5} [A-Z][a-z]+ (?:St|Ave|Rd|Blvd|Ln|Dr)\b(?:, [A-Z][a-z]+)*, [A-Z]{2} \d{5}\b",
                          0.6)])
    return [ImeiRecognizer(), account, address]


SPACY_MODEL = os.getenv("PII_SPACY_MODEL", "en_core_web_sm")  # presidio's default is the 400 MB en_core_web_lg
logging.getLogger("tldextract").setLevel(logging.CRITICAL)  # tries to fetch a suffix list, falls back offline
logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)


@lru_cache(maxsize=2)
def analyzer(with_custom: bool) -> AnalyzerEngine:
    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": SPACY_MODEL}]}).create_engine()
    engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    if with_custom:
        for r in custom_recognizers():
            engine.registry.add_recognizer(r)
    return engine


def presidio_detect(text: str, with_custom: bool = False, threshold: float = 0.0) -> list[tuple]:
    results: list[RecognizerResult] = analyzer(with_custom).analyze(text=text, language="en",
                                                                     score_threshold=threshold)
    return [(r.start, r.end, r.entity_type, r.score) for r in results]


# When two detections cover the same text, the more specific type wins.
PREFER = {
    "IMEI": {"CREDIT_CARD", "PHONE_NUMBER"},          # an IMEI is 15 digits with a Luhn check, like a card
    "ADDRESS": {"PERSON", "LOCATION", "PHONE_NUMBER"},  # "Chestnut St" looks like a surname to the NER model
    "CREDIT_CARD": {"PHONE_NUMBER"},                  # 12 of a card's 16 digits can pass as a phone number
    "ACCOUNT_NUMBER": {"PERSON", "US_BANK_NUMBER"},
    "IP_ADDRESS": {"PHONE_NUMBER"},
}


def resolve(preds: list[tuple]) -> list[tuple]:
    keep = []
    for p in preds:
        beaten = any(q is not p and p[2] in PREFER.get(q[2], ()) and min(p[1], q[1]) > max(p[0], q[0])
                     for q in preds)
        if not beaten:
            keep.append(p)
    return keep


def detect(text: str, threshold: float = 0.0) -> list[tuple]:
    """The pipeline's detector: presidio + custom recognizers, overlaps resolved, only types we act on."""
    return [p for p in resolve(presidio_detect(text, with_custom=True, threshold=threshold)) if p[2] in ENTITIES]
