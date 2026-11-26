# pii-detection-masking

Finds and masks personal data in free-text support notes from a mobile carrier, and **measures** how well
that works against 921 planted values with known positions. It compares a regex baseline, Presidio out of
the box, and Presidio with telecom-specific recognizers. Then it masks the values in three ways: redaction,
keeping the last 4 digits, and keyed tokens that still join across tables.

## Data

600 synthetic agent notes ("Device swap: old IMEI 3528…, customer Priya Okafor will return it in store")
built from templates. The generator records the exact character span of every planted value: names, phone
numbers, emails, card numbers (with valid Luhn digits), SSNs, IP addresses, **IMEIs**, **carrier account
numbers** (`XM-12345678`) and street addresses. Some notes have no personal data at all but do contain
numbers (order IDs, tower IDs, years) that shouldn't be masked.

## Results (`PYTHONPATH=src python -m pii`)

| Detector | Notes still leaking ≥1 value | PERSON false positives | Other-type detections |
|---|---|---|---|
| regex baseline (email, phone, SSN, card, IP) | 395 / 600 | 0 (finds no names) | 0 |
| Presidio defaults | 135 | 31 | 1,187 |
| Presidio + custom recognizers | 11 | 31 | 1,187 |
| **pipeline** (custom + overlap rules + type allow-list) | **11** | **1** | **0** |
| pipeline with `en_core_web_lg` | **2** | 1 | 0 |

Per-type recall and precision for the pipeline (spaCy small): every type reaches 1.000 / 1.000 except
PERSON, at 0.969 recall and 0.997 precision.

### What it took to get there

- **Telecom identifiers need custom recognizers.** Presidio has no idea what an IMEI or an `XM-` account is,
  so 54 IMEIs and 93 account numbers went straight through. `ImeiRecognizer` matches 15 digits, checks the
  Luhn digit, and gets a higher score near words like "IMEI" or "device".
- **IMEIs look like credit cards.** An IMEI is 15 digits with a valid Luhn check, which is exactly what
  Presidio's credit-card recognizer looks for. Every one of the 54 IMEIs was also labelled CREDIT_CARD
  (precision 0.476). The value was still masked, but under the wrong policy. Overlap rules
  (`detect.PREFER`) let the more specific type win.
- **Street names look like surnames.** The NER model tagged "Chestnut St" or "Broad St" as PERSON 23 times,
  and 7 account numbers as well. Address and account detection plus overlap rules fixed those.
- **The noise is large.** Presidio by default also reports DATE_TIME (380, mostly order numbers and "2024"),
  ORGANIZATION (321), URL (175, the domain part of every email) and US_BANK_NUMBER (147). Masking all of
  those would destroy the notes, so the pipeline only acts on an allow-list of types.
- **Name recall isn't the same for every name.** With the small spaCy model, "Okafor" names were found 81.8%
  of the time against 100% for "Garcia". The large model raises overall name recall to 0.994 and fixes
  Okafor, for about 20% more run time. Measure this per group before trusting one overall number.

### Two bugs in my own test setup

- My generator first made phone numbers with random area codes. Presidio checks numbers with libphonenumber
  and rejected unassigned codes such as 461 or 390, so its recall looked like 0.79. Real numbers use assigned
  codes, so the generator now does too, and recall is 1.000.
- My email regex `…\.[\w.]+` also swallowed a sentence-ending period. Detection scoring didn't notice,
  because the span still overlapped. But a customer table built with that regex held `x@outlook.com.`, and
  only 21 of 43 masked emails joined. With the regex fixed, all 43 join.

## Masking

| Type | Policy | Example |
|---|---|---|
| name, address, SSN, IP | redact | `<PERSON>` |
| card, phone, IMEI | keep the last 4 | `************0724` |
| email, account number | keyed token (HMAC-SHA256 with `PII_TOKEN_KEY`) | `<EMAIL_ADDRESS:296bac31f31e>` |

Tokens are normalised (trimmed, lower-cased) and deterministic. So the masked ticket table and the masked
customer table still join: **43 of 43** email mentions join after masking, and no raw email is left.

**Why keyed?** Given a guess list of 35,640 plausible emails (first.last + number @ common domains), a plain
SHA-256 of the email column was reversed for **43 of 43** customers. With the HMAC tokens and without the
key, it recovered **0**. The key belongs in a secret store, never in the repo. Without `PII_TOKEN_KEY` the
code warns and uses a development key.

## Run

```bash
pip install -r requirements.txt
pip install https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
PYTHONPATH=src python -m pii
PII_SPACY_MODEL=en_core_web_lg PYTHONPATH=src python -m pii     # better on names; 400 MB model
pytest -q
```
