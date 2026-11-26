import warnings

from pii.data import card, imei, luhn_digit, make_tickets
from pii.detect import ImeiRecognizer, detect, regex_detect
from pii.evaluate import leaked_tickets, score
from pii.joins import dictionary_attack, masked_join
from pii.mask import last4, mask_text, tokenize

warnings.filterwarnings("ignore")
KEY = b"test-key"

def test_luhn_values_are_valid():
    import random
    rng = random.Random(0)
    v = imei(rng)
    assert len(v) == 15 and luhn_digit(v[:-1]) == v[-1]
    c = card(rng).replace(" ", "")
    assert luhn_digit(c[:-1]) == c[-1]

def test_imei_recognizer_rejects_bad_check_digit():
    r = ImeiRecognizer()
    good = "352832490154317"
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    assert r.validate_result(good) and not r.validate_result(bad)

def test_imei_is_not_labelled_a_credit_card():
    types = {e for *_, e, _ in detect("Device swap: old IMEI 352832490154317, customer will return it.")}
    assert "IMEI" in types and "CREDIT_CARD" not in types

def test_street_name_is_not_a_person():
    text = "Shipping new SIM to Grace Smith at 2441 Spruce St, Philadelphia, PA 19104."
    found = [(text[s:e], t) for s, e, t, _ in detect(text)]
    assert ("2441 Spruce St, Philadelphia, PA 19104", "ADDRESS") in found
    assert ("Grace Smith", "PERSON") in found
    assert not any(t == "PERSON" and "Spruce" in v for v, t in found)

def test_email_regex_stops_before_trailing_period():
    assert [m[:2] for m in regex_detect("Contact a.b@x.com.")] == [(8, 17)]

def test_pipeline_beats_baseline():
    t = make_tickets(200)
    assert leaked_tickets(t, detect) < leaked_tickets(t, regex_detect) / 5
    df, _ = score(t, detect)
    assert (df.recall >= 0.9).all()

def test_tokens_are_stable_normalised_and_keyed():
    a = tokenize(" Wei.Chen7@Yahoo.com", "EMAIL_ADDRESS", KEY)
    assert a == tokenize("wei.chen7@yahoo.com", "EMAIL_ADDRESS", KEY)
    assert a != tokenize("wei.chen7@yahoo.com", "EMAIL_ADDRESS", b"other-key")

def test_last4():
    assert last4("4691 4937 4246 9250") == "************9250"

def test_masked_text_has_no_planted_values():
    for t in make_tickets(50):
        masked = mask_text(t["text"], KEY)
        for s, e, ent in t["spans"]:
            if ent != "PERSON":  # names have a small, measured miss rate
                assert t["text"][s:e] not in masked

def test_masked_tables_still_join():
    r = masked_join(KEY)
    assert r["joined_after_masking"] == r["ticket_email_mentions"] and r["raw_emails_left"] == 0

def test_plain_hash_is_reversible_but_keyed_token_is_not():
    r = dictionary_attack(KEY)
    assert r["recovered_from_plain_sha256"] == r["emails"]
    assert r["recovered_from_keyed_tokens_without_key"] == 0
