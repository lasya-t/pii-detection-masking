"""python -m pii   (set PII_TOKEN_KEY for real use; PII_SPACY_MODEL=en_core_web_lg for better names)"""
import os
import warnings

from pii.data import make_tickets
from pii.detect import SPACY_MODEL, detect, presidio_detect, regex_detect
from pii.evaluate import leaked_tickets, person_recall_by_surname, score
from pii.joins import dictionary_attack, masked_join
from pii.mask import mask_text

warnings.filterwarnings("ignore")


def main() -> None:
    key = os.getenv("PII_TOKEN_KEY", "demo-key").encode()
    tickets = make_tickets()
    print(f"tickets={len(tickets)}  planted values={sum(len(t['spans']) for t in tickets)}  spaCy={SPACY_MODEL}")
    for name, fn in [("regex baseline", regex_detect), ("presidio defaults", presidio_detect),
                     ("presidio + custom", lambda x: presidio_detect(x, with_custom=True)),
                     ("pipeline (custom + overlap rules)", detect)]:
        df, noise = score(tickets, fn)
        print(f"\n== {name}: tickets still leaking a value = {leaked_tickets(tickets, fn)}, "
              f"other-type detections = {sum(noise.values())} {dict(noise.most_common(4))}")
        print(df.to_string(index=False))
    print("\n== pipeline name recall, worst surnames")
    print(person_recall_by_surname(tickets, detect).head(3).to_string(index=False))
    print("\n== masked examples")
    for t in tickets[:6]:
        print(" ", mask_text(t["text"], key))
    print("\n== join after masking", masked_join(key))
    print("== dictionary attack", dictionary_attack(key))


if __name__ == "__main__":
    main()
