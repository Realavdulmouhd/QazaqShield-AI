# Dataset card: QazaqShield synthetic corpus v1

| | |
| --- | --- |
| File | `data/synthetic/corpus.jsonl`, written by `make train`. Not in git |
| Generator | `backend/src/qazaqshield/ml/synthetic.py`, seed `20261217` |
| Size | 1795 messages, 161 templates (campaigns): 82 harmless, 79 malicious |
| Sealed set | `ml/sealed_set.py`, seed `20270114`: 624 messages from 56 templates (28 harmless, 28 malicious, 14 per language, every class), written after the rules were frozen and used for evaluation only. It is the seventh; rule changes spent the first six |
| Licence | Same as the repository. Written for this project; no third-party text |
| Personal data | None intended. Names, amounts and links are slot values from short invented lists. Real brand names appear, because impersonating them is the point of the test data |

## Why synthetic

No public, licensed, Kazakh-language phishing corpus was found. Rather than scrape messages of unknown origin, the author wrote templates by hand. That buys clean provenance and costs realism.

## Composition

| Label | n | | Language | n |
| --- | --- | --- | --- | --- |
| benign | 877 | | kk | 594 |
| credential_harvesting | 249 | | ru | 582 |
| impersonation | 203 | | en | 432 |
| financial_fraud | 202 | | mixed (kk/ru/en) | 187 |
| fake_job | 101 | | | |
| malicious_attachment | 91 | | | |
| fake_scholarship | 72 | | | |

Benign includes hard negatives: real-looking bank one-time-code notices that say "never share this code", genuine job and grant announcements, delivery updates, family chat, school and clinic notices, shop receipts, Wi-Fi and venue notices, and the ordinary messages that use words scams also use ("open the file", "bonus", "enrolment", "new number", a grant approved with no fee, a friend asking for a card number to pay the reader back).

## Fields

`id` (hash of campaign and text), `text`, `label`, `language`, `campaign` (template id, used as the CV group), `is_malicious`.

## Processing

Slots are filled at random, then about half the copies get one perturbation: upper case (15%), doubled spaces (15%), "!!" ending (10%) or a zero-width space inside a word (10% of draws). Exact duplicates within a template are dropped, and copies with a zero-width space are rarely duplicates, so after de-duplication 450 of the 1795 training messages (25%, and 31% of harmless ones) and 147 of the 638 sealed messages (23%) contain one. With no model, a zero-width space alone is enough for Medium, so the no-model mode flags many harmless messages from this corpus. Splits are by campaign only.

## Known biases

- Written by one person; phrasing is less varied than real scams.
- The harmless templates were partly written after reading the rule engine's false alarms, so harmless-message error rates measured on them are optimistic. The sealed set exists to measure that; see the [MODEL_CARD](MODEL_CARD.md).
- The sealed set has the same author as the rules and the corpus, so it shares that author's habits. Its author had also seen the earlier sets' results.
- Kazakh is Cyrillic only.
- Brand names follow the protected-brand list, so brand-related features look stronger than they are.
- Label balance is chosen, not observed. Real traffic is mostly benign.

## Before adding real data

Record source, licence, collection date, consent basis and de-identification method in `datasets`; keep the raw file out of git; split by campaign or by sender domain; rerun the full evaluation and update the [MODEL_CARD](MODEL_CARD.md).
