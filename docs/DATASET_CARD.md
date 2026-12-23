# Dataset card: QazaqShield synthetic corpus v1

| | |
| --- | --- |
| File | `data/synthetic/corpus.jsonl`, written by `make train`. Not in git |
| Generator | `backend/src/qazaqshield/ml/synthetic.py`, seed `20261217` |
| Size | 1747 messages, 157 templates (campaigns): 78 harmless, 79 malicious |
| Licence | Same as the repository. Written for this project; no third-party text |
| Personal data | None intended. Names, amounts and links are slot values from short invented lists. Real brand names appear, because impersonating them is the point of the test data |

## Why synthetic

No public, licensed, Kazakh-language phishing corpus was found. Rather than scrape messages of unknown origin, the author wrote templates by hand. That buys clean provenance and costs realism.

## Composition

| Label | n | | Language | n |
| --- | --- | --- | --- | --- |
| benign | 829 | | kk | 582 |
| credential_harvesting | 249 | | ru | 570 |
| impersonation | 203 | | en | 420 |
| financial_fraud | 202 | | mixed (kk/ru/en) | 175 |
| fake_job | 101 | | | |
| malicious_attachment | 91 | | | |
| fake_scholarship | 72 | | | |

Benign includes hard negatives: real-looking bank one-time-code notices that say "never share this code", genuine job and grant announcements, delivery updates, family chat, school and clinic notices, shop receipts, Wi-Fi and venue notices, and the ordinary messages that use words scams also use ("open the file", "bonus", "enrolment", "new number", a grant approved with no fee).

## Fields

`id` (hash of campaign and text), `text`, `label`, `language`, `campaign` (template id, used as the CV group), `is_malicious`.

## Processing

Slots are filled at random, then about half the copies get one perturbation: upper case (15%), doubled spaces (15%), "!!" ending (10%) or a zero-width space inside a word (10%). Exact duplicates within a template are dropped. Splits are by campaign only.

## Known biases

- Written by one person; phrasing is less varied than real scams.
- The harmless templates were partly written after reading the rule engine's false alarms, so harmless-message error rates measured on them are optimistic.
- Kazakh is Cyrillic only.
- Brand names follow the protected-brand list, so brand-related features look stronger than they are.
- Label balance is chosen, not observed. Real traffic is mostly benign.

## Before adding real data

Record source, licence, collection date, consent basis and de-identification method in `datasets`; keep the raw file out of git; split by campaign or by sender domain; rerun the full evaluation and update the [MODEL_CARD](MODEL_CARD.md).
