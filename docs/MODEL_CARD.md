# Model card: message classifier

## What it is

A scikit-learn pipeline: character 2-5-gram TF-IDF plus word 1-2-gram TF-IDF (URLs and digits masked), plus one feature per rule in `engine/rules.py` (the summed weight of its hits), into class-balanced logistic regression. Sigmoid calibration is fitted on campaign-grouped inner folds. Classes: `benign`, `credential_harvesting`, `financial_fraud`, `impersonation`, `fake_job`, `fake_scholarship`, `malicious_attachment`.

Phishing and social engineering are reported through the rule tactics and the link analysis, not as model classes, because in practice they overlap with every class above.

## Intended use

A second opinion for a person deciding whether to trust a message. Not for automatic blocking, not for judging the sender's intent, not as evidence in any dispute.

## Training data

Synthetic only: 1747 messages from 157 templates written for this project in Kazakh, Russian, English and kk/ru/en mixtures. See [DATASET_CARD](DATASET_CARD.md). No real phishing corpus was used, so none of the numbers below predict real-world performance.

## Evaluation method

5-fold `StratifiedGroupKFold` grouped by campaign (template): every message from a template sits in one fold, so the model never sees a near-copy of a test message. A test checks the folds `train.py` uses for this.

Two things are measured on the same folds.

1. The risk level users see. Each held-out message goes through `pipeline.fuse`, the function the API uses, with that fold's model. The fusion weight and the three thresholds are chosen on 3-fold inner splits of that fold's training data only, then applied to the test fold.
2. The classifier alone, against baselines.

Every figure here is in [evaluation.json](evaluation.json), which `make train` rewrites. It holds no hashes or timestamps, so it changes only when the data, the code or a library version changes. Two runs on the same versions gave identical files.

## Results: the risk level users see

Pooled over the five test folds. "Flagged" means a harmless message shown at that level or above.

| | Medium or above: caught | Medium or above: flagged | High or above: caught | High or above: flagged |
| --- | --- | --- | --- | --- |
| All languages | 0.963 | 0.098 | 0.938 | 0.039 |
| Kazakh | 0.938 | 0.097 | 0.905 | 0.047 |
| Russian | 0.962 | 0.121 | 0.933 | 0.070 |
| English | 0.986 | 0.079 | 0.968 | 0.005 |
| Mixed | 1.000 | 0.076 | 1.000 | 0 |

Caught, per class, at Medium or above: credential harvesting 0.992, financial fraud 0.975, impersonation 1.000, fake job 0.881, fake scholarship 0.792, malicious attachment 1.000. At High or above, fake scholarship (0.694) and fake job (0.812) are the weakest.

The goal was at most 0.15 flagged at Medium or above in every language, with at least 0.85 caught. It is met when the folds are pooled, not in every fold. Read it with these caveats:

- The folds disagree. Flagged at Medium or above, per fold: 0.314, 0.068, 0.043, 0.006 and 0.054 (0.097 ± 0.110). In the worst fold, 0.703 of the Russian and 0.321 of the Kazakh harmless messages are flagged; English reaches 0.258 in another fold. Every fold, by language, is under `per_fold` in evaluation.json.
- The rules were tuned on the same templates. The exclusions in the table below were written after reading false alarms on specific harmless templates, and those templates are also test items. The thresholds are chosen on training folds only; the rule wording is not. The pooled false-alarm rate is optimistic for that reason.
- False alarms sit in a few templates. 60 of the 78 harmless templates are never flagged at Medium or above; 9 are flagged on more than half of their copies: two warnings that describe a scam, a one-time-code notice, two password-reset notices, three library fines and a mixed-language "check the documents" message. The per-template rates are under `benign_template_flag_rate`.
- The worst are warnings and code notices. `bn-ru-01` (a one-time-code notice that says "never share this code") is flagged at Medium and at High on every copy, and `bn-ru-08` (a warning about calls from a fake bank security service) at Medium on every copy. At High, `bn-kk-08` (0.67) and `bn-ru-08` (0.56) are also flagged on more than half their copies. Both Russian templates sit in the same fold, which is why that fold is the worst. The warnings name the tactic they warn about. The shipped model has seen these templates and scores them Low; a new wording of the same kind of notice can still score High.

Each rule is written to match a request, not a topic. What each one deliberately leaves out:

| Rule | Does not fire on |
| --- | --- |
| `ASK_OTP_CODE` | "enter" / "введите" / "енгізіңіз", a bare Kazakh "SMS кодты" with no verb, or "Банк ешқашан SMS кодты сұрамайды" (the bank never asks for the code). It fires when someone is asked to *tell, send, read out or dictate* a code, including digit by digit. "Read the code of conduct" does not count. |
| `PRIZE_OR_COMPENSATION` | "bonus", "бонус", "reward" or a bare "refund". Winning, prizes and compensation offers count. |
| `FAKE_SCHOLARSHIP` | A grant or enrolment notice alone. It needs a fee or a link as well, so "Ваш грант на обучение одобрен, приходите в деканат" stays Low. "зачислен" (also used for salary credits) needs a university or programme after it. |
| `FAKE_JOB_OFFER` | Kazakh "күніне 200" (per day) without an earning word after it, so a daily library fine does not count. |
| `ATTACHMENT_LURE` | "Open the document". Installing apps, enabling macros and opening attachments count. |
| `SAFE_ACCOUNT_TRANSFER` | An account mentioned without a request to move money into a "safe", "protected" or "reserve" one. |
| `RELATIVE_IN_TROUBLE`, `NEW_NUMBER` | An accident, a hospital stay or a new number mentioned without a request for money in the same sentence or the next few words. |
| `LOAN_CANCEL_CALL` | A loan notice that does not ask the reader to call back to cancel it. |
| `VOTE_REQUEST` | A call to vote that does not mention a contest, a vote page or a link. |

Four ordinary messages are tested to stay below High, with and without the model. They are not in the training templates, and a test checks that.

Fusion chosen for the shipped model (on inner folds of all the data): a = 0.6, medium ≥ 0.4089, high ≥ 0.5162, critical ≥ 0.6010. Per fold, a ranged from 0.1 to 0.8 and the medium threshold from 0.309 to 0.485. The spread says the choice is not stable on this little data. The critical threshold sits close to high, so Critical is reached more often than its name suggests.

## Results: the classifier alone

Mean ± std over folds. "Binary" means benign against any malicious class; FPR is the share of benign messages predicted malicious.

| System | Macro-F1 | Binary P | Binary R | FPR | PR-AUC | ECE (top label) |
| --- | --- | --- | --- | --- | --- | --- |
| majority class | 0.092 | n/a | n/a | n/a | n/a | n/a |
| rules only | 0.815 ± 0.034 | 0.963 | 0.921 | 0.039 ± 0.051 | n/a | n/a |
| word TF-IDF + LR | 0.383 ± 0.092 | 0.793 | 0.610 | 0.176 | 0.838 | 0.181 |
| char+word TF-IDF + LR, calibrated | 0.416 ± 0.094 | 0.840 | 0.644 | 0.139 | 0.876 | 0.161 |
| **hybrid (shipped)** | **0.730 ± 0.050** | **0.992** | **0.847** | **0.007** | **0.984** | **0.121** |

Hybrid Brier score (binary): 0.056. Binary F1 by language: kk 0.962, ru 0.947, mixed 0.800, en 0.775. Per class, pooled: `fake_scholarship` recall 0, `financial_fraud` 0.60 and `fake_job` 0.69 are the weakest; `benign` precision 0.85, recall 0.99. Of the 72 fake-scholarship messages, the classifier calls 40 financial fraud and 32 harmless: with only a few scholarship templates, an unseen one shares too few words with the rest. The risk level users see still catches 0.792 of them at Medium or above, through the fee and link rules.

The classifier's FPR (0.007) and the fused false-alarm rate above (0.098 at Medium) measure different things. The first counts harmless messages whose top class is a scam class; the second counts harmless messages whose fused score, with rules and links added, crosses a threshold.

How to read these:

- Rules-only is biased upward. One author wrote the rules and the templates at the same time.
- Text-only models fail on unseen campaigns (macro-F1 about 0.4). 157 templates are too few to learn tactics from words alone. The rule features carry the hybrid, and it inherits their bias.
- Top-label ECE of 0.12 is poor. Treat `model_confidence` as a rough ordering, not a probability. It is the model's certainty about its own label, not the probability that an attack is real, and the UI says so. The Model page's reliability chart shows a different quantity: P(non-benign) against the share of scams in each bin (`reliability_binary`), whose calibration error, pooled over the folds, is 0.087 (`ece_binary`). That share depends on the corpus, which is 53% scams; real traffic is mostly harmless.

## Known failure modes

- Paraphrased or new scam scripts with no rule hit and no link.
- Notices that describe a scam in order to warn about it (see `bn-ru-01`, `bn-ru-08` and `bn-kk-08` above).
- Fake scholarship offers with new wording (classifier recall 0 on unseen templates).
- Legitimate bank or eGov notices with urgent wording can score Medium.
- Kazakh in Latin script and transliterated Russian are barely covered.
- Very short messages carry too little signal; the response says so.
- Images, voice notes, QR codes and attachments are not analysed.

## Reproduce

```bash
make train
```

This writes `data/synthetic/corpus.jsonl`, runs both evaluations, writes the model and its manifest to `models/`, and rewrites `docs/evaluation.json`. Training takes about two minutes on four cores. The generator and all splits use the fixed seed 20261217.
