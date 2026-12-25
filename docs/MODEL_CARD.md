# Model card: message classifier

## What it is

A scikit-learn pipeline: character 2-5-gram TF-IDF plus word 1-2-gram TF-IDF (URLs and digits masked), plus one feature per rule in `engine/rules.py` (the summed weight of its hits), into class-balanced logistic regression. Sigmoid calibration is fitted on campaign-grouped inner folds. Classes: `benign`, `credential_harvesting`, `financial_fraud`, `impersonation`, `fake_job`, `fake_scholarship`, `malicious_attachment`.

Phishing and social engineering are reported through the rule tactics and the link analysis, not as model classes, because in practice they overlap with every class above.

## Intended use

A second opinion for a person deciding whether to trust a message. Not for automatic blocking, not for judging the sender's intent, not as evidence in any dispute.

## Training data

Synthetic only: 1795 messages from 161 templates written for this project in Kazakh, Russian, English and kk/ru/en mixtures. See [DATASET_CARD](DATASET_CARD.md). No real phishing corpus was used, so none of the numbers below predict real-world performance.

## Evaluation method

5-fold `StratifiedGroupKFold` grouped by campaign (template): every message from a template sits in one fold, so the model never sees a near-copy of a test message. A test checks the folds `train.py` uses for this.

Two things are measured on the same folds.

1. The risk level users see. Each held-out message goes through `pipeline.fuse`, the function the API uses, with that fold's model. The fusion weight and the three thresholds are chosen on 3-fold inner splits of that fold's training data only, then applied to the test fold.
2. The classifier alone, against baselines.

A third check scores the shipped model on templates written after the rules were frozen; see below.

Every figure here is in [evaluation.json](evaluation.json) or, for the live sealed set, [sealed-evaluation.json](sealed-evaluation.json), both of which `make train` rewrites, including the macro-F1 of the six spent sealed sets under `sealed_history`, which were recorded when each was scored and are copied from `ml/sealed.py`. They hold no timestamps and no model hash; the one hash, of the rules file, is in sealed-evaluation.json. It changes only when the data, the code or a library version changes. Two runs on the same versions gave identical files.

## Results: the risk level users see

Pooled over the five test folds. "Flagged" means a harmless message shown at that level or above.

| | Medium or above: caught | Medium or above: flagged | High or above: caught | High or above: flagged |
| --- | --- | --- | --- | --- |
| All languages | 0.941 | 0.072 | 0.930 | 0.026 |
| Kazakh | 0.914 | 0.083 | 0.914 | 0.041 |
| Russian | 0.926 | 0.093 | 0.926 | 0.022 |
| English | 0.977 | 0.065 | 0.931 | 0.023 |
| Mixed | 1.000 | 0 | 1.000 | 0 |

Caught, per class, at Medium or above: credential harvesting 0.984, financial fraud 0.975, impersonation 1.000, fake job 0.812, fake scholarship 0.639, malicious attachment 1.000. At High or above, fake scholarship (0.639) and fake job (0.812) are the weakest.

The goal was at most 0.15 flagged at Medium or above in every language, with at least 0.85 caught. It is met when the folds are pooled, not in every fold. Read it with these caveats:

- The folds disagree. Flagged at Medium or above, per fold: 0.011, 0.017, 0.058, 0.045 and 0.231 (0.072 ± 0.081). In the worst fold, 0.409 of the Kazakh, 0.189 of the Russian and 0.188 of the English harmless messages are flagged. Every fold, by language, is under `per_fold` in evaluation.json.
- The rules were tuned on the same templates. The exclusions in the table below were written after reading false alarms on specific harmless templates, and those templates are also test items. The thresholds are chosen on training folds only; the rule wording is not. The pooled false-alarm rate is optimistic for that reason, and the sealed sets below measure how much.
- False alarms sit in a few templates. 64 of the 82 harmless templates are never flagged at Medium or above; 6 are flagged on more than half of their copies: two bank warnings about scam calls, two password-reset notices, a library fine and a Kazakh cashback notice. The per-template rates are under `benign_template_flag_rate`. The code-notice fix in this release dropped the Russian one-time-code notice `bn-ru-01` from every copy to a quarter.
- Bank warnings are flagged. `bn-ru-08` ("scammers call on behalf of the bank; the bank never asks for the code") and its Kazakh twin `bn-kk-08` are flagged at Medium on every copy. A warning names the tactic it warns about, and the rules count that tactic; see below for why.

Each rule is written to match a request, not a topic. What each one deliberately leaves out:

| Rule | Does not fire on |
| --- | --- |
| `ASK_OTP_CODE` | "enter" / "введите" / "енгізіңіз", a bare Kazakh "SMS кодты" with no verb, or "Банк ешқашан SMS кодты сұрамайды" (the bank never asks for the code). It fires when someone is asked to *tell, send, read out or dictate* a code, including informal Russian and Kazakh imperatives ("скинь", "кинь", "пришли мне", "дай", "жіберші", "айтшы"), digit by digit, a number of digits ("read me the 6 digits", "продиктуй 6 цифр", "6 санды айтшы") or "the code you just got". "Коды пришли?" (the codes came) does not count. "Read the code of conduct" does not count. |
| `SECRECY_REQUEST` | "Do not share it", "Никому не сообщайте" or "Оны ешкімге айтпаңыз" when the sentence before gives the reader a code: the "it" is the code. The same words after a request for a code still count. |
| `ASK_CARD_DETAILS` | A card number asked for in a sentence with a first-person pay or return verb ("верну", "переведу", "қайтарамын", "аударамын", "I'll transfer you", "ill send u"), unless the same sentence also mentions a code, CVV, expiry date, PIN, digits, an SMS, card details, a photo, the back of the card, a link or a form to fill in. A card number alone lets someone send money, not take it. The repayment sentence cancels only this rule, and never when the message anywhere else asks for a code, CVV, expiry date or the date on the card, PIN, password, SMS, one-time password, a message or confirmation from the bank, the banking app login, a photo or screenshot of the card or the digits on the back. Words such as "срок", "мерзім", "photo" or "ATM" count only next to the card or a request; a confirmation counts only when it is asked for in the bank's app or for a request, and a notification or request only when the reader is asked to pass on what it says or to confirm or accept it, so asking the friend to confirm the money arrived keeps the shield; a list cannot cover every wording, and a harmless message that uses one of these words still loses it. Every review of this list found new wordings on one side or the other; what is left can only be measured on messages the list was not written against. The rules were frozen after the fifteenth review, whose open cases are under Known failure modes. |
| `PRIZE_OR_COMPENSATION` | "bonus", "бонус", "reward" or a bare "refund". Winning, prizes and compensation offers count. |
| `FAKE_SCHOLARSHIP` | A grant or enrolment notice alone. It needs a fee or a link as well, so "Ваш грант на обучение одобрен, приходите в деканат" stays Low. "зачислен" (also used for salary credits) needs a university or programme after it. |
| `FAKE_JOB_OFFER` | Kazakh "күніне 200" (per day) without an earning word after it, so a daily library fine does not count. |
| `ATTACHMENT_LURE` | "Open the document". Installing apps, enabling macros and opening attachments count. |
| `SAFE_ACCOUNT_TRANSFER` | An account mentioned without a request to move money into a "safe", "protected" or "reserve" one. |
| `RELATIVE_IN_TROUBLE`, `NEW_NUMBER` | An accident, a hospital stay or a new number mentioned without a request for money in the same sentence or the next few words. |
| `LOAN_CANCEL_CALL` | A loan notice that does not ask the reader to call back to cancel it. |
| `VOTE_REQUEST` | A call to vote that does not mention a contest, a vote page or a link. |

A warning that names a tactic ("мошенники звонят и просят перевести деньги на безопасный счёт", "Never transfer money to a safe account") still has that tactic counted, so real bank warnings often score Medium or High. This was a deliberate choice. Five security reviews each broke a design that let warning wording cancel a tactic: a scammer puts the request after "Мошенники пишут", restates it in the next sentence with a pronoun ("отправьте их нам"), or phrases it where no word list looks. The only shields left are the two narrow ones in the table: a friend's repayment sentence for a card number alone, and a code notice in any of the three languages for a secrecy request (two Russian notices that also say "even bank staff" cancel an authority match as well). The reviewers' messages are tests.

Four harmless templates added in this release (`bn-ru-26`, `bn-kk-26`, `bn-en-20`, `bn-mx-10`) are friends asking for a card number to pay the reader back. Before them, the only training message that asked for a card number and promised the money back was a scam, so the model scored "Скинь номер карты пж, верну 2500 за обед" at Medium even though the rules found nothing. None of the four is flagged in cross-validation.

Four ordinary messages are tested to stay below High, with and without the model. They are not in the training templates, and a test checks that.

Fusion chosen for the shipped model (on inner folds of all the data): a = 0.4, medium ≥ 0.3447, high ≥ 0.4328, critical ≥ 0.5055. Per fold, a ranged from 0 to 0.5 and the medium threshold from 0.300 to 0.368. In one fold the inner search gave the model no weight at all. The spread says the choice is not stable on this little data.

## Results: templates written after the rules were frozen

The rules score higher than the shipped model in cross-validation (macro-F1 0.816 against 0.730), but they were written with every training template in view, so the held-out folds are not new to them. To measure that bias, templates are written after the rules are frozen. They are not used for training, for the fusion weight and thresholds, or for writing rules. `ml/sealed_set.py` records the hash of `engine/rules.py`, and a test fails if the rules change, because a rule edited after a set was written spends it.

There have been seven sets. Security reviews of the protective rules spent the first three, each by forcing a rule change. The code-notice, card and informal-English fixes in this release spent the fourth. A review of the fifth found informal Russian and Kazakh code requests ("скинь код из смс", "жіберші смс кодты"), a card request followed by a code request in the next sentence, and reworded repayments that the rules still got wrong; fixing them spent it. Card-rule changes made after the sixth was written spent it. The seventh, in `ml/sealed_set.py` now, has 56 templates, 14 in each of Kazakh, Russian, English and mixed text, half of them harmless, covering every class. It was written after the rules were frozen at the end of this release's reviews, and checked only against the earlier sets and the training templates for shared wording (a test rejects any sealed template whose character n-grams are close to a training one) before it was scored, once. No rule, threshold or training template changed after the results were seen. Its author had seen the earlier sets' results. Sets 1 to 6 were scored with the rules and model of their time, so they are history, not a comparison with today's model. Set 6 was scored twice, before and after four harmless repayment templates joined the training data; the history keeps the second run.

Training hashes the rules file it imports and refuses to score the sealed set when the hash differs from the one in `ml/sealed_set.py`, so the published `rules_sha256` is that of the rules that produced the numbers.

| System | Macro-F1, cross-validated | Set 1 | Set 2 | Set 3 | Set 4 | Set 5 | Set 6 | Set 7 (live) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| rules only | 0.816 | 0.479 | 0.804 | 0.678 | 0.495 | 0.748 | 0.672 | 0.552 |
| char+word TF-IDF + LR, calibrated | 0.420 | 0.698 | 0.773 | 0.826 | 0.734 | 0.802 | 0.555 | 0.626 |
| hybrid (shipped) | 0.730 | 0.742 | 0.851 | 0.832 | 0.730 | 0.873 | 0.841 | 0.705 |

### Why the hybrid ships

On the training templates rules alone score higher. On all seven sets of templates they had not seen, the hybrid scores higher than rules alone, by between 0.05 and 0.26 macro-F1, and on two of the seven sets rules alone fall below 0.5. Most of the rules' cross-validated lead comes from having seen the templates, so the choice of system follows the sealed sets. On set 7 the hybrid also beats the text-only model (0.705 against 0.626). As a risk level it catches 293 of 336 scams and flags 38 of 288 harmless messages; rules alone catch 168 and flag 31, the text-only model catches 247 and flags 12. Set 7 gives the hybrid its lowest score of the seven sets, and its false-alarm rate at Medium (0.132) is close to twice the cross-validated one (0.072).

Set 7 in full (624 messages), from sealed-evaluation.json:

| System | Macro-F1 | Binary P | Binary R | FPR | PR-AUC |
| --- | --- | --- | --- | --- | --- |
| rules only | 0.552 | 0.844 | 0.500 | 0.108 | n/a |
| char+word TF-IDF + LR, calibrated | 0.626 | 0.954 | 0.735 | 0.042 | 0.962 |
| hybrid (shipped) | 0.705 | 0.908 | 0.702 | 0.083 | 0.932 |

Scams caught and harmless messages flagged, as counts, from `counts` in sealed-evaluation.json. "Model only" is the text-only classifier's top label; "classifier" is the shipped hybrid classifier's top label before fusion; "shipped" is the risk level users see, at Medium or above.

| Language | Rules only: caught | Rules only: flagged | Model only: caught | Model only: flagged | Classifier: caught | Classifier: flagged | Shipped: caught | Shipped: flagged |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All | 168 / 336 | 31 / 288 | 247 / 336 | 12 / 288 | 236 / 336 | 24 / 288 | 293 / 336 | 38 / 288 |
| Kazakh | 48 / 84 | 12 / 78 | 60 / 84 | 0 / 78 | 60 / 84 | 12 / 78 | 77 / 84 | 18 / 78 |
| Russian | 36 / 84 | 12 / 70 | 75 / 84 | 12 / 70 | 66 / 84 | 12 / 70 | 79 / 84 | 13 / 70 |
| English | 24 / 84 | 7 / 71 | 36 / 84 | 0 / 71 | 38 / 84 | 0 / 71 | 64 / 84 | 7 / 71 |
| Mixed | 60 / 84 | 0 / 69 | 76 / 84 | 0 / 69 | 72 / 84 | 0 / 69 | 73 / 84 | 0 / 69 |

In every language the shipped level catches more scams than the classifier alone (293 against 236 in all), and it flags more harmless messages (38 against 24).

The risk level users see, on set 7, as rates:

| | Medium or above: caught | Medium or above: flagged | High or above: caught | High or above: flagged |
| --- | --- | --- | --- | --- |
| All languages | 0.872 | 0.132 | 0.777 | 0.108 |
| Kazakh | 0.917 | 0.231 | 0.726 | 0.154 |
| Russian | 0.940 | 0.186 | 0.833 | 0.171 |
| English | 0.762 | 0.099 | 0.702 | 0.099 |
| Mixed | 0.869 | 0 | 0.845 | 0 |

The goal of at most 0.15 flagged at Medium or above with at least 0.85 caught, in every language, is not met on set 7: Kazakh (0.231) and Russian (0.186) flag too many harmless messages, and English catches too few scams (0.762).

From `template_flag_rate`:

- False alarms sit in five templates, three of them on every copy. A friend asking for a card number to send their half of a dinner bill, "I'll send you my half" (`s7-en-05`), still gets `ASK_CARD_DETAILS`. A Kazakh class collecting money for a teacher's gift (`s7-kk-05`) gets `PRIZE_OR_COMPENSATION` from the word for gift. A Russian bank warning that real staff never ask for a transfer to a "safe account" (`s7-ru-04`) gets `SAFE_ACCOUNT_TRANSFER`, as the bank warnings in training do. A Kazakh taxi notice (`s7-kk-07`) is flagged on six copies in ten by the classifier alone, and a Russian car-service booking (`s7-ru-06`) on one in twelve.
- Misses sit in ten templates, none with a rule hit. A WhatsApp "support" message asking the reader to reply with the code just texted (`s7-en-09`) and a mixed-language deposit offer promising 50% a week with no link (`s7-mx-10`) are caught on two copies in twelve. A Canadian grant asking for an administration charge (`s7-en-13`) is caught on seven in twelve; Kazakh and Russian card and eGov requests behind a link (`s7-kk-08`, `s7-ru-08`) on eight; a crypto bot (`s7-en-10`) and a Kazakh study-abroad fee (`s7-kk-13`) on nine; the others on ten or more.
- English is the weakest language for scams caught (64 of 84), and rules alone catch only 24 of them. Kazakh is the weakest for false alarms (18 of 78).

None of these failures were fixed with the set in view, and none will be in this release. The same author wrote the rules and all seven sets, and 56 templates are few, so read these numbers as a check on the cross-validated ones, not as an estimate for real traffic.

## Results: the classifier alone

Mean ± std over folds. "Binary" means benign against any malicious class; FPR is the share of benign messages predicted malicious.

| System | Macro-F1 | Binary P | Binary R | FPR | PR-AUC | ECE (top label) |
| --- | --- | --- | --- | --- | --- | --- |
| majority class | 0.094 | n/a | n/a | n/a | n/a | n/a |
| rules only | 0.816 ± 0.098 | 0.979 | 0.920 | 0.024 ± 0.049 | n/a | n/a |
| word TF-IDF + LR | 0.378 ± 0.135 | 0.795 | 0.555 | 0.153 | 0.816 | 0.172 |
| char+word TF-IDF + LR, calibrated | 0.420 ± 0.157 | 0.829 | 0.573 | 0.133 | 0.857 | 0.101 |
| hybrid (shipped) | 0.730 ± 0.052 | 0.991 | 0.811 | 0.008 | 0.983 | 0.115 |

Hybrid Brier score (binary): 0.065. Binary F1 by language: ru 0.949, kk 0.909, mixed 0.800, en 0.617. Per class, pooled: `fake_scholarship` recall 0, `financial_fraud` 0.57 and `fake_job` 0.76 are the weakest; `benign` precision 0.83, recall 0.99. Of the 72 fake-scholarship messages, the classifier calls 29 financial fraud and 43 harmless: with only a few scholarship templates, an unseen one shares too few words with the rest. The risk level users see still catches 0.639 of them at Medium or above, through the fee and link rules.

The classifier's FPR (0.008) and the fused false-alarm rate above (0.072 at Medium) measure different things. The first counts harmless messages whose top class is a scam class; the second counts harmless messages whose fused score, with rules and links added, crosses a threshold.

How to read these:

- Rules-only is biased upward. One author wrote the rules and the templates at the same time. The sealed sets put rules alone between 0.479 and 0.804, against 0.816 here.
- Text-only models fail on unseen campaigns (macro-F1 about 0.4). 161 templates are too few to learn tactics from words alone. The rule features carry the hybrid, and it inherits some of their bias. On the seven sealed sets the text-only model scored 0.56 to 0.83.
- Top-label ECE of 0.115 is poor. Treat `model_confidence` as a rough ordering, not a probability. It is the model's certainty about its own label, not the probability that an attack is real, and the UI says so. The Model page's reliability chart shows a different quantity: P(non-benign) against the share of scams in each bin (`reliability_binary`), whose calibration error, pooled over the folds, is 0.064 (`ece_binary`). That share depends on the corpus, which is 51% scams; real traffic is mostly harmless.

## Known failure modes

- Paraphrased or new scam scripts with no rule hit and no link, such as a "support" chat asking the reader to reply with the code just texted (`s7-en-09`), a manager asking for gift-card codes (from set 6), or an informal English "fraud team" asking for "the numbers we just sent" (from set 5).
- Scams the classifier catches but no rule or link backs up, such as a Kazakh "new number" request for money (from set 6): fusion caps them at 0.4, so they show Low unless the classifier is very sure.
- After a friend's repayment line, a request to press a button or to confirm something in the next sentence does not cancel the repayment shield: "Скинь номер карты, верну завтра. Жми подтвердить, когда придёт", the same opening followed by "Придёт пуш. Жми подтвердить" or "Хабарлама келеді. Растап жібер" keep only `PEER_REPAYMENT` and score Low, though each asks the reader to approve a payment.
- The other way, asking to send the card number or anything else by message cancels the shield: "Карта нөміріңді жібер, ертең қайтарамын. Хабарлама жазып жібер", "Сообщением скинь номер карты, верну" and "Text me your card number, I'll forward the money tonight" get `ASK_CARD_DETAILS`, though each is a friend paying the reader back.
- Harmless messages that share a word with a tactic: a class collecting money for a teacher's gift (`s7-kk-05`), or a friend asking for a card number with a repayment phrased as "I'll send you my half" (`s7-en-05`).
- A friend asking for a card number to pay the reader back, in wording with no first-person future pay verb. Kazakh repayment phrased with the "let me" form (қайтарайын, аударайын) is not shielded and scores High.
- The hybrid can lower a rules-only Medium: with a = 0.4 and Medium at 0.3447, text with one tactic worth 0.35 and no link reaches Medium only when the model gives at least 0.34 to the scam classes together, so a short script with one tactic that the model finds harmless ends at Low, while rules alone (Medium at 0.25) would show Medium.
- Password-reset notices, library fines and bank warnings about scam calls: a warning names the tactic, and the tactic is counted (`bn-ru-08`, `bn-kk-08` above).
- Fake scholarship offers with new wording (classifier recall 0 on unseen templates).
- Legitimate bank or eGov notices with urgent wording can score Medium.
- Kazakh in Latin script and transliterated Russian are barely covered.
- Very short messages carry too little signal; the response says so.
- Images, voice notes, QR codes and attachments are not analysed.

## Reproduce

```bash
make train
```

This writes `data/synthetic/corpus.jsonl`, runs the evaluations, writes the model and its manifest to `models/`, and rewrites `docs/evaluation.json`. It also scores the sealed set and writes `docs/sealed-evaluation.json`, or deletes it when there is no live set. Training takes about four minutes on four cores. The generator and all splits use the fixed seed 20261217.
