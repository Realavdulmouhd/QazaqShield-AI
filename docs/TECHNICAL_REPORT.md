# QazaqShield: technical report

Abdulrahman Suleiman. Release of 2026-12-23.

## Summary

QazaqShield checks a pasted message or link for phishing, fraud and social engineering in Kazakh, Russian, English and mixed Kazakh-Russian text. It returns a risk level, the evidence behind it and what the check could not see. A hybrid of tactic rules, static link analysis and a calibrated linear classifier produces the risk level. Analysts work in a signed-in workspace: they group scans into cases, read messages that senders chose to keep, export indicators as STIX 2.1 and see each scan mapped to MITRE ATT&CK techniques.

The model is trained on 1795 synthetic messages from 161 templates. On campaign-grouped cross-validation the risk level users see catches 0.941 of scams at Medium or above and flags 0.072 of harmless messages. On 56 templates written after the rules were frozen, it catches 293 of 336 scam messages and flags 38 of 288 harmless ones. None of these figures describe real traffic, because no real labelled data was available.

## 1. Problem and setting

People in Kazakhstan write in Kazakh, Russian or a mix of the two, and the templates in this project imitate scams that do the same, switch language inside one sentence, and borrow the names of banks, mobile operators, the postal service and the eGov portal. They are written as SMS and messenger texts, where no mail filter sits between sender and reader. The project found no source it could check for these patterns in real traffic, so they describe what the templates imitate, not a measurement. The scripts ask for a one-time code, a card's details, a transfer to a "safe account", a fee for a prize, a job or a scholarship, or the opening of an attachment. This report gives no figures on how common these scams are, because the project had no source for them it could check.

Tools that score messages are usually built for English, and a person deciding whether to trust a message rarely sees why a tool reached its answer. QazaqShield has two aims: give that person a second opinion with its reasons, and give an analyst the records to follow a pattern across many reports. It does not block messages, judge a sender's intent or attribute a message to a group.

## 2. Related work

SMS spam and phishing detection is usually framed as text classification over a labelled corpus. Sahmoud and Mikki fine-tune BERT on e-mail and SMS spam [7]. Li et al. build SpamDam, which collects SMS spam reported on social networks, trains detectors centrally and with federated learning, and tests how well they resist adversarial attacks, including a backdoor attack [8]. Both rely on large labelled corpora; the project found none for Kazakh. The shortage of labelled smishing data is a problem in its own right: Timko and Rahman publish a community-sourced set from Smishtank.com because fresh examples go missing when campaigns are taken down [9]. For links, PhishIntel splits checking into a fast local lookup and a slower visual comparison against brand references [10]; QazaqShield does only the first kind, statically.

For Kazakh, public annotated corpora are few. KazNERD, a named-entity dataset built from television news, was made because such corpora were missing [11]. Multilingual encoders such as XLM-R, trained on text in 100 languages [6], are the obvious next baseline (section 9).

Two choices here follow from that gap. With no labelled Kazakh or Russian scam corpus, the system leans on hand-written rules for tactics and reports every rule it used, and the evaluation measures how much those rules owe to the templates they were written beside (section 5.3).

## 3. System

### 3.1 Pipeline

Each message passes through five stages (`backend/src/qazaqshield/engine/pipeline.py`):

1. Normalization removes or records zero-width and bidirectional control characters, full-width forms, Latin look-alikes inside Cyrillic words and spaced-out letters. Each trick becomes an obfuscation signal.
2. Language identification works at word level and reports kk, ru, en, mixed or unknown, with the evidence for each.
3. Tactic rules (19, plus 2 protective rules) match requests rather than topics: tell me the code, send the card number, move money to a safe account. Each rule cites the ATT&CK technique it is evidence for (section 6).
4. Static link analysis extracts every URL and checks it without opening it: punycode and homographs of protected brands, typosquats, shorteners, user-info tricks, executable downloads and a locally imported threat list.
5. A classifier (character 2-5-gram and word 1-2-gram TF-IDF plus one feature per rule, into class-balanced logistic regression with sigmoid calibration, built with scikit-learn [1]) gives the probability that the text is not benign.

The parts are fused:

```
text = a * p(non-benign) + (1 - a) * tactics
risk = 1 - (1 - text) * (1 - links) * (1 - hidden)
```

A threat-list match lifts the risk to at least 0.95. The weight `a` and the thresholds for Medium, High and Critical are chosen on inner folds of the training data. The shipped values are a = 0.4, Medium ≥ 0.3447, High ≥ 0.4328, Critical ≥ 0.5055. Across the five outer folds `a` ranged from 0 to 0.5, so the choice is not stable on this little data.

### 3.2 Service and web client

A FastAPI service on PostgreSQL and Redis serves the checks. A Next.js web client offers the public checker in Kazakh (default), Russian and English, and a workspace for analysts and administrators behind a sign-in. The browser never calls the API directly: pages are rendered on the server with the user's own short-lived token, and the few calls the browser makes pass through a route that forwards nine listed method and path pairs. [ARCHITECTURE](ARCHITECTURE.md) has the details.

### 3.3 Workspace

- Overview: scans per day over 30 days by risk level, risk levels, languages, the most frequent rules and link findings, open cases by status, and the model version and its evaluation date.
- Scans: a paginated table with filters and sorting; each scan page shows the verdict, then the observed evidence, the model prediction with the fusion formula filled in with that scan's numbers, and the analyst's conclusion, each labelled and drawn apart.
- Cases: opened from one or more scans, with status (new, triaging, confirmed fraud, false positive, closed), severity, assignee, notes and a timeline of every change.
- Indicators: registrable domains seen in scans with first and last seen dates, scan counts and finding codes, plus the imported threat list, exportable as STIX 2.1.
- Campaigns: scans grouped by a shared registrable domain, or by the same set of two or more rules, when they arrive within a time window. The page calls this a heuristic; it names no sender.
- Model performance and languages, the audit log, system health, and settings for API keys, users and roles.

## 4. Data

No licensed corpus of Kazakh or Russian scam messages with a consent basis was available, so the project writes its own synthetic messages from templates (`ml/synthetic.py`, see [DATASET_CARD](DATASET_CARD.md)). The training corpus has 1795 messages from 161 templates: 877 harmless and 918 scams across six classes, 594 Kazakh, 582 Russian, 432 English and 187 mixed. Four of the harmless templates, added in this release, are friends asking for a card number to pay the reader back; before them the only such message in training was a scam.

The same author wrote the templates and the rules, at the same time. That makes rule scores on this corpus optimistic, which section 5.3 measures.

## 5. Evaluation

### 5.1 Protocol

Five-fold `StratifiedGroupKFold` grouped by template: every copy of a template sits in one fold, so the model is always tested on campaigns it has not seen. For each fold, the fusion weight and thresholds are fitted on inner folds of the training part only, and the held-out messages go through the same fusion function the API runs. Calibration is reported as expected calibration error of the top-label confidence, as defined by Guo et al. [2], over ten equal-width bins (Guo et al. used 15). Every figure below is in [evaluation.json](evaluation.json) or, for the live sealed set and its first run, [sealed-evaluation.json](sealed-evaluation.json); `make train` rewrites both.

### 5.2 Cross-validated results

The risk level users see, pooled over the five test folds:

| Language | Medium+: caught | Medium+: harmless flagged | High+: caught | High+: harmless flagged |
| --- | --- | --- | --- | --- |
| All | 0.941 | 0.072 | 0.930 | 0.026 |
| Kazakh | 0.914 | 0.083 | 0.914 | 0.041 |
| Russian | 0.926 | 0.093 | 0.926 | 0.022 |
| English | 0.977 | 0.065 | 0.931 | 0.023 |
| Mixed | 1.000 | 0 | 1.000 | 0 |

The folds disagree: the share of harmless messages flagged at Medium or above ranges from 0.011 to 0.231 per fold. Six of the 82 harmless templates are flagged on more than half their copies, among them bank warnings about scam calls, which name the tactic they warn about. Rules that let warning wording cancel a tactic were broken in five security reviews, so warnings are counted on purpose.

The classifier on its own, mean over folds:

| System | Macro-F1 | Binary precision | Binary recall | False-positive rate | Top-label ECE |
| --- | --- | --- | --- | --- | --- |
| Majority class | 0.094 | n/a | n/a | n/a | n/a |
| Rules only | 0.816 | 0.979 | 0.920 | 0.024 | n/a |
| Word TF-IDF + LR | 0.378 | 0.795 | 0.555 | 0.153 | 0.172 |
| Char+word TF-IDF + LR, calibrated | 0.420 | 0.829 | 0.573 | 0.133 | 0.101 |
| Hybrid (shipped) | 0.730 | 0.991 | 0.811 | 0.008 | 0.115 |

Text alone fails on unseen campaigns: 161 templates are too few to learn tactics from words. The hybrid's rule features carry it. A top-label ECE of 0.115 is poor, so the interface presents model confidence as a rough ordering, not a probability.

### 5.3 Templates written after the rules were frozen

Rules alone beat the hybrid in cross-validation (0.816 against 0.730), but they were written with every template in view. To measure that advantage, sets of templates are written after the rules are frozen and kept out of training, threshold fitting and rule writing. The live set is `ml/sealed_set.py`, which stores a hash of the rules file; a test fails, and training refuses to score the set, if the rules change. Its results go to their own file, `docs/sealed-evaluation.json`. Six sets were spent by rule changes: the fifth by the review of this release, which found informal Russian and Kazakh code requests and a card request followed by a code request that the rules missed, and the sixth by card-rule changes made after it was written. The seventh has 56 templates, 14 per language, half harmless, covering every class. It was written after the rules were frozen at the end of this release's reviews, checked against the earlier sets and the training templates for shared wording, and scored once. No rule, threshold or training template changed after the results were seen.

The ATT&CK id swap described in section 6 changed `engine/rules.py` after set 5 was written and before it was scored. No pattern, weight or score changed, and the hash was updated to match; set 5 was spent later by the review, for other reasons.

Set 6 was scored twice, before and after four harmless repayment templates joined the training data (section 4), and the history keeps the second run.

| System | Set 1 | Set 2 | Set 3 | Set 4 | Set 5 | Set 6 | Set 7 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Rules only | 0.479 | 0.804 | 0.678 | 0.495 | 0.748 | 0.672 | 0.552 |
| Char+word TF-IDF + LR | 0.698 | 0.773 | 0.826 | 0.734 | 0.802 | 0.555 | 0.626 |
| Hybrid (shipped) | 0.742 | 0.851 | 0.832 | 0.730 | 0.873 | 0.841 | 0.705 |

Macro-F1. Sets 1 to 6 were scored with the rules and model of their time; `sealed_history` in evaluation.json records them.

Set 7, shipped model, as counts of messages:

| Language | Rules only: caught | Rules only: flagged | Text model: caught | Text model: flagged | Hybrid classifier: caught | Hybrid classifier: flagged | Shipped, Medium+: caught | Shipped, Medium+: flagged |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All | 168 / 336 | 31 / 288 | 247 / 336 | 12 / 288 | 236 / 336 | 24 / 288 | 293 / 336 | 38 / 288 |
| Kazakh | 48 / 84 | 12 / 78 | 60 / 84 | 0 / 78 | 60 / 84 | 12 / 78 | 77 / 84 | 18 / 78 |
| Russian | 36 / 84 | 12 / 70 | 75 / 84 | 12 / 70 | 66 / 84 | 12 / 70 | 79 / 84 | 13 / 70 |
| English | 24 / 84 | 7 / 71 | 36 / 84 | 0 / 71 | 38 / 84 | 0 / 71 | 64 / 84 | 7 / 71 |
| Mixed | 60 / 84 | 0 / 69 | 76 / 84 | 0 / 69 | 72 / 84 | 0 / 69 | 73 / 84 | 0 / 69 |

The hybrid classifier column is its top label before fusion. In every language the shipped level catches more scams than the classifier alone, and it flags more harmless messages.

The hybrid ships because on every set of templates the rules had not seen, it scores higher than rules alone. On set 7 it catches 125 more scams than rules alone and flags 7 more harmless messages; against the text model it catches 46 more and flags 26 more. Set 7 gives the hybrid its lowest score of the seven sets.

The languages are not served equally. At Medium or above the shipped system flags 0.231 of Kazakh and 0.186 of Russian harmless messages, above the 0.15 goal, and catches 0.762 of English scams, below the 0.85 goal. Three harmless templates are flagged on every copy: a friend asking for a card number to send their half of a bill, a Kazakh class collecting money for a teacher's gift, where the word for gift reads as a prize, and a Russian bank warning about "safe account" transfers. The ten templates with misses have no rule hit; the worst are an English "support" chat asking the reader to reply with the code just texted and a mixed-language deposit offer with no link, each caught on two copies in twelve. The report fixes none of these: the rules were frozen before the set was written and stay frozen in this release.

## 6. Threat-intelligence exchange

Rules and link findings map to nine ATT&CK Enterprise techniques, checked against the v20.2 release of MITRE's STIX data [3] (see [ATTACK](ATTACK.md)). One id changed in this release: ATT&CK v20 revoked T1656 (Impersonation) and replaced it with T1684.001 (Social Engineering: Impersonation). The workspace offers the mapped techniques per scan and an ATT&CK Navigator layer [4] scoring each technique by the number of scans that show it.

Indicators export as a STIX 2.1 bundle: one identity for the producer and one indicator per domain or threat-list value, with a STIX pattern, a first-seen date and the finding codes as labels. A test validates bundles against the OASIS STIX 2.1 JSON schemas [5]. Those schemas are non-normative and cannot enforce every rule of the specification, so the test shows the bundles are well formed, not that they meet every rule. QazaqShield pulls no outside feed; an operator imports threat lists by hand.

## 7. Privacy and ethics

Message text is not stored unless the sender ticks "Keep this message for review", a box that is off on every page load. Without a content key on the server the box is refused and nothing is written. With a key, the text is sealed with AES-256-GCM under a fresh 96-bit nonce, with the scan id as associated data, and deleted after 30 days or with its scan. Only an analyst or administrator can read it, only through a case the scan is linked to, and each reading is audited. A test reads every column of every table after a scan without consent and finds no trace of the text. [DATA_GOVERNANCE](DATA_GOVERNANCE.md) and [ADR 0002](adr/0002-no-content-storage.md) give the full design; [THREAT_MODEL](THREAT_MODEL.md) lists what it does not protect against, such as a leak of both the database and the key. Any analyst can open a case and link a scan to it, so the case rule limits reading to people with the analyst role and leaves a record; it does not stop one of them from reading what others kept. Opening a case, linking a scan, writing a note and every reading are audited.

The synthetic messages name real banks, operators and public services, because the scams they imitate do. No real person's message or number is in them: phone numbers are mostly zeros, harmless messages link to the real official sites, and scam links use made-up domains or real shorteners with made-up paths. The tool names the techniques a message uses but never a sender, and its campaign view groups messages by what they share without saying who sent them. A wrong Low can reassure someone about a real scam, so every result lists what the check could not see, and the advice on risky results tells people to use their bank's official app or number rather than anything in the message.

## 8. Threats to validity

Internal validity:

- One author wrote the rules, every training template and every sealed set. The sealed sets remove the advantage of having seen the templates, not the author's habits: a scam written the way that author writes will look easier than one from someone else.
- The fusion weight `a` ranged from 0 to 0.5 across folds, so the shipped weight is one of several that fit this data about as well.
- Rule wording was changed after reading false alarms on training templates that are also test items, so the cross-validated false-alarm rate is optimistic.

External validity:

- All data is synthetic. No figure here predicts performance on real traffic, where most messages are harmless and the scams change month to month.
- Each sealed set has only a few dozen templates; a single template moves a per-language rate by several points. On set 7 one Russian bank warning accounts for 12 of the 13 Russian false alarms.
- Kazakh in Latin script, transliterated Russian, images, voice messages, QR codes and attachments are not analysed.
- Campaign grouping is a heuristic over domains and rule sets; it has not been checked against known campaigns.
- No screen-reader user has tested the interface, and the Kazakh and Russian interface text was reviewed once, not by a panel.

Known gaps: paraphrased scams with no rule hit and no link can score Low (the "support" chat above, a gift-card request in set 6, or an informal "send the numbers we sent"); scams the classifier catches but no rule backs up are capped by fusion (a Kazakh "new number" message in set 6); bank warnings and some routine notices are flagged at Medium; and the card rules' open cases from the last review are listed in [MODEL_CARD](MODEL_CARD.md).

## 9. Future work

A fusion that lets a confident classifier reach Medium on its own, refitted on the training folds, and rules for the scams and false alarms set 7 found, followed by an eighth sealed set. Real, licensed data with a consent basis, followed by refitting the fusion. A multilingual transformer baseline such as XLM-R [6], kept only if it beats the hybrid on unseen campaigns within a CPU latency budget. A link fetcher in an isolated worker. [ROADMAP](ROADMAP.md) has the order.

## Reproduce

```bash
make setup
```

```bash
make train
```

`make train` writes the synthetic corpus, runs every evaluation above, writes the model and rewrites `docs/evaluation.json` and `docs/sealed-evaluation.json`. It uses the fixed seed 20261217 and takes about four minutes on four cores. [TESTING](TESTING.md) lists the test suites and their last results.

## References

1. F. Pedregosa, G. Varoquaux, A. Gramfort, V. Michel, B. Thirion, O. Grisel et al. Scikit-learn: Machine Learning in Python. Journal of Machine Learning Research 12, 2825-2830, 2011. https://jmlr.csail.mit.edu/papers/v12/pedregosa11a.html; arXiv:1201.0490, https://arxiv.org/abs/1201.0490.
2. C. Guo, G. Pleiss, Y. Sun, K. Q. Weinberger. On Calibration of Modern Neural Networks. Proceedings of the 34th International Conference on Machine Learning (ICML 2017), PMLR 70, 1321-1330. https://proceedings.mlr.press/v70/guo17a.html; arXiv:1706.04599, https://arxiv.org/abs/1706.04599.
3. The MITRE Corporation. ATT&CK STIX Data, Enterprise ATT&CK v20.2. https://github.com/mitre-attack/attack-stix-data.
4. The MITRE Corporation. ATT&CK Navigator layer format v4.5. https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md.
5. OASIS Cyber Threat Intelligence Technical Committee. STIX 2 JSON schemas, commit 9af1db41b7b86c06324f899649ae83480134f66e. https://github.com/oasis-open/cti-stix2-json-schemas/tree/9af1db41b7b86c06324f899649ae83480134f66e.
6. A. Conneau, K. Khandelwal, N. Goyal, V. Chaudhary, G. Wenzek, F. Guzmán et al. Unsupervised Cross-lingual Representation Learning at Scale. Proceedings of the 58th Annual Meeting of the Association for Computational Linguistics (ACL 2020), 8440-8451. https://doi.org/10.18653/v1/2020.acl-main.747; arXiv:1911.02116, https://arxiv.org/abs/1911.02116.
7. T. Sahmoud, M. Mikki. Spam Detection Using BERT. arXiv:2206.02443, 2022. https://arxiv.org/abs/2206.02443.
8. Y. Li, R. Zhang, W. Rong, X. Mi. SpamDam: Towards Privacy-Preserving and Adversary-Resistant SMS Spam Detection. arXiv:2404.09481, 2024. https://arxiv.org/abs/2404.09481.
9. D. Timko, M. L. Rahman. Smishing Dataset I: Phishing SMS Dataset from Smishtank.com. In Proceedings of the Fourteenth ACM Conference on Data and Application Security and Privacy (CODASPY '24), 289-294, https://doi.org/10.1145/3626232.3653282; arXiv:2402.18430, https://arxiv.org/abs/2402.18430.
10. Y. Li, H. K. Tan, Q. Meng, M. L. Lock, T. Cao, S. Deng, N. Oo, H. W. Lim, B. Hooi. PhishIntel: Toward Practical Deployment of Reference-Based Phishing Detection. The Web Conference 2025, demo track. https://doi.org/10.1145/3701716.3715192; arXiv:2412.09057, https://arxiv.org/abs/2412.09057.
11. R. Yeshpanov, Y. Khassanov, H. A. Varol. KazNERD: Kazakh Named Entity Recognition Dataset. Proceedings of the Thirteenth Language Resources and Evaluation Conference (LREC 2022), 417-426. https://aclanthology.org/2022.lrec-1.44/; arXiv:2111.13419, https://arxiv.org/abs/2111.13419.
