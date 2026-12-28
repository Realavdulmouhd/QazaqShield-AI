# ATT&CK mapping

Each tactic rule and link finding names the MITRE ATT&CK Enterprise techniques it is evidence for. The mapping is in `backend/src/qazaqshield/engine/attack.py` and in the `attack` field of each rule in `engine/rules.py`. A scan's techniques are the union of those of its findings.

The mapping says which technique a message is part of. It does not say who sent it, and nothing in QazaqShield attributes a message to a group.

## Version and how the ids were checked

ATT&CK Enterprise v20.2. Every id below was checked on 2026-12-23 against `enterprise-attack.json` v20.2 from MITRE's `mitre-attack/attack-stix-data` repository: each exists, is not revoked and is not deprecated, and its name matches. attack.mitre.org itself could not be reached from the machine the check ran on, so the published STIX data, which the website is built from, was used instead. `tests/test_attack.py` and `tests/test_rules.py` hold the same list and fail if a rule or finding uses an id outside it.

T1656 (Impersonation), used in the previous release, was revoked in ATT&CK v20 and replaced by T1684.001. The rules now cite T1684.001. Only the id changed: no pattern, weight or score.

| Technique | Name |
| --- | --- |
| [T1566](https://attack.mitre.org/techniques/T1566/) | Phishing |
| [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Phishing: Spearphishing Attachment |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Phishing: Spearphishing Link |
| [T1598](https://attack.mitre.org/techniques/T1598/) | Phishing for Information |
| [T1684.001](https://attack.mitre.org/techniques/T1684/001/) | Social Engineering: Impersonation |
| [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | User Execution: Malicious Link |
| [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | User Execution: Malicious File |
| [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Tools |
| [T1583.001](https://attack.mitre.org/techniques/T1583/001/) | Acquire Infrastructure: Domains |

## Tactic rules

| Rule | Techniques |
| --- | --- |
| `ASK_OTP_CODE`, `ASK_CARD_DETAILS` | T1598 |
| `ASK_LOGIN` | T1598, T1566.002 |
| `ATTACHMENT_LURE` | T1204.002, T1566.001 |
| `AUTHORITY_IMPERSONATION`, `SAFE_ACCOUNT_TRANSFER`, `RELATIVE_IN_TROUBLE`, `NEW_NUMBER`, `LOAN_CANCEL_CALL` | T1684.001 |
| `LINK_CALL_TO_ACTION`, `VOTE_REQUEST` | T1566.002 |
| `REMOTE_ACCESS_TOOL` | T1219 |
| `URGENCY_OR_THREAT`, `SECRECY_REQUEST`, `PRIZE_OR_COMPENSATION`, `ADVANCE_FEE`, `INVESTMENT_PROMISE`, `FAKE_JOB_OFFER`, `FAKE_SCHOLARSHIP` | T1566 |

The two protective rules, which lower a score, map to nothing.

## Link findings

| Finding | Techniques |
| --- | --- |
| `BRAND_IN_HOST`, `BRAND_ON_UNOFFICIAL_DOMAIN`, `HOMOGRAPH_OF_BRAND`, `TYPOSQUAT_OF_BRAND`, `MIXED_SCRIPT_HOST`, `RANDOM_LOOKING_DOMAIN` | T1583.001, T1566.002, T1204.001 |
| `CREDENTIAL_KEYWORDS_IN_PATH` | T1598, T1566.002, T1204.001 |
| `EXECUTABLE_DOWNLOAD` | T1204.002, T1566.002 |
| `URL_SHORTENER`, `USERINFO_IN_URL`, `SUSPICIOUS_TLD`, `THREAT_INTEL_MATCH`, `URL_RISK` | T1566.002, T1204.001 |

Other link findings, such as `NO_TLS` or `IDN_HOST`, describe a property of the address that is common in harmless links too, and map to nothing.

## Where it shows

- The Method page lists every technique with the rules and findings that cite it, from `GET /v1/attack`.
- Each scan page in the workspace lists the techniques of that scan, linked to attack.mitre.org.
- `GET /v1/workspace/attack-layer` (the "Navigator layer" download) returns an ATT&CK Navigator layer (format 4.5, Navigator 5.1.0, domain `enterprise-attack`) whose score for each technique is the number of scans in the last 30 days whose findings map to it. It holds counts only.
