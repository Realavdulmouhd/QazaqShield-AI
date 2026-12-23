# 3. Word-level language identification with a "mixed" label

Date: 2026-12-17. Status: accepted.

## Context

Kazakh users mix Kazakh and Russian within one sentence. Off-the-shelf document-level identifiers pick one label and hide the mix. Recent work on Kazakh-Russian code-switching (Savelyev, [arXiv 2608.00581](https://arxiv.org/abs/2608.00581)) finds that deciding loanword versus switch is the hard part, more than the model.

## Decision

Score each word with Kazakh-specific letters, word lists and suffixes; count only decisive words; call a text `mixed` when the second language has at least two decisive words and 20% of them. Detection runs on the original language, with no translation to English.

## Consequences

Fast, explainable, no model download. Weak on Latin-script Kazakh and on short texts. Common Russian loanwords in Kazakh count as Kazakh only when they carry Kazakh suffixes.
