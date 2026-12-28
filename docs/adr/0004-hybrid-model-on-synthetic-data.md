# 4. Hybrid rules-plus-TF-IDF model trained on synthetic data

Date: 2026-12-17. Status: accepted for the first release; to be revisited (see ROADMAP).

## Context

No licensed Kazakh phishing corpus was found. Text-only models score macro-F1 about 0.4 on unseen campaigns.

## Decision

Logistic regression over character and word TF-IDF plus rule features, calibrated on campaign-grouped folds, evaluated with campaign-grouped CV against majority, rules-only and text-only baselines. The weight between model and rules and the Medium, High and Critical thresholds are fitted on inner folds against false-alarm targets, stored in the model manifest and evaluated on outer folds. Publish all numbers with their caveats in the model card and API.

## Consequences

Works on the shapes of scams written into the templates; unknown on real traffic. The rules-only baseline is biased upward because one person wrote both the rules and the data, which is why it beats the hybrid in cross-validation (0.816 against 0.730 macro-F1). On templates written after the rules were frozen (`ml/sealed_set.py`), the hybrid scored higher than rules alone on all seven sets so far: 0.742 against 0.479, 0.851 against 0.804, 0.832 against 0.678, 0.730 against 0.495, 0.873 against 0.748, 0.841 against 0.672 and 0.705 against 0.552. Rule fixes spent the first six. The hybrid ships for that reason. Each rule change spends the current set, and a test enforces it, so the next rule round needs a new one.
