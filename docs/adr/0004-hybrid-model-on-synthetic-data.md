# 4. Hybrid rules-plus-TF-IDF model trained on synthetic data

Date: 2026-12-17. Status: accepted for the first release; to be revisited (see ROADMAP).

## Context

No licensed Kazakh phishing corpus was found. Text-only models score macro-F1 about 0.4 on unseen campaigns.

## Decision

Logistic regression over character and word TF-IDF plus rule features, calibrated on campaign-grouped folds, evaluated with campaign-grouped CV against majority, rules-only and text-only baselines. The weight between model and rules and the Medium, High and Critical thresholds are fitted on inner folds against false-alarm targets, stored in the model manifest and evaluated on outer folds. Publish all numbers with their caveats in the model card and API.

## Consequences

Works on the shapes of scams written into the templates; unknown on real traffic. The rules-only baseline is biased upward because one person wrote both the rules and the data.
