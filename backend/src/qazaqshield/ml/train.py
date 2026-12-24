"""Train and evaluate the message classifier with campaign-held-out cross-validation.

Usage:
    python -m qazaqshield.ml.train --out ../models --data ../data/synthetic/corpus.jsonl \
        --evaluation ../docs/evaluation.json

Writes:
    <out>/message-clf-<version>.joblib   fitted pipeline (trained on all data)
    <out>/message-clf-<version>.json     manifest: sha256, data hash, fusion, metrics
    <evaluation>                         metrics only, stable across runs, kept in git

Two things are evaluated. The classifier alone (macro-F1, PR-AUC, calibration) and
the fused risk level that users see. For the second, every held-out message goes
through the same ``fuse`` function the API uses, with that fold's model and with
fusion parameters chosen on inner folds of that fold's training data only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import asdict
from itertools import pairwise
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

from qazaqshield.engine import rules as rules_module
from qazaqshield.engine.pipeline import FusionParams, assess_message
from qazaqshield.engine.rules import match_rules
from qazaqshield.ml.features import RuleFeatures, model_rule_text, model_text
from qazaqshield.ml.sealed import (
    FIRST_RUN,
    SEALED_TEMPLATES,
    SPENT_SETS,
    check_frozen,
    generate_sealed,
)
from qazaqshield.ml.synthetic import LABELS, Example, generate, write_jsonl

SEED = 20261217
MODEL_NAME = "message-clf"
PRIMARY = "hybrid_text_rules_lr_calibrated"
N_SPLITS = 5
INNER_SPLITS = 3
# Benign false-alarm targets used when choosing thresholds on inner folds. They are
# set below the published goals (Medium+ at most 0.15) to leave room for the drop
# from inner to outer folds.
FPR_TARGETS = {"medium": 0.10, "high": 0.03, "critical": 0.01}
MODEL_WEIGHTS = tuple(round(w, 1) for w in np.arange(0.0, 1.01, 0.1))
LANGS = ("kk", "ru", "en", "mixed")


def build_pipeline(with_rules: bool = True) -> Any:
    """Input is raw message text; each branch does its own preparation."""
    parts: list[tuple[str, Any]] = [
        (
            "char",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(2, 5),
                min_df=2,
                sublinear_tf=True,
                max_features=60000,
                preprocessor=model_text,
            ),
        ),
        (
            "word",
            TfidfVectorizer(
                analyzer="word",
                ngram_range=(1, 2),
                min_df=2,
                sublinear_tf=True,
                token_pattern=r"(?u)\b\w\w+\b",  # noqa: S106 - regex, not a secret
                preprocessor=model_text,
            ),
        ),
    ]
    if with_rules:
        parts.append(("rules", RuleFeatures()))
    base = LogisticRegression(alpha=0.25, max_iter=3000, class_weight="balanced")
    return Pipeline([("features", FeatureUnion(parts)), ("clf", base)])


def calibrated(
    groups: Sequence[str], X: Sequence[str], y: Sequence[str], with_rules: bool = True
) -> Any:
    """Sigmoid calibration on campaign-grouped inner folds (no template leakage)."""
    inner = list(GroupKFold(n_splits=3).split(X, y, groups))
    return CalibratedClassifierCV(build_pipeline(with_rules), method="sigmoid", cv=inner)


def rules_baseline_predict(texts: Sequence[str]) -> list[str]:
    preds = []
    for t in texts:
        hits = [h for h in match_rules(model_rule_text(t)) if h.category in LABELS]
        if not hits:
            preds.append("benign")
            continue
        score: dict[str, float] = {}
        for h in hits:
            score[h.category] = score.get(h.category, 0.0) + h.weight
        preds.append(max(score.items(), key=lambda kv: kv[1])[0])
    return preds


def expected_calibration_error(conf: np.ndarray, correct: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    ece = 0.0
    for lo, hi in pairwise(edges):
        # Same edges as reliability_bins, so a score of exactly 0 is counted.
        mask = (conf >= lo) & ((conf < hi) if hi < 1.0 else (conf <= hi))
        if mask.any():
            ece += mask.mean() * abs(conf[mask].mean() - correct[mask].mean())
    return float(ece)


def reliability_bins(p_mal: np.ndarray, is_mal: np.ndarray, bins: int = 10) -> list[dict[str, Any]]:
    """Points for a reliability diagram of P(non-benign): per equal-width bin, how
    many messages fell in it, their mean predicted value and the share that was
    malicious. Empty bins are kept with n = 0 so the chart shows the gaps."""
    edges = np.linspace(0.0, 1.0, bins + 1)
    out = []
    for i, (lo, hi) in enumerate(pairwise(edges)):
        mask = (p_mal >= lo) & ((p_mal < hi) if i < bins - 1 else (p_mal <= hi))
        n = int(mask.sum())
        out.append(
            {
                "lower": round(float(lo), 2),
                "upper": round(float(hi), 2),
                "n": n,
                "mean_predicted": round(float(p_mal[mask].mean()), 4) if n else None,
                "observed_malicious": round(float(is_mal[mask].mean()), 4) if n else None,
            }
        )
    return out


def _binary(labels: Sequence[str]) -> np.ndarray:
    return np.array([lbl != "benign" for lbl in labels], dtype=int)


def score_fold(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    langs: Sequence[str],
    proba: np.ndarray | None,
    classes: Sequence[str] | None,
) -> dict[str, Any]:
    yt_b, yp_b = _binary(y_true), _binary(y_pred)
    tn, fp, fn, tp = confusion_matrix(yt_b, yp_b, labels=[0, 1]).ravel()
    out: dict[str, Any] = {
        "n": len(y_true),
        "macro_f1": float(
            f1_score(y_true, y_pred, labels=list(LABELS), average="macro", zero_division=0)
        ),
        "binary_precision": float(tp / (tp + fp)) if tp + fp else 0.0,
        "binary_recall": float(tp / (tp + fn)) if tp + fn else 0.0,
        "binary_f1": float(f1_score(yt_b, yp_b, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
        "per_language_binary_f1": {},
    }
    for lang in sorted(set(langs)):
        idx = [i for i, lg in enumerate(langs) if lg == lang]
        out["per_language_binary_f1"][lang] = float(f1_score(yt_b[idx], yp_b[idx], zero_division=0))
    if proba is not None and classes is not None:
        benign_col = list(classes).index("benign")
        p_mal = 1.0 - proba[:, benign_col]
        out["pr_auc"] = float(average_precision_score(yt_b, p_mal))
        out["brier_binary"] = float(brier_score_loss(yt_b, p_mal))
        top = proba.max(axis=1)
        pred_cls = np.array(classes)[proba.argmax(axis=1)]
        out["ece_top_label"] = expected_calibration_error(top, pred_cls == np.array(y_true))
    return out


def aggregate(folds: list[dict[str, Any]]) -> dict[str, Any]:
    keys = [k for k, v in folds[0].items() if isinstance(v, float)]
    agg: dict[str, Any] = {}
    for k in keys:
        vals = np.array([f[k] for f in folds if k in f])
        agg[k] = {"mean": round(float(vals.mean()), 4), "std": round(float(vals.std()), 4)}
    langs = sorted({lg for f in folds for lg in f["per_language_binary_f1"]})
    agg["per_language_binary_f1"] = {
        lg: round(
            float(
                np.mean(
                    [
                        f["per_language_binary_f1"][lg]
                        for f in folds
                        if lg in f["per_language_binary_f1"]
                    ]
                )
            ),
            4,
        )
        for lg in langs
    }
    return agg


def fold_splits(
    examples: Sequence[Example], n_splits: int = N_SPLITS
) -> list[tuple[list[int], list[int]]]:
    """The outer folds every system is scored on. Grouped by campaign, so no
    template has messages on both sides."""
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=SEED)
    return [
        (list(tr), list(te))
        for tr, te in splitter.split(
            [e.text for e in examples],
            [e.label for e in examples],
            [e.campaign for e in examples],
        )
    ]


def p_non_benign(model: Any, texts: Sequence[str]) -> np.ndarray:
    proba = model.predict_proba(list(texts))
    return np.asarray(1.0 - proba[:, list(model.classes_).index("benign")], dtype=float)


def cross_validate(
    examples: list[Example],
    splits: list[tuple[list[int], list[int]]] | None = None,
    primary_scores: dict[int, np.ndarray] | None = None,
) -> dict[str, Any]:
    """Score every system on the outer folds. If ``primary_scores`` is given, the
    primary model's P(non-benign) for each fold's test messages is stored there."""
    X = [e.text for e in examples]
    raw = X
    y = [e.label for e in examples]
    groups = [e.campaign for e in examples]
    langs = [e.language for e in examples]
    splits = splits if splits is not None else fold_splits(examples)

    systems: dict[str, Callable[[list[int], list[int]], tuple[list[str], Any, Any]]] = {}

    def majority(tr: list[int], te: list[int]) -> tuple[list[str], Any, Any]:
        m = DummyClassifier(strategy="most_frequent").fit([[0]] * len(tr), [y[i] for i in tr])
        return list(m.predict([[0]] * len(te))), None, None

    def rules(tr: list[int], te: list[int]) -> tuple[list[str], Any, Any]:
        return rules_baseline_predict([raw[i] for i in te]), None, None

    def word_lr(tr: list[int], te: list[int]) -> tuple[list[str], Any, Any]:
        m = Pipeline(
            [
                (
                    "v",
                    TfidfVectorizer(
                        ngram_range=(1, 2), min_df=2, sublinear_tf=True, preprocessor=model_text
                    ),
                ),
                ("c", LogisticRegression(max_iter=3000, class_weight="balanced")),
            ]
        )
        m.fit([X[i] for i in tr], [y[i] for i in tr])
        Xt = [X[i] for i in te]
        return list(m.predict(Xt)), m.predict_proba(Xt), list(m.classes_)

    def make(with_rules: bool) -> Callable[[list[int], list[int]], tuple[list[str], Any, Any]]:
        def run(tr: list[int], te: list[int]) -> tuple[list[str], Any, Any]:
            m = calibrated(
                [groups[i] for i in tr], [X[i] for i in tr], [y[i] for i in tr], with_rules
            )
            m.fit([X[i] for i in tr], [y[i] for i in tr])
            Xt = [X[i] for i in te]
            return list(m.predict(Xt)), m.predict_proba(Xt), list(m.classes_)

        return run

    systems = {
        "majority_class": majority,
        "rules_only": rules,
        "word_tfidf_lr": word_lr,
        "char_word_tfidf_lr_calibrated": make(False),
        PRIMARY: make(True),
    }
    results: dict[str, Any] = {}
    cm_total = np.zeros((len(LABELS), len(LABELS)), dtype=int)
    pooled_p: list[np.ndarray] = []
    pooled_y: list[np.ndarray] = []
    for name, fn in systems.items():
        folds = []
        for k, (tr, te) in enumerate(splits):
            pred, proba, classes = fn(tr, te)
            yt = [y[i] for i in te]
            folds.append(score_fold(yt, pred, [langs[i] for i in te], proba, classes))
            if name == PRIMARY:
                cm_total += confusion_matrix(yt, pred, labels=list(LABELS))
                fold_p = 1.0 - proba[:, list(classes).index("benign")]
                pooled_p.append(fold_p)
                pooled_y.append(_binary(yt))
                if primary_scores is not None:
                    primary_scores[k] = fold_p
        results[name] = aggregate(folds)
    p, r, f, s = precision_recall_fscore_support(
        np.repeat(np.arange(len(LABELS)), cm_total.sum(axis=1)),
        np.concatenate([np.repeat(np.arange(len(LABELS)), row) for row in cm_total]),
        labels=list(range(len(LABELS))),
        average=None,
        zero_division=0,
    )
    results[PRIMARY]["confusion_matrix"] = {
        "labels": list(LABELS),
        "matrix": cm_total.tolist(),
    }
    all_p, all_y = np.concatenate(pooled_p), np.concatenate(pooled_y)
    results[PRIMARY]["reliability_binary"] = reliability_bins(all_p, all_y)
    # The reliability chart shows P(non-benign) against the observed scam share; this is
    # the calibration error of that quantity, which differs from the top-label ECE.
    results[PRIMARY]["ece_binary"] = round(expected_calibration_error(all_p, all_y), 4)
    results[PRIMARY]["per_class_pooled"] = {
        lbl: {
            "precision": round(float(p[i]), 4),
            "recall": round(float(r[i]), 4),
            "f1": round(float(f[i]), 4),
            "support": int(s[i]),
        }
        for i, lbl in enumerate(LABELS)
    }
    return results


def rule_and_url_signals(examples: Sequence[Example]) -> np.ndarray:
    """Model-free parts of the risk score, one row per message: tactic, url, obf."""
    rows = []
    for e in examples:
        c = assess_message(e.text, model=None).components
        rows.append((c["tactic_rules"], c["url"], c["obfuscation"]))
    return np.array(rows, dtype=float)


def fused_scores(p_mal: np.ndarray, signals: np.ndarray, model_weight: float) -> np.ndarray:
    """Vectorised ``pipeline.fuse`` without threat-intel (training has none)."""
    tactic, url, obf = signals[:, 0], signals[:, 1], signals[:, 2]
    text = model_weight * p_mal + (1 - model_weight) * tactic
    # Rounded like combine_weights, so thresholds compare the same way here and in the API.
    return np.round(np.asarray(1 - (1 - text) * (1 - url) * (1 - obf), dtype=float), 4)


def threshold_for_fpr(benign_scores: np.ndarray, target: float, floor: float = 0.05) -> float:
    """Lowest threshold at which at most ``target`` of benign scores reach it."""
    ordered = np.sort(benign_scores)[::-1]
    allowed = int(np.floor(target * len(ordered)))
    if allowed >= len(ordered):
        return floor
    t = float(np.ceil((ordered[allowed] + 1e-6) * 10_000) / 10_000)
    return min(max(t, floor), 0.99)


def select_fusion(p_mal: np.ndarray, signals: np.ndarray, is_mal: np.ndarray) -> FusionParams:
    """Pick the model weight and thresholds on data the caller has held out from
    the messages being scored. Medium is set by the benign false-alarm target and
    the weight by the recall it then gives."""
    best: tuple[tuple[float, float], float, float] | None = None
    for w in MODEL_WEIGHTS:
        r = fused_scores(p_mal, signals, w)
        t = threshold_for_fpr(r[is_mal == 0], FPR_TARGETS["medium"])
        key = (float((r[is_mal == 1] >= t).mean()), -float((r[is_mal == 0] >= t).mean()))
        if best is None or key > best[0]:
            best = (key, w, t)
    if best is None:  # pragma: no cover - MODEL_WEIGHTS is never empty
        raise ValueError("no model weights to choose from")
    _, w, medium = best
    benign = fused_scores(p_mal, signals, w)[is_mal == 0]
    high = max(threshold_for_fpr(benign, FPR_TARGETS["high"]), round(medium + 0.01, 4))
    critical = max(threshold_for_fpr(benign, FPR_TARGETS["critical"]), round(high + 0.01, 4))
    critical = min(critical, 0.99)
    high = min(high, critical - 0.005)
    return FusionParams(float(w), medium, high, critical)


def inner_p_mal(examples: Sequence[Example], idx: Sequence[int]) -> np.ndarray:
    """P(non-benign) for each message in ``idx`` from a model that did not see its
    campaign. Only messages in ``idx`` are used, for training and for scoring."""
    X = [examples[i].text for i in idx]
    y = [examples[i].label for i in idx]
    groups = [examples[i].campaign for i in idx]
    out = np.zeros(len(idx))
    for tr, te in GroupKFold(n_splits=INNER_SPLITS).split(X, y, groups):
        m = calibrated([groups[i] for i in tr], [X[i] for i in tr], [y[i] for i in tr])
        m.fit([X[i] for i in tr], [y[i] for i in tr])
        out[te] = p_non_benign(m, [X[i] for i in te])
    return out


def _rates(scores: np.ndarray, is_mal: np.ndarray, t: float) -> dict[str, Any]:
    mal, ben = scores[is_mal == 1], scores[is_mal == 0]
    return {
        "recall": round(float((mal >= t).mean()), 4) if len(mal) else None,
        "false_alarm_rate": round(float((ben >= t).mean()), 4) if len(ben) else None,
        "malicious": len(mal),
        "benign": len(ben),
    }


def evaluate_fused(
    examples: Sequence[Example],
    splits: list[tuple[list[int], list[int]]],
    test_p_mal: dict[int, np.ndarray],
    signals: np.ndarray,
) -> dict[str, Any]:
    """Recall and benign false-alarm rate of the fused risk level, at Medium+ and
    High+, pooled over outer folds, overall and per language."""
    is_mal = np.array([e.label != "benign" for e in examples], dtype=int)
    langs = np.array([e.language for e in examples])
    level_of = {"medium_or_above": "medium", "high_or_above": "high"}
    campaigns = np.array([e.campaign for e in examples])
    pooled: dict[str, list[tuple[float, int, str]]] = {k: [] for k in level_of}
    benign_flags: dict[str, dict[str, list[float]]] = {k: {} for k in level_of}
    labels = np.array([e.label for e in examples])
    per_fold: dict[str, list[dict[str, Any]]] = {k: [] for k in level_of}
    pooled_label: dict[str, list[tuple[float, str]]] = {k: [] for k in level_of}
    chosen = []
    for k, (tr, te) in enumerate(splits):
        params = select_fusion(inner_p_mal(examples, tr), signals[tr], is_mal[tr])
        chosen.append(asdict(params))
        r = fused_scores(test_p_mal[k], signals[te], params.model_weight)
        for name, attr in level_of.items():
            t = getattr(params, attr)
            fold = _rates(r, is_mal[te], t)
            fold["per_language"] = {
                lang: _rates(r[langs[te] == lang], is_mal[te][langs[te] == lang], t)
                for lang in LANGS
            }
            per_fold[name].append(fold)
            pooled_label[name].extend(
                (float(s >= t), str(lb)) for s, lb in zip(r, labels[te], strict=True)
            )
            pooled[name].extend(
                (float(s >= t), int(m), str(lg))
                for s, m, lg in zip(r, is_mal[te], langs[te], strict=True)
            )
            for s, m, c in zip(r, is_mal[te], campaigns[te], strict=True):
                if not m:
                    benign_flags[name].setdefault(str(c), []).append(float(s >= t))
    out: dict[str, Any] = {"fusion_per_fold": chosen}
    for name in level_of:
        flagged = np.array([f for f, _, _ in pooled[name]])
        mal = np.array([m for _, m, _ in pooled[name]])
        lg = np.array([x for _, _, x in pooled[name]])
        block: dict[str, Any] = {"overall": _rates(flagged, mal, 0.5), "per_language": {}}
        for lang in LANGS:
            sel = lg == lang
            block["per_language"][lang] = _rates(flagged[sel], mal[sel], 0.5)
        fars = [f["false_alarm_rate"] for f in per_fold[name] if f["false_alarm_rate"] is not None]
        recs = [f["recall"] for f in per_fold[name] if f["recall"] is not None]
        block["fold_spread"] = {
            "false_alarm_rate": {
                "mean": round(float(np.mean(fars)), 4),
                "std": round(float(np.std(fars)), 4),
            },
            "recall": {
                "mean": round(float(np.mean(recs)), 4),
                "std": round(float(np.std(recs)), 4),
            },
        }
        # The pooled rates hide how far single folds swing, so every fold is kept.
        block["per_fold"] = per_fold[name]
        block["per_class_recall"] = {
            lb: round(float(np.mean([f for f, x in pooled_label[name] if x == lb])), 4)
            for lb in LABELS
            if lb != "benign"
        }
        # Share of each harmless template's messages shown at this level or above,
        # so false alarms can be traced to the templates that cause them.
        block["benign_template_flag_rate"] = {
            c: round(float(np.mean(v)), 4) for c, v in sorted(benign_flags[name].items())
        }
        out[name] = block
    return out


def _confusion(flagged: np.ndarray, is_mal: np.ndarray) -> dict[str, Any]:
    tp = int((flagged & is_mal).sum())
    fn = int((~flagged & is_mal).sum())
    fp = int((flagged & ~is_mal).sum())
    tn = int((~flagged & ~is_mal).sum())
    return {
        "malicious": tp + fn,
        "benign": fp + tn,
        "caught": tp,
        "missed": fn,
        "false_alarms": fp,
        "correctly_passed": tn,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "false_alarm_rate": round(fp / (fp + tn), 4) if fp + tn else None,
    }


def sealed_counts(
    flagged: dict[str, np.ndarray], is_mal: np.ndarray, langs: np.ndarray
) -> dict[str, dict[str, Any]]:
    """Counts behind every rate, per system and language, so a reader can see how few
    examples each rate rests on."""
    return {
        name: {
            "all": _confusion(f, is_mal),
            **{x: _confusion(f[langs == x], is_mal[langs == x]) for x in LANGS},
        }
        for name, f in flagged.items()
    }


def evaluate_sealed(
    hybrid: Any,
    text_only: Any,
    fusion: FusionParams,
    sealed: Sequence[Example],
    rules_hash: str,
) -> dict[str, Any]:
    """Score the shipped system on templates written after the rules were frozen.
    The models and the fusion parameters were fitted on the main corpus alone."""
    texts = [e.text for e in sealed]
    y = [e.label for e in sealed]
    langs = [e.language for e in sealed]
    rules_pred = rules_baseline_predict(texts)
    systems: dict[str, Any] = {"rules_only": score_fold(y, rules_pred, langs, None, None)}
    predicted = {"rules_only": rules_pred}
    for name, m in (("char_word_tfidf_lr_calibrated", text_only), (PRIMARY, hybrid)):
        proba = m.predict_proba(texts)
        predicted[name] = list(m.predict(texts))
        systems[name] = score_fold(y, predicted[name], langs, proba, list(m.classes_))
    for res in systems.values():
        for k, v in list(res.items()):
            if isinstance(v, float):
                res[k] = round(v, 4)
        res["per_language_binary_f1"] = {
            k: round(v, 4) for k, v in res["per_language_binary_f1"].items()
        }
    is_mal = _binary(y)
    r = fused_scores(p_non_benign(hybrid, texts), rule_and_url_signals(sealed), fusion.model_weight)
    lg = np.array(langs)
    labels = np.array(y)
    ids = np.array([e.campaign for e in sealed])
    fused: dict[str, Any] = {}
    for name, attr in (("medium_or_above", "medium"), ("high_or_above", "high")):
        t = getattr(fusion, attr)
        fused[name] = {
            "overall": _rates(r, is_mal, t),
            "per_language": {x: _rates(r[lg == x], is_mal[lg == x], t) for x in LANGS},
            "per_class_recall": {
                lb: round(float((r[labels == lb] >= t).mean()), 4)
                for lb in LABELS
                if lb != "benign"
            },
            # Per template, so a reader can see which wording the system misses or flags.
            "template_flag_rate": {
                c: round(float((r[ids == c] >= t).mean()), 4) for c in sorted(set(ids.tolist()))
            },
        }
    flagged = {
        "rules_only": np.array([p != "benign" for p in predicted["rules_only"]]),
        "model_only": np.array([p != "benign" for p in predicted["char_word_tfidf_lr_calibrated"]]),
        # The shipped classifier's own verdict, before fusion. A message with no rule,
        # link or hidden-text signal scores at most the fusion weight, so fusion can
        # lower a scam the classifier caught; this row shows how often.
        "hybrid_classifier": np.array([p != "benign" for p in predicted[PRIMARY]]),
        "fused_medium_or_above": r >= fusion.medium,
    }
    return {
        "templates": len(set(ids.tolist())),
        "examples": len(sealed),
        "label_counts": dict(sorted(Counter(y).items())),
        "language_counts": dict(sorted(Counter(langs).items())),
        "rules_sha256": rules_hash,
        "results": systems,
        "fused_risk": fused,
        "counts": sealed_counts(flagged, is_mal.astype(bool), lg),
        **({"first_run": FIRST_RUN} if FIRST_RUN else {}),
    }


def main(argv: Sequence[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--evaluation", type=Path, required=True)
    ap.add_argument("--per-template", type=int, default=12)
    args = ap.parse_args(argv)
    # Checked before the slow part, and from the file that was imported, so the
    # published hash is that of the rules that actually scored the set.
    rules_hash = check_frozen(Path(rules_module.__file__).read_bytes())

    examples = generate(per_template=args.per_template, seed=SEED)
    args.data.parent.mkdir(parents=True, exist_ok=True)
    data_sha = write_jsonl(args.data, examples)
    started = time.time()
    splits = fold_splits(examples)
    test_p_mal: dict[int, np.ndarray] = {}
    cv = cross_validate(examples, splits, test_p_mal)
    signals = rule_and_url_signals(examples)
    fused = evaluate_fused(examples, splits, test_p_mal, signals)

    X = [e.text for e in examples]
    y = [e.label for e in examples]
    is_mal = np.array([lbl != "benign" for lbl in y], dtype=int)
    fusion = select_fusion(inner_p_mal(examples, range(len(examples))), signals, is_mal)
    final = calibrated([e.campaign for e in examples], X, y).fit(X, y)
    text_only = calibrated([e.campaign for e in examples], X, y, with_rules=False).fit(X, y)
    sealed = (
        evaluate_sealed(final, text_only, fusion, generate_sealed(args.per_template), rules_hash)
        if SEALED_TEMPLATES
        else None
    )
    version = time.strftime("%Y%m%d") + "-" + data_sha[:8]
    args.out.mkdir(parents=True, exist_ok=True)
    model_path = args.out / f"{MODEL_NAME}-{version}.joblib"
    joblib.dump(final, model_path, compress=3)
    model_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()

    data_summary = {
        "examples": len(examples),
        "campaigns": len({e.campaign for e in examples}),
        "label_counts": dict(sorted(Counter(y).items())),
        "language_counts": dict(sorted(Counter(e.language for e in examples).items())),
        "kind": "synthetic-templated",
    }
    evaluation: dict[str, object] = {
        "protocol": f"{N_SPLITS}-fold StratifiedGroupKFold by campaign (template); every "
        "test fold holds only templates unseen in training. Fusion parameters are chosen "
        f"on {INNER_SPLITS}-fold GroupKFold inside each training fold.",
        "warning": "Synthetic data. These numbers do not estimate real-world performance.",
        "results": cv,
        "fused_risk": fused,
    }
    if sealed is not None:
        evaluation["sealed"] = sealed
    evaluation["sealed_history"] = SPENT_SETS
    manifest = {
        "name": MODEL_NAME,
        "version": version,
        "artifact": model_path.name,
        "sha256": model_sha,
        "labels": list(final.classes_),
        "system": PRIMARY,
        "fusion": asdict(fusion),
        "train_seconds": round(time.time() - started, 1),
        "data": {"path": str(args.data.name), "sha256": data_sha, **data_summary},
        "evaluation": evaluation,
        "environment": {
            "python": platform.python_version(),
            "sklearn": sklearn.__version__,
            "numpy": np.__version__,
            "seed": SEED,
        },
    }
    (args.out / f"{MODEL_NAME}-{version}.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8"
    )
    (args.out / "CURRENT").write_text(f"{MODEL_NAME}-{version}\n", "utf-8")

    # The published metrics: no hashes, times or dates, so the file only changes
    # when the data, the code or the library versions change.
    args.evaluation.parent.mkdir(parents=True, exist_ok=True)
    public = {
        "model": MODEL_NAME,
        "system": PRIMARY,
        "fusion": asdict(fusion),
        "data": data_summary,
        "evaluation": {k: v for k, v in evaluation.items() if k != "sealed"},
        "environment": manifest["environment"],
    }
    args.evaluation.write_text(json.dumps(public, indent=2, ensure_ascii=False) + "\n", "utf-8")
    # The sealed results get a file of their own, so adding a new sealed set adds a
    # file instead of editing the one a rule change rewrites. No live set, no file.
    sealed_path = args.evaluation.with_name("sealed-evaluation.json")
    if sealed is None:
        sealed_path.unlink(missing_ok=True)
    else:
        sealed_path.write_text(json.dumps(sealed, indent=2, ensure_ascii=False) + "\n", "utf-8")

    for name, res in cv.items():
        print(
            f"{name:34s} macroF1={res['macro_f1']['mean']:.3f}±{res['macro_f1']['std']:.3f} "
            f"binF1={res['binary_f1']['mean']:.3f} FPR={res['false_positive_rate']['mean']:.3f} "
            f"PR-AUC={res.get('pr_auc', {}).get('mean', float('nan')):.3f} "
            f"ECE={res.get('ece_top_label', {}).get('mean', float('nan')):.3f}"
        )
    for name in ("medium_or_above", "high_or_above"):
        o = fused[name]["overall"]
        langs = {k: v["false_alarm_rate"] for k, v in fused[name]["per_language"].items()}
        print(f"fused {name}: recall={o['recall']} false_alarms={o['false_alarm_rate']} {langs}")
    for name, res in (sealed["results"] if sealed else {}).items():
        print(
            f"sealed {name:34s} macroF1={res['macro_f1']:.3f} FPR={res['false_positive_rate']:.3f}"
        )
    for name, block in (sealed["fused_risk"] if sealed else {}).items():
        print(f"sealed fused {name}: {block['overall']}")
    print("fusion", asdict(fusion))
    print("wrote", model_path)


if __name__ == "__main__":
    main()
