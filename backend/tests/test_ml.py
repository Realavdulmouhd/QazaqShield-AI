import hashlib
import json
import re
import shutil
from collections import Counter
from pathlib import Path

import numpy as np
import pytest

from qazaqshield.engine import rules
from qazaqshield.engine.rules import match_rules
from qazaqshield.ml.features import model_text
from qazaqshield.ml.registry import ModelIntegrityError, load_current
from qazaqshield.ml.sealed import (
    RULES_SHA256,
    SEALED_TEMPLATES,
    SealedSetSpentError,
    check_frozen,
    generate_sealed,
    rules_sha256,
)
from qazaqshield.ml.synthetic import LABELS, TEMPLATES, generate


def test_generation_is_deterministic() -> None:
    a, b = generate(per_template=3, seed=1), generate(per_template=3, seed=1)
    assert [e.text for e in a] == [e.text for e in b]


def test_every_label_has_every_core_language() -> None:
    cover = {(lbl, lang) for _, lbl, lang, _ in TEMPLATES}
    for lbl in LABELS:
        for lang in ("kk", "ru", "en"):
            assert (lbl, lang) in cover, (lbl, lang)


def test_campaign_ids_unique_and_labels_valid() -> None:
    ids = [c for c, *_ in TEMPLATES]
    assert len(ids) == len(set(ids))
    assert {lbl for _, lbl, _, _ in TEMPLATES} == set(LABELS)


def test_training_folds_have_no_campaign_leakage() -> None:
    from qazaqshield.ml.train import fold_splits

    ex = generate(per_template=4)
    splits = fold_splits(ex)
    assert len(splits) == 5
    seen_in_test: set[int] = set()
    for tr, te in splits:
        assert not ({ex[i].campaign for i in tr} & {ex[i].campaign for i in te})
        assert not (set(tr) & set(te))
        seen_in_test |= set(te)
    assert seen_in_test == set(range(len(ex)))


def test_vectorised_fusion_matches_pipeline() -> None:
    import numpy as np

    from qazaqshield.engine.pipeline import FusionParams, fuse
    from qazaqshield.ml.train import fused_scores

    rng = np.random.default_rng(0)
    p, sig = rng.random(50), rng.random((50, 3)) * 0.8
    for w in (0.0, 0.4, 1.0):
        params = FusionParams(model_weight=w)
        want = [fuse(p[i], *sig[i], intel_hit=False, params=params) for i in range(50)]
        assert np.allclose(fused_scores(p, sig, w), want)


def test_select_fusion_meets_its_target_on_its_own_data() -> None:
    import numpy as np

    from qazaqshield.ml.train import FPR_TARGETS, fused_scores, select_fusion

    rng = np.random.default_rng(1)
    is_mal = np.array([0] * 200 + [1] * 200)
    p = np.where(is_mal == 1, rng.beta(5, 2, 400), rng.beta(2, 5, 400))
    sig = np.zeros((400, 3))
    f = select_fusion(p, sig, is_mal)
    assert 0 < f.medium < f.high < f.critical <= 0.99
    r = fused_scores(p, sig, f.model_weight)
    assert (r[is_mal == 0] >= f.medium).mean() <= FPR_TARGETS["medium"]
    assert (r[is_mal == 0] >= f.high).mean() <= FPR_TARGETS["high"]


def test_published_evaluation_has_no_run_specific_values() -> None:
    path = Path(__file__).resolve().parents[2] / "docs" / "evaluation.json"
    data = json.loads(path.read_text("utf-8"))
    text = json.dumps(data)
    for key in ("sha256", "trained_at", "train_seconds", "artifact", "version"):
        assert f'"{key}"' not in text
    fused = data["evaluation"]["fused_risk"]
    for level in ("medium_or_above", "high_or_above"):
        assert set(fused[level]["per_language"]) == {"kk", "ru", "en", "mixed"}


def test_model_text_masks_urls_and_digits() -> None:
    out = model_text("Оплатите 15 000 тг: hxxps://kaspi-bonus[.]top/pay или www.x.kz")
    assert "kaspi" not in out
    assert "xurlx" in out
    assert "15" not in out


def test_published_manifest_metrics_exist(model) -> None:  # type: ignore[no-untyped-def]
    res = model.manifest["evaluation"]["results"]
    assert {"majority_class", "rules_only", model.manifest["system"]} <= set(res)
    assert "synthetic" in model.manifest["evaluation"]["warning"].lower()


def test_registry_rejects_tampered_artifact(tmp_path: Path, model) -> None:  # type: ignore[no-untyped-def]
    src = Path(__file__).resolve().parents[2] / "models"
    for f in src.iterdir():
        shutil.copy(f, tmp_path / f.name)
    art = tmp_path / model.manifest["artifact"]
    art.write_bytes(art.read_bytes() + b"x")
    with pytest.raises(ModelIntegrityError):
        load_current(tmp_path)


def test_registry_rejects_wrong_pin(model) -> None:  # type: ignore[no-untyped-def]
    src = Path(__file__).resolve().parents[2] / "models"
    with pytest.raises(ModelIntegrityError):
        load_current(src, pinned_sha256="0" * 64)


def test_registry_rejects_path_escape(tmp_path: Path) -> None:
    (tmp_path / "CURRENT").write_text("m")
    (tmp_path / "m.json").write_text(
        json.dumps({"artifact": "../evil.joblib", "sha256": hashlib.sha256(b"").hexdigest()})
    )
    (tmp_path.parent / "evil.joblib").write_bytes(b"")
    with pytest.raises(ModelIntegrityError):
        load_current(tmp_path)


def test_reliability_bins_count_every_message_once() -> None:
    import numpy as np

    from qazaqshield.ml.train import reliability_bins

    p = np.array([0.0, 0.05, 0.15, 0.95, 1.0, 1.0])
    y = np.array([0, 0, 1, 1, 1, 0])
    bins = reliability_bins(p, y)
    assert len(bins) == 10
    assert sum(b["n"] for b in bins) == len(p)
    assert bins[0] == {
        "lower": 0.0,
        "upper": 0.1,
        "n": 2,
        "mean_predicted": 0.025,
        "observed_malicious": 0.0,
    }
    assert bins[5]["n"] == 0
    assert bins[5]["mean_predicted"] is None
    assert bins[9]["n"] == 3
    assert bins[9]["observed_malicious"] == round(2 / 3, 4)


SEALED_RESULTS = Path(__file__).resolve().parents[2] / "docs" / "sealed-evaluation.json"
NO_LIVE_SET = pytest.mark.skipif(
    not SEALED_TEMPLATES, reason="no live sealed set: the last one was spent by a rule change"
)


@NO_LIVE_SET
def test_sealed_set_was_written_against_the_current_rules() -> None:
    # A rule edit changes what the sealed set measures. If this fails, the set is
    # spent: write new sealed templates, then record the new hash.
    rules = Path(__file__).resolve().parents[1] / "src" / "qazaqshield" / "engine" / "rules.py"
    assert rules_sha256(rules.read_bytes()) == RULES_SHA256


@NO_LIVE_SET
def test_training_refuses_a_sealed_set_written_against_other_rules() -> None:
    rules = Path(__file__).resolve().parents[1] / "src" / "qazaqshield" / "engine" / "rules.py"
    assert check_frozen(rules.read_bytes()) == RULES_SHA256
    with pytest.raises(SealedSetSpentError, match="spent"):
        check_frozen(rules.read_bytes() + b"# edited\n")


@NO_LIVE_SET
def test_sealed_templates_are_not_close_rewrites_of_training_templates() -> None:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity

    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5)).fit(
        [t for *_, t in TEMPLATES] + [t for *_, t in SEALED_TEMPLATES]
    )
    sim = cosine_similarity(
        vec.transform([t for *_, t in SEALED_TEMPLATES]), vec.transform([t for *_, t in TEMPLATES])
    )
    close = {
        SEALED_TEMPLATES[i][0]: TEMPLATES[int(j)][0]
        for i, j in enumerate(sim.argmax(axis=1))
        # A judgement, not a measured line: a template copied with its names swapped
        # would score well above it. The closest pair now is s7-en-10 at 0.42.
        if sim[i, j] >= 0.6
    }
    assert close == {}


def test_card_secret_veto_changes_no_training_message(monkeypatch: pytest.MonkeyPatch) -> None:
    # The veto came after the cross-validated figures were first published. They
    # stand unchanged only because it alters the rule hits of no training message.
    corpus = [e.text for e in generate()]
    with_veto = [match_rules(t) for t in corpus]
    monkeypatch.setattr(rules, "_CARD_SECRET", re.compile(r"(?!)"))
    assert [match_rules(t) for t in corpus] == with_veto


def test_rules_hash_ignores_windows_line_endings() -> None:
    assert rules_sha256(b"a\r\nb\n") == rules_sha256(b"a\nb\n")
    assert rules_sha256(b"a\nb\n") != rules_sha256(b"a\nc\n")


@NO_LIVE_SET
def test_sealed_templates_share_nothing_with_training() -> None:
    sealed_ids = [t for t, *_ in SEALED_TEMPLATES]
    assert len(sealed_ids) == len(set(sealed_ids))
    assert not set(sealed_ids) & {c for c, *_ in TEMPLATES}
    assert not {t for *_, t in SEALED_TEMPLATES} & {t for *_, t in TEMPLATES}
    train_texts = {e.text for e in generate(per_template=12)}
    assert not {e.text for e in generate_sealed()} & train_texts


@NO_LIVE_SET
def test_sealed_set_covers_every_label_and_language() -> None:
    cover = {(lbl, lang) for _, lbl, lang, _ in SEALED_TEMPLATES}
    for lbl in LABELS:
        for lang in ("kk", "ru", "en", "mixed"):
            assert (lbl, lang) in cover, (lbl, lang)


@NO_LIVE_SET
def test_published_sealed_results_match_the_frozen_rules() -> None:
    sealed = json.loads(SEALED_RESULTS.read_text("utf-8"))
    assert sealed["rules_sha256"] == RULES_SHA256
    assert sealed["templates"] == len(SEALED_TEMPLATES)
    assert {"rules_only", "hybrid_text_rules_lr_calibrated"} <= set(sealed["results"])
    for level in ("medium_or_above", "high_or_above"):
        assert set(sealed["fused_risk"][level]["template_flag_rate"]) == {
            t for t, *_ in SEALED_TEMPLATES
        }


@pytest.mark.skipif(bool(SEALED_TEMPLATES), reason="a live sealed set exists")
def test_no_sealed_results_are_published_without_a_live_set() -> None:
    path = Path(__file__).resolve().parents[2] / "docs" / "evaluation.json"
    assert "sealed" not in json.loads(path.read_text("utf-8"))["evaluation"]
    assert not SEALED_RESULTS.exists()


def test_sealed_counts_add_up_per_language() -> None:
    from qazaqshield.ml.train import sealed_counts

    is_mal = np.array([True, True, False, False, True])
    langs = np.array(["kk", "kk", "kk", "ru", "ru"])
    flagged = {"x": np.array([True, False, True, False, False])}
    out = sealed_counts(flagged, is_mal, langs)["x"]
    assert out["kk"] == {
        "malicious": 2,
        "benign": 1,
        "caught": 1,
        "missed": 1,
        "false_alarms": 1,
        "correctly_passed": 0,
        "recall": 0.5,
        "false_alarm_rate": 1.0,
    }
    assert out["ru"]["recall"] == 0.0
    assert out["ru"]["false_alarm_rate"] == 0.0
    # No examples in a language gives no rate rather than a made-up zero.
    assert out["en"]["recall"] is None
    assert out["en"]["false_alarm_rate"] is None
    assert out["all"]["malicious"] == 3


@NO_LIVE_SET
def test_published_sealed_counts_cover_every_language_and_system() -> None:
    sealed = json.loads(SEALED_RESULTS.read_text("utf-8"))
    assert set(sealed["counts"]) == {
        "rules_only",
        "model_only",
        "hybrid_classifier",
        "fused_medium_or_above",
    }
    for block in sealed["counts"].values():
        assert set(block) == {"all", "kk", "ru", "en", "mixed"}
        assert (
            sum(block[x]["malicious"] + block[x]["benign"] for x in ("kk", "ru", "en", "mixed"))
            == sealed["examples"]
        )


@NO_LIVE_SET
def test_sealed_set_is_half_harmless_with_ten_per_language() -> None:
    by_lang = Counter(lang for _, _, lang, _ in SEALED_TEMPLATES)
    assert all(by_lang[x] >= 10 for x in ("kk", "ru", "en", "mixed")), by_lang
    harmless = sum(lbl == "benign" for _, lbl, _, _ in SEALED_TEMPLATES)
    assert harmless * 2 == len(SEALED_TEMPLATES)
    assert len(SEALED_TEMPLATES) >= 40
