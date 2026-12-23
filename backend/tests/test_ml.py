import hashlib
import json
import shutil
from pathlib import Path

import pytest

from qazaqshield.ml.features import model_text
from qazaqshield.ml.registry import ModelIntegrityError, load_current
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
