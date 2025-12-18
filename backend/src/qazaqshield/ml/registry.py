"""Load a trained classifier only if its bytes match the expected hash.

joblib files are pickles: loading one runs code. The registry therefore loads only artifacts
whose SHA-256 matches (a) the manifest written at training time and (b), when set,
the hash pinned in configuration (``QS_MODEL_SHA256``). Pinning in configuration
protects against someone who can write to the model directory but not to the
deployment config.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import joblib


class TextClassifier(Protocol):
    classes_: Any

    def predict_proba(self, X: list[str]) -> Any: ...


@dataclass(frozen=True, slots=True)
class LoadedModel:
    name: str
    version: str
    sha256: str
    labels: tuple[str, ...]
    model: TextClassifier
    manifest: dict[str, Any]


class ModelIntegrityError(RuntimeError):
    pass


def load_current(model_dir: Path, pinned_sha256: str | None = None) -> LoadedModel:
    current = (model_dir / "CURRENT").read_text("utf-8").strip()
    manifest_path = model_dir / f"{current}.json"
    manifest: dict[str, Any] = json.loads(manifest_path.read_text("utf-8"))
    artifact = model_dir / manifest["artifact"]
    if artifact.resolve().parent != model_dir.resolve():
        raise ModelIntegrityError("artifact path escapes model directory")
    blob = artifact.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != manifest["sha256"]:
        raise ModelIntegrityError("artifact hash does not match manifest")
    if pinned_sha256 and digest != pinned_sha256.lower():
        raise ModelIntegrityError("artifact hash does not match pinned QS_MODEL_SHA256")
    model = joblib.load(artifact)
    return LoadedModel(
        name=manifest["name"],
        version=manifest["version"],
        sha256=digest,
        labels=tuple(manifest["labels"]),
        model=model,
        manifest=manifest,
    )
