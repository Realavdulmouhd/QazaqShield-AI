"""Templates held out from everything the rules and the model were built on.

The rules were written with every template in synthetic.py in view, so rule and
fused scores on that corpus are optimistic. A sealed set is written after the rules
are frozen at its RULES_SHA256 and is not run against the rules while being written.
Nothing in it is used for training, for fitting the fusion weight or thresholds, or
for writing rules.

The live set, when there is one, is sealed_set.py. A rule change spends it: the
commit that changes a rule deletes that file, and the next set arrives in a commit
that changes no rule. The one exception is a change that a test shows alters the rule
hits of no message in the set or in training; the set may then be pinned to the new
hash, and its file must say so. Training refuses to score a set whose hash does not match the
rules it runs, and test_ml checks the same.

The same author wrote the sets and the rules, so a set is not independent of that
author's habits. Like the training corpus, it is synthetic and its numbers do not
describe real traffic.
"""

from __future__ import annotations

import hashlib
import importlib
from types import ModuleType

from qazaqshield.ml.synthetic import Example, generate

LIVE_SET = "qazaqshield.ml.sealed_set"


def _live_set() -> ModuleType | None:
    try:
        return importlib.import_module(LIVE_SET)
    except ModuleNotFoundError as exc:
        if exc.name != LIVE_SET:
            raise
        return None


_live = _live_set()
RULES_SHA256: str = _live.RULES_SHA256 if _live else ""
SEED: int = _live.SEED if _live else 0
# (template_id, label, language, text), the same shape as synthetic.TEMPLATES.
SEALED_TEMPLATES: list[tuple[str, str, str, str]] = list(_live.SEALED_TEMPLATES) if _live else []
# Results of an earlier scoring of the live set, if it was scored more than once.
FIRST_RUN: dict[str, object] | None = getattr(_live, "FIRST_RUN", None)

# Macro-F1 of the spent sets, each scored with the rules and model of its time. Kept
# here so the history in MODEL_CARD has a source, since the sets themselves are gone.
SPENT_SETS: list[dict[str, object]] = [
    {"set": 1, "rules_only": 0.479, "text_only": 0.698, "hybrid": 0.742},
    {"set": 2, "rules_only": 0.804, "text_only": 0.773, "hybrid": 0.851},
    {"set": 3, "rules_only": 0.678, "text_only": 0.826, "hybrid": 0.832},
    {"set": 4, "rules_only": 0.495, "text_only": 0.734, "hybrid": 0.730},
    {"set": 5, "rules_only": 0.748, "text_only": 0.802, "hybrid": 0.873},
    {
        "set": 6,
        "rules_only": 0.672,
        "text_only": 0.555,
        "hybrid": 0.841,
        "spent": "rules changed after it was written",
    },
]


class SealedSetSpentError(RuntimeError):
    pass


def rules_sha256(source: bytes) -> str:
    return hashlib.sha256(source.replace(b"\r\n", b"\n")).hexdigest()


def generate_sealed(per_template: int = 12) -> list[Example]:
    return generate(per_template, SEED, SEALED_TEMPLATES)


def check_frozen(rules_source: bytes) -> str:
    """The hash of the rules being run, if the live sealed set was written against them."""
    actual = rules_sha256(rules_source)
    if SEALED_TEMPLATES and actual != RULES_SHA256:
        raise SealedSetSpentError(
            f"rules.py has changed since the sealed set was written ({actual[:12]} is not "
            f"{RULES_SHA256[:12]}): the set is spent, write a new one"
        )
    return actual
