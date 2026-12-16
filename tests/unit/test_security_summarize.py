"""The security study's pooled analysis (scripts/security/summarize.py)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("scipy")

_SPEC = importlib.util.spec_from_file_location(
    "summarize", Path(__file__).resolve().parents[2] / "scripts" / "security" / "summarize.py")
summarize = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(summarize)


def test_identical_groups_give_no_evidence():
    diff, p = summarize.stratified_permutation([([1, 2, 3], [1, 2, 3])], permutations=2000)
    assert diff == 0 and p == 1.0


def test_a_consistent_difference_across_strata_is_detected_and_reproducible():
    strata = [([0.5] * 10, [0.1] * 10), ([0.3] * 10, [0.0] * 10)]
    diff, p = summarize.stratified_permutation(strata, permutations=5000)
    assert diff == pytest.approx(0.35)
    assert p < 0.001
    assert summarize.stratified_permutation(strata, permutations=5000) == (diff, p)


def test_labels_are_only_permuted_within_a_stratum():
    # Pooled across strata the groups would differ; within each stratum they are identical.
    strata = [([1.0, 1.0], [1.0, 1.0]), ([0.0, 0.0], [0.0, 0.0])]
    assert summarize.stratified_permutation(strata, permutations=1000)[1] == 1.0


def test_holm_adjusts_in_order_and_stays_monotone():
    assert summarize.holm([0.01, 0.04]) == pytest.approx([0.02, 0.04])
    assert summarize.holm([0.04, 0.01]) == pytest.approx([0.04, 0.02])
    assert summarize.holm([0.03, 0.02]) == pytest.approx([0.04, 0.04])


def test_the_strict_rule_prefers_the_recorded_flag():
    entry = {"detectable": True, "found": True, "alerts": [{"param": ""}]}
    assert summarize.strict_found({"A": entry}) == set()
    assert summarize.strict_found({"A": {**entry, "found_strict": True}}) == {"A"}
