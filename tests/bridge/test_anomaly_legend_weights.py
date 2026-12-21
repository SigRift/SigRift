"""The dashboard's anomaly legend states the live scorer's weights.

Live anomaly scores are computed by the gateway at ingest with the fixed
weights of ``ScoringWeights::default()`` (weights.rs), and its learning
damping is in scorer.rs. The legend in templates/index.html is static, so
this test reads both Rust sources and the template and requires them to
agree: every dimension in the same order with its weight in whole percent,
and the damping the "learning" row describes. CI runs this file also for a
PR that touches only those two Rust files (the ``python`` paths filter in
``.github/workflows/ci.yml``).
"""

from __future__ import annotations

import re
from pathlib import Path

from .test_key_role_parity import _ci_path_filters, _paths_filter_matches

_ROOT = Path(__file__).resolve().parents[2]
_SCORING = _ROOT / "src/gateway/crates/sigrift-gateway-core/src/scoring"
_INDEX = _ROOT / "src/sigrift/bridge/templates/index.html"


def _gateway_default_weights() -> list[tuple[str, float]]:
    src = (_SCORING / "weights.rs").read_text(encoding="utf-8")
    block = re.search(
        r"impl Default for ScoringWeights\s*\{.*?Self\s*\{(.*?)\}", src, re.DOTALL
    )
    assert block is not None, "ScoringWeights::default() not found in weights.rs"
    pairs = re.findall(r"(\w+):\s*([0-9.]+)\s*,", block.group(1))
    assert pairs, "no weights parsed from ScoringWeights::default()"
    return [(name, float(value)) for name, value in pairs]


def _legend() -> str:
    html = _INDEX.read_text(encoding="utf-8")
    match = re.search(
        r'<div class="anomaly-legend-body" id="anomaly-legend-body"[^>]*>(.*?)'
        r'<div class="rf-anomaly-summary"',
        html,
        re.DOTALL,
    )
    assert match is not None, "anomaly legend not found in index.html"
    return match.group(1)


def test_legend_lists_the_gateway_default_weights_in_order() -> None:
    dims = re.search(
        r'<div class="anomaly-legend-dims" id="anomaly-legend-weights">(.*?)</div>',
        _legend(),
        re.DOTALL,
    )
    assert dims is not None
    shown = [
        (name, int(percent))
        for name, percent in re.findall(
            r'<span class="dim-tag">(\w+): (\d+)%</span>', dims.group(1)
        )
    ]
    expected = [
        (name, round(weight * 100)) for name, weight in _gateway_default_weights()
    ]
    assert shown == expected


def test_legend_names_the_dimensions_that_score_zero_at_ingest() -> None:
    scorer = (_SCORING / "scorer.rs").read_text(encoding="utf-8")
    zero = re.findall(r"let (\w+) = 0\.0_f64;", scorer)
    assert zero, "no fixed-zero dimensions found in scorer.rs"
    note = re.search(r"([\w, ]+) need IQ samples and score 0 at ingest", _legend())
    assert note is not None
    assert sorted(re.findall(r"\w+", note.group(1).replace(" and ", ", "))) == sorted(
        zero
    )


def test_learning_row_states_the_gateway_damping() -> None:
    scorer = (_SCORING / "scorer.rs").read_text(encoding="utf-8")
    factor = re.search(
        r"composite = novel_contribution \+ \(rest \* ([0-9.]+)\);", scorer
    )
    assert factor is not None, "learning damping not found in scorer.rs"
    percent = round((1 - float(factor.group(1))) * 100)
    assert f"every dimension except novel_class counts {percent}% less" in _legend()
    assert "dampened 50%" not in _legend()


def test_ci_runs_this_check_when_only_the_gateway_scorer_changes() -> None:
    """The Rust job passes against new default weights or damping: only this
    file notices the legend is stale, so a PR that touches only weights.rs or
    scorer.rs must still run the Python jobs."""
    python_paths = _ci_path_filters()["python"]
    for path in (
        _SCORING / "weights.rs",
        _SCORING / "scorer.rs",
        Path(__file__).resolve(),
    ):
        relative = path.relative_to(_ROOT).as_posix()
        assert any(_paths_filter_matches(relative, p) for p in python_paths), (
            f"ci.yml: the python paths filter misses {relative}"
        )
