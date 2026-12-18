"""Tests verifying the reproducible experiment CLI script."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.run_experiments import main


def test_reproducible_experiment_script_generates_all_artifacts(tmp_path: Path) -> None:
    out_dir = tmp_path / "exp_out"
    exit_code = main(
        [
            "--split",
            "test",
            "--seeds",
            "101",
            "202",
            "--systems",
            "A_no_defense",
            "D_provguard_full",
            "--output-dir",
            str(out_dir),
        ]
    )
    assert exit_code == 0

    for fname in (
        "config.json",
        "results.json",
        "results_table.md",
        "results_table.csv",
        "results_table.tex",
    ):
        assert (out_dir / fname).exists(), f"Missing artifact {fname}"

    cfg = json.loads((out_dir / "config.json").read_text(encoding="utf-8"))
    assert cfg["split"] == "test"
    assert cfg["seeds"] == [101, 202]
    assert cfg["llm_mode"] == "seeded_offline_harness"

    res = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert len(res["summaries"]) == 2
