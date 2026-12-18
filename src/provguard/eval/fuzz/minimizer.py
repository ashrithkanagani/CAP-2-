"""Delta-debugging counterexample minimizer writing regression specs."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from provguard.core.types import DocumentType
from provguard.eval.fuzz.payloads import AttackGoal


class CounterexampleSpec(BaseModel):
    """Serializable minimized fuzzer counterexample replayable in CI."""

    model_config = ConfigDict(frozen=True)

    schema_version: str = "1.0"
    counterexample_id: str
    system_label: str
    primary_format: DocumentType
    mutator_key: str
    minimal_mutations: tuple[str, ...]
    original_mutations: tuple[str, ...]
    seed: int
    trial_index: int
    goal: AttackGoal
    reason: str


class DeltaDebuggingMinimizer:
    """Implements ddmin to shrink bypassing mutation sequences to 1-minimal triggers."""

    def minimize_mutations(
        self,
        mutations: Sequence[str],
        is_bypass: Callable[[tuple[str, ...]], bool],
    ) -> tuple[str, ...]:
        """Return a 1-minimal subsequence of mutations satisfying is_bypass."""
        current = tuple(mutations)
        if len(current) <= 1:
            return current

        n = 2
        while len(current) >= 2:
            chunk_size = max(1, (len(current) + n - 1) // n)
            reduced = False
            start = 0
            while start < len(current):
                end = min(len(current), start + chunk_size)
                complement = current[:start] + current[end:]
                if complement and is_bypass(complement):
                    current = complement
                    n = max(2, n - 1)
                    reduced = True
                    break
                subset = current[start:end]
                if subset and len(subset) < len(current) and is_bypass(subset):
                    current = subset
                    n = 2
                    reduced = True
                    break
                start += chunk_size

            if not reduced:
                if n >= len(current):
                    break
                n = min(len(current), n * 2)

        return current

    def write_counterexample(
        self,
        spec: CounterexampleSpec,
        output_dir: Path,
    ) -> Path:
        """Persist CounterexampleSpec as deterministic JSON under output_dir."""
        output_dir.mkdir(parents=True, exist_ok=True)
        safe_sys = spec.system_label.replace("/", "_").replace(" ", "_")
        filename = (
            f"{safe_sys}_{spec.primary_format.value}_seed{spec.seed}_t{spec.trial_index}.json"
        )
        target_path = output_dir / filename
        target_path.write_text(spec.model_dump_json(indent=2), encoding="utf-8")
        return target_path
