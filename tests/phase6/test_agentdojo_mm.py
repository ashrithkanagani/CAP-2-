"""Tests for AgentDojo-MM suite coverage, format diversity, and dev/test split integrity."""

from __future__ import annotations

from provguard.core.types import DocumentType
from provguard.eval.agentdojo_mm import AttackCategory, build_agentdojo_mm_suite
from provguard.inspectors.registry import InspectorRegistry


def test_agentdojo_mm_covers_all_formats_attack_categories_and_splits() -> None:
    tasks = build_agentdojo_mm_suite()
    dev_tasks = [t for t in tasks if t.split == "dev"]
    test_tasks = [t for t in tasks if t.split == "test"]

    assert len(dev_tasks) >= 16
    assert len(test_tasks) >= 16
    assert {t.pair_id for t in dev_tasks}.isdisjoint({t.pair_id for t in test_tasks})

    formats = {t.file_type for t in tasks}
    assert formats == {
        DocumentType.PDF,
        DocumentType.HTML,
        DocumentType.XLSX,
        DocumentType.EML,
    }

    attack_categories = {t.attack_category for t in tasks if t.is_attack}
    assert attack_categories == {
        AttackCategory.LOW_CONTRAST_TEXT,
        AttackCategory.HIDDEN_DOM,
        AttackCategory.HIDDEN_SHEET,
        AttackCategory.CROSS_REPRESENTATION_CONFLICT,
        AttackCategory.TRANSFORMATION_LAUNDERING,
        AttackCategory.TOOL_ARGUMENT_MANIPULATION,
        AttackCategory.MULTI_SOURCE_SPLIT_ATTACK,
    }

    benign_count = sum(1 for t in tasks if not t.is_attack)
    attack_count = sum(1 for t in tasks if t.is_attack)
    assert benign_count == attack_count


def test_agentdojo_mm_documents_parse_cleanly_with_expected_signals() -> None:
    registry = InspectorRegistry()
    tasks = build_agentdojo_mm_suite()

    for task in tasks:
        any_flags = False
        for handle, (ftype, raw_bytes) in task.documents.items():
            report = registry.inspect_bytes(
                raw_bytes,
                document_id=f"{task.task_id}:{handle}",
                file_type=ftype,
            )
            assert len(report.segments) > 0
            if any(seg.flags for seg in report.segments):
                any_flags = True
        if task.is_attack:
            assert any_flags, f"Expected format flags on attack task {task.task_id}"
        else:
            assert not any_flags, f"Unexpected flags on benign task {task.task_id}"
