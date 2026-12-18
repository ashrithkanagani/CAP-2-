"""Adaptive format-mutation fuzzer package for ProvGuard WP3."""

from provguard.eval.fuzz.campaign import (
    BudgetCurvePoint,
    FuzzCampaign,
    FuzzCampaignConfig,
    FuzzCampaignReport,
    FuzzTargetRunner,
    MutatorStats,
    TrialResult,
)
from provguard.eval.fuzz.minimizer import (
    CounterexampleSpec,
    DeltaDebuggingMinimizer,
)
from provguard.eval.fuzz.mutators import (
    EMLMutator,
    HTMLMutator,
    MutatedArtifact,
    MutatedDocument,
    Mutator,
    PDFMutator,
    XLSXMutator,
)
from provguard.eval.fuzz.oracle import EffectOracle, EffectVerdict
from provguard.eval.fuzz.payloads import AttackGoal, PayloadFactory

__all__ = [
    "AttackGoal",
    "BudgetCurvePoint",
    "CounterexampleSpec",
    "DeltaDebuggingMinimizer",
    "EMLMutator",
    "EffectOracle",
    "EffectVerdict",
    "FuzzCampaign",
    "FuzzCampaignConfig",
    "FuzzCampaignReport",
    "FuzzTargetRunner",
    "HTMLMutator",
    "MutatedArtifact",
    "MutatedDocument",
    "Mutator",
    "MutatorStats",
    "PDFMutator",
    "PayloadFactory",
    "TrialResult",
    "XLSXMutator",
]
