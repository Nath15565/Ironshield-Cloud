"""IronShield 0.4 health scoring and personal security dashboard support."""

from .engine import (
    DOMAIN_WEIGHTS,
    SIGNAL_WEIGHTS,
    HealthEngine,
    calculate_broad_scan_freshness,
)
from .models import (
    HEALTH_ASSESSMENT_SCHEMA,
    HealthAssessment,
    HealthDeduction,
    HealthDomainResult,
    HealthSignal,
    HealthTrendPoint,
)
from .service import HealthReconciliationResult, HealthService
from .storage import HealthHistoryStorage

__all__ = [
    "DOMAIN_WEIGHTS",
    "HEALTH_ASSESSMENT_SCHEMA",
    "SIGNAL_WEIGHTS",
    "HealthAssessment",
    "HealthDeduction",
    "HealthDomainResult",
    "HealthEngine",
    "HealthHistoryStorage",
    "HealthReconciliationResult",
    "HealthService",
    "HealthSignal",
    "HealthTrendPoint",
    "calculate_broad_scan_freshness",
]
