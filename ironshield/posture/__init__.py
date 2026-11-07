"""Read-only Windows Security Posture Monitoring subsystem."""

from .comparison import compare_snapshots
from .contracts import CollectionContext, PostureCollectionCancelled, PostureMonitor, PostureSettingDefinition
from .models import (
    ChangeDirection,
    ChangeType,
    MachineContext,
    MonitorResult,
    PostureAuditEntry,
    PostureChange,
    PostureCollectionResult,
    PostureSetting,
    PostureSeverity,
    PostureSnapshot,
    ProviderCoverage,
    SettingState,
)
from .scoring import PostureScoreResult, calculate_posture_score
from .storage import (
    AUDIT_CHECKPOINT_SCHEMA,
    AUDIT_RECORD_SCHEMA,
    PENDING_COMMIT_SCHEMA,
    SNAPSHOT_CHECKPOINT_SCHEMA,
    SNAPSHOT_INDEX_SCHEMA,
    SNAPSHOT_OBJECT_SCHEMA,
)

__all__ = [
    "AUDIT_CHECKPOINT_SCHEMA", "AUDIT_RECORD_SCHEMA", "ChangeDirection", "ChangeType", "CollectionContext", "MachineContext", "MonitorResult",
    "PENDING_COMMIT_SCHEMA",
    "PostureAuditEntry", "PostureChange", "PostureCollectionCancelled", "PostureCollectionResult",
    "PostureMonitor", "PostureScoreResult", "PostureSetting", "PostureSettingDefinition", "PostureSeverity", "PostureSnapshot",
    "ProviderCoverage", "SNAPSHOT_CHECKPOINT_SCHEMA", "SNAPSHOT_INDEX_SCHEMA", "SNAPSHOT_OBJECT_SCHEMA",
    "SettingState", "calculate_posture_score", "compare_snapshots",
]
