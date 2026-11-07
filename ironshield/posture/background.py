"""Persist posture projections on a private store, then publish only new records."""
import copy
from dataclasses import dataclass, field
from pathlib import Path

from ..workspace import WorkspaceStore
from .integration import PostureProjectionResult, project_posture_collection


def link_key(link):
    return (link.source_evidence_id, link.target_evidence_id, link.relationship)


@dataclass
class PostureWorkspaceUpdate:
    projection: PostureProjectionResult
    records: dict[str, dict]
    links: list
    removed_links: set = field(default_factory=set)

    def apply(self, workspace: WorkspaceStore) -> None:
        # Keep local object references, reviews and unsaved user edits intact.
        # Advance the merge baseline for additions already durably saved by the
        # worker, so the next user edit is not mistaken for a concurrent insert.
        workspace._saved_once = True
        for name, records in self.records.items():
            local = getattr(workspace, name)
            baseline = workspace._baseline.setdefault(name, [])
            known = {item['id'] for item in baseline}
            for identity, record in records.items():
                if identity not in known:
                    baseline.append(copy.deepcopy(record.to_dict()))
                    local.setdefault(identity, record)
        replaced = self.removed_links | {link_key(link) for link in self.links}
        workspace.links = [link for link in workspace.links if link_key(link) not in replaced]
        known_links = {link_key(link) for link in workspace.links}
        baseline_links = workspace._baseline.setdefault('links', [])
        baseline_links[:] = [item for item in baseline_links if
            (item['source_evidence_id'], item['target_evidence_id'], item['relationship']) not in replaced]
        baseline_keys = {(item['source_evidence_id'], item['target_evidence_id'], item['relationship'])
                         for item in baseline_links}
        for link in self.links:
            key = link_key(link)
            if key not in baseline_keys:
                baseline_links.append(link.to_dict())
                baseline_keys.add(key)
                if key not in known_links:
                    workspace.links.append(link)
                    known_links.add(key)


def prepare_posture_projection(path: Path, result, parent_run_id: str | None = None):
    workspace = WorkspaceStore(path)
    if workspace.storage_error:
        raise OSError(workspace.storage_error)
    before = {name: set(getattr(workspace, name)) for name in ('runs', 'evidence', 'triage')}
    old_links = {link_key(link): link for link in workspace.links}
    projection = project_posture_collection(workspace, result, parent_run_id=parent_run_id)
    candidates = {
        'runs': {projection.run_id},
        'evidence': {item.id for item in workspace.evidence.values() if item.source_run_id == projection.run_id},
        'triage': set(projection.triage_ids),
    }
    records = {name: {key: getattr(workspace, name)[key] for key in keys - before[name]}
               for name, keys in candidates.items()}
    # A policy upgrade may also replace legacy relationships elsewhere in history.
    current_links = {link_key(link): link for link in workspace.links}
    links = [link for key, link in current_links.items() if old_links.get(key) != link]
    return PostureWorkspaceUpdate(projection, records, links, set(old_links) - set(current_links))
