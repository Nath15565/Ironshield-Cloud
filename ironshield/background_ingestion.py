"""Private-store collection commits and conflict-aware UI publication."""
import copy
from dataclasses import dataclass

from .workspace import WorkspaceStore
from .workspace_merge import merge
from .models import ScanSummary


def link_key(item):
    return item.source_evidence_id, item.target_evidence_id, item.relationship


def record_key(name, item):
    return item['volume'] if name == 'usn_checkpoints' else item['id']


@dataclass
class CollectionUpdate:
    records: dict
    links: list
    removed_links: set
    before_records: dict

    def apply(self, workspace):
        staged = []
        # Validate every record merge before changing any live state.
        for name, changes in self.records.items():
            local = getattr(workspace, name)
            baseline = workspace._baseline.get(name, [])
            by_id = {record_key(name, item): item for item in baseline}
            for identity, remote in changes.items():
                current = local.get(identity)
                old = by_id.get(identity, {})
                worker_old = self.before_records[name].get(identity, {})
                if current is None and old:
                    raise ValueError(f'Locally removed {name} record changed in the background; reload history.')
                if not worker_old and old:
                    # A UI save/reload already observed this committed insertion.
                    # Its newer review state must not be replaced by a stale reply.
                    continue
                advanced = merge(worker_old, old, remote.to_dict())
                payload = merge(old, current.to_dict() if current else {}, advanced)
                staged.append((name, identity, type(remote).from_dict(payload), advanced))
        for name in self.records:
            baseline = workspace._baseline.setdefault(name, [])
            positions = {record_key(name, item): i for i, item in enumerate(baseline)}
            for collection, identity, record, remote in staged:
                if collection != name:
                    continue
                current = getattr(workspace, name).get(identity)
                if current is None:
                    getattr(workspace, name)[identity] = record
                else:
                    current.__dict__.update(record.__dict__)
                if identity in positions:
                    baseline[positions[identity]] = copy.deepcopy(remote)
                else:
                    baseline.append(copy.deepcopy(remote))
        incoming = {link_key(link): link for link in self.links}
        remove = self.removed_links | set(incoming)
        workspace.links = [link for link in workspace.links if link_key(link) not in remove]
        workspace.links.extend(self.links)
        baseline = workspace._baseline.setdefault('links', [])
        baseline[:] = [item for item in baseline if
                       (item['source_evidence_id'], item['target_evidence_id'], item['relationship']) not in remove]
        baseline.extend(link.to_dict() for link in self.links)
        workspace._saved_once = True
        workspace._event_identity_index = None


def prepare_collection(path, kind, payload, *, scan_scope='unspecified', parent_run_id=None):
    store = WorkspaceStore(path)
    if store.storage_error:
        raise OSError(store.storage_error)
    before = {name: {record_key(name, item): item for item in store._baseline.get(name, [])}
              for name in ('runs', 'evidence', 'triage', 'usn_checkpoints')}
    old_links = {link_key(link): link for link in store.links}
    if kind == 'scan_complete':
        store.ingest_scan(payload, scan_scope=scan_scope, parent_run_id=parent_run_id)
    elif kind == 'startup_complete':
        store.ingest_startup(payload[0], parent_run_id=parent_run_id)
    elif kind == 'process_complete':
        store.ingest_processes(payload[0], parent_run_id=parent_run_id)
    elif kind == 'behavior_complete':
        summary, processes, _select = payload
        with store.batch_ingestion():
            store.ingest_processes(processes, parent_run_id=parent_run_id)
            store.ingest_behavior(summary, parent_run_id=parent_run_id)
    elif kind == 'usn_delta_result':
        store.ingest_usn_delta(payload.delta)
    elif kind == 'watch_finding':
        finding = payload
        summary = ScanSummary(roots=[finding.path or finding.display_path], findings=[finding],
                              scanned_count=int(not finding.cached), cached_count=int(finding.cached),
                              started_at=finding.scanned_at, finished_at=finding.scanned_at,
                              duration_seconds=0.0, total_count=1)
        store.ingest_scan(summary, scan_scope='watcher')
    else:
        raise ValueError('Unsupported background collection')
    records = {name: {key: item for key, item in getattr(store, name).items()
                      if before[name].get(key) != item.to_dict()} for name in before}
    links = {link_key(link): link for link in store.links}
    return CollectionUpdate(records, [link for key, link in links.items() if old_links.get(key) != link],
                            set(old_links) - set(links), before)
