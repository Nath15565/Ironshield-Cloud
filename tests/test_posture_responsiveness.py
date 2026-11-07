import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from ironshield.correlation import correlate_evidence, _links_for_pair
from ironshield.evidence import EvidenceItem, EvidenceLink
from ironshield.posture.background import prepare_posture_projection
from ironshield.posture.comparison import compare_snapshots
from ironshield.posture.models import PostureAuditEntry, PostureCollectionResult
from ironshield.workspace import WorkspaceStore
from test_posture_integration import _snapshot


def result():
    before = _snapshot('2026-07-19T20:00:00+00:00', True)
    after = _snapshot('2026-07-19T21:00:00+00:00', False)
    changes = tuple(compare_snapshots(before, after))
    return PostureCollectionResult(after, changes, tuple(PostureAuditEntry.from_change(c) for c in changes))


def semantic(links):
    return [{key: value for key, value in link.to_dict().items() if key != 'created_at'} for link in links]


class PostureResponsivenessTests(unittest.TestCase):
    def test_background_projection_publishes_removal_of_legacy_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'workspace.json'
            ui = WorkspaceStore(path)
            ui.evidence = {name: EvidenceItem(name, 'Process', 'old', 'worker', name, name)
                           for name in ('left', 'right')}
            ui.links = [EvidenceLink('left', 'right', 'same_process_name', 'weak', 'legacy')]
            ui.save()
            update = prepare_posture_projection(path, result())
            update.apply(ui)
            self.assertNotIn('same_process_name', {link.relationship for link in ui.links})
            self.assertNotIn('same_process_name', {link['relationship'] for link in ui._baseline['links']})

    def test_incremental_links_match_full_rebuild_after_add_update_and_delete(self):
        items = [EvidenceItem(str(i), ('File', 'Process', 'Startup', 'FileChange')[i % 4],
                              'run', 'record', f'subject-{i % 5}', f'subject-{i % 5}',
                              metadata={'path': rf'C:\tools\{i % 6}.exe', 'sha256': str(i % 3),
                                        'endpoint': f'host-{i % 2}', 'pid': i, 'parent_pid': i - 1})
                 for i in range(30)]
        prior = correlate_evidence(items)
        updated = list(items[:-2])
        updated[3] = replace(updated[3], type='Process', metadata={'path': r'C:\different.exe'})
        updated.append(replace(items[0], id='new', type='FileChange'))
        incremental = correlate_evidence(updated, changed_ids={'3', '28', '29', 'new'}, existing_links=prior)
        self.assertEqual(semantic(incremental), semantic(correlate_evidence(updated)))

    def test_new_record_does_not_recompare_all_old_pairs(self):
        items = [EvidenceItem(str(i), 'File', None, 'record', str(i), str(i)) for i in range(200)]
        with patch('ironshield.correlation._links_for_pair', wraps=_links_for_pair) as pairs:
            correlate_evidence(items, changed_ids={'199'})
            self.assertEqual(pairs.call_count, 0)  # No shared identity/reference means no candidate pairs.

    def test_background_additions_preserve_edits_and_next_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'workspace.json'
            ui = WorkspaceStore(path)
            ui.saved_filters.append({'name': 'keep my filter'})
            update = prepare_posture_projection(path, result())
            self.assertFalse(ui.triage)  # Worker never mutates the live UI store.
            update.apply(ui)
            record = ui.triage[update.projection.triage_ids[0]]
            record.status = 'Benign'
            ui.save()
            saved = WorkspaceStore(path)
            self.assertEqual(saved.triage[record.id].status, 'Benign')
            self.assertEqual(saved.saved_filters, [{'name': 'keep my filter'}])
            self.assertIn(update.projection.run_id, saved.runs)
            duplicate = prepare_posture_projection(path, result())
            duplicate.apply(ui)
            self.assertIs(ui.triage[record.id], record)
            self.assertEqual(record.status, 'Benign')
            ui.save()

    def test_corrupt_workspace_is_preserved_and_projection_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'workspace.json'
            path.write_text('{broken', encoding='utf-8')
            with self.assertRaises(OSError):
                prepare_posture_projection(path, result())
            self.assertEqual(path.read_text(encoding='utf-8'), '{broken')
