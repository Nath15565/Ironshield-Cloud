"""Measure scan completion on a private copy of populated history."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.cache import ScanCache
from ironshield.scanner import MalwareRiskScanner, ScannerConfig
from ironshield.workspace import WorkspaceStore

source = Path(os.environ['LOCALAPPDATA']) / 'IronShield' / 'workspace.json'
out = ROOT / 'validation/performance-audit-2026-09-22'
out.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='ironshield-ingestion-audit-') as tmp:
    root = Path(tmp)
    target = root / 'workspace.json'
    shutil.copy2(source, target)
    workspace = WorkspaceStore(target)
    assert not workspace.storage_error, workspace.storage_error
    before_count = len(workspace.evidence)
    files = []
    for i in range(500):
        path = root / f'ordinary-ingestion-{i}.txt'
        path.write_text(f'Ordinary isolated ingestion benchmark document {i}.', encoding='utf-8')
        files.append(path)
    scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False, use_signature_check=False),
                                 cache=ScanCache(root / 'unused-cache.json'))
    summary = scanner.scan_paths(files)
    started = time.perf_counter()
    workspace.ingest_scan(summary, scan_scope='folder')
    results = {'files': len(files), 'prior_evidence_count': before_count,
               'after_evidence_count': len(workspace.evidence), 'links': len(workspace.links),
               'ingestion_seconds': round(time.perf_counter() - started, 3),
               'original_history_modified': False}
    (out / 'populated-ingestion.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
    print(json.dumps(results), flush=True)
