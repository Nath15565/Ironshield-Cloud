"""Read-only performance audit; experiments do not change production scanner code."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.cache import ScanCache
from ironshield.scanner import MalwareRiskScanner, ScannerConfig
from ironshield.workspace import WorkspaceStore

OUT = ROOT / 'validation/performance-audit-2026-09-22'
OUT.mkdir(parents=True, exist_ok=True)


def verdict(finding):
    return {'sha256': finding.sha256, 'score': finding.risk_score,
            'reasons': [reason.to_dict() for reason in finding.reasons],
            'error': finding.error, 'signature': finding.signature_status,
            'inspection': finding.inspection_status}


results = {'gil_enabled': sys._is_gil_enabled(), 'cache': [], 'ingestion': [], 'signature_workers': []}
with tempfile.TemporaryDirectory(prefix='ironshield-performance-audit-') as tmp:
    root = Path(tmp)
    samples = root / 'samples'
    samples.mkdir()
    files = []
    for index in range(500):
        path = samples / f'ordinary-note-{index:04d}.txt'
        path.write_text(f'Ordinary benchmark document number {index}.\n' * 32, encoding='utf-8')
        files.append(path)
    for count in (100, 500):
        reference = None
        for checkpoint in (1, 50):
            cache = ScanCache(root / f'cache-{count}-{checkpoint}.json')
            scanner = MalwareRiskScanner(ScannerConfig(use_signature_check=False), cache=cache)
            save = cache.save
            requested = 0
            writes = 0
            write_seconds = 0.
            def persist():
                global writes, write_seconds
                started = time.perf_counter()
                save()
                write_seconds += time.perf_counter() - started
                writes += 1
            def checkpoint_save():
                global requested
                requested += 1
                if requested % checkpoint == 0:
                    persist()
            started = time.perf_counter()
            with patch.object(cache, 'save', side_effect=checkpoint_save):
                summary = scanner.scan_paths(files[:count], recursive=False)
            if requested % checkpoint:
                persist()
            elapsed = time.perf_counter() - started
            observed = [verdict(item) for item in summary.findings]
            if reference is None:
                reference = observed
            assert observed == reference
            assert summary.scanned_count == count and not summary.cancelled
            assert len(ScanCache(cache.path).records) == count
            row = {'files': count, 'checkpoint_files': checkpoint, 'seconds': round(elapsed, 3),
                   'cache_writes': writes, 'cache_write_seconds': round(write_seconds, 3), 'verdict_parity': True}
            results['cache'].append(row)
            print(json.dumps(row), flush=True)
        # Exercise exactly the ingestion method called synchronously by the UI.
        workspace = WorkspaceStore(root / f'workspace-{count}.json')
        started = time.perf_counter()
        workspace.ingest_scan(summary, scan_scope='folder')
        row = {'files': count, 'seconds': round(time.perf_counter() - started, 3),
               'evidence_records': len(workspace.evidence), 'links': len(workspace.links)}
        results['ingestion'].append(row)
        print(json.dumps(row), flush=True)

    # Fixed Windows binaries are inspected read-only, never launched.
    system32 = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32'
    binaries = [system32 / name for name in ('where.exe', 'whoami.exe', 'cmd.exe', 'findstr.exe',
                                            'sort.exe', 'tasklist.exe', 'ipconfig.exe', 'hostname.exe')]
    binaries = [path for path in binaries if path.is_file()]
    reference = None
    # Reverse the ordering in trial two to expose warm-file-cache bias.
    for trial, ordering in enumerate(((1, 4), (4, 1)), start=1):
        for workers in ordering:
            local = threading.local()
            def inspect(path):
                if not hasattr(local, 'scanner'):
                    local.scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False),
                                                       cache=ScanCache(root / f'unused-{threading.get_ident()}.json'))
                return local.scanner.scan_file(path)
            started = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as pool:
                findings = list(pool.map(inspect, binaries))
            elapsed = time.perf_counter() - started
            observed = [verdict(item) for item in findings]
            if reference is None:
                reference = observed
            assert observed == reference
            row = {'trial': trial, 'workers': workers, 'files': len(binaries),
                   'seconds': round(elapsed, 3), 'verdict_parity': True}
            results['signature_workers'].append(row)
            print(json.dumps(row), flush=True)

(OUT / 'measurements.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
