"""Measure the shipped scanner paths, with fresh isolated caches."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.cache import ScanCache
from ironshield.scanner import MalwareRiskScanner, ScannerConfig

OUT = ROOT / 'validation/scan-performance-2026-09-22'
OUT.mkdir(parents=True, exist_ok=True)
measurements = []
def verdicts(summary):
    return [(f.path, f.sha256, f.risk_score, f.reason_summary, f.inspection_status, f.signature_status)
            for f in summary.findings]

with tempfile.TemporaryDirectory(prefix='ironshield-scan-timing-') as tmp:
    root = Path(tmp)
    files = [root / f'ordinary-{i}.txt' for i in range(500)]
    for i, file in enumerate(files):
        file.write_text(f'Ordinary benchmark document number {i}.\n' * 32)
    system = Path(os.environ['SystemRoot']) / 'System32'
    binaries = [system / name for name in ('where.exe', 'whoami.exe', 'cmd.exe', 'findstr.exe',
                                          'sort.exe', 'tasklist.exe', 'ipconfig.exe', 'hostname.exe')]
    for label, paths in (('500 ordinary files', files), ('8 Windows executables', binaries)):
        reference = None
        for trial, ordering in enumerate(((1, 4), (4, 1)), 1):
            for workers in ordering:
                cache = ScanCache(root / f'cache-{label[:3]}-{trial}-{workers}.json')
                scanner = MalwareRiskScanner(ScannerConfig(), cache=cache, max_workers=workers)
                started = time.perf_counter()
                result = scanner.scan_paths(paths, recursive=False)
                elapsed = time.perf_counter() - started
                current = verdicts(result)
                if reference is None:
                    reference = current
                assert current == reference
                assert result.scanned_count == len(paths) and not result.cancelled
                row = {'sample': label, 'trial': trial, 'workers': workers,
                       'seconds': round(elapsed, 3), 'verdict_parity': True}
                measurements.append(row)
                print(json.dumps(row), flush=True)
(OUT / 'scanner-timing.json').write_text(json.dumps(measurements, indent=2), encoding='utf-8')
