"""Check both packaged entry points on a created harmless file, then refresh evidence."""
import json
import argparse
import os
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.policy import PilotPolicy


def main():
    work = ROOT / 'build/defender-followup'
    parser = argparse.ArgumentParser()
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'validation/defender-followup')
    args = parser.parse_args()
    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    target = work / 'ordinary.txt'
    source = json.loads((output_dir / 'live-source.json').read_text(encoding='utf-8'))
    audit_path = work / 'audit-policy.json'
    audit_path.write_text(json.dumps(PilotPolicy(mode='audit', managed=True, remediation_enabled=False,
                                               allowlist_changes_enabled=False).to_dict()))
    evidence = {}
    for executable in ('IronShieldCLI.exe', 'IronShield.exe'):
        home = work / (executable + '-' + uuid.uuid4().hex)
        env = dict(os.environ, IRONSHIELD_HOME=str(home))
        exe = ROOT / 'dist/scanner-accuracy/IronShield' / executable

        def run(label, args, expected=0):
            output = output_dir / f'{executable}-{label}.json'
            process = subprocess.run([str(exe), *args, '--output', str(output)], env=env,
                                     capture_output=True, text=True, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
            assert process.returncode == expected, (label, process.returncode, process.stdout, process.stderr)
            return json.loads(output.read_text(encoding='utf-8'))

        original = run('live', ['check-file', str(target)])
        assert original['defender']['command_completed'] and original['file_state'] == 'unchanged'
        for field in ('sha256', 'risk_score', 'reasons', 'inspection_status', 'verdict'):
            assert original['ironshield'][field] == source['ironshield'][field]
        original_path = home / 'joint-checks' / (original['id'] + '.json')
        original_bytes = original_path.read_bytes()
        refreshed = run('refresh', ['refresh-check', original['id']])
        assert refreshed['revision'] == 1 and refreshed['refresh_status'] == 'completed'
        assert refreshed['started_at'] == original['started_at'] and refreshed['finished_at'] == original['finished_at']
        assert refreshed['file_state'] == 'unchanged' and refreshed['ironshield'] == original['ironshield']
        audit_refresh = run('audit-refresh', ['--policy', str(audit_path), 'refresh-check', original['id']])
        assert audit_refresh['revision'] == 2 and audit_refresh['refresh_status'] == 'completed'
        assert original_path.read_bytes() == original_bytes
        audit = run('audit-check', ['--policy', str(audit_path), 'check-file', str(target)], 6)
        assert not audit['defender']['scan_requested'] and audit['defender']['status'] == 'policy_blocked'
        workspace = json.loads((home / 'workspace.json').read_text(encoding='utf-8'))
        runs = [r for r in workspace['runs'] if r['kind'] == 'joint_check']
        assert len(runs) == 4
        assert not workspace['triage']
        assert not any(r['metadata']['health_freshness_eligible'] for r in runs)
        evidence[executable] = {'original': original['id'], 'refresh_revision': refreshed['revision'],
                               'audit_refresh_revision': audit_refresh['revision'], 'original_preserved': True,
                               'static_matches_source': True, 'review_runs': len(runs),
                               'coverage': refreshed['defender']['path_coverage_after'],
                               'real_time_protection': refreshed['defender']['state_after']['RealTimeProtectionEnabled']}
    (output_dir / 'package-smoke.json').write_text(json.dumps(evidence, indent=2), encoding='utf-8')
    print('Both packaged entry points: harmless live check, refresh, audit refresh, audit scan refusal, immutable original, source parity and workspace evidence verified.')


if __name__ == '__main__':
    main()
