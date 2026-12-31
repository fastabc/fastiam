import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import reviewed_api as gate


def _format_changes(groups):
    return '\n'.join(h + ':\n' + '\n'.join('- ' + a for a in items)
                     for h, items in groups.items())


class ReviewedAPITest(unittest.TestCase):
    def setUp(self):
        self.policy = copy.deepcopy(gate.POLICY)
        p = self.policy
        self.sha = 'a' * 40
        self.report = {k: p[k] for k in ('tool', 'policy_blob', 'base_version', 'candidate_version')}
        self.report.update(scope='frozen-public-go-api-native', cgo=False, results=[])
        for d, old in p['baseline_commits'].items():
            mc = p['module_changes'].get(d)
            row = dict(directory=d, module=gate.ROOT if d == '.' else f'{gate.ROOT}/{d}',
                       baseline_commit=old, candidate_commit=self.sha, base_version='v0.3.5',
                       candidate_version='v0.3.7', status='checked', compatible=mc is None)
            if mc is not None:
                row['changes'] = _format_changes(mc)
            self.report['results'].append(row)
        for d in p['new_modules']:
            self.report['results'].append(dict(
                directory=d, module=f'{gate.ROOT}/{d}',
                candidate_commit=self.sha, candidate_version='v0.3.7',
                status='new', compatible=True))

    def validate(self, r):
        gate.check(r, self.policy, self.sha, 'v0.3.5', 'v0.3.7')

    def test_exact_reviewed_report(self):
        self.validate(self.report)

    def test_metadata_and_cohort_fail_closed(self):
        for field in ('tool', 'policy_blob', 'scope', 'cgo', 'base_version', 'candidate_version'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.validate(dict(self.report, **{field: 'wrong'}))
        rows = self.report['results']
        for new in (rows[:1], rows + [rows[1]], rows[:-1]):
            with self.assertRaises(ValueError):
                self.validate(dict(self.report, results=new))
        for i, k, bad in ((0, 'compatible', True), (0, 'status', 'skipped_pin_only'),
                          (1, 'status', 'new'), (3, 'module', 'other'),
                          (3, 'baseline_commit', self.sha), (3, 'candidate_commit', 'b' * 40),
                          (2, 'base_version', 'none'), (2, 'candidate_version', 'v0.3.8'),
                          (1, 'changes', 'Compatible changes:\n- Func: added'),
                          (7, 'status', 'checked'), (7, 'changes', 'Compatible changes:\n- X: added'),
                          (7, 'compatible', False), (7, 'baseline_commit', self.sha)):
            with self.subTest(k=k, i=i), self.assertRaises(ValueError):
                r = copy.deepcopy(self.report)
                r['results'][i][k] = bad
                self.validate(r)

    def test_unreviewed_difference_in_either_direction_fails(self):
        r = copy.deepcopy(self.report)
        root = r['results'][0]
        orig = root['changes']
        for delta in (orig + '\n- Surprise: added', orig + '\n- ./authkit/ipfilter.NewFromPrefixes: added',
                      orig.replace('- ./authkit/ipfilter.NewFromPrefixes: added\n', ''),
                      orig.replace('- ./domain.NormalizeIP: removed', '- ./domain.Other: removed'),
                      orig.replace('Compatible changes:', 'Future report format:')):
            with self.assertRaises(ValueError):
                root['changes'] = delta
                self.validate(r)

    def test_native_error_never_becomes_reviewed_success(self):
        args = ['fastrelease', 'api-check', '--base', 'v0.3.5', '--version', 'v0.3.7']
        for status, stderr in ((1, b'tool failed'), (0, b''), (2, gate.REJECTED.encode())):
            with patch.object(subprocess, 'check_output', return_value=self.sha), \
                 patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess(args, status, b'', stderr)), \
                 self.assertRaises(ValueError):
                gate.run(args)
        with self.assertRaises(ValueError):
            gate.run(['fastrelease', '--base', 'none', '--version', 'v0.3.7'])

    def test_staged_workflow_uses_historical_cohort_for_new_modules(self):
        root = Path(__file__).resolve().parents[2]
        prior = sorted(self.policy['baseline_commits'])
        expected = sorted(prior + self.policy['new_modules'])
        with tempfile.TemporaryDirectory() as temp:
            baseline = Path(temp) / 'baseline.json'
            baseline.write_text(json.dumps({'targets': prior}))

            def accepts(report):
                result = subprocess.run(
                    ['jq', '-e', '--arg', 'sha', self.sha, '--arg', 'base', 'v0.3.5',
                     '--arg', 'version', 'v0.3.7', '--argjson', 'expected', json.dumps(expected),
                     '--slurpfile', 'baseline', str(baseline), '-f', str(root / 'tools/staged-api-report.jq')],
                    input=json.dumps(report), text=True, capture_output=True)
                self.assertIn(result.returncode, (0, 1), result.stderr)
                return result.returncode == 0

            self.assertTrue(accepts(self.report))
            for directory, changes in (
                ('.', {'status': 'new', 'compatible': True}),
                ('authkit/geo', {'status': 'checked'}),
                ('authkit/geo', {'baseline_commit': self.sha}),
                ('authkit/geo', {'changes': 'unexpected'}),
                ('authkit/geo', {'candidate_version': 'v0.3.8'}),
            ):
                with self.subTest(directory=directory, changes=changes):
                    report = copy.deepcopy(self.report)
                    next(row for row in report['results'] if row['directory'] == directory).update(changes)
                    self.assertFalse(accepts(report))

    def test_candidate_and_subsequent_version_choose_distinct_baselines(self):
        root = Path(__file__).resolve().parents[2]
        for version, base in [('v0.3.7', 'v0.3.5'), ('v0.4.0', 'v0.3.7'), ('v0.4.1', 'v0.4.0')]:
            with self.subTest(version=version):
                preview = subprocess.check_output(
                    ['make', '-sn', 'fastrelease-api-check', 'API_PREFETCH=1', 'VERSION=' + version],
                    cwd=root, text=True)
                self.assertEqual(preview.count('--base "' + base + '"'), 2)

    def test_future_candidate_keeps_native_failure(self):
        args = ['fastrelease', 'api-check', '--base', 'v0.3.7', '--version', 'v0.3.8']
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess(args, 13)) as run:
            self.assertEqual(gate.run(args), 13)
            run.assert_called_once_with(args, check=False)
