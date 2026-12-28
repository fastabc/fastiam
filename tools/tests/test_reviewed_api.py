import copy
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import reviewed_api as gate


class ReviewedAPITest(unittest.TestCase):
    def setUp(self):
        self.policy = copy.deepcopy(gate.POLICY)
        p = self.policy
        self.sha = 'a' * 40
        self.report = {k: p[k] for k in ('tool', 'policy_blob', 'base_version', 'candidate_version')}
        self.report.update(scope='frozen-public-go-api-native', cgo=False, results=[])
        for d, old in p['baseline_commits'].items():
            row = dict(directory=d, module=gate.ROOT if d == '.' else f'{gate.ROOT}/{d}',
                       baseline_commit=old, candidate_commit=self.sha, base_version='v0.3.1',
                       candidate_version='v0.3.5', status='checked', compatible=d != '.')
            if d == '.':
                row['changes'] = '\n'.join(h + ':\n' + '\n'.join('- ' + a for a in changes)
                                             for h, changes in p['root_changes'].items())
            self.report['results'].append(row)

    def validate(self, r):
        gate.check(r, self.policy, self.sha, 'v0.3.1', 'v0.3.5')

    def test_exact_reviewed_report(self):
        self.validate(self.report)

    def test_metadata_and_cohort_fail_closed(self):
        for field in ('tool', 'policy_blob', 'scope', 'cgo', 'base_version', 'candidate_version'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.validate(dict(self.report, **{field: 'wrong'}))
        rows = self.report['results']
        for new in (rows[:1], rows + [rows[1]], rows[:-1] + [rows[0]]):
            with self.assertRaises(ValueError):
                self.validate(dict(self.report, results=new))
        for i, k, bad in ((0, 'compatible', True), (0, 'status', 'skipped_pin_only'),
                          (1, 'status', 'new'), (3, 'module', 'other'),
                          (3, 'baseline_commit', self.sha), (3, 'candidate_commit', 'b' * 40),
                          (2, 'base_version', 'none'), (2, 'candidate_version', 'v0.3.6'),
                          (1, 'changes', 'Compatible changes:\n- Func: added')):
            with self.subTest(k=k, i=i), self.assertRaises(ValueError):
                r = copy.deepcopy(self.report)
                r['results'][i][k] = bad
                self.validate(r)

    def test_unreviewed_difference_in_either_direction_fails(self):
        r = copy.deepcopy(self.report)
        root = r['results'][0]
        orig = root['changes']
        for delta in (orig + '\n- Surprise: added', orig + '\n- Runtime.Identity: added',
                      orig.replace('- Runtime.Identity: added\n', ''),
                      orig.replace('- Runtime.IAM: removed', '- Other: removed'),
                      orig.replace('Compatible changes:', 'Future report format:')):
            with self.assertRaises(ValueError):
                root['changes'] = delta
                self.validate(r)

    def test_native_error_never_becomes_reviewed_success(self):
        args = ['fastrelease', 'api-check', '--base', 'v0.3.1', '--version', 'v0.3.5']
        for status, stderr in ((1, b'tool failed'), (0, b''), (2, gate.REJECTED.encode())):
            with patch.object(subprocess, 'check_output', return_value=self.sha), \
                 patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess(args, status, b'', stderr)), \
                 self.assertRaises(ValueError):
                gate.run(args)
        with self.assertRaises(ValueError):
            gate.run(['fastrelease', '--base', 'none', '--version', 'v0.3.5'])

    def test_future_candidate_keeps_native_failure(self):
        args = ['fastrelease', 'api-check', '--base', 'v0.3.5', '--version', 'v0.3.6']
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess(args, 13)) as run:
            self.assertEqual(gate.run(args), 13)
            run.assert_called_once_with(args, check=False)
