import json
import subprocess
import unittest
from unittest.mock import patch

from tools import grpc_cohort as gate


class GRPCCohortTests(unittest.TestCase):
    def manifest(self, root, wire, **extra):
        return json.dumps({"Module": {"Path": gate.ROOT + "/" + gate.DIR},
                           "Require": [{"Path": gate.ROOT, "Version": root},
                                       {"Path": gate.WIRE, "Version": wire}], **extra})

    def pins(self, doc, release=""):
        with patch.object(subprocess, "check_output", return_value=doc), patch.object(gate, "execute") as run:
            gate.check_pins("go", ".", {}, release)
            return run.call_count

    def test_source_stage_and_real_pins(self):
        with self.assertRaises(ValueError):
            self.pins(self.manifest("v0.3.5", "v0.3.5"))
        for version in ("v0.3.7", "v0.4.0"):
            self.assertEqual(self.pins(self.manifest(version, version)), 1)
            self.assertEqual(self.pins(self.manifest(version, version), version), 1)

    def test_wrong_or_replaced_cohorts_fail_closed(self):
        for doc, tag in [(self.manifest("v0.3.7", "v0.3.5"), ""),
                         (self.manifest("v0.3.5", "v0.3.5"), "v0.3.7"),
                         (self.manifest("v0.3.4", "v0.3.4"), ""),
                         (self.manifest("v0.3.7", "v0.3.7", Replace=[{}]), "")]:
            with self.subTest(doc=doc, tag=tag), self.assertRaises(ValueError):
                self.pins(doc, tag)

    def test_missing_named_test_fails_even_on_zero_exit(self):
        passed_package = b'{"Action":"pass","Package":"p"}\n'
        rejection = subprocess.CalledProcessError(1, "assert-tests")
        with patch.object(subprocess, "run", side_effect=[subprocess.CompletedProcess([], 0, passed_package), rejection]) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                gate.execute("go", ".", {})
            check = run.call_args
            self.assertEqual(check.args[0][-4:], ["--profile", "grpc", "--input", "-"])
            self.assertEqual(check.kwargs["input"], passed_package)

    def test_archive_verified_before_test(self):
        with patch.object(subprocess, "check_output", return_value=b'{}'), patch.object(gate, "check_pins") as pins:
            gate.published("v0.3.5")  # Old archives do not claim to implement this contract.
            with self.assertRaisesRegex(ValueError, "archive identity"):
                gate.published("v0.3.7")
            pins.assert_not_called()
        archive = {"Path": gate.ROOT + "/" + gate.DIR, "Version": "v0.3.7", "Sum": "h1:fixture", "Dir": "/fixture"}
        with patch.object(subprocess, "check_output", return_value=json.dumps(archive)) as download, patch.object(gate, "check_pins") as pins:
            gate.published("v0.3.7")
            self.assertEqual(download.call_args.kwargs["env"]["GOSUMDB"], "sum.golang.org")
            self.assertEqual(pins.call_args.kwargs["published"], "v0.3.7")
