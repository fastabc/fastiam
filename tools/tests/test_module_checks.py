from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from tools import module_checks as gate


class ModuleChecksTests(unittest.TestCase):
    module = "github.com/fastabc/fastiam"

    def fixture(self, pin=gate.PREVIOUS):
        policy = {"module": self.module, "roles": {d: "sdk" for d in gate.SDK_DEPS}}
        paths = {d: self.module + ("/" + d if d != "." else "") for d in policy["roles"]}
        manifests = {}
        for d, deps in gate.SDK_DEPS.items():
            manifests[d] = {"Module": {"Path": paths[d]},
                            "Go": "1.26.0",
                            "Require": [{"Path": paths[dep], "Version": pin} for dep in sorted(deps)]}
        return policy, manifests

    def test_stage_requires_entire_cohort_and_exact_graph(self):
        policy, manifests = self.fixture()
        self.assertEqual(gate.stage(gate.CANDIDATE, policy, manifests), "root-wire-first")
        policy, manifests = self.fixture(gate.CANDIDATE)
        self.assertEqual(gate.stage(gate.CANDIDATE, policy, manifests), "all-published-pins")
        manifests["authkit/geo"]["Require"][0]["Version"] = gate.PREVIOUS
        with self.assertRaises(ValueError):
            gate.stage(gate.CANDIDATE, policy, manifests)
        policy, manifests = self.fixture()
        manifests["sdk/pdpclient"]["Require"] = []
        with self.assertRaises(ValueError):
            gate.stage(gate.CANDIDATE, policy, manifests)
        policy, manifests = self.fixture()
        manifests["authkit/geo"]["Replace"] = [{}]
        with self.assertRaises(ValueError):
            gate.stage(gate.CANDIDATE, policy, manifests)
        policy, manifests = self.fixture()
        manifests["."]["Go"] = "1.25.0"
        with self.assertRaises(ValueError):
            gate.stage(gate.CANDIDATE, policy, manifests)
        policy, manifests = self.fixture("v0.3.4")
        with self.assertRaises(ValueError):
            gate.stage(gate.CANDIDATE, policy, manifests)

    def lanes(self, version, pin, mode, minimum=False):
        root = Path("/repo")
        policy, manifests = self.fixture(pin)
        with patch.object(gate, "load", return_value=(policy, manifests)), \
             patch.object(subprocess, "check_output", return_value="go1.26.0\n"), \
             patch.object(subprocess, "run") as run, patch.object(gate.source_go, "run") as source:
            gate.run("go", version, mode, root=root, minimum=minimum)
            pinned = [c.kwargs["cwd"].relative_to(root).as_posix() for c in run.call_args_list if c.args[0][1] == "test"]
            overlaid = [c.args[0] for c in source.call_args_list]
            self.assertEqual(len(pinned), len(set(pinned)))
            self.assertEqual(len(overlaid), len(set(overlaid)))
            return set(pinned), set(overlaid)

    def test_stage_one_full_native_coverage(self):
        pinned, source = self.lanes(gate.CANDIDATE, gate.PREVIOUS, "native")
        all_sdk = set(gate.SDK_DEPS)
        self.assertEqual(pinned, all_sdk)
        self.assertEqual(source, all_sdk - {"."})
        self.assertEqual(self.lanes(gate.CANDIDATE, gate.PREVIOUS, "pinned"),
                         (all_sdk, set()))

    def test_stage_two_and_future_never_substitute(self):
        all_sdk = set(gate.SDK_DEPS)
        for version, pin in [(gate.CANDIDATE, gate.CANDIDATE), ("v0.5.0", gate.CANDIDATE)]:
            with self.subTest(version=version):
                self.assertEqual(self.lanes(version, pin, "native"), (all_sdk, all_sdk - {"."}))
                self.assertEqual(self.lanes(version, pin, "pinned"), (all_sdk, set()))

    def test_exact_floor_coverage(self):
        self.assertEqual(self.lanes(gate.CANDIDATE, gate.PREVIOUS, "native", minimum=True),
                         (set(gate.SDK_DEPS), set(gate.SDK_DEPS) - {"."}))
        self.assertEqual(self.lanes(gate.CANDIDATE, gate.CANDIDATE, "native", minimum=True),
                         (set(gate.SDK_DEPS), set(gate.SDK_DEPS) - {"."}))
