import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import source_go


class SourceGoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.module = self.root / "adapter"
        self.module.mkdir()
        (self.root / "tools").mkdir()
        p = {"module": "example.org/fastiam", "roles": {".": "sdk", "adapter": "sdk", "fixture": "test"}}
        (self.root / "tools/release-policy.json").write_text(json.dumps(p))
        self.mod = self.module / "go.mod"
        self.sum = self.module / "go.sum"
        self.mod.write_text("module example.org/fastiam/adapter\n")
        self.sum.write_text("preserved\n")

    def test_overlay_is_temporary_and_readonly_after_preparation(self):
        manifests, calls = [], []
        def observe(argv, **kw):
            manifest = Path(next(v.split("=", 1)[1] for v in argv if v.startswith("-modfile=")))
            manifests.append(manifest)
            calls.append(argv[1])
            self.assertEqual(kw["cwd"], self.module.resolve())
            self.assertEqual(kw["env"]["GOWORK"], "off")
            self.assertEqual(kw["env"]["GOTOOLCHAIN"], "local")
            self.assertNotEqual(manifest.parent, self.module)
            self.assertEqual(manifest.with_suffix(".sum").read_text(), "preserved\n")
            if "edit" in argv:
                self.assertEqual([v for v in argv if v.startswith("-replace=")],
                                 [f"-replace=example.org/fastiam={self.root.resolve()}"])
                manifest.write_text("overlay only\n")
            if argv[1] in {"vet", "test"}:
                self.assertIn("-mod=readonly", argv)
        with patch.object(subprocess, "run", side_effect=observe):
            source_go.run("adapter", "check", [], "go", self.root)
        self.assertEqual(calls, ["mod", "mod", "vet", "test"])
        self.assertEqual(len(set(manifests)), 1)
        self.assertFalse(manifests[0].exists())
        self.assertEqual(self.mod.read_text(), "module example.org/fastiam/adapter\n")
        self.assertEqual(self.sum.read_text(), "preserved\n")

    def test_refuses_target_outside_inventory(self):
        with self.assertRaises(ValueError):
            source_go.run("../", "test", ["./..."], "go", self.root)
