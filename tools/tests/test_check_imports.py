import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHECK_IMPORTS = ROOT / "tools" / "check-imports.go"


def init_repo(root: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / "tools").mkdir(exist_ok=True)
    shutil.copy2(CHECK_IMPORTS, root / "tools" / "check-imports.go")


def run_check(root: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off")
    go_bin = os.environ.get("GO", "go")
    return subprocess.run(
        [go_bin, "run", "tools/check-imports.go"],
        cwd=root,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class CheckImportsTest(unittest.TestCase):
    def test_allows_same_module_internal_and_rejects_cross_module_internal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_repo(root)
            (root / "go.mod").write_text("module example.org/app\n\ngo 1.25.0\n", encoding="utf-8")
            (root / "internal" / "secret").mkdir(parents=True)
            (root / "internal" / "secret" / "secret.go").write_text("package secret\n", encoding="utf-8")
            (root / "app.go").write_text(
                'package app\n\nimport _ "example.org/app/internal/secret"\n',
                encoding="utf-8",
            )
            (root / "sub").mkdir()
            (root / "sub" / "go.mod").write_text("module example.org/app/sub\n\ngo 1.25.0\n", encoding="utf-8")
            (root / "sub" / "sub.go").write_text("package sub\n", encoding="utf-8")

            ok = run_check(root)
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # Even behind another OS build tag, cross-module internal imports must fail.
            (root / "sub" / "win.go").write_text(
                '//go:build windows\n\npackage sub\n\nimport _ "example.org/app/internal/secret"\n',
                encoding="utf-8",
            )
            bad = run_check(root)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("sub imports cross-module internal: example.org/app/internal/secret", bad.stderr)

    def test_rejects_module_path_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_repo(root)
            (root / "go.mod").write_text("module example.org/app\n\ngo 1.25.0\n", encoding="utf-8")
            (root / "sub").mkdir()
            (root / "sub" / "go.mod").write_text("module example.org/wrong/sub\n\ngo 1.25.0\n", encoding="utf-8")
            bad = run_check(root)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("module path mismatch", bad.stderr)
