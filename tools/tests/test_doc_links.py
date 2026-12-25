from contextlib import redirect_stderr
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import doc_links


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class DocLinksTest(unittest.TestCase):
    def test_valid_links_anchors_and_code_ignoring(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "guide.md").write_text(
                "# `FastIAM` Guide!\n\n"
                "## Section\n\n"
                "## Section\n\n"
                '<a id="custom-anchor"></a>\n'
                "[back](../README.md#overview)\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "# Overview\n\n"
                "See [guide](docs/guide.md#fastiam-guide), "
                "[dup](docs/guide.md#section-1), "
                "[html](docs/guide.md#custom-anchor), "
                "[ext](https://example.com/missing.md).\n\n"
                "Inline `[ignored](missing.md)`.\n\n"
                "```md\n"
                "[fenced](also-missing.md)\n"
                "```\n",
                encoding="utf-8",
            )
            self.assertEqual(list(doc_links.missing_links(root, ["README.md", "docs/guide.md"])), [])

    def test_missing_file_and_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "# Intro\n\n"
                "[bad file](missing.md)\n"
                "[bad anchor](#nonexistent)\n",
                encoding="utf-8",
            )
            errors = list(doc_links.missing_links(root, ["README.md"]))
            self.assertEqual(
                errors,
                [
                    "README.md: missing missing.md",
                    "README.md: missing anchor #nonexistent",
                ],
            )

    def test_git_discovery_excludes_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git(root, "init", "-q")
            (root / "docs" / "archive").mkdir(parents=True)
            (root / "README.md").write_text("# Root\n\nSee [self](#root).\n", encoding="utf-8")
            (root / "docs" / "archive" / "old.md").write_text("[broken](nope.md)\n", encoding="utf-8")
            self.assertFalse(doc_links.check(root, []))
            (root / "README.md").write_text("# Root\n\nSee [broken](missing.md).\n", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertTrue(doc_links.check(root, []))
            self.assertIn("README.md: missing missing.md", stderr.getvalue())
