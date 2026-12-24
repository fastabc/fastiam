"""Read-only plan and exact-version notes tests, using isolated local Git refs."""

from pathlib import Path
import shutil
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release
from test_inventory import RepoFixture, VERSION


class NotesTest(unittest.TestCase):
    def test_exact_and_fenced_headings(self):
        text = """# Changelog

## [Unreleased]

```md
## [v0.2.0]
fake
```

## [v0.2.0] — 2026-12-25

- Real SDK note.

~~~
## [v1.0.0]
~~~

## [v0.1.0]
Old
"""
        result = release.extract_notes(text, VERSION)
        self.assertIn("Real SDK note", result)
        self.assertNotIn("fake", result)
        self.assertNotIn("Old", result)

    def test_manual_guidance_exact_refspec_and_no_mutation(self):
        entry = {"tag": "coord/redis/v0.2.0", "manifest_ready": True, "manifest_error": None,
                 "tag_state": "not-present"}
        status = {"identity_ok": True, "ssh_signed": True, "signature_verified": True}
        sha = "a" * 40
        preview = release.manual_guidance(entry, sha, frozen=True, clean=True,
                                          commit_status=status, remote="fixture")
        self.assertFalse(preview["automatic_mutation_supported"])
        self.assertTrue(preview["external_evidence_unverified"])
        self.assertEqual(preview["manual_commands_after_evidence_and_approval"][-1], [
            "git", "push", "--atomic", "--no-follow-tags", "fixture",
            "refs/tags/coord/redis/v0.2.0:refs/tags/coord/redis/v0.2.0",
        ])
        self.assertEqual(preview["manual_commands_after_evidence_and_approval"][0][-2:],
                         ["coord/redis/v0.2.0", sha])
        for state in ("matching-remote-tag", "remote-tag-needs-local-verification"):
            entry["tag_state"] = state
            commands = release.manual_guidance(entry, sha, frozen=True, clean=True,
                         commit_status=status, remote="fixture")["manual_commands_after_evidence_and_approval"]
            self.assertFalse(any(c[:2] in (["git", "tag"], ["git", "push"]) for c in commands))

    def test_missing_duplicate_and_empty_notes(self):
        cases = (
            ("## v0.2.0\n- Not bracketed", "unique"),
            ("## [v0.2.0]\n- One\n## [v0.2.0]\n- Two", "unique"),
            ("## [v0.2.0]\n\n<!-- TODO -->\n### Empty subsection\n", "empty"),
            ("## [v0.2.0]\n```\n\n```\n", "empty"),
            ("## [v0.2.0]\n- Valid?\n## v0.2.0\n- Duplicate!", "unique"),
            ("## [Unreleased]\n- Later", "unique"),
        )
        for text, message in cases:
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                release.extract_notes(text, VERSION)
        with self.assertRaises(ValueError):
            release.extract_notes("## [Unreleased]\nNever publish", "Unreleased")


class ReleaseTest(RepoFixture):
    def bare_remote(self):
        path = Path(self.tmp.name) / "remote.git"
        subprocess.run(["git", "init", "--bare", "-q", str(path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.git("remote", "add", "fixture", str(path))
        return path

    def refs(self, bare=None):
        command = ["git", "for-each-ref", "--format=%(refname) %(objectname)"]
        if bare is not None:
            command.insert(1, f"--git-dir={bare}")
        return subprocess.check_output(command, cwd=self.root, text=True)

    def test_preview_read_only_and_phased_manifest_progress(self):
        before = self.refs()
        result = release.plan(self.root, VERSION)
        self.assertEqual(result["release_title"], f"{VERSION} (SDK)")
        self.assertTrue(result["latest"])
        self.assertEqual(result["snapshot"], "commit")
        self.assertFalse(result["remote_checked"])
        self.assertFalse(result["write_operations"])
        self.assertEqual(len(result["modules"]), 7)
        ready = {r["dir"] for r in result["modules"] if r["manifest_ready"]}
        self.assertEqual(ready, {".", "api/gen/authzv1"})
        self.assertTrue(all(not r["published_consumer_verified"] and not r["ci_verified"] for r in result["modules"]))
        self.assertFalse(result["commit_preflight"]["signature_verified"])
        self.assertEqual(before, self.refs())
        self.assertEqual("", self.git("status", "--porcelain=v1"))

    def test_ref_notes_not_dirty_worktree(self):
        p = self.root / "CHANGELOG.md"
        p.write_text("# Changelog\n\n## [v0.2.0]\n- Worktree candidate.\n", encoding="utf-8")
        self.assertIn("SDK note", release.notes(self.root, VERSION, "HEAD"))
        self.assertIn("Worktree candidate", release.plan(self.root, VERSION)["notes"])
        self.assertEqual(release.plan(self.root, VERSION)["snapshot"], "unfrozen worktree")
        self.assertEqual(release.plan(self.root, VERSION, ref="HEAD")["snapshot"], "commit")

    def test_unknown_sdk_or_missing_fixture_stops_plan(self):
        self.mod("new/extra/sdk")
        before = self.refs()
        with self.assertRaisesRegex(ValueError, "fixture inventory mismatch"):
            release.plan(self.root, VERSION)
        (self.root / "new/extra/sdk/go.mod").unlink()
        (self.root / "tools/testdata/root_test.go").unlink()
        with self.assertRaisesRegex(ValueError, "fixture unavailable"):
            release.plan(self.root, VERSION)
        self.assertEqual(before, self.refs())

    def test_remote_failure_not_absence(self):
        self.git("remote", "add", "missing", str(Path(self.tmp.name) / "not-a-repo"))
        before = self.refs()
        with self.assertRaisesRegex(ValueError, "remote tag query failed"):
            release.plan(self.root, VERSION, remote="missing")
        self.assertEqual(before, self.refs())

    def test_remote_conflicting_tag_stops_without_modification(self):
        bare = self.bare_remote()
        tagref = "refs/tags/" + VERSION
        self.git("tag", "-a", "-m", "fixture old tag", VERSION)
        self.git("push", "--no-follow-tags", "fixture", tagref + ":" + tagref)
        # Only synthetic local refs are changed; the public-like fixture remote
        # remains immutable, so the read-only plan must stop on the mismatch.
        self.git("tag", "-d", VERSION)
        self.git("commit", "--allow-empty", "-qm", "different fixture commit")
        self.git("tag", "-a", "-m", "fixture competing tag", VERSION)
        local, remote = self.refs(), self.refs(bare)
        with self.assertRaisesRegex(ValueError, "local and remote tag object/commit differ"):
            release.plan(self.root, VERSION, remote="fixture")
        self.assertEqual(local, self.refs())
        self.assertEqual(remote, self.refs(bare))

    def test_remote_only_is_not_verified(self):
        bare = self.bare_remote()
        tagref = "refs/tags/" + VERSION
        self.git("tag", "-a", "-m", "fixture remote-only tag", VERSION)
        self.git("push", "--no-follow-tags", "fixture", tagref + ":" + tagref)
        self.git("tag", "-d", VERSION)
        local, remote = self.refs(), self.refs(bare)
        result = release.plan(self.root, VERSION, target=".", remote="fixture")
        root = next(r for r in result["modules"] if r["dir"] == ".")
        self.assertEqual(root["tag_state"], "remote-tag-needs-local-verification")
        self.assertFalse(root["published_consumer_verified"])
        self.assertEqual(local, self.refs())
        self.assertEqual(remote, self.refs(bare))

    @unittest.skipUnless(shutil.which("ssh-keygen"), "SSH fixture signer unavailable")
    def test_matching_signed_tag_resumes_verification_only(self):
        bare = self.bare_remote()
        key = Path(self.tmp.name) / "fixture_ed25519"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        allowed = Path(self.tmp.name) / "allowed_signers"
        allowed.write_text("fixture@example.test " + key.with_suffix(".pub").read_text(), encoding="utf-8")
        self.git("config", "gpg.format", "ssh")
        self.git("config", "gpg.ssh.allowedSignersFile", str(allowed))
        self.git("config", "user.signingkey", str(key))
        self.git("tag", "-s", "-m", "synthetic signed SDK tag", VERSION)
        tagref = "refs/tags/" + VERSION
        self.git("push", "--no-follow-tags", "fixture", tagref + ":" + tagref)
        local, remote = self.refs(), self.refs(bare)
        result = release.plan(self.root, VERSION, target=".", remote="fixture")
        root = next(r for r in result["modules"] if r["dir"] == ".")
        self.assertEqual(root["tag_state"], "matching-remote-tag")
        self.assertEqual(root["local_tag"], root["remote_tag"])
        self.assertFalse(root["published_consumer_verified"])
        self.assertFalse(root["ci_verified"])
        self.assertFalse(root["tag_commit_preflight"]["signature_verified"])
        self.git("commit", "--allow-empty", "-qm", "another phase")
        with self.assertRaisesRegex(ValueError, "another commit"):
            release.plan(self.root, VERSION, target=".", remote="fixture")
        # An earlier, legitimately different target commit is not forced to
        # match the latest phase. Its original ref can still be inspected.
        self.assertEqual("matching-remote-tag", release.plan(self.root, VERSION, target=".", ref=VERSION,
                         remote="fixture")["modules"][0]["tag_state"])
        self.assertEqual(remote, self.refs(bare))
        self.assertEqual(local.splitlines()[-1], self.refs().splitlines()[-1])
