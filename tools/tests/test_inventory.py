"""Synthetic Git worktrees exercise module discovery and per-target release gates."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import iam
import inventory

BASE, KIT = inventory.BASE, inventory.FASTKIT
VERSION = "v0.2.0"
SDK = (".", "api/gen/authzv1", "coord/redis", "hasher/argon2", "pdp/grpcpdp",
       "sdk/pdpclient", "store/gorm")


class RepoFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fastiam-tools-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / "repo"
        self.root.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture Tester")
        self.git("config", "user.email", "fixture@example.test")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "tag.gpgsign", "false")
        self.mod(".", [(KIT, VERSION)])
        self.mod("api/gen/authzv1")
        for d in ("coord/redis", "hasher/argon2", "store/gorm"):
            self.mod(d, [(BASE, "v0.0.0")], replace={BASE: "../.."})
        gen = BASE + "/api/gen/authzv1"
        self.mod("sdk/pdpclient", [(gen, "v0.0.0")], replace={gen: "../../api/gen/authzv1"})
        self.mod("pdp/grpcpdp", [(BASE, "v0.0.0"), (gen, "v0.0.0")],
                 replace={BASE: "../..", gen: "../../api/gen/authzv1"})
        self.mod("store/gorm/internal/sqlitetest", [(BASE, "v0.0.0")], replace={BASE: "../../../.."})
        (self.root / "CHANGELOG.md").write_text("# Changelog\n\n## [v0.2.0]\n\n- SDK note.\n", encoding="utf-8")
        # The plan validates sample inventory/existence, never executes the
        # synthetic fixture. Actual candidate tests exercise the real APIs.
        from candidate import FIXTURES
        samples = self.root / "tools/testdata"
        samples.mkdir(parents=True)
        for name in FIXTURES.values():
            (samples / name).write_text("package fixture\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "synthetic inventory")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.PIPE, text=True)

    def mod(self, d, requires=(), *, replace=None, floor="1.25.0", path=None, extra=""):
        p = self.root / d / "go.mod"
        p.parent.mkdir(parents=True, exist_ok=True)
        text = f"module {path or (BASE if d == '.' else BASE + '/' + d)}\n\ngo {floor}\n"
        if requires:
            text += "\nrequire (\n" + "".join(f"\t{m} {v}\n" for m, v in requires) + ")\n"
        for m, target in (replace or {}).items():
            text += f"\nreplace {m} => {target}\n"
        p.write_text(text + extra + "\n", encoding="utf-8")

    def invalid(self, message, **kwargs):
        with self.assertRaisesRegex(ValueError, message):
            inventory.validate(self.root, **kwargs)


class InventoryTest(RepoFixture):
    def test_actual_roles_tags_and_target_closure(self):
        mods = inventory.validate(self.root)
        self.assertEqual(tuple(d for d, m in mods.items() if m["role"] == "sdk"), SDK)
        self.assertEqual(inventory.topology(mods, ["pdp/grpcpdp"]), [".", "api/gen/authzv1", "pdp/grpcpdp"])
        self.assertEqual(inventory.topology(mods, ["sdk/pdpclient"]), ["api/gen/authzv1", "sdk/pdpclient"])
        for d in SDK:
            tag = VERSION if d == "." else f"{d}/{VERSION}"
            self.assertEqual(inventory.parse_tag(mods, tag), {"dir": d, "version": VERSION, "tag": tag})
        for tag in ("unknown/v0.2.0", "store/gorm/internal/sqlitetest/v0.2.0", "v0.0.0",
                    "v0.2.0-testrelease.gabc", "v0.2.0/"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                inventory.parse_tag(mods, tag)
        self.invalid("integration module cannot", targets=["store/gorm/internal/sqlitetest"], strict=True)

    def test_root_and_gen_release_before_placeholders(self):
        files = {p: p.read_bytes() for p in self.root.rglob("go.mod")}
        inventory.validate(self.root, targets=["."], strict=True, version=VERSION)
        inventory.validate(self.root, targets=["api/gen/authzv1"], strict=True, version=VERSION)
        self.invalid("retains local replace", targets=["coord/redis"], strict=True, version=VERSION)
        self.invalid("retains local replace", strict=True, version=VERSION)
        self.assertEqual({p: p.read_bytes() for p in files}, files)
        self.assertEqual(list(self.root.rglob("go.sum")), [])
        self.mod("coord/redis", [(BASE, VERSION)])
        inventory.validate(self.root, targets=["coord/redis"], strict=True, version=VERSION)
        self.mod("coord/redis", [(BASE, "v0.1.0")])
        self.invalid("expected v0.2.0", targets=["coord/redis"], strict=True, version=VERSION)
        inventory.validate(self.root, targets=["."], strict=True, version=VERSION)

    def test_git_worktree_discovery_vs_frozen_commit(self):
        original = inventory.records(self.root, ref="HEAD")
        (self.root / ".gitignore").write_text("scratch/\n", encoding="utf-8")
        self.mod("scratch/ignored")
        self.mod("new/deep/nested/driver")
        self.mod("store/gorm/internal/integrationtest")
        live = inventory.records(self.root)
        self.assertNotIn("scratch/ignored", live)
        self.assertEqual(live["new/deep/nested/driver"]["role"], "sdk")
        self.assertEqual(live["store/gorm/internal/integrationtest"]["role"], "integration")
        (self.root / "coord/redis/go.mod").unlink()
        self.assertNotIn("coord/redis", inventory.records(self.root))
        self.assertEqual(inventory.records(self.root, ref="HEAD"), original)

    def test_deletion_rename_symlink_and_path_mismatch(self):
        self.git("mv", "coord/redis", "coord/moved")
        self.invalid("module path mismatch")
        self.git("mv", "coord/moved", "coord/redis")
        p = self.root / "coord/redis/go.mod"
        p.unlink()
        p.symlink_to(self.root / "go.mod")
        self.invalid("symlinked manifest")

    def test_unknown_cycle_internal_and_go_floor(self):
        self.mod("coord/redis", [(BASE + "/missing", VERSION)])
        self.invalid("unknown same-repo")
        self.mod("coord/redis", [(BASE + "/hasher/argon2", VERSION)])
        self.mod("hasher/argon2", [(BASE + "/coord/redis", VERSION)])
        self.invalid("dependency cycle")
        self.mod("hasher/argon2", [(BASE, VERSION)], floor="1.26.0")
        self.invalid("Go floor below dependency")
        self.mod("coord/redis", [(BASE + "/store/gorm/internal/sqlitetest", VERSION)])
        self.invalid("SDK requires integration module")

    def test_client_server_generated_and_sql_boundaries(self):
        gen, client, server = BASE + "/api/gen/authzv1", BASE + "/sdk/pdpclient", BASE + "/pdp/grpcpdp"
        self.mod("sdk/pdpclient", [(gen, VERSION), (BASE, VERSION)])
        self.invalid("client must depend only on generated")
        self.mod("sdk/pdpclient", [(gen, VERSION), (server, VERSION)])
        self.invalid("client must depend only on generated")
        self.mod("sdk/pdpclient", [(gen, VERSION)])
        self.mod("pdp/grpcpdp", [(BASE, VERSION), (gen, VERSION), (client, VERSION)])
        self.invalid("server must not depend on PDP client")
        self.mod("pdp/grpcpdp", [(BASE, VERSION), (gen, VERSION)])
        self.mod("api/gen/authzv1", [(BASE, VERSION)])
        self.invalid("generated API must not")
        self.mod("api/gen/authzv1")
        self.mod("store/gorm", [(BASE, VERSION), ("gorm.io/driver/postgres", "v1.0.0")])
        self.invalid("concrete SQL driver")

    def test_replacements_floor_and_fastkit_constraints(self):
        self.mod("coord/redis", [(BASE, "v0.0.0")])
        self.invalid("placeholder")
        for bad in ("..", str(self.root), "../hasher", BASE + " " + VERSION):
            with self.subTest(replacement=bad):
                self.mod("coord/redis", [(BASE, VERSION)], replace={BASE: bad})
                self.invalid("invalid local replacement")
        self.mod("coord/redis", [(BASE, VERSION)], replace={KIT: "../.."})
        self.invalid("invalid local replacement")
        self.mod("coord/redis", [(BASE, VERSION)], extra=f"\nexclude {KIT} v0.1.0")
        self.invalid("toolchain/exclude")
        self.mod("coord/redis", [(BASE, VERSION), (KIT, "v0.1.0")])
        self.invalid("FastKit pin")
        self.mod("coord/redis", [(BASE, VERSION)], floor="1.26.0")
        self.assertEqual(inventory.records(self.root)["coord/redis"]["floor"], "1.26.0")
        self.mod(".", [(KIT, VERSION), ("example.test/extra", "v1.0.0")])
        self.invalid("root must require only")

    def test_cli_dirs_are_lf_delimited_under_windows_stdout(self):
        # Native Windows text stdout translates LF to CRLF, including in pipes
        # consumed by Git Bash. A module directory must not acquire a CR suffix.
        raw = io.BytesIO()
        with io.TextIOWrapper(raw, encoding="utf-8", newline="\r\n") as out:
            with contextlib.redirect_stdout(out):
                self.assertEqual(iam.main(["modules", "--format", "dirs"], self.root), 0)
            out.flush()
            self.assertEqual(raw.getvalue(), b"".join(
                f"{d}\n".encode("utf-8") for d in sorted((*SDK, "store/gorm/internal/sqlitetest"))))

    def test_cli_json_and_tag_check(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(iam.main(["modules", "--json", "--version", VERSION], self.root), 0)
        rows = json.loads(out.getvalue())
        self.assertEqual(sum(row["tag"] is not None for row in rows), 7)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(iam.main(["tag", "--name", "api/gen/authzv1/v0.2.0"], self.root), 0)
        self.assertEqual(json.loads(out.getvalue())["dir"], "api/gen/authzv1")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(iam.main(["check", "--tag", VERSION, "--strict"], self.root), 0)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            iam.main(["check", "--tag", "coord/redis/v0.2.0", "--strict"], self.root)
        self.assertEqual(raised.exception.code, 2)
