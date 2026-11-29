"""Release lookup, download and unpacking, the build script and tproxy upgrade options; no network."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import cli
from core import installation as inst
from core import release
from core import upgrade

ROOT = Path(__file__).resolve().parents[1]
REPO = "example/transparent-proxy"


def load_builder():
    spec = importlib.util.spec_from_file_location("build_release", ROOT / "scripts/build-release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Special:
    """A non-regular archive member of the given tar type."""
    def __init__(self, kind):
        self.kind = kind


def tar(entries, top="transparent-proxy-1.2.3"):
    """entries: name -> file contents, or Special(type) for links and devices."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, value in entries.items():
            item = tarfile.TarInfo(name if name.startswith(("/", "..")) or name.startswith(top) else f"{top}/{name}")
            if isinstance(value, Special):
                item.type = value.kind
                item.linkname = "/etc/passwd"
                archive.addfile(item)
            else:
                item.size = len(value)
                archive.addfile(item, io.BytesIO(value))
    return buffer.getvalue()


class Server:
    """A fake GitHub: release metadata and assets by URL."""
    def __init__(self, tag="v1.2.3", prerelease=False, draft=False, archive=None, digest=None):
        version = tag[1:]
        self.archive = archive if archive is not None else tar(
            {"RELEASE.json": json.dumps({"version": version}).encode(), "cli.py": b"# cli\n"}, "transparent-proxy-" + version)
        name = release.archive_name(version)
        self.files = {
            f"https://dl.example/{name}": self.archive,
            f"https://dl.example/{name}.sha256":
                f"{digest or hashlib.sha256(self.archive).hexdigest()}  {name}\n".encode()}
        self.meta = {"tag_name": tag, "prerelease": prerelease, "draft": draft,
                     "assets": [{"name": url.rsplit("/", 1)[1], "browser_download_url": url} for url in self.files]}
        self.calls = []

    def __call__(self, url, limit, accept="application/octet-stream"):
        self.calls.append(url)
        if url.startswith(release.API):
            if url.endswith("/latest") or url.endswith("/tags/" + self.meta["tag_name"]):
                return json.dumps(self.meta).encode()
            raise release.ReleaseError("Download failed: HTTP 404")
        data = self.files[url]
        if len(data) > limit:
            raise release.ReleaseError("Download exceeds its size limit")
        return data


class Lookup(unittest.TestCase):
    def test_latest_stable_and_named_prerelease(self):
        self.assertEqual(release.lookup(REPO, get=Server())["version"], "1.2.3")
        self.assertTrue(release.lookup(REPO, "v2.0.0-rc1", get=Server("v2.0.0-rc1", prerelease=True))["prerelease"])
        with self.assertRaisesRegex(release.ReleaseError, "prerelease"):
            release.lookup(REPO, get=Server("v2.0.0-rc1", prerelease=True))
        with self.assertRaisesRegex(release.ReleaseError, "Draft"):
            release.lookup(REPO, "v1.2.3", get=Server(draft=True))

    def test_invalid_names_and_metadata(self):
        for repository in ("", "a", "a/b/c", "../x", "owner/name;rm"):
            with self.subTest(repository=repository), self.assertRaises(release.ReleaseError):
                release.lookup(repository, get=Server())
        for tag in ("1.2.3", "v1.2", "vx", "v1.2.3/../.."):
            with self.subTest(tag=tag), self.assertRaises(release.ReleaseError):
                release.lookup(REPO, tag, get=Server())
        server = Server()
        server.meta["assets"] = server.meta["assets"][:1]
        with self.assertRaisesRegex(release.ReleaseError, "checksum"):
            release.lookup(REPO, get=server)
        with self.assertRaisesRegex(release.ReleaseError, "HTTPS"):
            release.fetch("http://example.test/x", 10)


class Download(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="tproxy-release-test-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "downloads"

    def test_verified_download_is_unpacked_privately_and_reused(self):
        server = Server()
        path, record = release.download(REPO, None, self.root, get=server)
        self.assertEqual(path, self.root / "v1.2.3")
        self.assertEqual((path / "cli.py").read_bytes(), b"# cli\n")
        self.assertEqual(record, {"type": "release", "repository": REPO, "version": "v1.2.3",
                                  "archive_sha256": hashlib.sha256(server.archive).hexdigest()})
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o700")
        self.assertEqual(oct(self.root.stat().st_mode & 0o777), "0o700")
        downloads = len([url for url in server.calls if url.endswith(".tar.gz")])
        release.download(REPO, "v1.2.3", self.root, get=server)
        self.assertEqual(len([url for url in server.calls if url.endswith(".tar.gz")]), downloads)

    def test_digest_mismatch_and_bad_checksum_change_nothing(self):
        with self.assertRaisesRegex(release.ReleaseError, "digest"):
            release.download(REPO, None, self.root, get=Server(digest="0" * 64))
        self.assertEqual([p for p in self.root.iterdir() if not p.name.startswith(".")], [])
        server = Server()
        name = release.archive_name("1.2.3")
        server.files[f"https://dl.example/{name}.sha256"] = b"not a checksum\n"
        with self.assertRaisesRegex(release.ReleaseError, "checksum"):
            release.download(REPO, None, self.root, get=server)

    def test_unsafe_archives_are_refused(self):
        cases = {
            "absolute": {"/etc/x": b"x"},
            "traversal": {"../x": b"x"},
            "symlink": {"RELEASE.json": b'{"version": "1.2.3"}', "link": Special(tarfile.SYMTYPE)},
            "hardlink": {"RELEASE.json": b'{"version": "1.2.3"}', "link": Special(tarfile.LNKTYPE)},
            "device": {"RELEASE.json": b'{"version": "1.2.3"}', "dev": Special(tarfile.CHRTYPE)},
            "other top": {"transparent-proxy-9.9.9/RELEASE.json": b"{}"},
            "wrong version": {"RELEASE.json": b'{"version": "9.9.9"}'},
            "no RELEASE.json": {"cli.py": b""},
        }
        for label, entries in cases.items():
            with self.subTest(label=label), self.assertRaises(release.ReleaseError):
                release.download(REPO, None, self.root, get=Server(archive=tar(entries)))
            self.assertFalse((self.root / "v1.2.3").exists())
        with self.assertRaisesRegex(release.ReleaseError, "tar.gz"):
            release.download(REPO, None, self.root, get=Server(archive=b"not gzip"))

    def test_size_limit_and_retention(self):
        with patch.object(release, "MAX_ARCHIVE", 10), self.assertRaisesRegex(release.ReleaseError, "size"):
            release.download(REPO, None, self.root, get=Server())
        for minor in range(4):
            tag = f"v1.{minor}.0"
            archive = tar({"RELEASE.json": json.dumps({"version": tag[1:]}).encode()}, "transparent-proxy-" + tag[1:])
            release.download(REPO, tag, self.root, get=Server(tag, archive=archive), keep=2)
        self.assertEqual(sorted(p.name for p in self.root.iterdir() if not p.name.startswith(".")),
                         ["v1.2.0", "v1.3.0"])


class Builder(unittest.TestCase):
    def test_archive_is_deterministic_and_matches_the_installer(self):
        builder = load_builder()
        version = builder.project_version()
        with tempfile.TemporaryDirectory(prefix="tproxy-build-test-") as tmp:
            first, info = builder.build(version, Path(tmp) / "a", revision="0" * 40)
            second, _ = builder.build(version, Path(tmp) / "b", revision="0" * 40)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            digest = hashlib.sha256(first.read_bytes()).hexdigest()
            self.assertEqual(Path(str(first) + ".sha256").read_text(), f"{digest}  {first.name}\n")
            sources, modes = upgrade.checkout_release(ROOT)
            self.assertEqual(info["release_sha256"], upgrade.pin(inst.release_records(sources, modes)))
            # Unpacking the archive gives a checkout that installs exactly the same release.
            checksum = Path(str(first) + ".sha256").read_bytes()
            server = Server("v" + version, archive=first.read_bytes())
            server.files[f"https://dl.example/{first.name}.sha256"] = checksum
            path, _ = release.download(REPO, "v" + version, Path(tmp) / "downloads", get=server)
            self.assertEqual(upgrade.checkout_release(path), (sources, modes))
            names = {name for name in (p.relative_to(path).as_posix() for p in path.rglob("*") if p.is_file())}
            self.assertEqual(names - set(inst.FILES.values()), {"LICENSE", "RELEASE.json", ".archive-sha256"})
            with self.assertRaises(SystemExit):
                builder.build("9.9.9", Path(tmp) / "c")


class Settings(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="tproxy-settings-test-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "upgrade.json"

    def write(self, value, mode=0o600):
        self.path.write_text(json.dumps(value))
        self.path.chmod(mode)

    def test_absent_valid_and_invalid_settings(self):
        self.assertEqual(upgrade.settings(self.path), {})
        value = {"repository": REPO, "check": ["/usr/local/sbin/site-check", "--fast"], "check_timeout": 900}
        self.write(value)
        with patch("tproxy.config.safe_file"):
            self.assertEqual(upgrade.settings(self.path), value)
            for bad in ({"other": 1}, {"check": ["relative"]}, {"check": "/bin/true"}, {"check_timeout": 5},
                        {"repository": 3}):
                with self.subTest(bad=bad), self.assertRaises(upgrade.Refused):
                    self.write(bad)
                    upgrade.settings(self.path)
        # Without the test patch the file must also be root-owned and private.
        self.write(value, 0o644)
        with self.assertRaises(upgrade.Refused):
            upgrade.settings(self.path)

    def test_site_check_precedence(self):
        configured = {"check": ["/root/acceptance.sh"], "check_timeout": 900}
        self.assertEqual(upgrade.site_check(configured, None, False, None), (["/root/acceptance.sh"], 900))
        self.assertEqual(upgrade.site_check(configured, "/bin/true -x", False, 30), (["/bin/true", "-x"], 30))
        self.assertEqual(upgrade.site_check(configured, None, True, None), (None, None))
        self.assertEqual(upgrade.site_check({}, None, False, None), (None, 600))
        with self.assertRaises(upgrade.Refused):
            upgrade.site_check(configured, "relative", False, None)


class Command(unittest.TestCase):
    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_options_are_exclusive_and_delegated(self):
        for args in (["--version", "v1.2.3", "--from", "/tmp"], ["--check", "/bin/true", "--no-site-check"],
                     ["--status", "--dry-run"], ["--recover", "--no-follow"], ["--status", "--recover"]):
            with self.subTest(args=args):
                self.assertNotEqual(self.invoke("upgrade", *args)[0], 0)
        with patch.object(upgrade, "command", return_value=0) as command:
            self.assertEqual(self.invoke("upgrade", "--version", "v1.2.3", "--dry-run")[0], 0)
        command.assert_called_once_with(source=None, version="v1.2.3", check=None, skip_check=False,
                                        check_timeout=None, dry_run=True, show_status=False, recover_only=False,
                                        no_follow=False)
        self.assertNotEqual(self.invoke("--prefix", "/tmp", "upgrade")[0], 0)

    def test_root_is_required(self):
        err = io.StringIO()
        with patch.object(upgrade.os, "geteuid", return_value=1000), contextlib.redirect_stderr(err):
            self.assertEqual(upgrade.command(), 1)
        self.assertIn("root", err.getvalue())

    def test_release_without_repository_is_refused_before_any_download(self):
        err = io.StringIO()
        downloads = []
        with patch.object(upgrade.os, "geteuid", return_value=0), patch.object(upgrade, "pending", return_value=None), \
                contextlib.redirect_stderr(err):
            code = upgrade.command(download=lambda *a: downloads.append(a), settings_path=Path("/nonexistent/upgrade.json"))
        self.assertEqual((code, downloads), (1, []))
        self.assertIn("repository", err.getvalue())


if __name__ == "__main__":
    unittest.main()
