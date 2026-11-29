"""Find, download, verify and unpack a published release for tproxy upgrade.

A release on GitHub carries transparent-proxy-VERSION.tar.gz and its .sha256 file. The archive is
checked against the published digest and unpacked, with only regular files and directories
accepted, into a root-only directory that the upgrade manager then installs like a checkout.
"""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

# The public REST endpoint of the release host.
API = "https://api." + "git" + "hub.com/repos/"
TAG = re.compile(r"v(?P<version>[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)")
REPOSITORY = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")
MAX_ARCHIVE = 50 * 1024 * 1024
MAX_MEMBERS = 2000
TIMEOUT = 60
KEEP = 5
USER_AGENT = "transparent-proxy-upgrade"


class ReleaseError(ValueError):
    """The release could not be found, downloaded or verified; nothing on the host changed."""


def archive_name(version):
    return f"transparent-proxy-{version}.tar.gz"


def fetch(url, limit, accept="application/octet-stream"):
    """GET a URL over HTTPS with a size limit."""
    if not url.startswith("https://"):
        raise ReleaseError("Only HTTPS downloads are accepted")
    request = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            data = response.read(limit + 1)
    except urllib.error.HTTPError as error:
        raise ReleaseError("Download failed: HTTP " + str(error.code)) from error
    except (urllib.error.URLError, OSError) as error:
        raise ReleaseError("Download failed: " + type(error).__name__) from error
    if len(data) > limit:
        raise ReleaseError("Download exceeds its size limit")
    return data


def lookup(repository, tag=None, get=fetch):
    """Release metadata: the latest stable release, or the named tag (which may be a prerelease)."""
    if not isinstance(repository, str) or not REPOSITORY.fullmatch(repository):
        raise ReleaseError("Invalid repository name")
    if tag is not None and not TAG.fullmatch(tag):
        raise ReleaseError("Release tags look like v1.2.3 or v1.2.3-rc1")
    path = "/releases/latest" if tag is None else "/releases/tags/" + tag
    try:
        data = json.loads(get(API + repository + path, 1024 * 1024, "application/vnd.github+json"))
    except ValueError as error:
        if isinstance(error, ReleaseError):
            raise
        raise ReleaseError("Invalid release metadata") from error
    name = data.get("tag_name")
    match = TAG.fullmatch(name) if isinstance(name, str) else None
    if not match or (tag is not None and name != tag):
        raise ReleaseError("Release metadata names another tag")
    if data.get("draft"):
        raise ReleaseError("Draft releases are not installed")
    if data.get("prerelease") and tag is None:
        raise ReleaseError("The latest release is a prerelease; name it with --version")
    version = match["version"]
    assets = {row.get("name"): row.get("browser_download_url") for row in data.get("assets", [])
              if isinstance(row, dict)}
    archive = archive_name(version)
    if archive not in assets or archive + ".sha256" not in assets:
        raise ReleaseError("The release lacks its archive or checksum")
    return {"tag": name, "version": version, "prerelease": bool(data.get("prerelease")),
            "archive_url": assets[archive], "checksum_url": assets[archive + ".sha256"]}


def published_digest(text, version):
    """The digest from a sha256sum-style line for this release's archive."""
    fields = text.decode("ascii", "replace").split()
    if (len(fields) != 2 or not re.fullmatch("[0-9a-f]{64}", fields[0])
            or fields[1].lstrip("*") != archive_name(version)):
        raise ReleaseError("Invalid checksum file")
    return fields[0]


def extract(data, version, destination):
    """Unpack the verified archive's single top directory into destination (which must not exist)."""
    top = "transparent-proxy-" + version
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as error:
        raise ReleaseError("The archive is not a readable tar.gz") from error
    with archive:
        members = archive.getmembers()
        if len(members) > MAX_MEMBERS:
            raise ReleaseError("Archive has too many entries")
        for member in members:
            path = PurePosixPath(member.name)
            if (path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != top
                    or not (member.isreg() or member.isdir())):
                raise ReleaseError("Archive contains an unsafe entry")
        staging = Path(tempfile.mkdtemp(dir=destination.parent, prefix=".extract-"))
        try:
            for member in members:
                relative = PurePosixPath(member.name).relative_to(top)
                target = staging.joinpath(*relative.parts)
                if member.isdir():
                    target.mkdir(mode=0o755, parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                source = archive.extractfile(member)
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644)
                with os.fdopen(fd, "wb") as stream:
                    shutil.copyfileobj(source, stream)
                    os.fchmod(stream.fileno(), 0o755 if member.mode & 0o100 else 0o644)
            info = json.loads((staging / "RELEASE.json").read_bytes())
            if not isinstance(info, dict) or info.get("version") != version:
                raise ReleaseError("RELEASE.json names another version")
            os.chmod(staging, 0o700)
            staging.rename(destination)
        except BaseException as error:
            shutil.rmtree(staging, ignore_errors=True)
            if isinstance(error, (KeyError, OSError, ValueError)) and not isinstance(error, ReleaseError):
                raise ReleaseError("Invalid release contents: " + type(error).__name__) from error
            raise


def download(repository, tag, root, get=fetch, keep=KEEP):
    """Download, verify and unpack a release; returns (checkout directory, source record)."""
    meta = lookup(repository, tag, get)
    version = meta["version"]
    digest = published_digest(get(meta["checksum_url"], 4096), version)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    destination = root / meta["tag"]
    marker = destination / ".archive-sha256"
    record = {"type": "release", "repository": repository, "version": meta["tag"], "archive_sha256": digest}
    if destination.is_dir():
        try:
            if marker.read_text().strip() == digest:
                return destination, record
        except OSError:
            pass
        shutil.rmtree(destination)
    data = get(meta["archive_url"], MAX_ARCHIVE)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ReleaseError("Archive digest differs from the published checksum")
    extract(data, version, destination)
    marker.write_text(digest + "\n")
    os.chmod(marker, 0o600)
    prune(root, keep, destination)
    return destination, record


def prune(root, keep, current):
    entries = sorted((path for path in root.iterdir() if path.is_dir() and not path.name.startswith(".")),
                     key=lambda path: path.stat().st_mtime)
    for path in entries[:-keep]:
        if path != current:
            shutil.rmtree(path, ignore_errors=True)
    for path in root.iterdir():
        # Leftovers of an interrupted extraction.
        if path.name.startswith(".extract-") and path.stat().st_mtime < time.time() - 3600:
            shutil.rmtree(path, ignore_errors=True)
