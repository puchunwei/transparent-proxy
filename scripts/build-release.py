#!/usr/bin/env python3
"""Build the release archive and its checksum: build-release.py VERSION OUTDIR.

The archive holds one directory, transparent-proxy-VERSION/, with every source file the
installer references, LICENSE and RELEASE.json. Owners, times and modes are normalized, so the
same commit always produces the same archive.
"""
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import installation as inst  # noqa: E402
from core import upgrade  # noqa: E402

VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?")


def project_version(root=ROOT):
    match = re.search(r'(?m)^version = "([^"]+)"$', (root / "pyproject.toml").read_text())
    if not match:
        raise SystemExit("pyproject.toml has no version")
    return match[1]


def commit(root=ROOT):
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def members(version, root=ROOT, revision=None):
    """(archive path, data, mode) for every file in the release."""
    sources, modes = upgrade.checkout_release(root)
    files = {relative: (sources[name], modes[name]) for name, relative in inst.FILES.items()}
    files["LICENSE"] = ((root / "LICENSE").read_bytes(), 0o644)
    info = {"version": version, "commit": revision or commit(root),
            "release_sha256": upgrade.pin(inst.release_records(sources, modes))}
    files["RELEASE.json"] = ((json.dumps(info, indent=2, sort_keys=True) + "\n").encode(), 0o644)
    top = "transparent-proxy-" + version
    return [(f"{top}/{name}", data, mode) for name, (data, mode) in sorted(files.items())], info


def build(version, output, root=ROOT, revision=None):
    if not VERSION.fullmatch(version):
        raise SystemExit("Versions look like 1.2.3 or 1.2.3-rc1")
    if project_version(root) != version:
        raise SystemExit("pyproject.toml version differs from " + version)
    entries, info = members(version, root, revision)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        directories = sorted({str(parent) for name, _, _ in entries for parent in Path(name).parents
                              if str(parent) != "."})
        for directory in directories:
            item = tarfile.TarInfo(directory)
            item.type, item.mode, item.mtime = tarfile.DIRTYPE, 0o755, 0
            archive.addfile(item)
        for name, data, mode in entries:
            item = tarfile.TarInfo(name)
            item.size, item.mode, item.mtime = len(data), mode, 0
            archive.addfile(item, io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0, filename="") as stream:
        stream.write(buffer.getvalue())
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    name = f"transparent-proxy-{version}.tar.gz"
    data = compressed.getvalue()
    (output / name).write_bytes(data)
    (output / (name + ".sha256")).write_text(hashlib.sha256(data).hexdigest() + "  " + name + "\n")
    return output / name, info


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: build-release.py VERSION OUTDIR")
    path, info = build(sys.argv[1], sys.argv[2])
    print(json.dumps(dict(info, archive=path.name), sort_keys=True))
