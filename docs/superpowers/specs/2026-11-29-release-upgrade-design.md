# Release publishing and `tproxy upgrade`

Status: approved 2026-11-29. Builds on the in-place upgrade manager (`core/upgrade.py`).

## Goal

Publish versioned releases from GitHub and let an installed host move to one with a single command,
keeping the existing guarantees: only capture restarts, the egress gate and Docker stay up, health and
an optional site check gate the result, and any failure restores the previous release.

## Decisions

| Topic | Decision |
| --- | --- |
| Source of a release | GitHub Release asset; `--from CHECKOUT` stays for development and emergencies |
| Integrity | SHA-256 asset published next to the archive; no signature |
| Publishing | GitHub Actions on a `v*` tag pushed from `main` |
| Default target | Latest stable release; prereleases only through `--version` |
| Site acceptance | Command registered in a root-only host file, used automatically |
| Entry point | `tproxy upgrade`; `upgrade.sh` is removed |
| Branching | Work lands on `main`; tags publish |
| Automation | Manual only; no timer |

## Publishing

- Version tags are `vX.Y.Z` with an optional `-suffix` for prereleases. `pyproject.toml` `version`
  must equal the tag without `v`.
- `scripts/build-release.py VERSION OUTDIR` writes `transparent-proxy-VERSION.tar.gz` and
  `transparent-proxy-VERSION.tar.gz.sha256`. The archive holds one top-level directory
  `transparent-proxy-VERSION/` with every source file the installer's `FILES` references, `LICENSE`
  and `RELEASE.json` (`version`, `commit`, `release_sha256`). Members are regular files and
  directories with normalized owner, mode and time, so the same commit gives the same archive.
  `release_sha256` is the digest of the manifest records that installation produces (the value
  `upgrade.pin` computes), which site baselines use to identify the installed build.
- `.github/workflows/ci.yml` runs `./run-tests.sh` on pushes to `main`.
- `.github/workflows/release.yml` runs on `v*` tags: verifies the tagged commit is on `main` and the
  version matches, runs `./run-tests.sh`, builds, and creates the release (prerelease when the tag has
  a suffix, otherwise latest) with both assets. Only `GITHUB_TOKEN` with `contents: write` is used.
- Private wordlist and parity checks stay a local habit before pushing a tag.

## Host command

```
tproxy upgrade                        latest stable release
tproxy upgrade --version vX.Y.Z[-s]   a specific release, newer or older
tproxy upgrade --from CHECKOUT        a local checkout
  [--dry-run] [--check CMD | --no-site-check] [--check-timeout S] [--no-follow]
tproxy upgrade --status | --recover
```

`--version` and `--from` are exclusive; `--status` and `--recover` take no other option. Everything
requires root.

### Host settings

`/etc/transparent-proxy/upgrade.json`, root-owned, mode 0600, optional:

```json
{"repository": "OWNER/NAME", "check": ["/absolute/command", "arg"], "check_timeout": 900}
```

- `repository` is required for release downloads (no built-in default, so a fork never fetches from
  another owner by accident).
- `check` runs after the built-in health checks unless `--check` replaces it or `--no-site-check`
  skips it; a skipped check is recorded in the result.
- Unknown keys, a relative command or an unsafe file refuse the upgrade.

### Download

1. Without `--version`, the GitHub REST endpoint `repos/OWNER/NAME/releases/latest`; with it,
   `repos/OWNER/NAME/releases/tags/TAG`. A draft is refused; a prerelease is accepted only when named.
2. Download both assets over HTTPS (Python standard library, 60 s timeout, 50 MB cap) and compare the
   archive's SHA-256 with the published one.
3. Extract into `/var/lib/transparent-proxy/downloads/VERSION/` (0700). Only regular files and
   directories under the single top directory are accepted; absolute paths, `..`, links and devices
   refuse. Extraction goes to a temporary directory renamed into place.
4. `RELEASE.json` must name the requested version. A release already extracted and matching the
   published digest is reused.
5. Keep the five most recent download directories, never the one in use.

Failures up to here change nothing on the host.

### Install

The extracted directory is passed to the existing `prepare(source=...)` path, identical to
`--from`. The plan and status gain `source`: `{"type": "release", "repository", "version",
"archive_sha256"}` or `{"type": "checkout", "path"}`, shown by `--status`.

## Changes to existing code

- `cli.py`: `upgrade` subcommand delegating to `core.upgrade.command`.
- `core/upgrade.py`: `command()` entry, settings loader, source recording; the transient service
  keeps running a staged copy of the manager (`core/__init__.py`, `core/installation.py`,
  `core/upgrade.py`) so older targets can be installed.
- New `core/release.py`: GitHub lookup, download, digest check, safe extraction, retention.
- `core/installation.py`: message points to `tproxy upgrade`; `core/release.py` is installed.
- Remove `upgrade.sh`; update README, deploy guide, TESTING, compatibility record, inventory.

## Tests

- Release: latest vs named lookup, prerelease rule, draft refusal, digest mismatch, size cap,
  traversal/link/device members, wrong `RELEASE.json`, reuse of a verified download, retention.
  HTTP is replaced by a local fake; no network in the suite.
- Settings: absent file, valid file, unsafe mode, unknown key, relative command.
- CLI: option exclusivity, root requirement, delegation.
- Build script: deterministic archive, contents equal to the installer's source set, digest file.
- Existing upgrade tests stay green.

## Rollout

1. Merge to `main` (done), implement, run all local gates, push.
2. Bump to `0.2.0`, tag `v0.2.0`, let Actions publish.
3. On the host, install this release once with `--from` (the installed runtime predates
   `tproxy upgrade`), write `/etc/transparent-proxy/upgrade.json`, then run `tproxy upgrade`: the
   published release has the same digest, so it reports unchanged.

## Out of scope

Signatures, version-downgrade protection, automatic upgrades, private-repository tokens.
