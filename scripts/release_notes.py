#!/usr/bin/env python3
"""Write a release's notes from its CHANGELOG.md section.

    python3 scripts/release_notes.py --version v0.2.2 --repo SigRift/SigRift \\
        --owner sigrift --out dist/RELEASE_NOTES.md

The body is the section's summary paragraph (the text between
"## [X.Y.Z] — YYYY-MM-DD" and its first "###" heading), its
"### Upgrade notes" when it has them, and the fixed sections every
release carries: install, upgrading, artefacts, Docker images. A
release candidate tag (vX.Y.Z-rcN) takes the X.Y.Z section.

It refuses, and writes nothing, when the tag is not a release tag, when
CHANGELOG.md has no such section or more than one, when the section has
no summary, or a "###" heading that starts with "Upgrad" but is not
"### Upgrade notes", or when the result would show an unexpanded "${",
a signing identity other than this workflow at this tag, or a pipe into
a shell or python (also on a backslash-continued line).

Stdlib only -- runs on any fresh checkout with Python 3.11+.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)(?:-rc\d+)?")
REPO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")
# Same rule as resolve-version in release.yml (lower-cased owner).
OWNER = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?")
HEADING = re.compile(r"## \[(\d+\.\d+\.\d+)\] — (\d{4}-\d{2}-\d{2})")
FENCE = re.compile(r"\s*(```|~~~)")
# "|" or "|&", then any of sudo/doas [options, -u USER], env [options],
# busybox, xargs [options] or VAR=x, then sh|bash|zsh|dash|ksh or
# python[3] reading its standard input ("-", or no argument), with
# or without a path ("/bin/bash").
PIPE_TO_SHELL = re.compile(
    r"\|&?\s*"
    r"((sudo|doas)(\s+-[ugCDhpRrTt]\s+\S+|\s+-\S+)*\s+"
    r"|env(\s+-\S+)*\s+|busybox\s+|xargs(\s+-\S+)*\s+|[^\s=]+=\S+\s+)*"
    r"(\S*/)?"
    r"((ba|z|da|k)?sh\b|python[0-9.]*(\s+-(\s|$)|\s*$|\s*[;&|)`]))"
)
# "(see Fixed)" and the like name a CHANGELOG.md section the release page
# does not carry; the notes point them at the tagged CHANGELOG.md.
SEE_SECTION = re.compile(r"\(see(\s+)(Added|Changed|Fixed|Security|Known limits)\)")
OIDC_ISSUER = "https://token.actions.githubusercontent.com"


class NotesError(Exception):
    """The notes cannot be written; the message says why."""


def changelog_version(tag: str) -> str:
    """vX.Y.Z or vX.Y.Z-rcN -> X.Y.Z."""
    m = TAG.fullmatch(tag)
    if not m:
        raise NotesError(f"not a release tag (vX.Y.Z or vX.Y.Z-rcN): {tag!r}")
    return "%s.%s.%s" % m.groups()


def _blocks(lines: list[str], prefix: str) -> list[tuple[int, str]]:
    """(index, line) of each line starting with prefix outside a code fence."""
    found, fenced = [], False
    for i, line in enumerate(lines):
        if FENCE.match(line):
            fenced = not fenced
        elif not fenced and line.startswith(prefix):
            found.append((i, line))
    return found


def _strip(lines: list[str]) -> str:
    """Join lines, dropping blank lines and '---' rules at either end."""
    while lines and lines[-1].strip() in ("", "---"):
        lines = lines[:-1]
    while lines and not lines[0].strip():
        lines = lines[1:]
    return "\n".join(lines)


def select_section(text: str, version: str) -> tuple[str, str | None]:
    """Return (summary, upgrade notes or None) of the '## [version] — date' section."""
    lines = text.splitlines()
    level2 = _blocks(lines, "## ")
    named = [(i, line) for i, line in level2 if line.startswith(f"## [{version}]")]
    dated = [(i, line) for i, line in named if HEADING.fullmatch(line.rstrip())]
    if len(named) != len(dated):
        bad = next(line for _, line in named if not HEADING.fullmatch(line.rstrip()))
        raise NotesError(
            f"CHANGELOG.md heading is not '## [{version}] — YYYY-MM-DD': {bad!r}"
        )
    if len(dated) != 1:
        raise NotesError(
            f"CHANGELOG.md has {len(dated)} '## [{version}] — <date>' sections; it needs exactly one"
        )
    start = dated[0][0] + 1
    end = next((i for i, _ in level2 if i >= start), len(lines))
    body = lines[start:end]
    subs = _blocks(body, "### ")
    first = subs[0][0] if subs else len(body)
    summary = _strip(body[:first])
    if not summary:
        raise NotesError(
            f"the [{version}] section of CHANGELOG.md has no summary paragraph"
        )
    notes = []
    for n, (i, line) in enumerate(subs):
        title = line[4:].strip()
        if title == "Upgrade notes" or title.startswith("Upgrade notes "):
            stop = subs[n + 1][0] if n + 1 < len(subs) else len(body)
            notes.append(_strip(body[i + 1 : stop]))
        elif title.lower().startswith("upgrad"):
            raise NotesError(
                f"the [{version}] section of CHANGELOG.md has {line!r}: "
                "write '### Upgrade notes' so the release notes carry it"
            )
    if len(notes) > 1:
        raise NotesError(
            f"the [{version}] section of CHANGELOG.md has {len(notes)} Upgrade notes"
        )
    return summary, (notes[0] or None) if notes else None


PREAMBLE = """\
# SigRift (community edition) {version}

MIT-licensed community edition. See CHANGELOG.md for the detailed
change list.

{summary}

SigRift is an RF intrusion detection system: read
[what it detects, and what it doesn't](https://github.com/{repo}/blob/{version}/docs/detection-coverage.md)
before you rely on it.
"""

UPGRADE_NOTES = """
## Upgrade notes

{notes}
"""

# The fixed sections, as in the release workflow's notes before v0.2.2.
GENERIC = """
## Install

Download the bundle and the signed checksum list, verify both,
then run the installer — never pipe a download into a shell:

```bash
for f in sigrift-{version}.tar.gz SHA256SUMS SHA256SUMS.sig SHA256SUMS.pem; do
  curl -fsSLO "{base}/$f"
done
cosign verify-blob \\
  --certificate-identity '{identity}' \\
  --certificate-oidc-issuer {issuer} \\
  --signature SHA256SUMS.sig --certificate SHA256SUMS.pem SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar xzf sigrift-{version}.tar.gz
cd sigrift-{version}
bash install-release.sh
```

Pulls multi-arch images (`linux/amd64` + `linux/arm64`)
from GHCR, generates secrets + self-signed TLS, and brings up
`https://localhost:8444/` in production mode, published on
127.0.0.1 only (`SIGRIFT_BIND=0.0.0.0 bash install-release.sh`
to reach it from other machines). It runs the dashboard services
only, with no scanners.

## Upgrading

Use this release's installer, never an older one already in your
install folder. Download and verify the bundle as above, unpack it
anywhere outside the install folder, and run its installer there:

```bash
cd sigrift-{version}
bash install-release.sh --dry-run   # the plan; changes nothing
bash install-release.sh
```

When the host has exactly one release install, the installer
finds it and upgrades it in place: its data, `.env` and
certificate are kept, and nothing is set up in the new folder. It
takes a restore point of the install's files and both data
volumes before the new version starts. If the new version never
becomes healthy and took no new data, it rolls back by itself
when it safely can; otherwise it stops and names the command.
When it cannot tell which install to upgrade, it changes nothing
and names the command (`--upgrade DIR` names the install
folder). Afterwards, in the install folder:

```bash
bash install-release.sh --status     # where the install stands
bash install-release.sh --rollback   # undo the last upgrade
```

Restore points live on the same disk and are not backups. A source
checkout upgrades with `git pull && scripts/quickstart.sh`.

**Edge nodes:** after the server, re-run the edge installer on each
node where it installed the heartbeat agent. Download it from the
upgraded server again: a copy saved earlier installs the older release.
It needs no flags and keeps the node's settings:
[the commands](https://github.com/{repo}/blob/{version}/src/sigrift/edge/README.md#heartbeat-agent-installed-by-edge-installsh).

**From v0.1.0:** the v0.1.0 installer cannot upgrade safely: run
from a newly unpacked folder it starts a second, empty stack with
new secrets, and run in the install folder it switches the images
with no restore point and no rollback. Protocol decryption keys
imported under v0.1.0 were kept in memory only: import them again
after the upgrade; from then on they are saved.

See CHANGELOG.md (the "Upgrade notes" and "Known limits" of this
release, and the "Upgrade notes" of v0.2.0) and
[Upgrading a release install](https://github.com/{repo}/blob/{version}/INSTALL.md#upgrading-a-release-install).

## Artefacts
- `sigrift-{version}.tar.gz`
  — install bundle (install-release.sh + VERSION + LICENSE + README-INSTALL.txt)
- `install-release.sh` — the installer on its own
- `sigrift-gateway-{version}-linux-x86_64.tar.gz`
  — standalone gateway binary (linux/amd64 only)
- `sigrift-open-{version}-source.tar.gz`
  — source tarball
- `sbom.cdx.json` — CycloneDX SBOM for the whole repository
- `SHA256SUMS` — sha256 checksums for every file above but the SBOM

Every artefact is signed with cosign keyless (GitHub OIDC) by
`.github/workflows/release.yml` running for tag `{version}`.
Pin exactly that identity when verifying — a regular expression
over the repository URL would also accept signatures made by any
other workflow or branch of the repository:

```bash
cosign verify-blob \\
  --certificate-identity '{identity}' \\
  --certificate-oidc-issuer {issuer} \\
  --signature SHA256SUMS.sig \\
  --certificate SHA256SUMS.pem \\
  SHA256SUMS
```

## Docker images (multi-arch)
```
docker pull ghcr.io/{owner}/sigrift-bridge:{version}
docker pull ghcr.io/{owner}/sigrift-gateway:{version}
```

The images are not signed yet, and the installer pulls them by
version tag, not by digest.

## Install (manual)
See [INSTALL.md](https://github.com/{repo}/blob/{version}/INSTALL.md)
for the full guide.
"""


def identity(repo: str, tag: str) -> str:
    return f"https://github.com/{repo}/.github/workflows/release.yml@refs/tags/{tag}"


def check_output(body: str, repo: str, tag: str) -> None:
    """Refuse a body that a reader could not safely copy commands from."""
    if "${" in body:
        raise NotesError("the notes would contain an unexpanded '${'")
    exact = f"--certificate-identity '{identity(repo, tag)}'"
    flags = body.count("--certificate-identity")
    if flags == 0 or body.count(exact) != flags:
        raise NotesError(f"every --certificate-identity in the notes must be {exact}")
    # A backslash-continued command is one line; the fixed text has no pipe
    # into a shell at all, so any such pipe came from the CHANGELOG.
    joined = re.sub(r"\\\n", " ", body)
    for line in joined.splitlines():
        if PIPE_TO_SHELL.search(line):
            raise NotesError(f"the notes pipe a command into a shell: {line!r}")


def render(changelog: str, tag: str, repo: str, owner: str) -> str:
    """The release notes for tag, from the text of CHANGELOG.md."""
    version = changelog_version(tag)
    if not REPO.fullmatch(repo):
        raise NotesError(f"not an OWNER/NAME repository: {repo!r}")
    if not OWNER.fullmatch(owner):
        raise NotesError(f"not a lower-case repository owner: {owner!r}")
    summary, notes = select_section(changelog, version)
    fields = {
        "version": tag,
        "repo": repo,
        "owner": owner,
        "identity": identity(repo, tag),
        "issuer": OIDC_ISSUER,
        "base": f"https://github.com/{repo}/releases/download/{tag}",
    }
    changelog_url = f"https://github.com/{repo}/blob/{tag}/CHANGELOG.md"

    def link(text: str) -> str:
        return SEE_SECTION.sub(
            lambda m: f"(see{m[1]}{m[2]} in [CHANGELOG.md]({changelog_url}))", text
        )

    body = PREAMBLE.format(summary=link(summary), **fields)
    if notes:
        body += UPGRADE_NOTES.format(notes=link(notes))
    body += GENERIC.format(**fields)
    check_output(body, repo, tag)
    return body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--version", required=True, help="release tag, vX.Y.Z or vX.Y.Z-rcN"
    )
    parser.add_argument("--repo", required=True, help="OWNER/NAME on GitHub")
    parser.add_argument("--owner", required=True, help="lower-case GHCR image owner")
    parser.add_argument("--changelog", type=Path, default=ROOT / "CHANGELOG.md")
    parser.add_argument(
        "--out", type=Path, help="file to write (default: standard output)"
    )
    args = parser.parse_args(argv)
    try:
        text = args.changelog.read_text(encoding="utf-8")
        body = render(text, args.version, args.repo, args.owner)
        if args.out is not None:
            args.out.write_text(body, encoding="utf-8")
    except (NotesError, OSError, UnicodeDecodeError) as e:
        print(f"release_notes.py: error: {e}", file=sys.stderr)
        return 1
    if args.out is None:
        sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
