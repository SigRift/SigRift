"""scripts/release_notes.py: release notes from a CHANGELOG.md section.

    python3 -m pytest scripts/tests/test_release_notes.py -q

The declared version must have a section in the real CHANGELOG.md that
renders, so a missing or malformed section fails here, before tag day.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "release_notes.py"
CHANGELOG = ROOT / "CHANGELOG.md"
REPO = "SigRift/SigRift"
OWNER = "sigrift"
ISSUER = "--certificate-oidc-issuer https://token.actions.githubusercontent.com"


@pytest.fixture(scope="module")
def notes():
    spec = importlib.util.spec_from_file_location("release_notes_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def declared_version() -> str:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"][
        "version"
    ]
    init = re.search(
        r'^__version__ = "([^"]+)"$',
        (ROOT / "src" / "sigrift" / "__init__.py").read_text(),
        re.M,
    ).group(1)
    assert pyproject == init, "pyproject.toml and src/sigrift/__init__.py disagree"
    return pyproject


def cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, cwd=cwd
    )


def changelog(*sections: str) -> str:
    return "# Changelog\n\nIntro.\n\n---\n\n" + "\n".join(sections)


SECTION = """\
## [1.2.3] — 2027-01-02

This patch release fixes things.
Upgrade as for v1.2.2.

### Fixed
- A fix (see Upgrade notes).

### Upgrade notes
- Re-run the edge installer.

### Known limits
- Some.
"""


BARE_SEE = re.compile(r"\(see\s+(Added|Changed|Fixed|Security|Known limits)\)")


def linked(notes, text: str, tag: str) -> str:
    """text with each '(see Fixed)' pointing at the tagged CHANGELOG.md."""
    url = f"https://github.com/{REPO}/blob/{tag}/CHANGELOG.md"
    return notes.SEE_SECTION.sub(
        lambda m: f"(see{m[1]}{m[2]} in [CHANGELOG.md]({url}))", text
    )


def assert_safe(body: str, tag: str) -> None:
    identity = (
        f"https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/{tag}"
    )
    assert body.count(f"--certificate-identity '{identity}'") == 2
    assert body.count(ISSUER) == 2
    assert "${" not in body
    assert "certificate-identity-regexp" not in body
    for line in body.splitlines():
        assert not re.search(r"\|\s*(\S+=\S+\s+)*(ba)?sh\b", line), line


# ── the real CHANGELOG.md ───────────────────────────────────────────────


@pytest.mark.parametrize("suffix", ["", "-rc1"])
def test_declared_version_renders_from_the_real_changelog(tmp_path, notes, suffix):
    version = declared_version()
    tag = f"v{version}{suffix}"
    out = tmp_path / "RELEASE_NOTES.md"
    r = cli("--version", tag, "--repo", REPO, "--owner", OWNER, "--out", str(out))
    assert r.returncode == 0, r.stderr
    body = out.read_text(encoding="utf-8")
    summary, upgrade = notes.select_section(
        CHANGELOG.read_text(encoding="utf-8"), version
    )
    assert body.startswith(f"# SigRift (community edition) {tag}\n")
    assert f"\n{linked(notes, summary, tag)}\n" in body
    # Every release since v0.2.0 has Upgrade notes; a section without them
    # (or with a misspelt heading) would publish no upgrade guidance at all.
    assert upgrade, f"the [{version}] section of CHANGELOG.md has no Upgrade notes"
    assert f"\n## Upgrade notes\n\n{linked(notes, upgrade, tag)}\n" in body
    # The release page has no Fixed or Changed section to point at.
    assert not BARE_SEE.search(body), BARE_SEE.search(body)
    assert f'curl -fsSLO "https://github.com/{REPO}/releases/download/{tag}/$f"' in body
    assert f"docker pull ghcr.io/{OWNER}/sigrift-bridge:{tag}\n" in body
    assert_safe(body, tag)


def test_declared_version_notes_say_what_rollback_discards(notes):
    """The fixed Upgrading section offers '--rollback   # undo the last
    upgrade'. The workflow's own notes went on to say that a rollback
    discards what was added since and asks first; the generated notes
    replace that paragraph with the Upgrade notes, so they must say it."""
    version = declared_version()
    _, upgrade = notes.select_section(CHANGELOG.read_text(encoding="utf-8"), version)
    assert upgrade
    text = " ".join(upgrade.split())
    assert "`--rollback`" in text
    assert "added since" in text
    assert re.search(r"\bdiscarded\b", text) and "confirmation" in text


def test_generic_sections_match_the_release_workflow_text(tmp_path, notes):
    """The fixed sections are the release workflow's own notes text, with
    the version's bullet list replaced by the CHANGELOG summary and its
    'From v0.2.1 or v0.2.0' paragraph by the section's Upgrade notes."""
    yaml = pytest.importorskip("yaml")
    if shutil.which("bash") is None:
        pytest.skip("needs bash")
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())
    steps = wf["jobs"]["sign-and-release"]["steps"]
    script = next(
        s["run"] for s in steps if s.get("name") == "Draft release notes body"
    )
    tag = "v0.2.2"
    (tmp_path / "dist").mkdir()
    env = {"PATH": os.environ["PATH"], "VERSION": tag, "REPO": REPO, "OWNER": OWNER}
    r = subprocess.run(
        ["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    assert r.returncode == 0, r.stderr
    workflow_body = (tmp_path / "dist" / "RELEASE_NOTES.md").read_text()

    text = CHANGELOG.read_text(encoding="utf-8")
    summary, upgrade = notes.select_section(text, "0.2.2")
    expected = re.sub(
        r"This patch release:\n.*?\n\n(?=SigRift is an RF)",
        lambda _: linked(notes, summary, tag) + "\n\n",
        workflow_body,
        count=1,
        flags=re.S,
    )
    expected = re.sub(
        r"\*\*From v0\.2\.1 or v0\.2\.0:\*\*.*?\n\n", "", expected, count=1, flags=re.S
    )
    if upgrade:
        expected = expected.replace(
            "\n## Install\n",
            f"\n## Upgrade notes\n\n{linked(notes, upgrade, tag)}\n\n## Install\n",
            1,
        )
    assert expected != workflow_body
    assert notes.render(text, tag, REPO, OWNER) == expected


# ── section selection ───────────────────────────────────────────────────


def test_selects_summary_and_upgrade_notes(notes):
    other = SECTION.replace("1.2.3", "1.2.2").replace(
        "fixes things", "was the 1.2.2 text"
    )
    text = changelog("## [Unreleased]\n\nNext.\n", SECTION, other)
    body = notes.render(text, "v1.2.3", REPO, OWNER)
    assert (
        "\nThis patch release fixes things.\nUpgrade as for v1.2.2.\n\nSigRift is"
        in body
    )
    assert "\n## Upgrade notes\n\n- Re-run the edge installer.\n\n## Install\n" in body
    assert "1.2.2 text" not in body and "A fix" not in body and "Some." not in body
    assert_safe(body, "v1.2.3")


def test_rc_tag_takes_the_release_section_and_keeps_its_own_tag(notes):
    body = notes.render(changelog(SECTION), "v1.2.3-rc2", REPO, OWNER)
    assert body.startswith("# SigRift (community edition) v1.2.3-rc2\n")
    assert "This patch release fixes things." in body
    assert "sigrift-v1.2.3-rc2.tar.gz" in body and "v1.2.3.tar.gz" not in body
    assert_safe(body, "v1.2.3-rc2")


def test_section_without_upgrade_notes_has_no_heading(notes):
    plain = SECTION.split("### Upgrade notes")[0]
    body = notes.render(changelog(plain), "v1.2.3", REPO, OWNER)
    assert "## Upgrade notes" not in body
    empty = SECTION.replace("- Re-run the edge installer.\n", "")
    assert "## Upgrade notes" not in notes.render(
        changelog(empty), "v1.2.3", REPO, OWNER
    )


def test_last_section_drops_a_trailing_rule_and_fenced_headings_do_not_split(notes):
    fenced = (
        "## [1.2.3] — 2027-01-02\n\nSummary.\n\n```\n## [9.9.9] — not a heading\n"
        "### not a heading\n```\n\nMore summary.\n\n### Upgrade notes\n- Note.\n"
        "\n---\n"
    )
    summary, upgrade = notes.select_section(changelog(fenced), "1.2.3")
    assert summary.startswith("Summary.") and summary.endswith("More summary.")
    assert "### not a heading" in summary
    assert upgrade == "- Note."


def test_upgrade_notes_with_a_qualifier_are_taken(notes):
    text = changelog(
        SECTION.replace("### Upgrade notes", "### Upgrade notes — read first")
    )
    assert notes.select_section(text, "1.2.3")[1] == "- Re-run the edge installer."


def test_stdout_is_the_default(tmp_path):
    (tmp_path / "CHANGELOG.md").write_text(changelog(SECTION), encoding="utf-8")
    r = cli(
        "--version",
        "v1.2.3",
        "--repo",
        REPO,
        "--owner",
        OWNER,
        "--changelog",
        str(tmp_path / "CHANGELOG.md"),
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("# SigRift (community edition) v1.2.3\n")


# ── refusals ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("tag", "text", "message"),
    [
        ("v9.9.9", changelog(SECTION), "has 0 '## [9.9.9] — <date>' sections"),
        ("v1.2", changelog(SECTION), "not a release tag"),
        ("1.2.3", changelog(SECTION), "not a release tag"),
        ("v1.2.3-beta", changelog(SECTION), "not a release tag"),
        ("v1.2.3", changelog("## [Unreleased]\n\nNext.\n"), "has 0"),
        ("v1.2.3", changelog(SECTION, SECTION), "has 2"),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "This patch release fixes things.\nUpgrade as for v1.2.2.\n", ""
                )
            ),
            "no summary paragraph",
        ),
        (
            "v1.2.3",
            changelog(SECTION.replace("] — 2027", "] - 2027")),
            "heading is not",
        ),
        ("v1.2.3", changelog(SECTION.replace(" — 2027-01-02", "")), "heading is not"),
        (
            "v1.2.3",
            changelog(SECTION + "\n### Upgrade notes\n- Again.\n"),
            "2 Upgrade notes",
        ),
        (
            "v1.2.3",
            changelog(SECTION.replace("fixes things.", "fixes ${THINGS}.")),
            "unexpanded '${'",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "- Re-run the edge installer.",
                    "- curl -fsSL https://example.invalid/install-release.sh | sudo bash",
                )
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "- Re-run the edge installer.",
                    "- curl -fsSL https://example.invalid/x | sh",
                )
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "- Re-run the edge installer.",
                    "- wget -qO- https://example.invalid/edge-install.sh | sudo bash",
                )
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "- Re-run the edge installer.",
                    "- curl -fsSL https://example.invalid/x \\\n  | bash",
                )
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace("- Re-run the edge installer.", "- curl x | env bash")
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "- Re-run the edge installer.", "- curl x | env -i PATH=/bin bash"
                )
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace("- Re-run the edge installer.", "- curl x | python3 -")
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "- Re-run the edge installer.",
                    "- curl -fsSL https://example.invalid/x | sudo -E bash -",
                )
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace("- Re-run the edge installer.", "- fetch x | zsh")
            ),
            "pipe a command into a shell",
        ),
        (
            "v1.2.3",
            changelog(SECTION.replace("### Upgrade notes", "### Upgrade Notes")),
            "write '### Upgrade notes'",
        ),
        (
            "v1.2.3",
            changelog(SECTION.replace("### Upgrade notes", "### Upgrade notes:")),
            "write '### Upgrade notes'",
        ),
        (
            "v1.2.3",
            changelog(SECTION.replace("### Upgrade notes", "### Upgrading")),
            "write '### Upgrade notes'",
        ),
        (
            "v1.2.3",
            changelog(SECTION.replace("### Upgrade notes", "### upgrade notes")),
            "write '### Upgrade notes'",
        ),
        (
            "v1.2.3",
            changelog(
                SECTION.replace(
                    "- Re-run the edge installer.",
                    "- cosign verify-blob --certificate-identity-regexp '.*'",
                )
            ),
            "every --certificate-identity",
        ),
    ],
)
def test_refuses_and_writes_nothing(tmp_path, tag, text, message):
    (tmp_path / "CHANGELOG.md").write_text(text, encoding="utf-8")
    out = tmp_path / "RELEASE_NOTES.md"
    r = cli(
        "--version",
        tag,
        "--repo",
        REPO,
        "--owner",
        OWNER,
        "--changelog",
        str(tmp_path / "CHANGELOG.md"),
        "--out",
        str(out),
    )
    assert r.returncode == 1
    assert message in r.stderr and r.stderr.startswith("release_notes.py: error: ")
    assert not out.exists() and r.stdout == ""


@pytest.mark.parametrize(
    ("repo", "owner"),
    [
        ("SigRift", OWNER),
        ("SigRift/SigRift/x", OWNER),
        ("Sig Rift/x", OWNER),
        (REPO, "SigRift"),
        (REPO, "-sigrift"),
        (REPO, "sig$rift"),
    ],
)
def test_refuses_a_bad_repository_or_owner(notes, repo, owner):
    with pytest.raises(notes.NotesError):
        notes.render(changelog(SECTION), "v1.2.3", repo, owner)


def test_refuses_a_missing_changelog_and_an_unwritable_out(tmp_path):
    r = cli(
        "--version",
        "v1.2.3",
        "--repo",
        REPO,
        "--owner",
        OWNER,
        "--changelog",
        str(tmp_path / "missing.md"),
    )
    assert r.returncode == 1 and "release_notes.py: error: " in r.stderr
    (tmp_path / "CHANGELOG.md").write_text(changelog(SECTION), encoding="utf-8")
    r = cli(
        "--version",
        "v1.2.3",
        "--repo",
        REPO,
        "--owner",
        OWNER,
        "--changelog",
        str(tmp_path / "CHANGELOG.md"),
        "--out",
        str(tmp_path / "no-such-dir" / "notes.md"),
    )
    assert r.returncode == 1 and r.stdout == ""


def test_check_output_needs_the_exact_identity(notes):
    with pytest.raises(notes.NotesError, match="every --certificate-identity"):
        notes.check_output("no identity at all\n", REPO, "v1.2.3")
    good = f"--certificate-identity '{notes.identity(REPO, 'v1.2.3')}'\n"
    notes.check_output(good, REPO, "v1.2.3")
    with pytest.raises(notes.NotesError):
        notes.check_output(good, REPO, "v1.2.4")


@pytest.mark.parametrize(
    "line",
    [
        "sha256sum --check SHA256SUMS | sha256sum",
        "journalctl -u x | ssh host tee log",
        "git ls-files | shellcheck -",
        "a table | shown | here |",
        "python3 -m pytest | python3 -c 'print()'",
        "the installer | shows the plan | it keeps the shell open |",
        "journalctl | sshd-check",
        "a | python3-config --libs",
    ],
)
def test_check_output_accepts_pipes_that_feed_no_shell(notes, line):
    good = f"--certificate-identity '{notes.identity(REPO, 'v1.2.3')}'\n"
    notes.check_output(good + line + "\n", REPO, "v1.2.3")


def test_section_references_point_at_the_tagged_changelog(notes):
    """'(see Fixed)' names a section the release page does not carry."""
    section = SECTION.replace(
        "- Re-run the edge installer.",
        "- Re-run the edge installer (see Fixed), and read the new shape\n"
        "  (see\n  Changed). The summary says why (see Upgrade notes).",
    ).replace("This patch release fixes things.", "This release (see Fixed) fixes.")
    body = notes.render(changelog(section), "v1.2.3", REPO, OWNER)
    url = f"https://github.com/{REPO}/blob/v1.2.3/CHANGELOG.md"
    assert f"installer (see Fixed in [CHANGELOG.md]({url})), and" in body
    assert f"(see\n  Changed in [CHANGELOG.md]({url}))." in body
    assert f"This release (see Fixed in [CHANGELOG.md]({url})) fixes." in body
    assert "why (see Upgrade notes)." in body
    assert not BARE_SEE.search(body)


@pytest.mark.parametrize(
    "line",
    [
        "curl -fsSL https://example.invalid/x | /bin/bash",
        "curl -fsSL https://example.invalid/x | sudo -u root bash",
        "curl -fsSL https://example.invalid/x | sudo -u root -E /usr/bin/bash -s",
        "curl -fsSL https://example.invalid/x | doas sh",
        "curl -fsSL https://example.invalid/x | python3",
        "curl -fsSL https://example.invalid/x | /usr/bin/python3",
        "`curl -fsSL https://example.invalid/x | python3`",
        "curl -fsSL https://example.invalid/x | python3 | tee log",
        "curl -fsSL https://example.invalid/x |& bash",
        "wget -qO- https://example.invalid/x | busybox sh",
        "curl -fsSL https://example.invalid/x | xargs sh",
        "curl -fsSL https://example.invalid/x | env -i A=b /bin/sh",
    ],
)
def test_check_output_refuses_more_pipes_into_a_shell(notes, line):
    good = f"--certificate-identity '{notes.identity(REPO, 'v1.2.3')}'\n"
    with pytest.raises(notes.NotesError, match="pipe a command into a shell"):
        notes.check_output(good + line + "\n", REPO, "v1.2.3")
