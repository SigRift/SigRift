"""Public image source is readable without making runtime secrets public."""

from pathlib import Path
import posixpath
import re
import shlex
import stat
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[2]
PYTHON_IMAGES = ("src/sigrift/bridge/Dockerfile", "src/sigrift/edge/Dockerfile")
ALL_IMAGES = (*PYTHON_IMAGES, "src/gateway/Dockerfile")


def source_permission_command(dockerfile: str) -> str:
    commands = [
        line.removeprefix("RUN ")
        for line in dockerfile.splitlines()
        if line.startswith("RUN chmod ") and "/app/src/sigrift" in line
    ]
    assert len(commands) == 1, "Normalize the copied public package before USER"
    return commands[0]


@pytest.mark.parametrize("image", PYTHON_IMAGES)
@pytest.mark.parametrize(
    "file_mode,dir_mode", [(0o600, 0o700), (0o640, 0o750), (0o666, 0o777)]
)
def test_copied_package_permissions_are_independent_of_checkout_umask(
    tmp_path, image, file_mode, dir_mode
):
    dockerfile = (ROOT / image).read_text()
    command = source_permission_command(dockerfile)
    package = tmp_path / "src" / "sigrift"
    nested = package / "bridge" / "templates"
    nested.mkdir(parents=True)
    files = [package / "__init__.py", nested / "index.html"]
    for path in files:
        path.write_text("public authored content\n")
        path.chmod(file_mode)
    executable = package / "run.sh"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o700)
    for directory in (package, package / "bridge", nested):
        directory.chmod(dir_mode)

    # Runtime key material outside the public package must retain private modes.
    secrets = tmp_path / "secrets"
    secrets.mkdir(mode=0o700)
    key = secrets / "ca.key"
    key.write_text("synthetic private fixture\n")
    key.chmod(0o600)
    subprocess.run(
        ["sh", "-c", command.replace("/app/src/sigrift", shlex.quote(str(package)))],
        check=True,
        timeout=5,
    )
    for path in files:
        assert stat.S_IMODE(path.stat().st_mode) == 0o644
        assert path.read_text() == "public authored content\n"
    for directory in (package, package / "bridge", nested):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o755
    assert stat.S_IMODE(executable.stat().st_mode) == 0o755
    assert stat.S_IMODE(secrets.stat().st_mode) == 0o700
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert key.read_text() == "synthetic private fixture\n"


@pytest.mark.parametrize("image", PYTHON_IMAGES)
def test_normalization_precedes_runtime_directory_creation_and_nonroot_user(image):
    dockerfile = (ROOT / image).read_text()
    command = source_permission_command(dockerfile)
    assert dockerfile.index("COPY src/sigrift/ src/sigrift/") < dockerfile.index(
        command
    )
    assert dockerfile.index(command) < dockerfile.index("RUN groupadd")
    assert dockerfile.index(command) < dockerfile.index("USER appuser")
    if "/bridge/" in image:
        assert "&& chmod 0700 /app/secrets" in dockerfile


@pytest.mark.parametrize("image", ALL_IMAGES)
def test_public_legal_notices_have_explicit_readable_copy_permissions(image):
    dockerfile = (ROOT / image).read_text()
    assert "COPY --chmod=0644 LICENSE NOTICE /app/" in dockerfile
    if image == "src/gateway/Dockerfile":
        assert (
            "COPY --chmod=0644 licenses/gateway/THIRD-PARTY-NOTICES.txt "
            "/app/THIRD-PARTY-NOTICES.txt"
        ) in dockerfile


def runtime_stage(dockerfile: str) -> list[str]:
    """The last stage's instructions, continuation lines joined."""
    lines = [
        line.strip()
        for line in re.sub(r"\\\n", " ", dockerfile).splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    start = max(i for i, line in enumerate(lines) if line.startswith("FROM "))
    return lines[start:]


def appuser_directories(dockerfile: str) -> set[str]:
    """Directories the last stage makes (mkdir -p) and gives to appuser
    (chown -R appuser:appuser) before USER appuser, as absolute paths."""
    workdir, made, owned = "/", set(), set()
    for line in runtime_stage(dockerfile):
        word, _, rest = line.partition(" ")
        if word == "WORKDIR":
            workdir = posixpath.join(workdir, rest.strip())
        elif word == "USER" and rest.strip() == "appuser":
            break
        elif word == "RUN":
            for command in rest.split("&&"):
                argv = shlex.split(command)
                paths = {posixpath.normpath(posixpath.join(workdir, a)) for a in argv[2:]}
                if argv[:2] == ["mkdir", "-p"]:
                    made |= paths
                elif argv[:3] == ["chown", "-R", "appuser:appuser"]:
                    owned |= {posixpath.normpath(posixpath.join(workdir, a)) for a in argv[3:]}
    return {d for d in made if any(d == o or d.startswith(o + "/") for o in owned)}


def test_every_named_volume_mounts_on_an_appuser_directory_of_its_image():
    """Docker gives a new named volume the owner of the image's directory at
    its mount point, and root's when the image has none. Every service runs
    as uid 1500 (appuser), as does the installers' lifecycle engine, which
    writes into each volume's root: the edge image once lacked /app/data, so
    a source install's edge_data came up owned by root."""
    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    named = set(compose.get("volumes") or {})
    checked = []
    for service, spec in compose["services"].items():
        build = spec.get("build")
        if not isinstance(build, dict):
            continue
        directories = appuser_directories((ROOT / build["dockerfile"]).read_text())
        for mount in spec.get("volumes") or []:
            volume, _, target = str(mount).partition(":")
            if volume not in named:
                continue
            assert target.split(":")[0] in directories, (service, mount, build["dockerfile"])
            checked.append(mount)
    assert {"bridge_data:/app/data", "bridge_secrets:/app/secrets",
            "edge_data:/app/data"} <= set(checked), checked
