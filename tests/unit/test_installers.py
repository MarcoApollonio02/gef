"""Installer contract tests with a local modular archive and no network access."""

import io
import os
import subprocess
import tarfile

import pytest


def _archive(path):
    with tarfile.open(str(path), "w:gz") as tar:
        for name, data in (
            ("gef-dev/gef/__init__.py", b"# package\n"),
            ("gef-dev/gef-bootstrap.py", b"# bootstrap\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def _executable(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


def test_minimal_installer_supports_opt_in_paths_and_modular_archive(tmp_path):
    archive = tmp_path / "source.tar.gz"
    _archive(archive)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wget = bindir / "wget"
    wget.write_text('#!/bin/sh\ncp "$GEF_TEST_ARCHIVE" "$4"\n')
    wget.chmod(0o755)
    install = tmp_path / "custom-install"
    gdbinit = tmp_path / "custom.gdbinit"
    env = os.environ.copy()
    env.update({
        "PATH": str(bindir) + os.pathsep + env["PATH"],
        "GEF_TEST_ARCHIVE": str(archive),
        "GEF_INSTALL_DIR": str(install),
        "GEF_GDBINIT_PATH": str(gdbinit),
    })

    result = subprocess.run(
        ["sh", "install-minimal.sh"], env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )

    assert result.returncode == 0, result.stdout
    assert (install / "gef" / "__init__.py").read_text() == "# package\n"
    assert (install / "gef-bootstrap.py").read_text() == "# bootstrap\n"
    assert not (install / "gef.py").exists()
    assert str(install) in gdbinit.read_text()


def test_minimal_installer_rejects_relative_install_directory(tmp_path):
    env = os.environ.copy()
    env.update({"GEF_INSTALL_DIR": "relative", "GEF_GDBINIT_PATH": str(tmp_path / "gdbinit")})
    result = subprocess.run(
        ["sh", "install-minimal.sh"], env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    assert result.returncode != 0
    assert "must be an absolute path" in result.stdout


@pytest.mark.parametrize("script", ["install-minimal.sh", "install-no-uv.sh", "install-uv.sh"])
def test_installers_stage_complete_payload_before_promotion(script):
    source = open(script).read()
    promotion = source.index('mv "${GEF_STAGE_DIR}/gef" "${GEF_PKGDIR}"')
    assert source.index('cp -r "${GEF_SRC}/gef"') < promotion
    assert source.index('cp "${GEF_SRC}/gef-bootstrap.py"') < promotion
    assert source.index('sha512sum "${TMPDIR_GEF}/gef.tar.gz"') < promotion


def test_minimal_installer_failure_after_package_staging_is_retryable(tmp_path):
    archive = tmp_path / "source.tar.gz"
    _archive(archive)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    marker = tmp_path / "fail-once"
    marker.write_text("1")
    _executable(bindir / "wget", 'eval "out=\\${$#}"\n/bin/cp "$GEF_TEST_ARCHIVE" "$out"\n')
    _executable(
        bindir / "cp",
        'case "$*" in\n'
        '  *gef-bootstrap.py*) if [ -e "$GEF_TEST_FAIL_ONCE" ]; then rm "$GEF_TEST_FAIL_ONCE"; exit 74; fi ;;\n'
        'esac\n'
        'exec /bin/cp "$@"\n',
    )
    install = tmp_path / "custom-install"
    env = os.environ.copy()
    env.update({
        "PATH": str(bindir) + os.pathsep + env["PATH"],
        "GEF_TEST_ARCHIVE": str(archive),
        "GEF_TEST_FAIL_ONCE": str(marker),
        "GEF_INSTALL_DIR": str(install),
        "GEF_GDBINIT_PATH": str(tmp_path / "gdbinit"),
    })
    failed = subprocess.run(["sh", "install-minimal.sh"], env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert failed.returncode != 0
    assert not (install / "gef").exists()

    retried = subprocess.run(["sh", "install-minimal.sh"], env=env, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert retried.returncode == 0, retried.stdout
    assert (install / "gef" / "__init__.py").is_file()


def test_uv_installer_targets_custom_named_environment_for_every_install(tmp_path):
    archive = tmp_path / "source.tar.gz"
    _archive(archive)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    uv_log = tmp_path / "uv.log"
    _executable(bindir / "id", "echo 0\n")
    _executable(bindir / "apt-get", "exit 0\n")
    _executable(bindir / "gem", "exit 0\n")
    _executable(bindir / "uname", "echo aarch64\n")
    _executable(bindir / "gdb-multiarch", "echo 3.11\n")
    _executable(
        bindir / "wget",
        'eval "out=\\${$#}"\ncp "$GEF_TEST_ARCHIVE" "$out"\n',
    )
    _executable(
        bindir / "uv",
        'echo "$*" >> "$GEF_TEST_UV_LOG"\n'
        'if [ "$1" = venv ]; then\n'
        '  eval "venv=\\${$#}"\n'
        '  mkdir -p "$venv/bin"\n'
        '  printf \'#!/bin/sh\\necho 3.11\\n\' > "$venv/bin/python"\n'
        '  chmod +x "$venv/bin/python"\n'
        'fi\n',
    )
    install = tmp_path / "custom-install"
    env = os.environ.copy()
    env.update({
        "PATH": str(bindir) + os.pathsep + env["PATH"],
        "GEF_TEST_ARCHIVE": str(archive),
        "GEF_TEST_UV_LOG": str(uv_log),
        "GEF_INSTALL_DIR": str(install),
        "GEF_GDBINIT_PATH": str(tmp_path / "gdbinit"),
    })

    result = subprocess.run(
        ["sh", "install-uv.sh"], env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )

    assert result.returncode == 0, result.stdout
    installs = [line for line in uv_log.read_text().splitlines() if line.startswith("pip install")]
    assert len(installs) == 2
    expected = "--python {:s}".format(str(install / ".venv-gef"))
    assert all(expected in invocation for invocation in installs)
