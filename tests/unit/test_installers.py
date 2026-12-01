"""Installer contract tests with a local modular archive and no network access."""

import io
import os
import subprocess
import tarfile


def _archive(path):
    with tarfile.open(str(path), "w:gz") as tar:
        for name, data in (
            ("gef-dev/gef/__init__.py", b"# package\n"),
            ("gef-dev/gef-bootstrap.py", b"# bootstrap\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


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
