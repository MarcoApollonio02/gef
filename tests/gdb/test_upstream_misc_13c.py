#!/usr/bin/env python3
"""Focused Task 13C diff, QEMU, hints, and lsix regression checks."""

import builtins
import os
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

from gef import Gef  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.color import Color  # noqa: E402


gdb.execute("set pagination off")
gdb.execute("set confirm off")
_original_import = builtins.__import__


def _reject_optional_dependencies(name, *args, **kwargs):
    if name == "PIL.Image" or name == "pyzbar.pyzbar":
        raise ImportError("optional dependency unavailable")
    return _original_import(name, *args, **kwargs)


builtins.__import__ = _reject_optional_dependencies
try:
    Gef.main()
finally:
    builtins.__import__ = _original_import


def test_lsix_family_registers_without_optional_barcode_dependencies():
    for name in ("lsix", "lsix memory", "lsix file"):
        assert runtime.CommandRegistry.get(name) is not None, name


def test_old_sixel_command_is_not_registered():
    assert runtime.CommandRegistry.get("sixel-memory") is None


def test_srop_hint_builds_a_non_x86_frame():
    output = Color.remove_color(gdb.execute("srop-hint riscv64", to_string=True))
    assert "set a7 = 139 (rt_sigreturn)" in output, output


def test_git_diff_handles_paths_outside_a_repository():
    from gef.commands.misc.diff import DiffOutputGitDiffCommand
    from gef.core.utils import GefUtil

    command = runtime.CommandRegistry.get("diffo git-diff")
    assert isinstance(command, DiffOutputGitDiffCommand)
    command.git = GefUtil.which("git")
    with tempfile.TemporaryDirectory(prefix="gef diffo '") as directory:
        left = os.path.join(directory, "left file")
        right = os.path.join(directory, "right file")
        with open(left, "w", encoding="utf-8") as stream:
            stream.write("left\n")
        with open(right, "w", encoding="utf-8") as stream:
            stream.write("right\n")
        output = command.make_diff(left, right)
    assert output is not None
    assert "left" in output and "right" in output, output


def test_harness_forced_failure():
    assert os.environ.get("GEF_TASK13C_FORCE_FAILURE") != "1", "forced harness failure"


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("UPSTREAM MISC 13C FAIL")
    print("\n".join(_failures))
    gdb.execute("quit 1")

print("UPSTREAM MISC 13C PASS")
gdb.execute("quit 0")
