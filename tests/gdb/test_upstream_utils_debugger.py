#!/usr/bin/env python3
"""Focused debugger-navigation and presentation utility checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_utils_debugger.py
"""

import fcntl
import os
import struct
import subprocess
import sys
import tempfile
import termios

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.utils import GefUtil  # noqa: E402

Gef.main()


def test_selected_frame_falls_back_when_gdb_cannot_select_by_level():
    class Frame:
        selected = False

        def select(self):
            self.selected = True

    frame = Frame()
    original_execute = gdb.execute
    original_get_frame_level = GefUtil.__dict__["get_frame_level"]

    def execute(command, *args, **kwargs):
        if command.startswith("select-frame "):
            raise gdb.error("synthetic backtrace limit")
        return original_execute(command, *args, **kwargs)

    try:
        GefUtil.get_frame_level = staticmethod(lambda _frame: 0)
        gdb.execute = execute
        GefUtil.select_frame(frame)
    finally:
        gdb.execute = original_execute
        GefUtil.get_frame_level = original_get_frame_level
    assert frame.selected


def test_breakpoint_ownership_and_symbolic_addresses_on_a_local_inferior():
    class OwnedBreakpoint(gdb.Breakpoint):
        pass

    owner = object()
    other_owner = object()
    owned = OwnedBreakpoint("local_helper")
    owned.owner = owner
    other = OwnedBreakpoint("main")
    other.owner = other_owner
    try:
        assert GefUtil.get_owned_breakpoints(owner) == [owned]
        addresses = GefUtil.get_breakpoint_addresses(owned)
        assert addresses
        assert all(isinstance(address, int) for address in addresses)
    finally:
        owned.delete()
        other.delete()


def test_redirect_terminal_size_uses_the_local_inferior_tty():
    master, slave = os.openpty()
    tty = os.ttyname(slave)
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 37, 91, 0, 0))
        gdb.execute("set inferior-tty {}".format(tty))
        assert GefUtil.get_terminal_size(tty) == (37, 91)
    finally:
        gdb.execute("set inferior-tty /dev/null")
        os.close(master)
        os.close(slave)


def _prepare_local_inferior():
    directory = tempfile.mkdtemp(prefix="gef-utils-debugger-")
    source = os.path.join(directory, "inferior.c")
    binary = os.path.join(directory, "inferior")
    with open(source, "w") as stream:
        stream.write("int local_helper(void) { return 7; }\nint main(void) { return local_helper(); }\n")
    subprocess.check_call(["gcc", "-g", "-O0", source, "-o", binary])
    gdb.execute("file {}".format(binary))
    return directory


_failures = []
try:
    _prepare_local_inferior()
    for _name, _fn in sorted(globals().items()):
        if not _name.startswith("test_"):
            continue
        try:
            _fn()
        except Exception as _error:
            _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))
finally:
    try:
        gdb.execute("kill")
    except gdb.error:
        pass

if _failures:
    print("\n".join(_failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM UTILS DEBUGGER PASS")
