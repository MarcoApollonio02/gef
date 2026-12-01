#!/usr/bin/env python3
"""Focused Task 13A register view/edit regression checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

from gef import Gef  # noqa: E402
from gef.commands.registers.modify import EditFlagsCommand  # noqa: E402
from gef.commands.registers.view import SseCommand  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.color import Color  # noqa: E402
from gef.core.registers import get_register  # noqa: E402


gdb.execute("set pagination off")
gdb.execute("set confirm off")
Gef.main()
gdb.execute("gef config context.enable false")
gdb.execute("file /bin/true")
gdb.execute("starti")


def command_output(command):
    return Color.remove_color(gdb.execute(command, to_string=True))


def test_invalid_vector_register_name_is_rejected():
    output = command_output("xmmset $xmm0junk=1")
    assert "Invalid register name" in output, output


def test_flag_edits_are_validated_before_any_register_write():
    flag_register = runtime.current_arch.flag_register
    original = get_register(flag_register)
    output = command_output("edit-flags zero+ definitely-not-a-flag+")
    assert "Invalid flag name 'definitely-not-a-flag'" in output, output
    assert get_register(flag_register) == original


def test_sse_reports_when_no_register_can_be_read():
    import gef.commands.registers.view as view

    original_execute = view.gdb.execute
    output = []

    def unavailable(command, to_string=False):
        if command.startswith("info registers $xmm"):
            raise gdb.error("unavailable")
        return original_execute(command, to_string=to_string)

    try:
        view.gdb.execute = unavailable
        view.err = output.append
        view.gef_print = output.append
        SseCommand.print_sse(object())
    finally:
        view.gdb.execute = original_execute
        from gef.core.color import err, gef_print
        view.err = err
        view.gef_print = gef_print

    assert output == ["Could not find sse registers"], output


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    raise AssertionError("\n".join(_failures))

print("UPSTREAM MISC 13A PASS")
gdb.execute("quit 0")
