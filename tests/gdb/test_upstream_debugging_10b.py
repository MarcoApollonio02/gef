#!/usr/bin/env python3
"""Focused Task 10B breakpoint lifecycle and condition checks."""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef


gdb.execute("set pagination off")
gdb.execute("set confirm off")
Gef.main()

from gef.commands.debugging.breakpoint import EntryBreakBreakpoint
from gef.core import runtime
from gef.core.process import is_alive


directory = tempfile.mkdtemp(prefix="gef-debugging-10b-")
source = os.path.join(directory, "inferior.c")
binary = os.path.join(directory, "inferior")
with open(source, "w") as stream:
    stream.write(
        "__attribute__((noinline)) int marker(int value) { return value + 1; }\n"
        "int main(void) { marker(1); return 0; }\n"
    )
subprocess.check_call(["gcc", "-g", "-O0", "-no-pie", source, "-o", binary])


def reset_inferior():
    if is_alive():
        gdb.execute("kill", to_string=True)
    for breakpoint in gdb.breakpoints() or ():
        breakpoint.delete()
    gdb.execute("file {}".format(binary))


def test_entry_breakpoint_records_real_hit():
    reset_inferior()
    breakpoint = EntryBreakBreakpoint("marker")
    assert breakpoint.hit is False
    gdb.execute("run", to_string=True)
    assert breakpoint.hit is True


def test_multi_break_keeps_valid_targets_after_invalid_one():
    reset_inferior()
    output = gdb.execute("multi-break definitely_missing_symbol marker", to_string=True)
    assert "definitely_missing_symbol" in output, output
    locations = [breakpoint.location for breakpoint in gdb.breakpoints() or ()]
    assert "marker" in locations, locations


def test_conditional_breakpoint_stops_on_non_branch():
    reset_inferior()
    gdb.execute("break-if-taken marker")
    output = gdb.execute("run", to_string=True)
    assert is_alive(), output
    assert "is not a conditional branch" in output, output


def test_entry_break_run_removes_unhit_pending_breakpoint():
    reset_inferior()
    gdb.execute("set breakpoint pending on")
    breakpoint = EntryBreakBreakpoint("definitely_missing_symbol")
    command = runtime.CommandRegistry.get("entry-break")
    command.command_args = ""
    command.run()
    assert not breakpoint.is_valid()


failures = []
try:
    for name, function in sorted(globals().items()):
        if not name.startswith("test_"):
            continue
        try:
            function()
        except Exception as error:
            failures.append("{}: {}: {}".format(name, type(error).__name__, error))
finally:
    try:
        if is_alive():
            gdb.execute("kill", to_string=True)
    except gdb.error:
        pass

if failures:
    print("\n".join(failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM DEBUGGING 10B PASS")
gdb.execute("quit")
