#!/usr/bin/env python3
"""Focused Task 10C timed execution and cleanup checks."""

import os
import sys
import threading
import time

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef


gdb.execute("set pagination off")
gdb.execute("set confirm off")
Gef.main()

from gef.core import runtime
from gef.core.instruction import get_insn
from gef.core.process import is_alive


commands = {command._cmdline_ for command in runtime.CommandRegistry.registered}
assert "continue-after" in commands, commands
assert "interrupt-after" in commands, commands


def reset_sleep(seconds):
    if is_alive():
        gdb.execute("kill", to_string=True)
    for breakpoint in gdb.breakpoints() or ():
        breakpoint.delete()
    gdb.execute("file /bin/sleep")
    gdb.execute("set args {}".format(seconds))
    gdb.execute("start", to_string=True)


def reset_true():
    if is_alive():
        gdb.execute("kill", to_string=True)
    for breakpoint in gdb.breakpoints() or ():
        breakpoint.delete()
    gdb.execute("file /bin/true")
    gdb.execute("start", to_string=True)


def assert_no_new_threads(before):
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        leaked = [thread for thread in threading.enumerate()
                  if thread.ident not in before and thread.is_alive()]
        if not leaked:
            return
        time.sleep(0.01)
    assert not leaked, leaked


def test_invalid_durations_do_not_resume():
    reset_sleep(1)
    pc = gdb.parse_and_eval("$pc")
    for command in ("continue-after", "interrupt-after"):
        for seconds in ("nope", "nan", "inf", "-inf", "0", "-1"):
            output = gdb.execute("{} -q -- {}".format(command, seconds), to_string=True)
            expected = "invalid float value" if seconds == "nope" else "Invalid seconds"
            assert expected in output, (command, seconds, output)
            assert is_alive()
            assert gdb.parse_and_eval("$pc") == pc


def test_continue_after_resumes_bounded_inferior():
    reset_sleep(0.01)
    started = time.monotonic()
    gdb.execute("continue-after -q 0.01", to_string=True)
    assert time.monotonic() - started < 1
    assert not is_alive()


def test_interrupt_after_interrupts_and_cleans_thread():
    reset_sleep(2)
    before = {thread.ident for thread in threading.enumerate()}
    started = time.monotonic()
    gdb.execute("interrupt-after -q 0.05", to_string=True)
    assert time.monotonic() - started < 1
    assert is_alive()
    assert_no_new_threads(before)


def test_interrupt_after_cancels_on_early_stop():
    reset_sleep(1)
    gdb.execute("break nanosleep")
    before = {thread.ident for thread in threading.enumerate()}
    started = time.monotonic()
    gdb.execute("interrupt-after -q 1", to_string=True)
    assert time.monotonic() - started < 1
    assert is_alive()
    assert_no_new_threads(before)


def test_exec_until_steps_with_and_without_skip_lib():
    for option in ("", " -N"):
        reset_true()
        output = gdb.execute("exec-until call{}".format(option), to_string=True)
        assert "not defined" not in output, output
        assert is_alive(), output
        assert runtime.current_arch.is_call(get_insn()), (option, get_insn(), output)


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

print("UPSTREAM DEBUGGING 10C PASS")
gdb.execute("quit")
