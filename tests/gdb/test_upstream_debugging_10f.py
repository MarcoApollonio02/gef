#!/usr/bin/env python3
"""Focused Task 10F emulation parity checks."""

import argparse
import io
import os
import sys
from contextlib import redirect_stdout

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef

gdb.execute("set pagination off")
gdb.execute("set confirm off")
Gef.main()

from gef.commands.debugging import emulate as emulate_module
from gef.commands.debugging.emulate import UnicornEmulateCommand
from gef.core import runtime


def undecorated(function):
    while hasattr(function, "__wrapped__"):
        function = function.__wrapped__
    return function


def capture(function, *args):
    output = io.StringIO()
    with redirect_stdout(output):
        function(*args)
    return output.getvalue()


def test_non_positive_instruction_limits_are_rejected_before_emulation():
    original_arch = runtime.current_arch
    original_runner = UnicornEmulateCommand.run_in_process
    calls = []
    try:
        runtime.current_arch = argparse.Namespace(
            unicorn_support=True, pc=0x1000, arch="X86", mode="64"
        )
        UnicornEmulateCommand.run_in_process = staticmethod(lambda kwargs: calls.append(kwargs))
        command = UnicornEmulateCommand.__new__(UnicornEmulateCommand)
        args = argparse.Namespace(
            from_location=None,
            nb_gadget=0,
            to_location=None,
            nb_insn=None,
            only_insns=False,
            verbose=False,
            add_sse=False,
            avoid_avx_neon_opt_func=False,
            emulate_mmap=False,
            quiet=False,
        )
        rendered = capture(undecorated(UnicornEmulateCommand.do_invoke), command, args)
    finally:
        runtime.current_arch = original_arch
        UnicornEmulateCommand.run_in_process = original_runner
    assert "NB_GADGET must be positive" in rendered, rendered
    assert calls == [], calls


def test_unavailable_emulator_is_reported_without_raising():
    original_emulator = emulate_module.UnicornEmulator.Emulator
    try:
        emulate_module.UnicornEmulator.Emulator = lambda kwargs: (_ for _ in ()).throw(
            RuntimeError("engine unavailable")
        )
        rendered = capture(
            UnicornEmulateCommand.run_in_process,
            {"patch_got": False},
        )
    finally:
        emulate_module.UnicornEmulator.Emulator = original_emulator
    assert "Failed to initialize Unicorn: engine unavailable" in rendered, rendered


failures = []
for test in (
    test_non_positive_instruction_limits_are_rejected_before_emulation,
    test_unavailable_emulator_is_reported_without_raising,
):
    try:
        test()
    except Exception as error:
        failures.append("{}: {}".format(test.__name__, error))

if failures:
    print("\n".join(failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM DEBUGGING 10F PASS")
gdb.execute("quit")
