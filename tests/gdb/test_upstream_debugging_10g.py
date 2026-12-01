#!/usr/bin/env python3
"""Focused Task 10G syscall-command parity checks."""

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

from gef.commands.debugging import syscall as syscall_module
from gef.commands.debugging.syscall import CallSyscallCommand, SyscallSearchCommand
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


def test_call_syscall_rejects_an_argument_wider_than_its_abi_slot():
    original_arch = runtime.current_arch
    original_get_table = syscall_module.Syscall.get_syscall_table
    entry = argparse.Namespace(name="demo", nr=7, args_full=["unsigned int value"])
    table = argparse.Namespace(nr_table={7: entry})
    try:
        runtime.current_arch = argparse.Namespace(
            arch="TEST", mode="32", ptrsize=4,
            syscall_parameters=["$a0"], return_register="$v0",
        )
        syscall_module.Syscall.get_syscall_table = staticmethod(lambda *unused: table)
        command = CallSyscallCommand.__new__(CallSyscallCommand)
        args = argparse.Namespace(syscall_name="demo", syscall_args=[0x1_0000_0000])
        rendered = capture(undecorated(CallSyscallCommand.do_invoke), command, args)
    finally:
        runtime.current_arch = original_arch
        syscall_module.Syscall.get_syscall_table = original_get_table
    assert "Argument 1 out of range for 32 bits" in rendered, rendered


def test_syscall_search_rejects_an_invalid_regex_before_target_lookup():
    original_get_table = syscall_module.Syscall.get_syscall_table
    calls = []
    try:
        syscall_module.Syscall.get_syscall_table = staticmethod(lambda *args: calls.append(args))
        command = SyscallSearchCommand.__new__(SyscallSearchCommand)
        args = argparse.Namespace(arch="NOT-AN-ARCH", mode="32", search_pattern="[", no_pager=True, verbose=False)
        rendered = capture(undecorated(SyscallSearchCommand.do_invoke), command, args)
    finally:
        syscall_module.Syscall.get_syscall_table = original_get_table
    assert "Invalid regex:" in rendered, rendered
    assert calls == [], calls


def test_syscall_search_reports_an_invalid_architecture_target():
    original_get_table = syscall_module.Syscall.get_syscall_table
    calls = []
    try:
        syscall_module.Syscall.get_syscall_table = staticmethod(
            lambda *args: calls.append(args)
        )
        command = SyscallSearchCommand.__new__(SyscallSearchCommand)
        args = argparse.Namespace(
            arch="NOT-AN-ARCH", mode="invalid-mode", search_pattern="write",
            no_pager=True, verbose=False,
        )
        rendered = capture(undecorated(SyscallSearchCommand.do_invoke), command, args)
    finally:
        syscall_module.Syscall.get_syscall_table = original_get_table
    assert calls == [("NOT-AN-ARCH", "invalid-mode")], calls
    assert "Please specify the valid architecture." in rendered, rendered


def test_hppa_help_only_advertises_the_supported_32_bit_table():
    assert "-a HPPA -m 32" in SyscallSearchCommand._example_
    assert "-a HPPA -m 64" not in SyscallSearchCommand._example_


failures = []
for test in (
    test_call_syscall_rejects_an_argument_wider_than_its_abi_slot,
    test_syscall_search_rejects_an_invalid_regex_before_target_lookup,
    test_syscall_search_reports_an_invalid_architecture_target,
    test_hppa_help_only_advertises_the_supported_32_bit_table,
):
    try:
        test()
    except Exception as error:
        failures.append("{}: {}".format(test.__name__, error))

if failures:
    print("\n".join(failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM DEBUGGING 10G PASS")
gdb.execute("quit")
