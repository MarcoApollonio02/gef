#!/usr/bin/env python3
"""Focused Task 10E assembly/disassembly parity checks."""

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

from gef.commands.debugging import assemble as assemble_module
from gef.commands.debugging.assemble import (
    AssembleCommand,
    CapstoneDisassembleCommand,
    DisassembleCommand,
)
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


def test_capstone_options_are_validated_before_the_engine():
    command = CapstoneDisassembleCommand.__new__(CapstoneDisassembleCommand)
    command.repeat_count = 0
    args = argparse.Namespace(location="endian=2", length=None, args=[])
    rendered = capture(undecorated(CapstoneDisassembleCommand.do_invoke), command, args)
    assert "endian must be 0 or 1" in rendered, rendered


def test_assembler_assembles_the_whole_block_once():
    original_arch = runtime.current_arch
    original_get_arch = assemble_module.UnicornKeystoneCapstone.get_keystone_arch
    original_assemble = assemble_module.UnicornKeystoneCapstone.keystone_assemble
    calls = []
    try:
        runtime.current_arch = None
        assemble_module.UnicornKeystoneCapstone.get_keystone_arch = staticmethod(
            lambda **kwargs: (1, 2)
        )

        def fake_assemble(code, arch, mode, *args, **kwargs):
            calls.append((code, kwargs.get("addr")))
            return b"\x90\x90"

        assemble_module.UnicornKeystoneCapstone.keystone_assemble = staticmethod(fake_assemble)
        args = argparse.Namespace(
            arch=None,
            mode=None,
            big_endian=False,
            as_shellcode=False,
            overwrite_location=None,
            hex=True,
            infile=None,
            instruction=["nop ; nop"],
        )
        command = AssembleCommand.__new__(AssembleCommand)
        rendered = capture(undecorated(AssembleCommand.do_invoke), command, args)
    finally:
        runtime.current_arch = original_arch
        assemble_module.UnicornKeystoneCapstone.get_keystone_arch = original_get_arch
        assemble_module.UnicornKeystoneCapstone.keystone_assemble = original_assemble
    assert calls == [("nop ; nop", 0x1000)], calls
    assert "9090" in rendered, rendered


def test_disassembler_reports_bytes_the_engine_did_not_decode():
    original_arch = runtime.current_arch
    original_get_arch = assemble_module.UnicornKeystoneCapstone.get_capstone_arch
    original_capstone = sys.modules.get("capstone")

    class FakeCs:
        detail = False

        def __init__(self, arch, mode):
            pass

        def disasm(self, code, address):
            return []

    class FakeCapstone:
        class CsError(Exception):
            pass

        Cs = FakeCs

    try:
        runtime.current_arch = None
        assemble_module.UnicornKeystoneCapstone.get_capstone_arch = staticmethod(
            lambda **kwargs: (1, 2)
        )
        sys.modules["capstone"] = FakeCapstone
        args = argparse.Namespace(
            arch=None,
            mode=None,
            big_endian=False,
            infile=None,
            hex_code=["90"],
        )
        command = DisassembleCommand.__new__(DisassembleCommand)
        rendered = capture(undecorated(DisassembleCommand.do_invoke), command, args)
    finally:
        runtime.current_arch = original_arch
        assemble_module.UnicornKeystoneCapstone.get_capstone_arch = original_get_arch
        if original_capstone is None:
            sys.modules.pop("capstone", None)
        else:
            sys.modules["capstone"] = original_capstone
    assert "Undecoded bytes at 0x0: 90" in rendered, rendered


failures = []
for test in (
    test_capstone_options_are_validated_before_the_engine,
    test_assembler_assembles_the_whole_block_once,
    test_disassembler_reports_bytes_the_engine_did_not_decode,
):
    try:
        test()
    except Exception as error:
        failures.append("{}: {}".format(test.__name__, error))

if failures:
    print("\n".join(failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM DEBUGGING 10E PASS")
gdb.execute("quit")
