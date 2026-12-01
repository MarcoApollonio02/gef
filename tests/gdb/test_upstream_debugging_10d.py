#!/usr/bin/env python3
"""Focused Task 10D context rendering and late-bound architecture checks."""

import os
import sys
import io
from contextlib import redirect_stdout

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef

gdb.execute("set pagination off")
gdb.execute("set confirm off")
Gef.main()

from gef.commands.debugging import context as context_module
from gef.commands.debugging.context import ContextCodeCommand
from gef.core import runtime


class FakeInstruction:
    address = 0x1000
    mnemonic = "branch"
    operands = []

    def colored_text(self, *args, **kwargs):
        return "branch"


class FakeArch:
    arch = "FAKE"
    mode = "64"
    pc = 0x1000
    has_delay_slot = False
    has_ret_delay_slot = False

    def is_conditional_branch(self, insn):
        return True

    def is_branch_taken(self, insn):
        return None, "unreadable target"

    def is_jump(self, insn):
        return False

    def is_call(self, insn):
        return False

    def is_ret(self, insn):
        return False


def test_unknown_branch_and_late_bound_architecture():
    original_arch = runtime.current_arch
    original_disassemble = context_module.Disasm.gef_disassemble
    original_get = context_module.Config.get_gef_setting
    original_frame = gdb.selected_frame
    output = io.StringIO()
    try:
        runtime.current_arch = FakeArch()
        context_module.Disasm.gef_disassemble = staticmethod(lambda *args, **kwargs: [FakeInstruction()])
        values = {
            "context_code.use_native_x_command": False,
            "context_code.nb_lines": 1,
            "context_code.nb_lines_prev": 0,
            "context_code.show_opcodes_size": 0,
            "context_code.show_opcodes_size_x64_x86": 0,
            "theme.context_code_past": "",
            "theme.context_code_future": "",
            "theme.context_title_line": "",
            "theme.context_title_message": "",
            "context_code.use_capstone": False,
            "context_code.peek_conditional_branch": True,
        }
        context_module.Config.get_gef_setting = staticmethod(values.get)
        gdb.selected_frame = lambda: None
        command = ContextCodeCommand.__new__(ContextCodeCommand)
        command.get_breakpoints = lambda: set()
        with redirect_stdout(output):
            command.context_code(None)
    finally:
        runtime.current_arch = original_arch
        context_module.Disasm.gef_disassemble = original_disassemble
        context_module.Config.get_gef_setting = original_get
        gdb.selected_frame = original_frame
    rendered = output.getvalue()
    assert "UNKNOWN (unreadable target)" in rendered, rendered


failures = []
try:
    test_unknown_branch_and_late_bound_architecture()
except Exception as error:
    failures.append("{}: {}".format(type(error).__name__, error))

if failures:
    print("\n".join(failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM DEBUGGING 10D PASS")
gdb.execute("quit")
