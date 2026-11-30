#!/usr/bin/env python3
"""Focused upstream instruction/disassembly regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_instruction.py
"""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.instruction import Disasm, Instruction, get_insn_prev  # noqa: E402

Gef.main()


def test_get_insn_prev_uses_one_predecessor_for_fixed_width_architecture():
    saved_arch = runtime.current_arch
    saved_disassemble = Disasm.__dict__["gef_disassemble"]
    calls = []
    current = Instruction(0x1004, "nop", "", b"\x00\x00\x00\x00")
    previous = Instruction(0x1000, "nop", "", b"\x00\x00\x00\x00")

    class FixedWidthArch:
        instruction_length = 4

    def boundary_disassemble(addr, nb_insn, nb_prev=0):
        calls.append((addr, nb_insn, nb_prev))
        if nb_prev == 1:
            return iter((previous, current))
        return iter((current,))

    try:
        runtime.current_arch = FixedWidthArch()
        Disasm.gef_disassemble = staticmethod(boundary_disassemble)
        assert get_insn_prev(current.address) is previous
        assert calls == [(current.address, 0, 1)]
    finally:
        runtime.current_arch = saved_arch
        Disasm.gef_disassemble = saved_disassemble


def test_previous_instruction_search_skips_unreadable_boundary_probe():
    saved_arch = runtime.current_arch
    saved_disassemble = Disasm.__dict__["gdb_disassemble"]
    saved_get_insn = sys.modules["gef.core.instruction"].get_insn
    current = Instruction(0x2000, "nop", "", b"\x90")
    previous = Instruction(0x1FFF, "nop", "", b"\x90")
    probes = []

    class VariableWidthArch:
        instruction_length = None

    def boundary_disassemble(start, nb_insn=None, end_pc=None):
        probes.append(start)
        if len(probes) == 1:
            raise gdb.MemoryError("crossed an unreadable mapping boundary")
        return iter((previous, current))

    try:
        runtime.current_arch = VariableWidthArch()
        Disasm.gdb_disassemble = staticmethod(boundary_disassemble)
        sys.modules["gef.core.instruction"].get_insn = lambda addr: current
        assert Disasm.gdb_get_nth_previous_instruction_address(current.address, 1) == previous.address
        assert len(probes) == 2
    finally:
        runtime.current_arch = saved_arch
        Disasm.gdb_disassemble = saved_disassemble
        sys.modules["gef.core.instruction"].get_insn = saved_get_insn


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

print("UPSTREAM INSTRUCTION PASS")
