#!/usr/bin/env python3
"""Focused upstream ARC, CRIS, CSKY, and XTENSA backend checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402,F401

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch import arc, cris, csky, xtensa  # noqa: E402
from gef.core.instruction import Instruction  # noqa: E402

Gef.main()


def insn(mnemonic, operands=(), address=0x1000):
    return Instruction(address, mnemonic, ",".join(operands), b"")


def test_arc_v2_flags_jump_forms_and_branch_aliases():
    arch = arc.ARC()
    original_get_arch = arc.get_arch
    original_get_register = arc.get_register
    arc.get_arch = lambda: "ARCV2"
    arc.get_register = lambda register: {"$status32": 1 << 11, "r0": 0b1000}.get(register)
    try:
        assert arch.flags_table[31] == "ie"
        assert arch.is_jump(insn("j_s.d", ("[r0]",)))
        assert arch.is_ret(insn("jeq", ("[blink]",)))
        assert arch.is_branch_taken(insn("bz", ("0x2000",))) == (True, "Z")
        assert arch.is_branch_taken(insn("bbit1", ("r0", "3", "0x2000"))) == (
            True, "r0&1<<3!=0",
        )
    finally:
        arc.get_arch = original_get_arch
        arc.get_register = original_get_register


def test_cris_v32_registers_calls_returns_and_unreadable_flags():
    arch = cris.CRIS()
    original_get_register = cris.get_register
    cris.get_register = lambda register: {"$ccs": 0, "$dccr": None}.get(register)
    try:
        assert arch.flag_register == "$ccs"
        assert arch.all_registers[-1] == "$ccs"
        assert arch.syscall_parameters[-1] == "$srp"
        assert arch.is_call(insn("bsr"))
        assert arch.is_ret(insn("jump", ("[$sp+]",)))
        assert arch.is_conditional_branch(insn("bhs"))
        assert arch.is_branch_taken(insn("bhs")) == (True, "!C")
        cris.get_register = lambda register: None
        assert arch.is_branch_taken(insn("beq")) == (None, "Could not read $dccr")
    finally:
        cris.get_register = original_get_register


def test_csky_abiv1_registers_instructions_and_pop_return():
    arch = csky.CSKY()
    arch.is_abiv1 = lambda: True
    assert arch.return_register == "$r2"
    assert arch.function_parameters == ["$r2", "$r3", "$r4", "$r5", "$r6", "$r7"]
    assert arch.syscall_register == "$r1"
    assert arch.syscall_parameters == ["$r2", "$r3", "$r4", "$r5", "$r6", "$r7"]
    assert arch.nop_insn == b"\x00\x12"
    assert arch.infloop_insn == b"\xff\xf7"
    assert arch.ret_insn == b"\xcf\x00"
    assert arch.syscall_insn == b"\x08\x00"
    assert arch.is_ret(insn("pop"))


def test_xtensa_endian_opcodes_windowed_parameters_and_return_address():
    arch = xtensa.XTENSA()
    original_endian = xtensa.Endian.is_big_endian
    original_get_insn = xtensa.get_insn
    original_get_register = xtensa.get_register
    xtensa.Endian.is_big_endian = staticmethod(lambda: True)
    xtensa.get_register = lambda register: {"$a4": 0x44, "$a0": 0xC0001234}.get(register)
    try:
        assert arch.nop_insn == b"\x0f\xd3"
        assert arch.infloop_insn == b"\xfc\xff\x63"
        assert arch.ret_insn == b"\x0f\xd1"
        assert arch.syscall_insn == b"\x00\x05\x00"
        xtensa.get_insn = lambda: insn("add")
        assert arch.get_ith_parameter(2) == ("$a4", 0x44)
        xtensa.get_insn = lambda: insn("call4")
        assert arch.get_ith_parameter(2, in_func=False) == ("$a8", None)
        assert arch.get_ra(insn("retw", address=0x40001000), None) == 0x40001234
    finally:
        xtensa.Endian.is_big_endian = original_endian
        xtensa.get_insn = original_get_insn
        xtensa.get_register = original_get_register


try:
    test_arc_v2_flags_jump_forms_and_branch_aliases()
    test_cris_v32_registers_calls_returns_and_unreadable_flags()
    test_csky_abiv1_registers_instructions_and_pop_return()
    test_xtensa_endian_opcodes_windowed_parameters_and_return_address()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM ARCH 8B1 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM ARCH 8B1 PASS")
gdb.execute("quit 0")
