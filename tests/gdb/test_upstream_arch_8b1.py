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
from gef.core import arch_base, memory, runtime  # noqa: E402
from gef.core.instruction import Instruction  # noqa: E402

Gef.main()


def insn(mnemonic, operands=(), address=0x1000):
    return Instruction(address, mnemonic, ",".join(operands), b"")


def test_arc_v2_flags_jump_forms_and_branch_aliases():
    arch = arc.ARC()
    original_get_arch = arc.get_arch
    original_get_register = arc.get_register
    original_rotation = arc.ARC.ptr_mangle_rotation
    arc.get_arch = lambda: "ARCV2"
    arc.get_register = lambda register: {"$status32": 1 << 11, "r0": 0b1000}.get(register)
    arc.ARC.ptr_mangle_rotation = None
    try:
        assert arch.flags_table[31] == "ie"
        assert arch.is_jump(insn("j_s.d", ("[r0]",)))
        assert arch.is_ret(insn("jeq", ("[blink]",)))
        assert arch.is_branch_taken(insn("bz", ("0x2000",))) == (True, "Z")
        assert arch.is_branch_taken(insn("bbit1", ("r0", "3", "0x2000"))) == (
            True, "r0&1<<3!=0",
        )
        assert arch.decode_cookie(0x10, 0x3) == 0x10
        assert arch.encode_cookie(0x10, 0x3) == 0x10
    finally:
        arc.get_arch = original_get_arch
        arc.get_register = original_get_register
        arc.ARC.ptr_mangle_rotation = original_rotation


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
    original_rotation = csky.CSKY.ptr_mangle_rotation
    csky.CSKY.ptr_mangle_rotation = None
    try:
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
        assert arch.decode_cookie(0x10, 0x3) == 0x13
        assert arch.encode_cookie(0x10, 0x3) == 0x13
    finally:
        csky.CSKY.ptr_mangle_rotation = original_rotation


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


def test_xtensa_stack_parameters_use_explicit_and_default_stack_pointer():
    arch = xtensa.XTENSA()
    original_read = memory.read_int_from_memory
    original_get_register = arch_base.get_register
    original_alignment = xtensa.AddressUtil.get_memory_alignment
    original_arch = runtime.current_arch
    memory.read_int_from_memory = lambda address: address + 1
    arch_base.get_register = lambda register: 0x2000 if register == "$sp" else None
    xtensa.AddressUtil.get_memory_alignment = staticmethod(lambda: 4)
    runtime.set_current_arch(arch)
    try:
        assert arch.get_ith_parameter(6, sp=0x1000) == ("[sp + 0x0]", 0x1001)
        assert arch.get_ith_parameter(7) == ("[sp + 0x4]", 0x2005)
    finally:
        memory.read_int_from_memory = original_read
        arch_base.get_register = original_get_register
        xtensa.AddressUtil.get_memory_alignment = original_alignment
        runtime.set_current_arch(original_arch)


try:
    test_xtensa_stack_parameters_use_explicit_and_default_stack_pointer()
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
