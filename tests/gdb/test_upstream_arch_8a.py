#!/usr/bin/env python3
"""Focused upstream x86 and ARM architecture backend checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402,F401

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch import arm, x86  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.instruction import Instruction  # noqa: E402

Gef.main()


def insn(mnemonic, operands=(), opcodes=b""):
    return Instruction(0x1000, mnemonic, ",".join(operands), bytes(opcodes))


def test_x86_branch_forms_and_loop_conditions():
    arch = x86.X86_64()
    assert arch.is_call(insn("callq", ("0x2000",)))
    assert arch.is_jump(insn("ljmp", ("$0x8", "$0x2000")))
    assert arch.is_ret(insn("lretq"))
    assert arch.is_conditional_branch(insn("data16", ("loop 0x1000",), b"\x66\xe2\xfc"))

    original_parse = gdb.parse_and_eval
    original_get_register = x86.get_register
    gdb.parse_and_eval = lambda register: {"$rcx": 2, "$ecx": 2}[register]
    x86.get_register = lambda register: 0
    try:
        assert arch.is_branch_taken(insn("loop", ("0x1000",), b"\xe2\xfe")) == (
            True, "($rcx-1)!=0",
        )
        assert arch.is_branch_taken(insn("addr32", ("loop 0x1000",), b"\x67\xe2\xfd")) == (
            True, "($ecx-1)!=0",
        )
    finally:
        gdb.parse_and_eval = original_parse
        x86.get_register = original_get_register


def test_arch_switch_keeps_stack_parameter_reads_late_bound():
    original_read = x86.read_int_from_memory
    x86.read_int_from_memory = lambda address: address
    try:
        runtime.set_current_arch(x86.X86())
        assert runtime.current_arch.get_ith_parameter(1, in_func=False, sp=0x1000) == (
            "[sp + 0x4]", 0x1004,
        )
        runtime.set_current_arch(x86.X86_64())
        assert runtime.current_arch.get_ith_parameter(6, in_func=False, sp=0x2000) == (
            "[sp + 0x0]", 0x2000,
        )
    finally:
        x86.read_int_from_memory = original_read


def test_arm_register_and_bit_test_branches():
    arch = arm.ARM()
    arch.cached_is_cortex_m = False
    original_get_register = arm.get_register
    values = {"$cpsr": 0, "r0": 0x8}
    arm.get_register = lambda register: values.get(register)
    try:
        assert arch.is_branch_taken(insn("tbnz", ("r0", "#3", "0x2000"))) == (
            True, "r0&1<<3!=0",
        )
        assert arch.is_branch_taken(insn("tbz", ("r0", "#2", "0x2000"))) == (
            True, "r0&1<<2==0",
        )
    finally:
        arm.get_register = original_get_register


def test_vvar_batches_avoid_stack_and_frame_registers():
    original_exec = x86.ExecAsm

    class FakeExec:
        calls = []

        def __init__(self, codes, regs=None, step=None, use_bp=False):
            self.regs = regs
            self.calls.append((tuple(regs), step, use_bp))

        def exec_code(self, check_complete=False):
            assert check_complete
            return {"reg": {reg: index for index, reg in enumerate(self.regs)}}

    x86.ExecAsm = FakeExec
    try:
        runtime.set_current_arch(x86.X86())
        assert len(runtime.current_arch.read24(0x1000)) == 24
        assert FakeExec.calls[-1] == (("$eax", "$ebx", "$ecx", "$edx", "$esi", "$edi"), 6, True)
        runtime.set_current_arch(x86.X86_64())
        assert len(runtime.current_arch.read112(0x2000)) == 112
        assert "$rsp" not in FakeExec.calls[-1][0]
        assert "$rbp" not in FakeExec.calls[-1][0]
        assert FakeExec.calls[-1][1:] == (14, True)
    finally:
        x86.ExecAsm = original_exec


def test_16_bit_flags_and_aarch64_exception_return():
    original_arm_get_register = arm.get_register
    original_x86_get_register = x86.get_register
    x86.get_register = lambda register: 0
    try:
        assert "Ring=" not in x86.X86_16().flag_register_to_human(0)
    finally:
        x86.get_register = original_x86_get_register

    values = {"$cpsr": 0b1000, "$ELR_EL2": 0x12345678}
    arm.get_register = lambda register: values[register]
    try:
        assert arm.AARCH64().get_ra(insn("eret"), None) == 0x12345678
    finally:
        arm.get_register = original_arm_get_register


try:
    test_x86_branch_forms_and_loop_conditions()
    test_arch_switch_keeps_stack_parameter_reads_late_bound()
    test_arm_register_and_bit_test_branches()
    test_vvar_batches_avoid_stack_and_frame_registers()
    test_16_bit_flags_and_aarch64_exception_return()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM ARCH 8A FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM ARCH 8A PASS")
gdb.execute("quit 0")
