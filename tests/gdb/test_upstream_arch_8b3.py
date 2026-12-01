#!/usr/bin/env python3
"""Focused upstream RISC-V, s390x, and SPARC backend checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch import riscv, s390x, sparc  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.instruction import Instruction  # noqa: E402

Gef.main()


def insn(mnemonic, operands=(), opcodes=b""):
    return Instruction(0x1000, mnemonic, ",".join(operands), bytes(opcodes))


def test_architectures_are_auto_discovered_and_switchable():
    assert runtime.ArchRegistry.find("RISCV") is riscv.RISCV
    assert runtime.ArchRegistry.find("S390X") is s390x.S390X
    assert runtime.ArchRegistry.find("SPARC64") is sparc.SPARC64
    original_arch = runtime.current_arch
    try:
        for arch in (riscv.RISCV(), s390x.S390X(), sparc.SPARC64()):
            runtime.set_current_arch(arch)
            assert runtime.current_arch is arch
    finally:
        runtime.set_current_arch(original_arch)


def test_riscv_alias_branches_and_return_forms():
    arch = riscv.RISCV()
    original_get_register = riscv.get_register
    riscv.get_register = lambda register: {"a0": 0xFFFFFFFF, "$zero": 0}.get(register)
    try:
        assert arch.is_ret(insn("jr", ("ra",)))
        assert not arch.is_jump(insn("jr", ("ra",)))
        assert arch.is_conditional_branch(insn("blez", ("a0", "0x2000")))
        assert arch.is_branch_taken(insn("blez", ("a0", "0x2000"))) == (
            True, "-1<=0",
        )
    finally:
        riscv.get_register = original_get_register


def test_s390x_encoded_branch_masks_and_explicit_stack_pointer():
    arch = s390x.S390X()
    assert not arch.is_call(insn("basr", ("%r13", "%r0")))
    assert not arch.is_conditional_branch(insn("bcr", ("15", "%r0"), b"\x07\xf0"))
    assert arch.is_conditional_branch(insn("jhe", ("0x2000",), b"\xa7\xb4"))

    original_read = s390x.read_int_from_memory
    original_arch = runtime.current_arch
    s390x.read_int_from_memory = lambda address: address
    runtime.set_current_arch(arch)
    try:
        assert arch.get_ith_parameter(5, sp=0x1000) == ("[sp + 0xa0]", 0x10A0)
    finally:
        s390x.read_int_from_memory = original_read
        runtime.set_current_arch(original_arch)


def test_sparc_register_branch_fpu_branch_and_leaf_stack_layout():
    arch = sparc.SPARC64()
    original_get_register = sparc.get_register
    original_read = sparc.read_int_from_memory
    original_window = sparc.SPARC64.__dict__.get("is_register_window_saved")
    original_arch = runtime.current_arch
    sparc.get_register = lambda register: {"$o0": 0x44, "$g1": 0xFFFFFFFFFFFFFFFF, "$fsr": 2 << 10}.get(register)
    sparc.read_int_from_memory = lambda address: address
    sparc.SPARC64.is_register_window_saved = lambda self: False
    runtime.set_current_arch(arch)
    try:
        assert arch.is_jump(insn("jmp", ("%g1",)))
        assert arch.is_branch_taken(insn("brlz", ("%g1", "0x2000"))) == (
            True, "$g1<0",
        )
        assert arch.is_branch_taken(insn("fbg", ("0x2000",))) == (True, "fcc0==2")
        assert arch.get_ith_parameter(0) == ("$o0", 0x44)
        assert arch.get_ith_parameter(6, in_func=False, sp=0x1000) == (
            "[sp + 0x8af]", 0x18AF,
        )
    finally:
        sparc.get_register = original_get_register
        sparc.read_int_from_memory = original_read
        runtime.set_current_arch(original_arch)
        if original_window is None:
            del sparc.SPARC64.is_register_window_saved
        else:
            sparc.SPARC64.is_register_window_saved = original_window


try:
    test_architectures_are_auto_discovered_and_switchable()
    test_riscv_alias_branches_and_return_forms()
    test_s390x_encoded_branch_masks_and_explicit_stack_pointer()
    test_sparc_register_branch_fpu_branch_and_leaf_stack_layout()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM ARCH 8B3 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM ARCH 8B3 PASS")
gdb.execute("quit 0")
