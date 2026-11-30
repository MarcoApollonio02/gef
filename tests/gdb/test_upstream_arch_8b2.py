#!/usr/bin/env python3
"""Focused upstream HPPA, M68K, MIPS, and PPC backend checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch import hppa, m68k, mips, ppc  # noqa: E402
from gef.commands.debugging.syscall import SyscallSearchCommand  # noqa: E402
from gef.core import runtime, syscall  # noqa: E402
from gef.core.instruction import Instruction  # noqa: E402

Gef.main()


def insn(mnemonic, operands=(), opcodes=b""):
    return Instruction(0x1000, mnemonic, ",".join(operands), bytes(opcodes))


def test_hppa64_is_removed_without_removing_hppa32():
    assert not hasattr(hppa, "HPPA64")
    assert not hasattr(syscall, "SyscallHPPA64")
    assert all(cls.__name__ != "HPPA64" for cls in runtime.ArchRegistry.all())
    assert runtime.ArchRegistry.find("HPPA64") is None
    assert runtime.ArchRegistry.find("HPPA32") is hppa.HPPA


def test_syscall_search_help_does_not_advertise_removed_hppa64():
    example = SyscallSearchCommand._example_
    assert "HPPA -m 32" in example
    assert "HPPA -m 64" not in example
    assert "hppa64" not in example.lower()


def test_hppa_stack_arguments_use_explicit_stack_pointer():
    arch = hppa.HPPA()
    original_arch = runtime.current_arch
    original_read = hppa.read_int_from_memory
    hppa.read_int_from_memory = lambda address: address
    runtime.set_current_arch(arch)
    try:
        assert arch.get_ith_parameter(4, sp=0x1000) == ("[sp - 0x34]", 0xFCC)
        assert arch.is_ret(insn("bv", ("r0(rp)",)))
    finally:
        hppa.read_int_from_memory = original_read
        runtime.set_current_arch(original_arch)


def test_m68k_trap_and_floating_point_branch_forms():
    arch = m68k.M68K()
    assert arch.trap_insn == b"\x4f\x4e"
    assert arch.is_conditional_branch(insn("fbeq"))
    original_get_register = m68k.get_register
    m68k.get_register = lambda register: (1 << 26) if register == "$fpstatus" else 0
    try:
        assert arch.is_branch_taken(insn("fbeq")) == (True, "Z")
    finally:
        m68k.get_register = original_get_register


def test_mips_compact_branches_and_n32_stack_slots():
    arch = mips.MIPS()
    assert not arch.has_syscall_delay_slot
    assert arch.ret_insn == b"\x09\x00\xe0\x03"
    original_get_register = mips.get_register
    original_read = mips.read_int32_from_memory
    original_endian = mips.Endian.is_big_endian
    mips.get_register = lambda register: {"r0": 0, "r1": 0x7FFFFFFF, "r2": 1}.get(register)
    mips.read_int32_from_memory = lambda address: address
    mips.Endian.is_big_endian = staticmethod(lambda: True)
    try:
        assert arch.is_call(insn("beqzalc", ("r0", "0x2000")))
        assert arch.is_conditional_branch(insn("bovc", ("r1", "r2", "0x2000")))
        assert arch.is_branch_taken(insn("bovc", ("r1", "r2", "0x2000"))) == (
            True, "r1 + r2 overflows",
        )
        assert mips.MIPSN32().get_ith_parameter(8, sp=0x1000) == (
            "[sp + 0x4]", 0x1004,
        )
    finally:
        mips.get_register = original_get_register
        mips.read_int32_from_memory = original_read
        mips.Endian.is_big_endian = original_endian


def test_ppc_encoded_conditions_scv_and_elf_abi_stack_layouts():
    arch = ppc.PPC()
    assert arch.is_syscall(insn("scv"))
    assert arch.is_call(insn("bcctrl"))
    assert arch.is_jump(insn("bcctr"))

    # bc with BO=12 and BI=2: branch when CR[2] == 1, without testing CTR.
    opcode = ((16 << 26) | (12 << 21) | (2 << 16)).to_bytes(4, "big")
    original_get_register = ppc.get_register
    ppc.get_register = lambda register: (1 << 29) if register == "$cr" else None
    try:
        assert arch.is_conditional_branch(insn("bc", opcodes=opcode))
        assert arch.is_branch_taken(insn("bc", opcodes=opcode)) == (True, "CR[2]==1")
    finally:
        ppc.get_register = original_get_register

    ppc64 = ppc.PPC64()
    original_read = ppc.read_int_from_memory
    original_abi = ppc.PPC64.__dict__.get("is_elfv1")
    original_arch = runtime.current_arch
    original_alignment = ppc.AddressUtil.get_memory_alignment
    ppc.read_int_from_memory = lambda address: address
    ppc.AddressUtil.get_memory_alignment = staticmethod(lambda: 8)
    runtime.set_current_arch(ppc64)
    try:
        ppc.PPC64.is_elfv1 = staticmethod(lambda: True)
        result = ppc64.get_ith_parameter(8, sp=0x1000)
        assert result == ("[sp + 0x70]", 0x1070), result
        ppc.PPC64.is_elfv1 = staticmethod(lambda: False)
        assert ppc64.get_ith_parameter(8, sp=0x1000) == ("[sp + 0x60]", 0x1060)
    finally:
        ppc.read_int_from_memory = original_read
        ppc.AddressUtil.get_memory_alignment = original_alignment
        runtime.set_current_arch(original_arch)
        if original_abi is None:
            del ppc.PPC64.is_elfv1
        else:
            ppc.PPC64.is_elfv1 = original_abi


try:
    test_hppa64_is_removed_without_removing_hppa32()
    test_syscall_search_help_does_not_advertise_removed_hppa64()
    test_hppa_stack_arguments_use_explicit_stack_pointer()
    test_m68k_trap_and_floating_point_branch_forms()
    test_mips_compact_branches_and_n32_stack_slots()
    test_ppc_encoded_conditions_scv_and_elf_abi_stack_layouts()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM ARCH 8B2 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM ARCH 8B2 PASS")
gdb.execute("quit 0")
