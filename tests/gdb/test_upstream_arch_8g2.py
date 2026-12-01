#!/usr/bin/env python3
"""Focused upstream unchanged architecture backend checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402,F401

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch import alpha, loongarch64, microblaze, nios2, or1k, sh4  # noqa: E402
from gef.core import arch_base, runtime  # noqa: E402
from gef.core.instruction import Instruction  # noqa: E402

Gef.main()


def insn(mnemonic, operands=(), address=0x1000):
    return Instruction(address, mnemonic, ",".join(operands), b"")


def test_alpha_br_call_and_jump_classification():
    arch = alpha.ALPHA()
    assert arch.is_call(insn("br", ("ra", "0x2000")))
    assert not arch.is_jump(insn("br", ("ra", "0x2000")))
    assert not arch.is_call(insn("br", ("zero", "0x2000")))
    assert arch.is_jump(insn("br", ("zero", "0x2000")))


def test_microblaze_stack_parameters_and_return_address():
    arch = microblaze.MICROBLAZE()
    original_read = microblaze.read_int_from_memory
    original_get_register = microblaze.get_register
    original_base_get_register = arch_base.get_register
    original_alignment = microblaze.AddressUtil.get_memory_alignment
    original_arch = runtime.current_arch
    microblaze.read_int_from_memory = lambda address: address + 1
    microblaze.get_register = lambda register: 0xFFFFFFFC if register == "$r15" else None
    arch_base.get_register = lambda register: 0x2000 if register == "$sp" else None
    microblaze.AddressUtil.get_memory_alignment = staticmethod(lambda: 4)
    runtime.set_current_arch(arch)
    try:
        assert arch.get_ith_parameter(6, sp=0x1000) == ("[sp + 0x1c]", 0x101D)
        assert arch.get_ith_parameter(7) == ("[sp + 0x20]", 0x2021)
        assert arch.get_ra(insn("rtsd", ("r15", "8")), None) == 4
    finally:
        microblaze.read_int_from_memory = original_read
        microblaze.get_register = original_get_register
        arch_base.get_register = original_base_get_register
        microblaze.AddressUtil.get_memory_alignment = original_alignment
        runtime.set_current_arch(original_arch)


def test_loongarch_unreadable_branch_preserves_tuple_contract():
    arch = loongarch64.LOONGARCH64()
    original_get_register = loongarch64.get_register
    loongarch64.get_register = lambda register: None
    try:
        assert arch.is_branch_taken(insn("beqz", ("$a0", "0x2000"))) == (False, "")
        assert arch.is_branch_taken(insn("beq", ("$a0", "$a1", "0x2000"))) == (False, "")
    finally:
        loongarch64.get_register = original_get_register


def test_all_six_backends_dispatch_modern_and_legacy_cookie_paths():
    families = [
        (alpha.ALPHA, 0x13),
        (loongarch64.LOONGARCH64, 0x13),
        (microblaze.MICROBLAZE, 0x10),
        (nios2.NIOS2, 0x13),
        (or1k.OR1K, 0x10),
        (sh4.SH4, 0x13),
    ]
    for arch_type, legacy_encoded in families:
        original_rotation = arch_type.ptr_mangle_rotation
        original_alignment = arch_type.__module__
        try:
            arch_type.ptr_mangle_rotation = 17
            module = sys.modules[original_alignment]
            old_get_alignment = module.AddressUtil.get_memory_alignment
            module.AddressUtil.get_memory_alignment = staticmethod(lambda: 4)
            arch = arch_type()
            value, cookie = 0x89ABCDEF, 0xCAFEBABE
            encoded = arch.encode_cookie(value, cookie)
            assert encoded == 0xEEA286AA
            assert arch.decode_cookie(encoded, cookie) == value

            arch_type.ptr_mangle_rotation = None
            assert arch.encode_cookie(0x10, 0x3) == legacy_encoded
            assert arch.decode_cookie(legacy_encoded, 0x3) == 0x10
        finally:
            arch_type.ptr_mangle_rotation = original_rotation
            module.AddressUtil.get_memory_alignment = old_get_alignment


try:
    test_alpha_br_call_and_jump_classification()
    test_microblaze_stack_parameters_and_return_address()
    test_loongarch_unreadable_branch_preserves_tuple_contract()
    test_all_six_backends_dispatch_modern_and_legacy_cookie_paths()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM ARCH 8G2 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM ARCH 8G2 PASS")
gdb.execute("quit 0")
