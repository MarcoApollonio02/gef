#!/usr/bin/env python3
"""Focused upstream Architecture base-contract checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402,F401

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch import arc, arm, x86  # noqa: E402
from gef.core import arch_base, memory, runtime  # noqa: E402

Gef.main()


def test_base_tls_cookie_and_alias_contract():
    class TestArchitecture(arch_base.Architecture):
        all_registers = ["$zero", "$sp", "$flags"]
        alias_registers = {"$zero": "$x0"}
        flag_register = "$flags"
        ptr_mangle_rotation = 17
        ptrsize = 8

    arch = TestArchitecture()

    assert arch.get_tls() is None
    assert arch.encode_cookie(0x0123456789ABCDEF, 0xDEADBEEFCAFEBABE) == 0xF71086AAEEA3BF1D
    assert arch.decode_cookie(0xF71086AAEEA3BF1D, 0xDEADBEEFCAFEBABE) == 0x0123456789ABCDEF
    assert arch.get_aliased_registers() == {
        "$zero": "$zero/$x0",
        "$sp": "$sp",
        "$flags": "$flags",
    }
    assert arch.get_aliased_registers_name_max() == len("$zero/$x0")
    assert arch.get_registers_name_max() == len("$zero")


def test_legacy_cookie_hooks_and_explicit_entry_stack():
    class LegacyArchitecture(arch_base.Architecture):
        function_parameters = ["$arg0"]
        ptr_mangle_rotation = None
        ptrsize = 8

        def decode_cookie_legacy(self, value, cookie):
            return value ^ cookie

        def encode_cookie_legacy(self, value, cookie):
            return value ^ cookie

    arch = LegacyArchitecture()
    original_get_register = arch_base.get_register
    original_read = memory.read_int_from_memory
    original_arch = runtime.current_arch
    arch_base.get_register = lambda register: 0x11 if register == "$arg0" else None
    memory.read_int_from_memory = lambda address: address + 1
    runtime.set_current_arch(arch)
    try:
        assert arch.decode_cookie(0x10, 0x3) == 0x13
        assert arch.encode_cookie(0x10, 0x3) == 0x13
        assert arch.get_ith_parameter(0, sp=0x1000) == ("$arg0", 0x11)
        assert arch.get_ith_parameter(1, sp=0x1000) == ("[sp + 0x0]", 0x1001)
    finally:
        arch_base.get_register = original_get_register
        memory.read_int_from_memory = original_read
        runtime.set_current_arch(original_arch)


def test_concrete_backends_dispatch_modern_and_legacy_cookie_paths():
    families = [
        (arc.ARC, 8, 0xF71086AAEEA3BF1D, 0x10),
        (arm.ARM, 4, 0xEEA286AA, 0x13),
        (x86.X86, 4, 0xEEA286AA, 0x2600),
    ]
    for arch_type, ptrsize, modern_encoded, legacy_encoded in families:
        original_rotation = arch_type.ptr_mangle_rotation
        original_ptrsize = arch_type.ptrsize
        try:
            arch_type.ptr_mangle_rotation = 17
            arch_type.ptrsize = ptrsize
            arch = arch_type()
            width_mask = (1 << (ptrsize * 8)) - 1
            value = 0x0123456789ABCDEF & width_mask
            cookie = 0xDEADBEEFCAFEBABE & width_mask
            encoded = arch.encode_cookie(value, cookie)
            assert encoded == modern_encoded
            assert arch.decode_cookie(encoded, cookie) == value

            arch_type.ptr_mangle_rotation = None
            assert arch.encode_cookie(0x10, 0x3) == legacy_encoded
            assert arch.decode_cookie(legacy_encoded, 0x3) == 0x10
        finally:
            arch_type.ptr_mangle_rotation = original_rotation
            arch_type.ptrsize = original_ptrsize


try:
    test_base_tls_cookie_and_alias_contract()
    test_legacy_cookie_hooks_and_explicit_entry_stack()
    test_concrete_backends_dispatch_modern_and_legacy_cookie_paths()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM ARCH BASE 8G1 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM ARCH BASE 8G1 PASS")
gdb.execute("quit 0")
