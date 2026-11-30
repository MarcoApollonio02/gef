#!/usr/bin/env python3
"""Focused upstream symbol and optional-module loader regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_symbols.py
"""

import builtins
import os
import sys
import types

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch.alpha import ALPHA  # noqa: E402
from gef.arch.hppa import HPPA, HPPA64  # noqa: E402
from gef.arch.loongarch64 import LOONGARCH64  # noqa: E402
from gef.core import elf as elf_module  # noqa: E402
from gef.core import kernel, pagewalk, process  # noqa: E402
from gef.core.symbols import ModuleLoader, Symbol  # noqa: E402

Gef.main()


def _resolve_libc_address_with_symbols(symtab_value, dynsym_value):
    import gef.core.symbols as symbols

    calls = []

    class FakeObjfile:
        filename = "/lib/libc.so.6"
        owner = None

    class FakeElf:
        def __init__(self, path):
            assert path == FakeObjfile.filename

        def get_symbol_values(self, names, dynamic=False):
            assert names == ["__environ"]
            calls.append(dynamic)
            value = dynsym_value if dynamic else symtab_value
            return {} if value is None else {"__environ": value}

    original_objfiles = gdb.objfiles
    original_solib_name = gdb.solib_name
    original_elf = elf_module.Elf
    original_isfile = symbols.os.path.isfile
    original_base = process.ProcessMap.get_section_base_address
    try:
        gdb.objfiles = lambda: [FakeObjfile()]
        gdb.solib_name = lambda address: "/lib/ld-linux.so.2"
        elf_module.Elf = FakeElf
        symbols.os.path.isfile = lambda path: True
        process.ProcessMap.get_section_base_address = staticmethod(lambda path: 0x70000000)
        result = Symbol.resolve_libc_address("__environ", 0x400123)
    finally:
        gdb.objfiles = original_objfiles
        gdb.solib_name = original_solib_name
        process.ProcessMap.get_section_base_address = original_base
        elf_module.Elf = original_elf
        symbols.os.path.isfile = original_isfile
    return result, calls


def test_resolve_libc_address_prefers_symtab_without_querying_dynsym():
    result, calls = _resolve_libc_address_with_symbols(0x123, 0x999)
    assert result == 0x70000123
    assert calls == [False]


def test_resolve_libc_address_falls_back_to_dynsym():
    result, calls = _resolve_libc_address_with_symbols(None, 0x234)
    assert result == 0x70000234
    assert calls == [False, True]


def test_lookup_filters_kallsyms_by_address_space_not_current_mode():
    original_lookup_gdb = Symbol.__dict__["lookup_gdb"]
    original_location = kernel.Ksym.__dict__["get_location_from_peek"]
    original_kernel_space = pagewalk.KernelAddressHeuristicFinderUtil.__dict__["is_kernel_space"]
    original_is_in_kernel = process.is_in_kernel
    try:
        Symbol.lookup_gdb = staticmethod(lambda address: None)
        kernel.Ksym.get_location_from_peek = staticmethod(lambda address: ("schedule", 0x42))
        pagewalk.KernelAddressHeuristicFinderUtil.is_kernel_space = staticmethod(lambda address: True)
        process.is_in_kernel = lambda: False
        assert Symbol.lookup(0xFFFF800000001042) == ("schedule", 0x42)
        pagewalk.KernelAddressHeuristicFinderUtil.is_kernel_space = staticmethod(lambda address: False)
        assert Symbol.lookup(0x401042) is None
    finally:
        Symbol.lookup_gdb = original_lookup_gdb
        kernel.Ksym.get_location_from_peek = original_location
        pagewalk.KernelAddressHeuristicFinderUtil.is_kernel_space = original_kernel_space
        process.is_in_kernel = original_is_in_kernel


def test_capstone_v6_does_not_enable_removed_hppa64_backend():
    original_capstone = sys.modules.get("capstone")
    values = (LOONGARCH64.capstone_support, ALPHA.capstone_support, HPPA.capstone_support, HPPA64.capstone_support)
    try:
        sys.modules["capstone"] = types.SimpleNamespace(cs_version=lambda: (6, 0, 0))
        LOONGARCH64.capstone_support = False
        ALPHA.capstone_support = False
        HPPA.capstone_support = False
        HPPA64.capstone_support = False

        @ModuleLoader.load_capstone
        def loaded():
            return "loaded"

        assert loaded() == "loaded"
        assert LOONGARCH64.capstone_support
        assert ALPHA.capstone_support
        assert HPPA.capstone_support
        assert not HPPA64.capstone_support
    finally:
        LOONGARCH64.capstone_support, ALPHA.capstone_support, HPPA.capstone_support, HPPA64.capstone_support = values
        if original_capstone is None:
            sys.modules.pop("capstone", None)
        else:
            sys.modules["capstone"] = original_capstone


def test_unicorn_uses_generic_riscv_predicate_for_optional_constants():
    original_import = builtins.__import__
    original_is_ppc32 = process.is_ppc32
    original_is_riscv = process.is_riscv
    original_is_s390x = process.is_s390x
    imported = []

    def fake_import(name, *args, **kwargs):
        if name == "unicorn" or name.startswith("unicorn."):
            imported.append(name)
            return types.SimpleNamespace()
        return original_import(name, *args, **kwargs)

    try:
        builtins.__import__ = fake_import
        process.is_ppc32 = lambda: False
        process.is_riscv = lambda: True
        process.is_s390x = lambda: False

        @ModuleLoader.load_unicorn
        def loaded():
            return "loaded"

        assert loaded() == "loaded"
        assert imported == ["unicorn", "unicorn.riscv_const"]
    finally:
        builtins.__import__ = original_import
        process.is_ppc32 = original_is_ppc32
        process.is_riscv = original_is_riscv
        process.is_s390x = original_is_s390x


def test_angr_import_failure_restores_absent_readline_module():
    original_import = builtins.__import__
    original_readline = sys.modules.pop("readline", None)

    def fake_import(name, *args, **kwargs):
        if name == "angr":
            raise ImportError("expected test failure")
        return original_import(name, *args, **kwargs)

    @ModuleLoader.load_angr
    def unreachable():
        raise AssertionError("wrapped function must not run")

    try:
        builtins.__import__ = fake_import
        try:
            unreachable()
        except ImportWarning:
            pass
        else:
            raise AssertionError("missing angr must raise ImportWarning")
        assert "readline" not in sys.modules
    finally:
        builtins.__import__ = original_import
        if original_readline is not None:
            sys.modules["readline"] = original_readline


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("\n".join(_failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM SYMBOLS PASS")
