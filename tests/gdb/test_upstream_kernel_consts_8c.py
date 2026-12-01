#!/usr/bin/env python3
"""Focused parity checks for architecture-specific kernel constants."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel, pagewalk  # noqa: E402
from gef.core.cache import Cache  # noqa: E402

Gef.main()


def test_new_constant_family_static_layouts():
    riscv = kernel.KernelConstsRiscv("6.10.0")
    assert riscv.PAGE_SHIFT == 12

    mips = kernel.KernelConstsMips("6.10.0")
    saved_mips32 = kernel.is_mips32
    try:
        kernel.is_mips32 = lambda: True
        assert mips.PAGE_OFFSET == 0x80000000
        assert mips.PAGE_OFFSET_END == 0xA0000000
    finally:
        kernel.is_mips32 = saved_mips32

    ppc = kernel.KernelConstsPpc("6.10.0")
    saved_ppc64 = kernel.is_ppc64
    try:
        kernel.is_ppc64 = lambda: True
        assert ppc.PAGE_OFFSET == 0xC000000000000000
    finally:
        kernel.is_ppc64 = saved_ppc64

    s390x = kernel.KernelConstsS390x("6.10.0")
    assert (s390x.PAGE_SHIFT, s390x.PMD_SHIFT) == (12, 20)

    loongarch = kernel.KernelConstsLoongarch("6.10.0")
    assert loongarch.PAGE_OFFSET == 0x9000000000000000
    assert loongarch.PAGE_OFFSET_END == 0x9001000000000000

    sparc = kernel.KernelConstsSparc32("6.10.0")
    assert sparc.PAGE_OFFSET == 0xF0000000
    assert sparc.VMALLOC_START == 0xFE600000


def test_unknown_riscv_mode_and_malformed_loongarch_layout():
    saved_register = kernel.get_register
    saved_riscv32 = kernel.is_riscv32
    saved_loongarch = getattr(pagewalk, "PageTableLoongarch", None)
    try:
        kernel.is_riscv32 = lambda: False
        kernel.get_register = lambda name: 7 << 60
        assert kernel.KernelConstsRiscv("6.10.0").VA_BITS is None

        class MalformedLoongarchTable:
            @staticmethod
            def execute_monitor(command):
                return "bad csr output"

            @staticmethod
            def parse_csrs(output):
                return {}

        pagewalk.PageTableLoongarch = MalformedLoongarchTable
        assert kernel.KernelConstsLoongarch("6.10.0").levels is None
    finally:
        kernel.get_register = saved_register
        kernel.is_riscv32 = saved_riscv32
        if saved_loongarch is None:
            del pagewalk.PageTableLoongarch
        else:
            pagewalk.PageTableLoongarch = saved_loongarch


def test_new_architecture_constant_dispatch():
    predicates = (
        "is_x86_64", "is_x86_32", "is_arm64", "is_arm32", "is_riscv",
        "is_mips", "is_ppc", "is_s390x", "is_loongarch64", "is_sparc32",
    )
    saved = {name: getattr(pagewalk, name) for name in predicates}
    saved_version = kernel.Kernel.__dict__["version"]
    cases = (
        ("is_riscv", kernel.KernelConstsRiscv),
        ("is_mips", kernel.KernelConstsMips),
        ("is_ppc", kernel.KernelConstsPpc),
        ("is_s390x", kernel.KernelConstsS390x),
        ("is_loongarch64", kernel.KernelConstsLoongarch),
        ("is_sparc32", kernel.KernelConstsSparc32),
    )
    try:
        kernel.Kernel.version = staticmethod(
            lambda: kernel.KernelVersion(0, "", 6, 10, 0)
        )
        for selected, expected in cases:
            for name in predicates:
                setattr(pagewalk, name, lambda name=name: name == selected)
            Cache.reset_gef_caches(all=True)
            assert isinstance(pagewalk.KernelAddressHeuristicFinder.consts(), expected)
        for name in predicates:
            setattr(pagewalk, name, lambda: False)
        Cache.reset_gef_caches(all=True)
        assert pagewalk.KernelAddressHeuristicFinder.consts() is None
    finally:
        for name, value in saved.items():
            setattr(pagewalk, name, value)
        kernel.Kernel.version = saved_version
        Cache.reset_gef_caches(all=True)


for _name, _fn in sorted(globals().items()):
    if _name.startswith("test_"):
        _fn()

print("UPSTREAM KERNEL CONSTS 8C PASS")
gdb.execute("quit 0")
