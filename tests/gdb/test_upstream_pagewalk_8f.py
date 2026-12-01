"""Focused parity checks for kernel-address heuristic finders."""

import os
import sys
import types

import gdb

sys.path.insert(0, os.getcwd())

from gef import Gef


Gef.main()

from gef.core import pagewalk


Finder = pagewalk.KernelAddressHeuristicFinder
Util = pagewalk.KernelAddressHeuristicFinderUtil
pagewalk.runtime.current_arch = types.SimpleNamespace(ptrsize=4, arch="MIPS", mode="32")


def test_saved_command_line_selects_every_new_architecture_parser():
    predicates = (
        "is_x86_64", "is_x86_32", "is_arm64", "is_arm32", "is_riscv",
        "is_mips", "is_ppc", "is_s390x", "is_loongarch64", "is_sparc32",
    )
    parser_by_arch = {
        "is_mips": "mips_lui_use",
        "is_ppc": "ppc_addis_use",
        "is_s390x": "s390x_larl_use",
        "is_loongarch64": "loongarch_pcalau12i_use",
        "is_sparc32": "sparc32_sethi_use",
    }
    saved_predicates = {name: getattr(pagewalk, name) for name in predicates}
    saved_version = pagewalk.Kernel.version
    saved_addr = pagewalk.Ksym.get_addr
    saved_execute = pagewalk.gdb.execute
    saved_parsers = {name: getattr(Util, name, None) for name in parser_by_arch.values()}
    try:
        pagewalk.Kernel.version = lambda: "6.10.0"
        pagewalk.Ksym.get_addr = lambda name: 0x1000 if name == "cmdline_proc_show" else None
        pagewalk.gdb.execute = lambda *_args, **_kwargs: "disassembly"
        for selected, parser in parser_by_arch.items():
            expected = 0xFFFF0000 + len(parser)
            for name in predicates:
                setattr(pagewalk, name, lambda name=name: name == selected)
            for name in parser_by_arch.values():
                setattr(Util, name, staticmethod(lambda _res: iter(())))
            setattr(Util, parser, staticmethod(lambda _res, expected=expected: iter((expected,))))
            assert Finder.get_saved_command_line() == expected
    finally:
        for name, value in saved_predicates.items():
            setattr(pagewalk, name, value)
        pagewalk.Kernel.version = saved_version
        pagewalk.Ksym.get_addr = saved_addr
        pagewalk.gdb.execute = saved_execute
        for name, value in saved_parsers.items():
            if value is None:
                delattr(Util, name)
            else:
                setattr(Util, name, value)


def test_new_parsers_ignore_malformed_candidate_data():
    malformed = """\
not an instruction
0x1000: lui a0,not-a-number
0x1004: addis r3,r2,bad
0x1008: pcalau12i $a0,wat
0x100c: sethi %hi(nope), %g1
"""
    parsers = (
        Util.mips_lui_use,
        Util.ppc_addis_use,
        Util.loongarch_pcalau12i_use,
        Util.sparc32_sethi_use,
    )
    for parser in parsers:
        assert list(parser(malformed, skip_msb_check=True)) == []
    assert list(Util.s390x_larl_use(malformed, skip_msb_check=True)) == []


def test_new_parsers_build_representative_addresses():
    cases = (
        (Util.mips_lui_use, "0x1000: lui a0,0x8000\n0x1004: addiu a1,a0,32", 0x80000020),
        (Util.ppc_addis_use, "0x1000: lis r3,-32768\n0x1004: addi r4,r3,32", 0x80000020),
        (Util.s390x_larl_use, "0x1000: larl %r2,0xffff0000", 0xFFFF0000),
        (Util.loongarch_pcalau12i_use, "0x1000: pcalau12i $a0,1\n0x1004: addi.d $a1,$a0,32", 0x2020),
        (Util.sparc32_sethi_use, "0x1000: sethi %hi(0xf0000000), %g1\n0x1004: or %g1, 32, %g2", 0xF0000020),
    )
    for parser, text, expected in cases:
        assert list(parser(text, skip_msb_check=True)) == [expected]


def test_idr_selection_treats_failed_candidate_reads_as_malformed():
    saved_valid = pagewalk.is_valid_addr
    saved_read = pagewalk.read_memory
    try:
        pagewalk.is_valid_addr = lambda _addr: True
        def unreadable(*_args, **kwargs):
            if kwargs.get("safe"):
                return None
            raise gdb.MemoryError("unreadable")
        pagewalk.read_memory = unreadable
        assert Util.select_idr([0xFFFF0000]) is None
    finally:
        pagewalk.is_valid_addr = saved_valid
        pagewalk.read_memory = saved_read


def test_idr_candidate_collection_is_bounded():
    saved_addrs = pagewalk.Ksym.get_addrs
    saved_disassemble = Util.disassemble_until_next_symbol
    saved_x86 = pagewalk.is_x86
    saved_parser = Util.x64_x86_mov_reg_const
    calls = []
    try:
        pagewalk.Ksym.get_addrs = lambda *_args, **_kwargs: range(1_000_000)
        Util.disassemble_until_next_symbol = staticmethod(
            lambda addr, _count: calls.append(addr) or ""
        )
        pagewalk.is_x86 = lambda: True
        Util.x64_x86_mov_reg_const = staticmethod(lambda _res: iter(()))
        assert Util.collect_idr_candidates("idr_anchor") == []
        assert 0 < len(calls) <= Util.MAX_CANDIDATE_ANCHORS
    finally:
        pagewalk.Ksym.get_addrs = saved_addrs
        Util.disassemble_until_next_symbol = saved_disassemble
        pagewalk.is_x86 = saved_x86
        Util.x64_x86_mov_reg_const = saved_parser


for _name, _fn in sorted(globals().items()):
    if _name.startswith("test_"):
        _fn()

print("UPSTREAM PAGEWALK 8F PASS")
gdb.execute("quit 0")
