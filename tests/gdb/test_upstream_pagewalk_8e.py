"""Focused parity checks for the Task 8E page-table walkers."""

import argparse
import os
import sys
import types

import gdb

sys.path.insert(0, os.getcwd())

from gef import Gef


Gef.main()

from gef.core import pagewalk


EXPECTED = {
    "PageTableRiscv",
    "PageTableLoongarch",
    "PageTableMips",
    "PageTablePpc",
    "PageTableS390x",
    "PageTableSparc32",
}

assert EXPECTED <= set(dir(pagewalk))
pagewalk.runtime.current_arch = types.SimpleNamespace(ptrsize=8, arch="MIPS", mode="64")


def bare(cls):
    obj = cls.__new__(cls)
    obj.args = argparse.Namespace(simple=False, print_each_level=False, filter=None, trace=[])
    obj.out = []
    obj.PTE = []
    obj.level_lines = {}
    obj.level_counts = {}
    obj.empty_tables = set()
    obj.levels = [(12, 1), (12, 1)]
    obj.swapper_entries = []
    return obj


# RISC-V rejects a writable, non-readable leaf without descending.
riscv = bare(pagewalk.PageTableRiscv)
assert riscv.is_invalid_entry(0b101, 2, 0x1000, 0, 21)

# LoongArch rejects overlapping/invalid page-walk fields.
loongarch = bare(pagewalk.PageTableLoongarch)
assert loongarch.parse_layout(0, 0) == []

# MIPS and PowerPC reject malformed translation entries without reading target memory.
mips = bare(pagewalk.PageTableMips)
mips.xkphys = set()
assert mips.to_phys(0) is None

ppc = bare(pagewalk.PageTablePpc)
assert ppc.parse_process_table_entry(0) is None

# s390x turns a truncated table into a bounded miss inside the walker.
s390x = bare(pagewalk.PageTableS390x)
s390x.read_be64 = lambda _addr, _count: (_ for _ in ()).throw(gdb.MemoryError("truncated"))
assert s390x.walk(0, 1, 0, 0, 0, 0) is None

# SPARC32 catches a truncated child table and stops that branch.
sparc = bare(pagewalk.PageTableSparc32)
sparc.read_memory = lambda _addr, _size: (_ for _ in ()).throw(gdb.MemoryError("truncated"))
assert sparc.walk_entry(2, 0, 1, 0) is None

print("UPSTREAM PAGEWALK 8E PASS")
