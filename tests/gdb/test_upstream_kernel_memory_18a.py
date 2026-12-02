#!/usr/bin/env python3
"""Focused parity checks for the architecture pagewalk command family."""

import inspect
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.commands.kernel import pagewalk as command  # noqa: E402
from gef.core import pagewalk  # noqa: E402
from gef.core import runtime  # noqa: E402

Gef.main()


def test_new_pagewalk_commands_are_registered_with_upstream_aliases():
    expected = {
        "pagewalk": ["ptdump", "pt"],
        "pagewalk riscv": ["pagewalk riscv32", "pagewalk riscv64"],
        "pagewalk mips": ["pagewalk mips32", "pagewalk mips64"],
        "pagewalk ppc": ["pagewalk ppc32", "pagewalk ppc64"],
        "pagewalk s390x": ["pagewalk s390"],
        "pagewalk loongarch": ["pagewalk loongarch64"],
        "pagewalk sparc": ["pagewalk sparc32"],
        "pagewalk x64": ["pagewalk x86"],
        "pagewalk arm": ["pagewalk arm32"],
        "pagewalk arm64": ["pagewalk aarch64"],
        "kvmmap": ["pagewalk-with-hints"],
    }
    registered = [cls._cmdline_ for cls in runtime.CommandRegistry.registered]
    for cmdline, aliases in expected.items():
        assert registered.count(cmdline) == 1
        cls = next(cls for cls in runtime.CommandRegistry.registered if cls._cmdline_ == cmdline)
        assert cls._aliases_ == aliases


def test_base_dispatches_each_new_architecture_and_quotes_arguments():
    cases = (
        ("is_mips", "pagewalk mips"),
        ("is_ppc", "pagewalk ppc"),
        ("is_s390x", "pagewalk s390x"),
        ("is_loongarch64", "pagewalk loongarch"),
        ("is_sparc32", "pagewalk sparc"),
    )
    predicates = (
        "is_x86_32", "is_x86_16", "is_x86_64", "is_arm32", "is_arm64",
        "is_riscv", "is_mips", "is_ppc", "is_s390x", "is_loongarch64", "is_sparc32",
    )
    saved = {name: getattr(command, name) for name in predicates}
    saved_execute = command.gdb.execute
    invoke = inspect.unwrap(command.PagewalkCommand.invoke_subcommand)
    try:
        for selected, expected in cases:
            calls = []
            for name in predicates:
                setattr(command, name, lambda name=name: name == selected)
            command.gdb.execute = lambda text: calls.append(text)
            invoke(command.PagewalkCommand.__new__(command.PagewalkCommand), ["--filter", "a b"])
            assert calls == [expected + " --filter 'a b'"]
    finally:
        for name, value in saved.items():
            setattr(command, name, value)
        command.gdb.execute = saved_execute


def test_new_commands_construct_and_prepare_their_owned_walkers():
    cases = (
        (command.PagewalkMipsCommand, "PageTableMips", "parse_refill_handler"),
        (command.PagewalkPpcCommand, "PageTablePpc", "read_book3s32_registers"),
        (command.PagewalkS390xCommand, "PageTableS390x", None),
        (command.PagewalkLoongarchCommand, "PageTableLoongarch", None),
        (command.PagewalkSparc32Command, "PageTableSparc32", "read_mmu_registers"),
    )
    args = SimpleNamespace()
    for cls, table_name, prepare in cases:
        events = []

        class FakeTable:
            def __init__(self):
                self.out = [table_name]

            def __enter__(self):
                events.append("enter")
                return self

            def __exit__(self, *_args):
                events.append("exit")
                return False

            def pagewalk(self, received):
                assert received is args
                events.append("walk")

        if prepare:
            setattr(FakeTable, prepare, lambda self, prepare=prepare: events.append(prepare))

        original = getattr(command, table_name)
        try:
            setattr(command, table_name, FakeTable)
            instance = cls.__new__(cls)
            instance.print_output = lambda: events.append("print")
            inspect.unwrap(cls.do_invoke)(instance, args)
        finally:
            setattr(command, table_name, original)

        prefix = [prepare] if prepare else []
        assert events == prefix + ["enter", "walk", "exit", "print"]


def test_malformed_page_table_entry_is_rejected_before_unpacking():
    table = pagewalk.PageTableMips.__new__(pagewalk.PageTableMips)
    table.trace_only = False
    table.args = SimpleNamespace(trace=[], print_each_level=False)
    try:
        table.read_table_entries(0x1000, 1, 8, 0, 12, lambda _address, _size: b"\x01")
    except Exception:
        pass
    else:
        raise AssertionError("a truncated architecture page-table entry must not be accepted")


for _name, _fn in sorted(globals().items()):
    if _name.startswith("test_"):
        _fn()

print("UPSTREAM KERNEL MEMORY 18A PASS")
gdb.execute("quit 0")
