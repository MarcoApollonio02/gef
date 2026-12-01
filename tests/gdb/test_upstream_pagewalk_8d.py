#!/usr/bin/env python3
"""Focused parity checks for the base, x86, and ARM page-table walkers."""

import os
import inspect
import sys
from types import SimpleNamespace

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import pagewalk  # noqa: E402
from gef.commands.kernel import pagewalk as pagewalk_command  # noqa: E402

Gef.main()


def bare(cls):
    obj = cls.__new__(cls)
    obj.args = SimpleNamespace(trace=[], print_each_level=False, ept=False)
    obj.trace_only = False
    return obj


def test_trace_reads_only_selected_x86_entry_and_rejects_malformed_short_read():
    table = bare(pagewalk.PageTableX64)
    table.trace_only = True
    table.args.trace = [0x2345]
    reads = []

    def reader(address, size):
        reads.append((address, size))
        return (0x1234).to_bytes(size, "little")

    indices, entries = table.read_table_entries(0x1000, 512, 8, 0, 12, reader)
    assert list(indices) == [2]
    assert entries == [0x1234]
    assert reads == [(0x1010, 8)]

    try:
        table.read_table_entries(0x1000, 512, 8, 0, 12, lambda _a, _s: b"\x01")
    except Exception:
        pass
    else:
        raise AssertionError("a truncated page-table entry must not be accepted")


def test_monitor_uses_task6_selected_cpu_helper_and_restores_cpu():
    commands = []
    saved_thread = pagewalk.gdb.selected_thread
    saved_execute = pagewalk.gdb.execute
    try:
        pagewalk.gdb.selected_thread = lambda: SimpleNamespace(num=3)
        pagewalk.gdb.execute = lambda command, to_string=False: commands.append(command) or "ok"
        assert pagewalk.PageTable.execute_monitor("info tlb") == "ok"
        assert commands == ["monitor cpu 2", "monitor info tlb", "monitor cpu 0"]

        commands.clear()

        def failing_execute(command, to_string=False):
            commands.append(command)
            if command == "monitor info tlb":
                raise gdb.error("monitor failed")
            return "ok"

        pagewalk.gdb.execute = failing_execute
        try:
            pagewalk.PageTable.execute_monitor("info tlb")
        except gdb.error:
            pass
        else:
            raise AssertionError("monitor errors must propagate")
        assert commands == ["monitor cpu 2", "monitor info tlb", "monitor cpu 0"]

        commands.clear()
        pagewalk.gdb.selected_thread = lambda: None
        pagewalk.gdb.execute = lambda command, to_string=False: commands.append(command) or "direct"
        assert pagewalk.PageTable.execute_monitor("info tlb") == "direct"
        assert commands == ["monitor info tlb"]
    finally:
        pagewalk.gdb.selected_thread = saved_thread
        pagewalk.gdb.execute = saved_execute


def test_x86_alias_decision_uses_walker_mode_not_host_architecture():
    table = bare(pagewalk.PageTableX64)
    table.LMA = False
    table.args.include_aliased_pages = False
    table.args.ept = False
    assert table.is_aliased_table(0, [1] * 16, 12) is False


def test_arm_walkers_accept_new_privilege_and_vhe_modes():
    assert "httbr_mappings" in pagewalk.PageTableArm32.mapping_cache_fields
    assert callable(pagewalk.PageTableArm32.pagewalk_pl2)

    saved_register = pagewalk.get_register
    try:
        arm32 = bare(pagewalk.PageTableArm32)
        arm32.suffix = ""
        arm32.args.user_specified_ttbcr = None
        pagewalk.get_register = lambda name, **kwargs: 0x1234 if name == "$TTBCR" else None
        assert arm32.get_system_register("TTBCR") == 0x1234

        registers = {"$HCR_EL2": (1 << 34) | (1 << 27), "$SCR_EL3": 1 << 18}
        pagewalk.get_register = lambda name: registers.get(name)
        assert pagewalk.PageTableArm64.is_vhe_host() is True
    finally:
        pagewalk.get_register = saved_register


def test_arm32_public_parser_and_pl2_validation():
    parser = pagewalk_command.PagewalkArmCommand.parser
    ordinary = parser.parse_args([])
    assert ordinary.target_pl is None
    assert ordinary.user_specified_ttbr0 is None
    assert ordinary.user_specified_ttbcr is None

    user_walk = parser.parse_args(["1", "--ttbr0", "0x4000", "--ttbcr", "0x80000000"])
    assert (user_walk.target_pl, user_walk.user_specified_ttbr0, user_walk.user_specified_ttbcr) == (
        1, 0x4000, 0x80000000,
    )

    errors = []
    walks = []
    saved_err = pagewalk_command.err
    saved_table = pagewalk_command.PageTableArm32
    saved_qemu = pagewalk_command.is_qemu_system
    try:
        class FakeTable:
            def __init__(self):
                self.out = []

            def arm32_optee_exact_pagewalk(self, args):
                walks.append(("optee", args.target_pl))

            def pagewalk(self, args):
                walks.append(("walk", args.target_pl))

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        pagewalk_command.err = errors.append
        pagewalk_command.PageTableArm32 = FakeTable
        pagewalk_command.is_qemu_system = lambda: True
        invoke = inspect.unwrap(pagewalk_command.PagewalkArmCommand.do_invoke)
        command = pagewalk_command.PagewalkArmCommand.__new__(pagewalk_command.PagewalkArmCommand)

        invoke(command, parser.parse_args(["2", "-S"]))
        invoke(command, parser.parse_args(["2", "--optee"]))
        assert errors == ["Unsupported -S and -s options for PL2", "Unsupported --optee option for PL2"]
        assert walks == []
    finally:
        pagewalk_command.err = saved_err
        pagewalk_command.PageTableArm32 = saved_table
        pagewalk_command.is_qemu_system = saved_qemu


for _name, _fn in sorted(globals().items()):
    if _name.startswith("test_"):
        _fn()

print("UPSTREAM PAGEWALK 8D PASS")
gdb.execute("quit 0")
