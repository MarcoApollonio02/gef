#!/usr/bin/env python3
"""Focused upstream QEMU/SMM core regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_qemu_core.py
"""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.qemu import QemuMonitor, SystemManagementMemory, read_physmem, write_physmem  # noqa: E402
from gef.core import process  # noqa: E402
from gef.core.cache import Cache  # noqa: E402
from gef.core.address import Endian  # noqa: E402
from gef.core import memory  # noqa: E402
from gef.core import qemu  # noqa: E402
from gef.core.kernel import SecureMemory  # noqa: E402

Gef.main()


def test_memory_has_no_duplicate_physical_reader_and_kernel_routes_to_qemu():
    # Mutations caught: restoring the stale duplicate or binding SecureMemory
    # to a module-level copy that cannot follow the canonical implementation.
    assert not hasattr(memory, "read_physmem")
    saved_reader = qemu.read_physmem
    saved_contains = SecureMemory.__dict__["contains"]
    try:
        qemu.read_physmem = lambda address, size: (address, size)
        SecureMemory.contains = staticmethod(lambda address, verbose=False: False)
        assert SecureMemory.read_phys(0x1234, 7) == (0x1234, 7)
    finally:
        qemu.read_physmem = saved_reader
        SecureMemory.contains = saved_contains


def test_execute_monitor_selects_and_restores_cpu():
    saved_thread = gdb.selected_thread
    saved_execute = gdb.execute
    calls = []
    try:
        gdb.selected_thread = lambda: type("Thread", (), {"num": 4})()

        def execute(command, **kwargs):
            calls.append(command)
            return "answer"

        gdb.execute = execute
        assert QemuMonitor.execute_monitor("info registers") == "answer"
        assert calls == ["monitor cpu 3", "monitor info registers", "monitor cpu 0"]

        calls[:] = []
        def failing_execute(command, **kwargs):
            calls.append(command)
            if command == "monitor info registers":
                raise gdb.error("monitor failed")
            return ""

        gdb.execute = failing_execute
        try:
            QemuMonitor.execute_monitor("info registers")
            assert False, "expected monitor failure"
        except gdb.error:
            pass
        assert calls == ["monitor cpu 3", "monitor info registers", "monitor cpu 0"]

        calls[:] = []
        gdb.selected_thread = lambda: None
        gdb.execute = execute
        assert QemuMonitor.execute_monitor("info mtree") == "answer"
        assert calls == ["monitor info mtree"]
    finally:
        gdb.selected_thread = saved_thread
        gdb.execute = saved_execute


def test_recorded_mtree_ranges_are_exclusive_and_split_physical_ranges():
    saved_execute = gdb.execute
    recorded = ('FlatView #0 AS "memory"\n'
                '  00000000-00000fff (prio 0, ram): low\n'
                '  00002000-00002fff (prio 0, ram): high\n'
                'FlatView #1 AS "io"\n'
                '  00000000-000000ff (prio 0, i/o): ports\n')
    try:
        gdb.execute = lambda command, **kwargs: recorded
        Cache.reset_gef_caches()
        assert QemuMonitor.get_mtree_regions("memory") == [
            (0, 0x1000, "prio 0, ram", "low"),
            (0x2000, 0x3000, "prio 0, ram", "high"),
        ]
        assert QemuMonitor.get_physical_memory_ranges() == [(0, 0x1000), (0x2000, 0x3000)]
    finally:
        gdb.execute = saved_execute
        Cache.reset_gef_caches()


def test_gic_range_is_rejected_before_any_physical_fallback():
    saved = QemuMonitor.__dict__["check_gic_address"]
    try:
        QemuMonitor.check_gic_address = staticmethod(lambda *args, **kwargs: True)
        assert read_physmem(0x8000000, 4) is None
    finally:
        QemuMonitor.check_gic_address = saved


def test_smram_direct_and_alias_window_recordings():
    saved_regions = QemuMonitor.__dict__["get_mtree_regions"]
    saved_execute = gdb.execute
    saved_qemu = process.is_qemu_system
    saved_x86 = process.is_x86
    try:
        process.is_qemu_system = lambda: True
        process.is_x86 = lambda: True
        QemuMonitor.get_mtree_regions = staticmethod(
            lambda address_space=None: [(0x100000, 0x180000, "prio 0, ram", "tseg-blackhole")])
        Cache.reset_gef_caches()
        assert SystemManagementMemory.get_smram_map() == (0x100000, 0x80000, "tseg-blackhole")

        QemuMonitor.get_mtree_regions = staticmethod(
            lambda address_space=None: [(0, 0x100000, "prio 0, ram", "pc.ram")])
        gdb.execute = lambda command, **kwargs: (
            "00000000-000fffff (prio 0): smram\n"
            "  000a0000-000bffff (prio 0): alias smram-low @pc.ram 000a0000-000bffff\n"
            "  000c0000-000dffff (prio 0): alias disabled @pc.ram [disabled]\n")
        Cache.reset_gef_caches()
        assert SystemManagementMemory.get_smram_map() == (0xA0000, 0x20000, "smram-low")
    finally:
        QemuMonitor.get_mtree_regions = saved_regions
        gdb.execute = saved_execute
        process.is_qemu_system = saved_qemu
        process.is_x86 = saved_x86
        Cache.reset_gef_caches()


def test_x86_segment_recording_and_malformed_output():
    saved = QemuMonitor.__dict__["execute_monitor"]
    try:
        QemuMonitor.execute_monitor = staticmethod(lambda command: (
            "CS =0010 0000000000001000 ffffffff 00a09b00\n"
            "GDT=     0000000000002000 0000007f\nCR0=80000001 EFL=00000002\n"))
        Cache.reset_gef_caches()
        segments = QemuMonitor.get_x86_segments()
        assert segments["CS"] == (0x10, 0x1000, 0xA09B00)
        assert segments["GDT"] == (0x2000, 0x7F)
        assert segments["protected"] is True
        QemuMonitor.execute_monitor = staticmethod(lambda command: "malformed")
        Cache.reset_gef_caches()
        assert QemuMonitor.get_x86_segments() == {"protected": False}
    finally:
        QemuMonitor.execute_monitor = saved
        Cache.reset_gef_caches()


def test_kdb_words_follow_target_endian_and_short_xp_is_rejected():
    saved_execute = gdb.execute
    saved_endian = Endian.__dict__["endian_str"]
    saved = {name: getattr(process, name) for name in (
        "is_qemu_system", "is_vmware", "is_kgdb", "is_kdb", "is_arm64", "is_x86_64")}
    saved_gic = QemuMonitor.__dict__["check_gic_address"]
    try:
        process.is_qemu_system = lambda: False
        process.is_vmware = lambda: False
        process.is_kgdb = lambda: True
        process.is_kdb = lambda: True
        process.is_arm64 = lambda: False
        process.is_x86_64 = lambda: False
        Endian.endian_str = staticmethod(lambda: "big")
        QemuMonitor.check_gic_address = staticmethod(lambda *args, **kwargs: False)
        gdb.execute = lambda command, **kwargs: "phys 0x0 01020304 05060708 090a0b0c 0d0e0f10"
        assert read_physmem(0, 16) == bytes(range(1, 17))

        process.is_qemu_system = lambda: True
        process.is_kgdb = lambda: False
        gdb.execute = lambda command, **kwargs: (
            "0000000000000000: 0x01 0x02" if command.startswith("monitor xp/") else "malformed gpa2hva")
        assert read_physmem(0, 4) is None
    finally:
        gdb.execute = saved_execute
        Endian.endian_str = saved_endian
        QemuMonitor.check_gic_address = saved_gic
        for name, value in saved.items():
            setattr(process, name, value)


def test_gva2gpa_parses_valid_and_rejects_malformed_monitor_output():
    # Mutations caught: parsing arbitrary trailing text as an address, or using
    # gdb.execute directly instead of the selected-CPU monitor helper.
    saved = QemuMonitor.__dict__.get("execute_monitor")
    try:
        QemuMonitor.execute_monitor = staticmethod(lambda command: "gpa: 0x1234")
        assert QemuMonitor.gva2gpa(0x5678) == 0x1234
        QemuMonitor.execute_monitor = staticmethod(lambda command: "gpa: unavailable")
        assert QemuMonitor.gva2gpa(0x5678) is None
    finally:
        if saved is None:
            del QemuMonitor.execute_monitor
        else:
            QemuMonitor.execute_monitor = saved


def test_smm_monitor_state_classifies_numeric_and_malformed_tokens():
    # Mutations caught: treating SMM=0 as active or raising on output without a
    # recognized numeric marker.
    saved_monitor = QemuMonitor.__dict__.get("execute_monitor")
    saved_qemu = process.is_qemu_system
    saved_x86 = process.is_x86
    try:
        process.is_qemu_system = lambda: True
        process.is_x86 = lambda: True
        for output, expected in (
            ("SMM=0", (False, "SMM=0")),
            ("SMM=0x1", (True, "SMM=1")),
            ("registers unavailable", (None, None)),
        ):
            QemuMonitor.execute_monitor = staticmethod(lambda command, text=output: text)
            Cache.reset_gef_caches()
            assert SystemManagementMemory.get_smm_monitor_state() == expected
    finally:
        if saved_monitor is None:
            del QemuMonitor.execute_monitor
        else:
            QemuMonitor.execute_monitor = saved_monitor
        process.is_qemu_system = saved_qemu
        process.is_x86 = saved_x86
        Cache.reset_gef_caches()


def test_empty_physical_io_is_safe_without_a_target():
    # Mutations caught: probing QEMU/process state for no-op reads and writes.
    assert read_physmem(0, 0) == b""
    assert write_physmem(0, b"") == 0


def test_smm_info_extension_remains_registered():
    # Mutation caught: replacing the fork's SMM command family wholesale with
    # upstream and accidentally deleting the retained extension.
    names = [cls._cmdline_ for cls in process.runtime.CommandRegistry.registered]
    assert names.count("smm-info") == 1


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    raise AssertionError("\n".join(_failures))

print("UPSTREAM QEMU CORE PASS")
