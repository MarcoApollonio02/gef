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

Gef.main()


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
