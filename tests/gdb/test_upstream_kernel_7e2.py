#!/usr/bin/env python3
"""Focused upstream timer, workqueue, dmesg, and syscall checks."""

import os
import re
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_timer_hlist_reads_nodes_and_stops_at_malformed_backlink():
    original_read = kernel.read_int_from_memory
    original_valid = kernel.is_valid_addr
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        values = {0x1000: 0x2000, 0x2000: 0x3000, 0x2008: 0x1000,
                  0x3000: 0, 0x3008: 0xdead}
        kernel.read_int_from_memory = lambda address, safe=False: values.get(address)
        kernel.is_valid_addr = lambda address: address in (0x2000, 0x3000)
        timer = object.__new__(kernel.KernelTimer)
        assert timer.walk_hlist(0x1000) == ([0x2000], "broken at 0x3000")

        values[0x3008] = 0x2000
        values[0x3000] = 0x2000
        assert timer.walk_hlist(0x1000) == ([0x2000, 0x3000], "broken at 0x2000")
    finally:
        kernel.read_int_from_memory = original_read
        kernel.is_valid_addr = original_valid
        kernel.runtime.current_arch = original_arch


def test_workqueue_reads_work_and_rejects_unreadable_input():
    original_read = kernel.read_int_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        workqueue = object.__new__(kernel.KernelWorkqueue)
        workqueue.offset_work_data = 0
        workqueue.offset_work_entry = 8
        workqueue.offset_work_func = 24
        workqueue.is_callback = lambda address: address == 0x5000
        values = {0x1000: 4, 0x1008: 0x2000, 0x1010: 0x3000, 0x1018: 0x5000}
        kernel.read_int_from_memory = lambda address, safe=False: values[address]
        assert workqueue.read_work(0x1000) == {
            "work": 0x1000, "data": 4, "function": 0x5000,
            "next": 0x2000, "prev": 0x3000,
        }

        def unreadable(address, safe=False):
            raise gdb.MemoryError("unreadable")

        kernel.read_int_from_memory = unreadable
        assert workqueue.read_work(0x1000) is None
    finally:
        kernel.read_int_from_memory = original_read
        kernel.runtime.current_arch = original_arch


def test_dmesg_vmcoreinfo_and_syscall_filter_helpers():
    original_ksym = kernel.Ksym.__dict__["get_addr"]
    original_read_int = kernel.read_int_from_memory
    original_read = kernel.read_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        addresses = {"vmcoreinfo_size": 0x1000, "vmcoreinfo_data": 0x2000}
        kernel.Ksym.get_addr = staticmethod(lambda name: addresses.get(name))
        payload = b"OSRELEASE=6.8\nSIZE(struct printk_log)=16\nOFFSET(printk_log,ts_nsec)=8\nbad\n"
        kernel.read_int_from_memory = lambda address, safe=False: len(payload)
        kernel.read_memory = lambda address, size, safe=False: payload[:size]
        assert kernel.KernelDmesg.get_vmcoreinfo() == {
            ("SIZE", "printk_log"): 16,
            ("OFFSET", "printk_log.ts_nsec"): 8,
        }
        kernel.read_int_from_memory = lambda address, safe=False: 0x10001
        assert kernel.KernelDmesg.get_vmcoreinfo() == {}
        assert kernel.KernelTimer.time_to_expire(120, 100) == 20
    finally:
        kernel.Ksym.get_addr = original_ksym
        kernel.read_int_from_memory = original_read_int
        kernel.read_memory = original_read
        kernel.runtime.current_arch = original_arch

    entries = type("Table", (), {"nr_table": {
        0: type("Entry", (), {"name": "read"})(),
        1: type("Entry", (), {"name": "write"})(),
        2: type("Entry", (), {"name": "openat"})(),
    }})()
    assert kernel.KernelSyscall.get_filtered_indices(
        entries, 0, [re.compile("^open"), re.compile("write")]
    ) == ((0, 1, 2), (1, 2))


test_timer_hlist_reads_nodes_and_stops_at_malformed_backlink()
test_workqueue_reads_work_and_rejects_unreadable_input()
test_dmesg_vmcoreinfo_and_syscall_filter_helpers()
print("UPSTREAM KERNEL 7E2 PASS")
gdb.execute("quit")
