#!/usr/bin/env python3
"""Focused upstream IO, userfaultfd, epoll, and KVM reader checks."""

import os
import struct
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402,F401

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel, runtime  # noqa: E402

Gef.main()


class FakeArch:
    arch = "X86"
    mode = "64"
    ptrsize = 8


runtime.set_current_arch(FakeArch())


def test_io_uring_combined_ring_layout_and_invalid_queue_state():
    reader = kernel.KernelIoUring()
    reader.kversion = kernel.KernelVersion(0, "Linux version 6.10.0", 6, 10, 0)
    words = [1, 3, 5, 7, 7, 15, 8, 16, 2, 4, 6, 9]
    reader.read_ring_words = lambda _address: tuple(words)
    layout = reader.ring_memory_layout(0x4000)
    assert layout == {
        "address": 0x4000,
        "heuristic": True,
        "sq_head": 1,
        "sq_tail": 3,
        "cq_head": 5,
        "cq_tail": 7,
        "sq_mask": 7,
        "cq_mask": 15,
        "sq_entries": 8,
        "cq_entries": 16,
        "dropped": 2,
        "sq_flags": 4,
        "cq_flags": 6,
        "overflow": 9,
    }
    words[6] = 7
    assert reader.ring_memory_layout(0x4000) is None


def test_userfaultfd_invalid_task_state_is_controlled():
    reader = kernel.KernelUserfaultfd()
    reader.task_infos = {1: {"task": 1}}
    reader.mm_to_task = {2: 1}
    reader.task_mms = {2}
    reader.get_task_command = lambda: None
    reader.build_task_tables()
    assert reader.task_infos == {}
    assert reader.mm_to_task == {}
    assert reader.task_mms == set()
    assert reader.registered_ranges(0x1000, 0) is None


def test_epoll_overflow_list_requires_a_valid_epitem():
    reader = kernel.KernelEpoll()
    original_space = kernel.KernelAddressHeuristicFinderUtil.is_kernel_space
    try:
        kernel.KernelAddressHeuristicFinderUtil.is_kernel_space = staticmethod(lambda address: address >= 0x8000)
        reader.read_words = lambda address, _size: ([0] * 9 + [0xA000]) if address == 0x9000 else []
        assert reader.is_ovflist(0x9000, 0xA000) is True
        assert reader.is_ovflist(0x9000, 0xB000) is False
        assert reader.is_ovflist(0, 0xA000) is True
        assert reader.is_ovflist(0x7000, 0xA000) is False
    finally:
        kernel.KernelAddressHeuristicFinderUtil.is_kernel_space = original_space


def test_kvm_control_pages_reject_malformed_headers():
    reader = kernel.KernelKvm()
    reader.page_offset = 0x100000
    reader.page_offset_end = 0x200000
    original_read = kernel.read_memory
    blobs = {
        0x101000: struct.pack("<II", 0x1234, 0),
        0x102000: struct.pack("<II", 0x80001234, 0),
        0x103000: bytes(0x10) + struct.pack("<I", 1) + bytes(0x2C)
        + struct.pack("<QQ", 0x2000, 0x3000),
    }
    kernel.read_memory = lambda address, size, safe=False: blobs.get(address, b"")[:size] if safe else None
    try:
        assert reader.is_vmcs(0x101000) is True
        assert reader.is_vmcs(0x102000) is False
        assert reader.is_vmcs(0x101001) is False
        assert reader.is_vmcb(0x103000) is True
        blobs[0x103000] = blobs[0x103000][:-8] + struct.pack("<Q", 0x3001)
        assert reader.is_vmcb(0x103000) is False
    finally:
        kernel.read_memory = original_read


try:
    test_io_uring_combined_ring_layout_and_invalid_queue_state()
    test_userfaultfd_invalid_task_state_is_controlled()
    test_epoll_overflow_list_requires_a_valid_epitem()
    test_kvm_control_pages_reject_malformed_headers()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM KERNEL 7H2 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM KERNEL 7H2 PASS")
gdb.execute("quit 0")
