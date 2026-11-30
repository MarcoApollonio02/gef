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


def test_userfaultfd_waiter_lists_are_bounded():
    reader = kernel.KernelUserfaultfd()
    reader.MAX_WAITERS = 3
    original_list = kernel.KernelListHead
    original_offsetof = kernel.GefUtil.__dict__["offsetof"]
    yielded = {}

    class LongList:
        def __init__(self, head):
            self.head = head

        def iter_entries(self):
            for node in range(self.head + 0x100, self.head + 0x1100, 0x10):
                yielded[self.head] = yielded.get(self.head, 0) + 1
                yield node

    kernel.KernelListHead = LongList
    kernel.GefUtil.offsetof = staticmethod(lambda *_args: 0x40)
    reader.waiter_ctx = lambda _node: 0x1000
    reader.read_waiter = lambda node: {"node": node}
    try:
        pending, fault = reader.collect_waiters(0x1000, 0x20)
    finally:
        kernel.KernelListHead = original_list
        kernel.GefUtil.offsetof = original_offsetof
    assert len(pending) == 3
    assert len(fault) == 3
    assert yielded == {0x1020: 3, 0x1040: 3}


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


def test_epoll_deep_tree_returns_bounded_partial_result():
    reader = kernel.KernelEpoll()
    reader.MAX_ITEMS = 4
    ep = 0x8000
    first = 0x10000
    stride = 0x80
    depth = 2000
    layout = {
        "rbr": 0,
        "ep": 0x18,
        "file": 0x20,
        "fd": 0x28,
        "rdllink": 0x30,
        "events": None,
        "data": None,
        "pwqlist": None,
        "pwq_list": None,
        "base": None,
        "entry": None,
        "whead": None,
    }
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_valid = kernel.is_valid_addr
    original_offsets = kernel.GefUtil.__dict__["offsetof"]

    def read(address, safe=False):
        if address == ep:
            return first
        if first <= address < first + depth * stride:
            node = first + ((address - first) // stride) * stride
            offset = address - node
            if offset == 8:
                next_node = node + stride
                return next_node if next_node < first + depth * stride else 0
            if offset == 16:
                return 0
            if offset == layout["ep"]:
                return ep
            if offset == layout["file"]:
                return node + 0x100000
            if offset == layout["rdllink"]:
                return address
        return None

    kernel.read_int_from_memory = read
    kernel.read_int32_from_memory = lambda address, safe=False: (address - first) // stride
    kernel.is_valid_addr = lambda address: first <= address < first + depth * stride
    kernel.GefUtil.offsetof = staticmethod(lambda _type, member: 8 if member == "rb_right" else 16)
    reader.path_for_file = lambda file: "file:{:#x}".format(file)
    try:
        items = reader.read_epitems(ep, layout)
        tree = kernel.KernelRBTree(ep)
        nodes = tree.parse(limit=reader.MAX_ITEMS)
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.is_valid_addr = original_valid
        kernel.GefUtil.offsetof = original_offsets
    assert [item["epitem"] for item in items] == [first + i * stride for i in range(4)]
    assert nodes == [first + i * stride for i in range(4)]
    assert "limit" in tree.broken.values()


def test_bounded_rbtree_reports_cycle_and_unreadable_nodes():
    original_read = kernel.read_int_from_memory
    original_valid = kernel.is_valid_addr
    original_offsets = kernel.GefUtil.__dict__["offsetof"]
    links = {
        0x800: 0x1000,
        0x1008: 0x1080,
        0x1010: 0x2000,
        0x1088: 0x1000,
        0x1090: 0,
    }
    kernel.read_int_from_memory = lambda address, safe=False: links.get(address)
    kernel.is_valid_addr = lambda address: address in (0x1000, 0x1080)
    kernel.GefUtil.offsetof = staticmethod(lambda _type, member: 8 if member == "rb_right" else 16)
    try:
        tree = kernel.KernelRBTree(0x800)
        assert tree.parse(limit=10) == [0x1000, 0x1080]
    finally:
        kernel.read_int_from_memory = original_read
        kernel.is_valid_addr = original_valid
        kernel.GefUtil.offsetof = original_offsets
    assert tree.broken[0x1000] == "cyclic"
    assert tree.broken[0x2000] == "unreadable"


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
    test_userfaultfd_waiter_lists_are_bounded()
    test_epoll_overflow_list_requires_a_valid_epitem()
    test_epoll_deep_tree_returns_bounded_partial_result()
    test_bounded_rbtree_reports_cycle_and_unreadable_nodes()
    test_kvm_control_pages_reject_malformed_headers()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM KERNEL 7H2 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM KERNEL 7H2 PASS")
gdb.execute("quit 0")
