#!/usr/bin/env python3
"""Focused upstream lock, packet, and RCU reader checks."""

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


def test_lock_owner_decoders_preserve_state_and_flags():
    assert kernel.KernelLocks.mutex_owner({
        "owner": 0x1003, "count": None, "rt": False, "has_count": False,
    }) == (0x1000, "locked", "WAITERS|HANDOFF")
    assert kernel.KernelLocks.rwsem_owner({
        "owner": 1, "count": 2, "rt": False,
    }) == (0, "readers", "READER_OWNED")


def test_rt_lock_waiter_tree_rejects_deep_chains_and_cycles():
    reader = kernel.KernelLocks()
    original_offsetof = kernel.GefUtil.offsetof
    original_is_valid_addr = kernel.is_valid_addr
    original_read_int = kernel.read_int_from_memory
    reader.lock_layout = lambda kind: {"owner": 0x20}
    info = {"address": 0x1000, "kind": "mutex", "rt": True}
    root = info["address"] + 0x20 - 2 * runtime.current_arch.ptrsize
    first = 0x2000
    node_count = 0x1001

    def make_memory(cyclic):
        memory = {root: first}
        for index in range(node_count):
            node = first + index * 0x20
            memory[node + 8] = node + 0x20 if index + 1 < node_count else (first if cyclic else 0)
            memory[node + 16] = 0
        return memory

    kernel.GefUtil.offsetof = staticmethod(
        lambda type_name, member: {"rb_right": 8, "rb_left": 16}.get(member)
    )
    kernel.is_valid_addr = lambda address: True
    try:
        for cyclic in (False, True):
            memory = make_memory(cyclic)
            kernel.read_int_from_memory = lambda address, safe=False, signed=False: memory.get(address)
            assert reader.lock_waiters(info, set()) == set()
    finally:
        kernel.GefUtil.offsetof = original_offsetof
        kernel.is_valid_addr = original_is_valid_addr
        kernel.read_int_from_memory = original_read_int


def test_packet_block_reader_is_bounded_and_handles_unreadable_vectors():
    reader = kernel.KernelPacket()
    reader.MAX_ITEMS = 3
    original_read = kernel.read_memory
    calls = []

    def read(address, size, safe=False):
        calls.append((address, size, safe))
        if address == 0x8000:
            return struct.pack("<QQQ", 0x1000, 0x2000, 0x3000)
        return None

    kernel.read_memory = read
    try:
        ring = {"pg_vec": 0x8000, "pg_vec_len": 100}
        assert reader.read_blocks(ring) == (0x1000, 0x2000, 0x3000)
        assert calls == [(0x8000, 24, True)]
        ring["pg_vec"] = 0x9000
        assert reader.read_blocks(ring) is None
    finally:
        kernel.read_memory = original_read


def test_rcu_callback_walker_rejects_cycles_and_unreadable_nodes():
    reader = kernel.KernelRcu()
    original_read = kernel.read_memory
    memory = {
        0x2000: struct.pack("<QQ", 0x3000, 0x8000),
        0x3000: struct.pack("<QQ", 0x2000, 0x9000),
    }
    kernel.read_memory = lambda address, size, safe=False: memory.get(address)
    try:
        assert reader.walk_callbacks(0x1000, 0x2000, (0x3000,), ("next",)) is None
        memory[0x2000] = struct.pack("<QQ", 0x4000, 0x8000)
        assert reader.walk_callbacks(0x1000, 0x2000, (0x4000,), ("next",)) is None
    finally:
        kernel.read_memory = original_read


try:
    test_lock_owner_decoders_preserve_state_and_flags()
    test_rt_lock_waiter_tree_rejects_deep_chains_and_cycles()
    test_packet_block_reader_is_bounded_and_handles_unreadable_vectors()
    test_rcu_callback_walker_rejects_cycles_and_unreadable_nodes()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM KERNEL 7H4 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM KERNEL 7H4 PASS")
gdb.execute("quit 0")
