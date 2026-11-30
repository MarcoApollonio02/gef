#!/usr/bin/env python3
"""Focused upstream IPC/network/security/scheduler model regression checks."""

import os
import struct
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_socket_decodes_ipv4_endpoints_from_synthetic_sock_common():
    original_memory = kernel.read_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8, "arch": "X86"})()
        sock = object.__new__(kernel.KernelSocket)
        sock.dwarf = {"sock." + name: None for name in (
            "skc_daddr", "skc_rcv_saddr", "skc_dport", "skc_num",
            "skc_v6_daddr", "skc_v6_rcv_saddr",
        )}
        sock.meta = []
        sock.add_meta = lambda *args: None
        data = {
            0x1000: b"\x08\x08\x08\x08",
            0x1004: b"\x7f\x00\x00\x01",
            0x100c: struct.pack(">H", 443) + struct.pack("<H", 31337),
        }
        kernel.read_memory = lambda address, size, safe=False: data.get(address)
        assert sock.find_addresses(0x1000, 2, 0x10, None) == (
            "127.0.0.1:31337", "8.8.8.8:443",
        )
    finally:
        kernel.read_memory = original_memory
        kernel.runtime.current_arch = original_arch


def test_ipc_invalid_idr_head_is_reported_without_traversal():
    original_read = kernel.read_int_from_memory
    try:
        ipcs = object.__new__(kernel.KernelIpcs)
        ipcs.offset_xa_head = 0x20
        ipcs.is_ipc_pointer = lambda address: False
        kernel.read_int_from_memory = lambda address, safe=False: 0xdead
        assert ipcs.get_ipc_entries(0x4000) == (
            [], ["the IDR head 0xdead of ipc_ids 0x4000 is invalid"],
        )
    finally:
        kernel.read_int_from_memory = original_read


def test_skb_unreadable_linear_data_has_bounded_diagnostic():
    info = {"address": 0x1234, "headlen": 0x1000, "size": 0x40, "data": None}
    assert kernel.KernelSkbuff.get_data_dump(info) == [
        "data: ??? (unreadable @ 0x0000000000001234)",
    ]


def test_scheduler_state_decode_tracks_versioned_bits():
    bits = kernel.KernelSched.get_state_bits(kernel.KernelVersion(0, "", 6, 1, 0))
    assert bits["TASK_INTERRUPTIBLE"] == 0x1
    assert bits["TASK_FREEZABLE"] == 0x2000


for test in (
    test_socket_decodes_ipv4_endpoints_from_synthetic_sock_common,
    test_ipc_invalid_idr_head_is_reported_without_traversal,
    test_skb_unreadable_linear_data_has_bounded_diagnostic,
    test_scheduler_state_decode_tracks_versioned_bits,
):
    test()

print("UPSTREAM KERNEL 7C PASS")
gdb.execute("quit")
