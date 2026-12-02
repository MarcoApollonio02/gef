#!/usr/bin/env python3
"""Focused upstream buddy, IRQ, vmalloc, network, and symbol-map checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_ksym_duplicate_address_uses_first_symbol_and_init_range():
    original_peek = kernel.Ksym.__dict__["peek"]
    original_get = kernel.Ksym.__dict__["get_kallsyms"]
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"arch": "X86", "ptrsize": 8})()
        symbols = [
            (0x1000, "first", "t"),
            (0x1000, "second", "t"),
            (0x1800, "_sinittext", "t"),
            (0x1900, "init_fn", "t"),
            (0x2000, "_einittext", "t"),
            (0x3000, "_stext", "t"),
            (0x4000, "_etext", "t"),
        ]
        by_name = {}
        for address, name, _kind in symbols:
            by_name.setdefault(name, []).append(address)
        kernel.Ksym.peek = staticmethod(lambda: (symbols, by_name))
        kernel.Ksym.get_kallsyms = staticmethod(lambda: (symbols, by_name))
        kernel.Ksym.address_index = None
        kernel.Ksym.sorted_addresses = None
        kernel.Ksym.name_by_addr = None

        assert kernel.Ksym.get_location_from_peek(0x1000) == ("first", 0)
        assert kernel.Ksym.get_location_from_peek(0x1908) == ("init_fn", 8)
        assert kernel.Ksym.get_name(0x1000) == "first"
    finally:
        kernel.Ksym.peek = original_peek
        kernel.Ksym.get_kallsyms = original_get
        kernel.Ksym.address_index = None
        kernel.Ksym.sorted_addresses = None
        kernel.Ksym.name_by_addr = None
        kernel.runtime.current_arch = original_arch


def test_irq_action_rejects_malformed_and_accepts_matching_irq():
    original_valid = kernel.is_valid_addr
    original_read = kernel.read_memory
    original_kernel_space = kernel.KernelAddressHeuristicFinderUtil.__dict__["is_kernel_space"]
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        irq = kernel.KernelIrq()
        kernel.is_valid_addr = lambda address: address in (0x1000, 0x5000)
        kernel.KernelAddressHeuristicFinderUtil.is_kernel_space = staticmethod(lambda address: address == 0x5000)
        kernel.read_memory = lambda address, size, safe=False: None
        assert irq.check_action(0x1000, 17) is None

        data = (0x5000).to_bytes(8, "little") + (17).to_bytes(4, "little") + bytes(0x3c)
        kernel.read_memory = lambda address, size, safe=False: data[:size]
        assert irq.check_action(0x1000, 17) is True
        assert irq.check_action(0x1000, 18) is False
    finally:
        kernel.is_valid_addr = original_valid
        kernel.read_memory = original_read
        kernel.KernelAddressHeuristicFinderUtil.is_kernel_space = original_kernel_space
        kernel.runtime.current_arch = original_arch


def test_buddy_sort_contains_and_vmalloc_cycle_are_bounded():
    nodes = [{"zones": [{
        "per_cpu_pageset": {0: [{"entries": [{"page": 0x3000, "size": 0x1000}]}]},
        "free_area": [{"free_lists": [{"entries": [
            {"page": 0x1000, "size": 0x1000}, {"page": 0x2000, "size": 0x1000},
        ]}]}],
    }]}]
    assert [entry["page"] for entry in kernel.KernelBuddy.get_sorted_entries(nodes)] == [0x1000, 0x2000, 0x3000]

    original_page_size = kernel.Kernel.__dict__["slab_page_size"]
    original_read = kernel.read_int_from_memory
    try:
        kernel.Kernel.slab_page_size = staticmethod(lambda: 0x1000)
        block = kernel.KernelBuddyContains.find_block(nodes, 0x2008, 0x10)
        assert block["kind"] == "free_area"
        assert block["entry"]["page"] == 0x2000
        vmalloc = object.__new__(kernel.KernelVmalloc)
        vmalloc.vmap_purge_list = 0x1000
        vmalloc.offset_purge_list = 0x20
        values = {0x1000: 0x2020, 0x2020: 0x3020, 0x3020: 0x2020}
        kernel.read_int_from_memory = lambda address, safe=False: values[address]
        areas, error = vmalloc.parse_vmap_purge_list()
        assert areas == {0x2000, 0x3000}
        assert error == "cyclic at 0x2000"
    finally:
        kernel.Kernel.slab_page_size = original_page_size
        kernel.read_int_from_memory = original_read


def test_buddy_max_order_stops_at_terminator_and_hard_cap():
    original_eval = kernel.gdb.parse_and_eval
    original_link = kernel.is_double_link_list
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.gdb.parse_and_eval = lambda expression: (_ for _ in ()).throw(gdb.error("no types"))
        buddy = object.__new__(kernel.KernelBuddy)
        buddy.nodes = [0x1000]
        buddy.offset_free_area = 0x100
        buddy.sizeof_free_area = 0x20
        buddy.MIGRATE_TYPES = 1
        buddy.list_scan_incomplete = False

        reads = []
        kernel.is_double_link_list = lambda address: reads.append(address) or address < 0x1160
        buddy.resolve_MAX_ORDER()
        assert buddy.MAX_ORDER == 3
        assert buddy.list_scan_incomplete is False
        assert reads == [0x1100, 0x1120, 0x1140, 0x1160]

        reads[:] = []

        def unterminated(address):
            reads.append(address)
            if len(reads) > 64:
                raise AssertionError("buddy scan exceeded its hard cap")
            return True

        kernel.is_double_link_list = unterminated
        buddy.resolve_MAX_ORDER()
        assert buddy.MAX_ORDER == 64
        assert buddy.list_scan_incomplete is True
        assert len(reads) == 64
    finally:
        kernel.gdb.parse_and_eval = original_eval
        kernel.is_double_link_list = original_link
        kernel.runtime.current_arch = original_arch


def test_buddy_get_nodes_preserves_capped_layout_incomplete_signal():
    original_eval = kernel.gdb.parse_and_eval
    original_link = kernel.is_double_link_list
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.gdb.parse_and_eval = lambda expression: (_ for _ in ()).throw(gdb.error("no types"))
        kernel.is_double_link_list = lambda address: True
        buddy = object.__new__(kernel.KernelBuddy)
        buddy.nodes = [0x1000]
        buddy.node_ids = [7]
        buddy.offset_free_area = 0x100
        buddy.sizeof_free_area = 0x20
        buddy.MIGRATE_TYPES = 1
        buddy.list_scan_incomplete = False
        buddy.initialize = lambda: buddy.resolve_MAX_ORDER() or True
        buddy.resolve_migratetype_names = lambda: None
        walked = []
        buddy.walk_node = lambda node, options: walked.append(node) or []

        assert buddy.get_nodes() == [{"index": 7, "address": 0x1000, "zones": []}]
        assert walked == [0x1000]
        assert buddy.MAX_ORDER == 64
        assert buddy.list_scan_incomplete is True
    finally:
        kernel.gdb.parse_and_eval = original_eval
        kernel.is_double_link_list = original_link
        kernel.runtime.current_arch = original_arch


def test_vmalloc_unique_purge_chain_stops_at_hard_cap():
    original_read = kernel.read_int_from_memory
    try:
        vmalloc = object.__new__(kernel.KernelVmalloc)
        vmalloc.vmap_purge_list = 0x1000
        vmalloc.offset_purge_list = 0x20
        reads = []

        def advancing(address, safe=False):
            reads.append(address)
            if len(reads) > 0x10001:
                raise AssertionError("vmalloc scan exceeded its hard cap")
            return address + 0x100

        kernel.read_int_from_memory = advancing
        areas, error = vmalloc.parse_vmap_purge_list()
        assert len(areas) == 0x10000
        assert error == "walk limit reached at 0x10010e0"
        assert len(reads) == 0x10001
    finally:
        kernel.read_int_from_memory = original_read


def test_addrmap_bare_riscv_and_net_device_minimal_layout():
    original_riscv = kernel.is_riscv
    original_register = kernel.get_register
    original_arch = kernel.runtime.current_arch
    original_list = kernel.KernelListHead
    original_string = kernel.read_cstring_from_memory
    original_typed = kernel.GefUtil.__dict__["typed_struct"]
    original_field = kernel.GefUtil.__dict__["field_int"]
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.is_riscv = lambda: True
        kernel.get_register = lambda name, **kwargs: 3 if name == "priv" else None
        assert kernel.AddrMap.v2p(0x1234) == 0x1234
        assert kernel.AddrMap.v2p(1 << 64) is None

        class ListHead:
            def __init__(self, head, offset=0):
                self.head = head

            def iter_entries(self):
                return iter((0x2000,))

        kernel.KernelListHead = ListHead
        kernel.read_cstring_from_memory = lambda *args, **kwargs: "eth0"
        kernel.GefUtil.typed_struct = staticmethod(lambda address, name: object())
        fields = {"ifindex": 2, "mtu": 1500, "addr_len": 0}
        kernel.GefUtil.field_int = staticmethod(lambda device, member: fields.get(member))
        net = object.__new__(kernel.KernelNetDevice)
        net.init_net = 0x1000
        net.offset_dev_base_head = 0x10
        net.distance_dev_list_name = 0x20
        net.offset_name = 0x40
        assert net.get_devices() == [{
            "ifindex": 2, "mtu": 1500, "flags": None, "operstate": None,
            "state": None, "type": None, "addr_len": 0, "dev_addr": None,
            "netdev_ops": None, "rx_handler": None, "real_num_tx_queues": None,
            "real_num_rx_queues": None, "net_device": 0x1fc0, "name": "eth0",
            "hwaddr": None,
        }]
    finally:
        kernel.is_riscv = original_riscv
        kernel.get_register = original_register
        kernel.runtime.current_arch = original_arch
        kernel.KernelListHead = original_list
        kernel.read_cstring_from_memory = original_string
        kernel.GefUtil.typed_struct = original_typed
        kernel.GefUtil.field_int = original_field


test_ksym_duplicate_address_uses_first_symbol_and_init_range()
test_irq_action_rejects_malformed_and_accepts_matching_irq()
test_buddy_sort_contains_and_vmalloc_cycle_are_bounded()
test_buddy_max_order_stops_at_terminator_and_hard_cap()
test_buddy_get_nodes_preserves_capped_layout_incomplete_signal()
test_vmalloc_unique_purge_chain_stops_at_hard_cap()
test_addrmap_bare_riscv_and_net_device_minimal_layout()
print("UPSTREAM KERNEL 7G1 PASS")
gdb.execute("quit")
