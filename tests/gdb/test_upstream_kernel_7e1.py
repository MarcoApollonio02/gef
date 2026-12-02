#!/usr/bin/env python3
"""Focused upstream device, mount, clock, resource, and PCI checks."""

import os
import sys
import builtins

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_device_names_and_mount_flags_match_kernel_layouts():
    assert kernel.KernelBlockDevice.get_bdev_name(8, 17) == "/dev/sdb1"
    assert kernel.KernelBlockDevice.get_bdev_name(259, 3) == "???"

    char = object.__new__(kernel.KernelCharDevice)
    char.meta = [("info", "layout"), ("warn", "partial")]
    assert char.pop_meta() == [("info", "layout"), ("warn", "partial")]
    assert char.pop_meta() == []

    mount = object.__new__(kernel.KernelMount)
    mount.kversion = kernel.KernelVersion(0, "", 6, 8, 0)
    mount.mnt_onrb_present = False
    mount.offset_mnt_t_flags = None
    mount.get_mnt_flags = lambda address: 0x1 | 0x4 | 0x80
    assert mount.get_mnt_flags_str(0x1000) == "rw,nosuid,noexec,nosymfollow"


def test_resource_walk_stops_at_malformed_child_and_pci_ids_parse():
    original_read = kernel.read_int_from_memory
    original_read_size = kernel.KernelResourceLayout.__dict__["read_size"]
    original_valid = kernel.is_valid_addr
    try:
        layout = {
            "start": 0, "end": 8, "name": 16, "flags": 24,
            "parent": 32, "sibling": 40, "child": 48,
            "width": 8, "size": 56, "source": "test",
        }
        words = {0x1030: 0x2000, 0x2020: 0x2000}
        kernel.read_int_from_memory = lambda address, safe=False: words.get(address, 0)
        kernel.KernelResourceLayout.read_size = staticmethod(lambda address, width: 0)
        kernel.is_valid_addr = lambda address: address in (0x1000, 0x2000)
        walked, incomplete = kernel.KernelResourceLayout.walk(0x1000, layout)
        assert walked == [(0x1000, 0, 0, "<unnamed>", 0)]
        assert incomplete == ["invalid parent backlink at 0x2000"]

        kernel.read_int_from_memory = lambda address, safe=False: 0
        kernel.KernelResourceLayout.read_size = staticmethod(
            lambda address, width: 10 if address == 0x1000 else 5
        )
        walked, incomplete = kernel.KernelResourceLayout.walk(0x1000, layout)
        assert walked == []
        assert incomplete == ["invalid resource range at 0x1000"]

        pci = object.__new__(kernel.KernelPciDevice)
        ids = pci.parse_pci_ids("1234  Vendor\n\t5678  Device\nC 01  Storage\n\t06  SATA\n")
        assert ids[0x1234] == "Vendor"
        assert ids[0x1234, 0x5678] == "Device"
        assert ids["C", 0x01, 0x06] == "SATA"
    finally:
        kernel.read_int_from_memory = original_read
        kernel.KernelResourceLayout.read_size = original_read_size
        kernel.is_valid_addr = original_valid


def test_clocksource_rejects_malformed_names_with_bounded_reads():
    original_cstring = kernel.read_cstring_from_memory
    original_valid = kernel.is_valid_addr
    try:
        calls = []
        kernel.is_valid_addr = lambda address: address == 0x3000
        kernel.read_cstring_from_memory = lambda address, max_length=None, safe=False: (
            calls.append((address, max_length, safe)) or "clock" * 20
        )
        clock = object.__new__(kernel.KernelClockSource)
        assert clock.read_name(0) is None
        assert clock.read_name(0xdead) is None
        assert clock.read_name(0x3000) is None
        assert calls == [(0x3000, None, True)]
    finally:
        kernel.read_cstring_from_memory = original_cstring
        kernel.is_valid_addr = original_valid


def test_block_inode_walk_handles_unreadable_links_and_distinct_chain_limit():
    original_offsetof = kernel.GefUtil.__dict__["offsetof"]
    original_ksym = kernel.Ksym.__dict__["get_addr"]
    original_read = kernel.read_int_from_memory
    original_cstring = kernel.read_cstring_from_memory
    original_valid = kernel.is_valid_addr
    offsets = {("bdev_inode", "vfs_inode"): 0x20, ("super_block", "s_inodes"): 0x10,
               ("super_block", "s_type"): 0x8, ("inode", "i_sb_list"): 0x18}
    try:
        kernel.GefUtil.offsetof = staticmethod(lambda type_name, member: offsets[type_name, member])
        kernel.Ksym.get_addr = staticmethod(lambda name: 0x800)
        kernel.read_cstring_from_memory = lambda address, max_length=None, safe=False: "bdev"
        kernel.is_valid_addr = lambda address: address is not None
        block = object.__new__(kernel.KernelBlockDevice)
        block.meta = []

        calls = []
        values = {0x800: 0x1000, 0x1008: 0x2000, 0x2000: 0x3000,
                  0x1010: 0x4000, 0x4000: None}
        kernel.read_int_from_memory = lambda address, safe=False: (
            calls.append((address, safe)) or values.get(address)
        )
        assert block.get_bdev_list_from_inodes() == [0x4000 - 0x18 - 0x20]
        assert calls[-2:] == [(0x1010, True), (0x4000, True)]
        assert block.meta[-1] == ("warn", "Stopped at unreadable s_inodes link: 0x4000")

        block.meta = []
        block.MAX_INODE_LIST_NODES = 2
        values.update({0x1010: 0x4000, 0x4000: 0x5000, 0x5000: 0x6000})
        assert block.get_bdev_list_from_inodes() == [0x3fc8, 0x4fc8]
        assert block.meta[-1] == ("warn", "Stopped at s_inodes traversal limit: 0x6000")
    finally:
        kernel.GefUtil.offsetof = original_offsetof
        kernel.Ksym.get_addr = original_ksym
        kernel.read_int_from_memory = original_read
        kernel.read_cstring_from_memory = original_cstring
        kernel.is_valid_addr = original_valid


def test_char_merge_and_mount_walk_cover_changed_traversals():
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_cstring = kernel.read_cstring_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.read_int32_from_memory = lambda address, safe=False: {
            0x1008: 4, 0x100c: 2, 0x1010: 3,
        }[address]
        kernel.read_cstring_from_memory = lambda address, max_length=None, safe=False: {
            0x1014: "tty", 0x3000: "ttyS",
        }[address]
        kernel.read_int_from_memory = lambda address, safe=False: {0x1058: 0, 0x2000: 0x3000}[address]
        char = object.__new__(kernel.KernelCharDevice)
        merged, regions = char.merge_devices([0x1000], [[0x2000, 4, 2, 3]])
        assert merged[4, 2] == {"chrdev": 0x1000, "name": "tty", "cdev": 0x2000, "count": 3}
        assert regions == [{"major": 4, "minor": 2, "count": 3, "name": "tty"}]

        mount = object.__new__(kernel.KernelMount)
        mount.kpath = type("Path", (), {"get_offset_mnt_mounts": staticmethod(lambda root: 0)})()
        mount.get_children = lambda address: {0x10: [0x20], 0x20: [0x10, 0x30], 0x30: []}[address]
        entries, error = mount.walk_tree(0x10, max_mounts=2)
        assert [address for address, _ in entries] == [0x10, 0x20]
        assert error == "Mount tree truncated after 2 mounts"
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.read_cstring_from_memory = original_cstring
        kernel.runtime.current_arch = original_arch


def test_clock_layout_validation_and_pci_list_and_malformed_ids():
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_valid = kernel.is_valid_addr
    original_arch = kernel.runtime.current_arch
    try:
        clock = object.__new__(kernel.KernelClockSource)
        clock.offsets = {"rating": 4, "flags": 8, "owner": None, "read": 0}
        clock.meta = []
        sources = {key: "debug info" for key in clock.offsets}
        kernel.read_int32_from_memory = lambda address, signed=False, safe=False: {0x1004: -1, 0x2004: 10}[address]
        kernel.read_int_from_memory = lambda address, safe=False: {0x1008: 0x2000, 0x2008: 1}[address]
        clock.validate_type_info_offsets([0x1000, 0x2000], sources)
        assert ("warn", "clocksource.rating has unusual values; keeping the debug information offset") in clock.meta
        assert ("warn", "clocksource.flags has unknown high bits; keeping the debug information offset") in clock.meta

        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        pci = object.__new__(kernel.KernelPciDevice)
        pci.incomplete = []
        words = {0x1000: 0x2000, 0x2008: 0x1000, 0x2000: 0x3000, 0x3008: 0x9999}
        kernel.read_int_from_memory = lambda address, safe=False: words.get(address)
        kernel.is_valid_addr = lambda address: address in (0x2000, 0x3000)
        assert pci.list_items(0x1000) == [0x2000]
        assert pci.incomplete == ["broken list backlink at 0x3000"]

        content = "\t5678  orphan device\nnot pci ids\n1234  Vendor\n\tbroken\n\t5678  Device\n\t\t1111\nC 01  Storage\n\t\t01  orphan interface\n\t06  SATA\n"
        ids = pci.parse_pci_ids(content)
        assert ids == {0x1234: "Vendor", (0x1234, 0x5678): "Device",
                       ("C", 0x01): "Storage", ("C", 0x01, 0x06): "SATA"}
        assert pci.parse_pci_ids("<html>bad gateway</html>") == {}
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.is_valid_addr = original_valid
        kernel.runtime.current_arch = original_arch


def test_pci_initialize_does_not_cache_invalid_download():
    original_roots = kernel.KernelAddressHeuristicFinder.__dict__["get_pci_root_buses"]
    original_read = kernel.read_int_from_memory
    original_cstring = kernel.read_cstring_from_memory
    original_valid = kernel.is_valid_addr
    original_exists = kernel.os.path.exists
    original_http = kernel.http_get
    original_open = builtins.open
    original_arch = kernel.runtime.current_arch
    writes = []
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.KernelAddressHeuristicFinder.get_pci_root_buses = staticmethod(lambda: 0x1000)
        kernel.read_int_from_memory = lambda address, safe=False: 0x4000
        kernel.read_cstring_from_memory = lambda address, max_length=None, safe=False: "0000:00:00.0"
        kernel.is_valid_addr = lambda address: True
        kernel.os.path.exists = lambda path: False
        kernel.http_get = lambda url: b"<html>bad gateway</html>"
        builtins.open = lambda *args, **kwargs: writes.append((args, kwargs))

        pci = object.__new__(kernel.KernelPciDevice)
        pci.type_offset = lambda type_name, member, fallback=None: fallback
        pci.list_items = lambda head, container_offset=0: [0x2000] if head == 0x1000 else [0x3000]
        pci.get_all_buses = lambda roots: list(roots)
        pci.find_name_offset = lambda objects, type_offset, pattern: (0, "heuristic")
        pci.infer_resource_array = lambda dev, name: (
            0x100, {"name": 16, "size": 56, "width": 8, "source": "test"}, "heuristic"
        )
        assert pci.initialize() is True
        assert pci.pci_ids == {}
        assert writes == []
        assert ("warn", "Ignoring malformed pci.ids content") in pci.meta
    finally:
        kernel.KernelAddressHeuristicFinder.get_pci_root_buses = original_roots
        kernel.read_int_from_memory = original_read
        kernel.read_cstring_from_memory = original_cstring
        kernel.is_valid_addr = original_valid
        kernel.os.path.exists = original_exists
        kernel.http_get = original_http
        builtins.open = original_open
        kernel.runtime.current_arch = original_arch


test_device_names_and_mount_flags_match_kernel_layouts()
test_resource_walk_stops_at_malformed_child_and_pci_ids_parse()
test_clocksource_rejects_malformed_names_with_bounded_reads()
test_block_inode_walk_handles_unreadable_links_and_distinct_chain_limit()
test_char_merge_and_mount_walk_cover_changed_traversals()
test_clock_layout_validation_and_pci_list_and_malformed_ids()
test_pci_initialize_does_not_cache_invalid_download()
print("UPSTREAM KERNEL 7E1 PASS")
gdb.execute("quit")
