#!/usr/bin/env python3
"""Focused upstream device, mount, clock, resource, and PCI checks."""

import os
import sys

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


test_device_names_and_mount_flags_match_kernel_layouts()
test_resource_walk_stops_at_malformed_child_and_pci_ids_parse()
test_clocksource_rejects_malformed_names_with_bounded_reads()
print("UPSTREAM KERNEL 7E1 PASS")
gdb.execute("quit")
