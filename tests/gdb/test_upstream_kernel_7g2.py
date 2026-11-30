#!/usr/bin/env python3
"""Focused upstream page and virtual-slab model checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402,F401

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_kernel_page_info_decodes_compound_head_and_buddy_state():
    original_layout = kernel.KernelPage.__dict__["get_page_layout"]
    original_head = kernel.KernelPage.__dict__["get_head_page"]
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_version = kernel.Kernel.__dict__["version"]
    try:
        kernel.KernelPage.get_page_layout = staticmethod(
            lambda: {"flags": 0, "mapcount": 0x18, "refcount": 0x1C}
        )
        kernel.KernelPage.get_head_page = staticmethod(lambda page: 0x1000)
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "Linux version 6.10.0", 6, 10, 0))
        kernel.read_int_from_memory = lambda address, safe=False: {0x1000: 0, 0x101C: 7}[address]
        kernel.read_int32_from_memory = lambda address, safe=False: {
            0x1018: -129,
            0x101C: 7,
            0x1058: -1,
        }[address]

        info = kernel.KernelPage.get_page_info(0x1040)
        assert info["head_page"] == 0x1000
        assert info["is_tailpage"] is True
        assert info["refcount"] == 7
        assert info["in_buddy_list"] is True
    finally:
        kernel.KernelPage.get_page_layout = original_layout
        kernel.KernelPage.get_head_page = original_head
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.Kernel.version = original_version


def test_kernel_page_info_rejects_an_invalid_layout():
    original_layout = kernel.KernelPage.__dict__["get_page_layout"]
    original_head = kernel.KernelPage.__dict__["get_head_page"]
    try:
        kernel.KernelPage.get_page_layout = staticmethod(lambda: None)
        kernel.KernelPage.get_head_page = staticmethod(lambda page: page)
        assert kernel.KernelPage.get_page_info(0x1000) is None
    finally:
        kernel.KernelPage.get_page_layout = original_layout
        kernel.KernelPage.get_head_page = original_head


def test_virtual_slab_lookup_and_invalid_layout_are_controlled():
    original_valid = kernel.is_valid_addr
    original_version = kernel.Kernel.__dict__["version"]
    original_read = kernel.read_int_from_memory
    try:
        model = object.__new__(kernel.KernelSlabVirtual)
        model.SLAB_BASE_ADDR = 0x100000
        model.SLAB_DATA_BASE_ADDR = 0x200000
        model.SLAB_END_ADDR = 0x300000
        model.slab_meta_entry_size = 0x20
        model.slab_offset_compound_slab_head = 8
        model.slab_offset_backing_folio = 0x10
        model.sizeof_struct_page = 0x40
        model.PAGE_SHIFT = 12
        kernel.is_valid_addr = lambda address: isinstance(address, int) and address >= 0x100000
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "Linux version 6.6.0", 6, 6, 0))
        kernel.read_int_from_memory = lambda address, safe=False: {
            0x100028: 0x100020,
            0x100030: 0x400000,
        }[address]

        assert model.slab_to_virt(0x100020) == (0x201000, [])
        assert model.virt_to_slab(0x201000) == (0x100020, [])
        assert model.slab_to_page(0x100020) == (0x400000, [])
        assert model.slab_to_virt(0x300000) == (None, [("err", "Address is not in valid range")])

        model.slab_meta_entry_size = 0
        slab, messages = model.virt_to_slab(0x201000)
        assert slab is None
        assert messages == [("err", "Invalid slab layout")]
    finally:
        kernel.is_valid_addr = original_valid
        kernel.Kernel.version = original_version
        kernel.read_int_from_memory = original_read


def test_virtual_slab_vmemmap_scan_is_bounded():
    original_version = kernel.Kernel.__dict__["version"]
    original_get = kernel.Ksym.__dict__["get_addr"]
    original_base = kernel.KernelAddressHeuristicFinder.__dict__["get_slub_addr_base"]
    original_current = kernel.KernelAddressHeuristicFinder.__dict__["get_slub_addr_current"]
    original_read = kernel.read_int_from_memory
    original_valid = kernel.is_valid_addr
    try:
        model = object.__new__(kernel.KernelSlabVirtual)
        model.SLAB_BASE_ADDR = 0x100000
        model.SLAB_DATA_BASE_ADDR = 0x200000
        model.SLAB_END_ADDR = 0x20000000
        model.slab_meta_entry_size = 0x20
        model.slab_offset_compound_slab_head = 0
        model.slab_offset_backing_folio = 8
        model.sizeof_struct_page = 0x40
        model.PAGE_SHIFT = 12
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "Linux version 6.6.0", 6, 6, 0))
        kernel.Ksym.get_addr = staticmethod(lambda name: None)
        kernel.KernelAddressHeuristicFinder.get_slub_addr_base = staticmethod(lambda: 0x10)
        kernel.KernelAddressHeuristicFinder.get_slub_addr_current = staticmethod(lambda: 0x18)
        reads = []
        first_backing = 0x100000 + model.slab_offset_backing_folio
        beyond_cap_backing = (
            0x100000
            + model.MAX_VMEMMAP_SCAN * model.slab_meta_entry_size
            + model.slab_offset_backing_folio
        )

        def read(address, safe=False):
            if address == 0x10:
                return 0x200000
            if address == 0x18:
                return 0x200000 + (model.MAX_VMEMMAP_SCAN + 100) * 0x1000
            if address >= 0x100000 and address % 0x20 == 0:
                return address
            reads.append((address, safe))
            if address == first_backing:
                return 0xFFFF888080001000
            if address == beyond_cap_backing:
                return 0xFFFF888040001000
            return None

        kernel.read_int_from_memory = read
        kernel.is_valid_addr = lambda address: isinstance(address, int) and address >= 0x100000
        base, messages = model.get_vmemmap_base()
        assert base is None
        assert len(reads) == model.MAX_VMEMMAP_SCAN
        assert all(safe for _, safe in reads)
        assert all(address != beyond_cap_backing for address, _ in reads)
        assert ("warn", "Slab metadata scan limit reached") in messages
    finally:
        kernel.Kernel.version = original_version
        kernel.Ksym.get_addr = original_get
        kernel.KernelAddressHeuristicFinder.get_slub_addr_base = original_base
        kernel.KernelAddressHeuristicFinder.get_slub_addr_current = original_current
        kernel.read_int_from_memory = original_read
        kernel.is_valid_addr = original_valid


def test_virtual_slab_page_to_slab_rejects_zero_page_size_before_lookup():
    original_valid = kernel.is_valid_addr
    original_p2v = kernel.AddrMap.__dict__["p2v"]
    try:
        model = object.__new__(kernel.KernelSlabVirtual)
        model.SLAB_BASE_ADDR = 0x100000
        model.SLAB_DATA_BASE_ADDR = 0x200000
        model.SLAB_END_ADDR = 0x300000
        model.slab_meta_entry_size = 0x20
        model.slab_offset_compound_slab_head = 0
        model.slab_offset_backing_folio = 8
        model.sizeof_struct_page = 0
        model.PAGE_SHIFT = 12
        model.get_vmemmap_base = lambda progress=None: (0x400000, [])
        kernel.is_valid_addr = lambda address: True
        kernel.AddrMap.p2v = staticmethod(
            lambda address: (_ for _ in ()).throw(AssertionError("AddrMap.p2v must not run"))
        )

        assert model.page_to_slab(0x401000) == (None, [("err", "Invalid slab layout")])
    finally:
        kernel.is_valid_addr = original_valid
        kernel.AddrMap.p2v = original_p2v


test_kernel_page_info_decodes_compound_head_and_buddy_state()
test_kernel_page_info_rejects_an_invalid_layout()
test_virtual_slab_lookup_and_invalid_layout_are_controlled()
test_virtual_slab_vmemmap_scan_is_bounded()
test_virtual_slab_page_to_slab_rejects_zero_page_size_before_lookup()
print("UPSTREAM KERNEL 7G2 PASS")
