#!/usr/bin/env python3
"""Focused upstream slab-allocator family checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_common_allocator_traverses_forward_and_reverse():
    original_read = kernel.read_int_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8, "arch": "X86", "mode": "64"})()
        allocator = object.__new__(kernel.KernelSlabAllocator)
        allocator.kmem_cache_offset_list = 0x20
        values = {0x1028: 0x2020, 0x1020: 0x3020}
        kernel.read_int_from_memory = lambda address: values[address]

        assert allocator.get_next_kmem_cache(0x1000) == 0x2000
        assert allocator.get_next_kmem_cache(0x1000, reverse_walk=True) == 0x3000
    finally:
        kernel.read_int_from_memory = original_read
        kernel.runtime.current_arch = original_arch


def test_slab_contains_rejects_invalid_page_metadata():
    original_type = kernel.Kernel.__dict__["get_slab_type"]
    original_pagesize = kernel.Kernel.__dict__["slab_page_size"]
    try:
        kernel.Kernel.get_slab_type = staticmethod(lambda: "SLUB")
        kernel.Kernel.slab_page_size = staticmethod(lambda: 0x1000)
        resolver = object.__new__(kernel.KernelSlabContains)
        resolver.initialize = lambda allocator: True
        resolver.virt2page_wrapper = lambda address: None

        result = resolver.get_slab_object(0x1234)
        assert result == {"pages": [], "error": "Invalid address"}
    finally:
        kernel.Kernel.get_slab_type = original_type
        kernel.Kernel.slab_page_size = original_pagesize


def test_slab_contains_bounds_backward_head_search():
    original_type = kernel.Kernel.__dict__["get_slab_type"]
    original_pagesize = kernel.Kernel.__dict__["slab_page_size"]
    original_version = kernel.Kernel.__dict__["version"]
    original_read = kernel.read_int_from_memory
    original_limit = kernel.KernelSlabContains.MAX_COMPOUND_PAGES
    try:
        kernel.Kernel.get_slab_type = staticmethod(lambda: "SLUB")
        kernel.Kernel.slab_page_size = staticmethod(lambda: 0x1000)
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 6, 8, 0))
        kernel.KernelSlabContains.MAX_COMPOUND_PAGES = 3
        resolver = object.__new__(kernel.KernelSlabContains)
        resolver.initialize = lambda allocator: True
        resolver.page_offset_next = 0x10
        resolver.virt2page_wrapper = lambda address: address + 0x100000
        reads = []

        def read(address, safe=False):
            reads.append(address)
            return 1

        kernel.read_int_from_memory = read
        result = resolver.get_slab_object(0x9234)
        assert result["error"] == "Corrupted slab metadata (compound head not found)"
        assert len(result["pages"]) == 3
        assert len(reads) == 3
    finally:
        kernel.Kernel.get_slab_type = original_type
        kernel.Kernel.slab_page_size = original_pagesize
        kernel.Kernel.version = original_version
        kernel.read_int_from_memory = original_read
        kernel.KernelSlabContains.MAX_COMPOUND_PAGES = original_limit


def test_malformed_allocator_counts_are_bounded():
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_valid = kernel.is_valid_addr
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8, "arch": "X86", "mode": "64"})()
        kernel.is_valid_addr = lambda address: True
        reads = []

        def read(address, safe=False):
            reads.append(address)
            values = {0x1010: 0x2000, 0x1018: 0xffffffff}
            return values.get(address, 0x41414141)

        kernel.read_int_from_memory = read
        kernel.read_int32_from_memory = read
        slub = object.__new__(kernel.KernelSlub)
        slub.slab_sheaf_offset_kmem_cache = 0x10
        slub.slab_sheaf_offset_size = 0x18
        slub.slab_sheaf_offset_objects = 0x20
        sheaf = slub.walk_sheaf(0x1000, 0x2000)
        assert sheaf["objects"] == []
        assert sheaf["error"] == "invalid size"
        assert reads == [0x1010, 0x1018]

        reads[:] = []
        values = {0x3000: 0xffffffff, 0x3004: 8}
        kernel.read_int_from_memory = lambda address, safe=False: reads.append(address) or values[address]
        kernel.read_int32_from_memory = kernel.read_int_from_memory
        slab = object.__new__(kernel.KernelSlab)
        slab.array_cache_offset_avail = 0
        slab.array_cache_offset_limit = 4
        slab.array_cache_offset_entry = 0x10
        parsed = slab.walk_array_cache(0x3000)
        assert parsed["freelist"] == []
        assert parsed["error"] == "invalid avail/limit"
        assert reads == [0x3000, 0x3004]
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.is_valid_addr = original_valid
        kernel.runtime.current_arch = original_arch


def test_slub_complete_and_corrupt_cache_ring_walks_terminate():
    original_read32 = kernel.read_int32_from_memory
    try:
        slub = object.__new__(kernel.KernelSlub)
        slub.slab_caches = 0x1000
        slub.kmem_cache_offset_list = 0x20
        slub.kmem_cache_offset_flags = 0
        slub.kmem_cache_offset_size = 4
        slub.kmem_cache_offset_object_size = 8
        slub.kmem_cache_offset_offset = 12
        slub.kmem_cache_offset_red_left_pad = None
        slub.kmem_cache_offset_random = None
        slub.slab_virtual_enabled = False
        slub.byte_swap = False
        slub.get_name = lambda address: {0x2000: "cache-a", 0x3000: "cache-b"}[address]
        kernel.read_int32_from_memory = lambda address: 16

        links = {0x1000: 0x2000, 0x2000: 0x3000, 0x3000: 0x0fe0}
        slub.get_next_kmem_cache = lambda address, point_to_base=True, reverse_walk=False: links[address]
        parsed = slub.walk_caches([], None, names_only=True)
        assert [entry["name"] for entry in parsed] == ["slab_caches", "cache-a", "cache-b"]

        links[0x3000] = 0x2000
        parsed = slub.walk_caches([], None, names_only=True)
        assert [entry["name"] for entry in parsed] == ["slab_caches", "cache-a", "cache-b"]

        kernel.read_int32_from_memory = lambda address: 0 if address == 0x2004 else 16
        parsed = slub.walk_caches([], None, names_only=True)
        assert [entry["name"] for entry in parsed] == ["slab_caches"]

        assert not kernel.KernelSlabAllocator.is_valid_geometry(0, 0)
        assert not kernel.KernelSlabAllocator.is_valid_geometry(16, 8, objects=1, order=0xffffffff)
    finally:
        kernel.read_int32_from_memory = original_read32


test_common_allocator_traverses_forward_and_reverse()
test_slab_contains_rejects_invalid_page_metadata()
test_slab_contains_bounds_backward_head_search()
test_malformed_allocator_counts_are_bounded()
test_slub_complete_and_corrupt_cache_ring_walks_terminate()
print("UPSTREAM KERNEL 7F PASS")
gdb.execute("quit")
