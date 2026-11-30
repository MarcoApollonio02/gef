#!/usr/bin/env python3
"""Focused upstream kernel configuration and tree regression checks."""

import gzip
import os
import struct
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402
from gef.core.kernel import KernelConfig, KernelMapleTree  # noqa: E402

Gef.main()


def test_embedded_config_extracts_and_bounds_malformed_streams():
    payload = b"CONFIG_ALPHA=y\nCONFIG_COUNT=7\n"
    base = 0x1234
    image = KernelConfig.MAGIC_START + gzip.compress(payload) + KernelConfig.MAGIC_END

    def reader(address, size, safe=False):
        offset = address - base
        if offset < 0 or offset + size > len(image):
            return None
        return image[offset:offset + size]

    config = KernelConfig()
    assert config.extract_config(base, base + len(image), reader=reader) == payload.decode()
    assert config.markers == (base, base + len(image) - len(KernelConfig.MAGIC_END), True)

    truncated = KernelConfig()
    assert truncated.extract_config(base, base + len(KernelConfig.MAGIC_START) + 2, reader=reader) is None
    assert truncated.meta == [("warn", "Truncated gzip stream at 0x1234")]

    bomb_image = (KernelConfig.MAGIC_START
                  + gzip.compress(b"A" * (KernelConfig.MAX_CONFIG_SIZE + 1))
                  + KernelConfig.MAGIC_END)

    def bomb_reader(address, size, safe=False):
        offset = address - base
        if offset < 0 or offset + size > len(bomb_image):
            return None
        return bomb_image[offset:offset + size]

    bomb = KernelConfig()
    assert bomb.extract_config(base, base + len(bomb_image), reader=bomb_reader) is None
    assert bomb.meta == [(
        "warn",
        "Kernel config exceeds 0x{:x} uncompressed bytes at 0x1234".format(KernelConfig.MAX_CONFIG_SIZE),
    )]


def test_maple_root_rejects_unreadable_root_or_flags():
    original_version = kernel.Kernel.__dict__["version"]
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_ptrsize = KernelMapleTree.ptrsize
    try:
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 6, 5, 0))
        KernelMapleTree.ptrsize = 8
        tree = object.__new__(KernelMapleTree)
        tree.address = 0x4000
        tree.root_offset = 8
        tree.broken = {}
        kernel.read_int_from_memory = lambda address, safe=False: None
        kernel.read_int32_from_memory = lambda address, safe=False: 0
        assert tree.read_root() is False
        assert tree.broken == {0x4008: "unreadable"}

        tree.broken = {}
        kernel.read_int_from_memory = lambda address, safe=False: 0x501e
        kernel.read_int32_from_memory = lambda address, safe=False: None
        assert tree.read_root() is False
        assert tree.broken == {0x4010: "unreadable"}
    finally:
        kernel.Kernel.version = original_version
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        KernelMapleTree.ptrsize = original_ptrsize


def test_radix_unreadable_root_height_and_shift_are_bounded():
    original_version = kernel.Kernel.__dict__["version"]
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_read8 = kernel.read_int8_from_memory
    original_memory = kernel.read_memory
    try:
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 6, 5, 0))
        tree = kernel.KernelRadixTree(0x1000, 8)
        kernel.read_int_from_memory = lambda address, safe=False: None
        assert tree.parse_indexed() == []
        assert tree.broken == {0x1008: "unreadable"}

        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 4, 6, 0))
        tree = kernel.KernelRadixTree(0x1000, 8)
        kernel.read_int_from_memory = lambda address, safe=False: 0x2001
        kernel.read_int32_from_memory = lambda address, safe=False: None
        assert tree.parse_indexed() == []
        assert tree.broken == {0x1000: "unreadable"}

        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 6, 5, 0))
        tree = kernel.KernelRadixTree(0x1000, 8)
        tree.offset_slots = 8
        tree.num_slots = 1
        kernel.read_int_from_memory = lambda address, safe=False: 0x2001
        kernel.read_memory = lambda address, size, safe=False: b"\x00" * size
        kernel.read_int8_from_memory = lambda address, safe=False: None
        assert tree.parse_indexed() == []
        assert tree.broken == {0x2000: "unreadable"}
    finally:
        kernel.Kernel.version = original_version
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.read_int8_from_memory = original_read8
        kernel.read_memory = original_memory


def test_config_dictionary_and_version_banner_override_behavior():
    config = KernelConfig()
    config.get_config = lambda: "CONFIG_ALPHA=y\n# CONFIG_OLD is not set\nCONFIG_COUNT=7\n"
    assert config.get_configs() == {"CONFIG_ALPHA": "y", "CONFIG_COUNT": "7"}

    banner = "Linux version 5.15.0-generic (...) #117 SMP (Ubuntu 5.15.0-107.117 5.15.149)"
    version = kernel.KernelVersion.from_banner(0x5000, banner)
    assert version.address == 0x5000
    assert version.version_tuple == (5, 15, 149)
    assert kernel.KernelVersion.from_banner(0, "not a Linux banner") is None

    original_selected = gdb.selected_inferior
    original_overrides = kernel.KernelVersion.overrides
    inferior = object()
    try:
        gdb.selected_inferior = lambda: inferior
        kernel.KernelVersion.overrides = {(inferior, None): version}
        assert kernel.KernelVersion.get_override() is version
        kernel.KernelVersion.clear_override()
        assert kernel.KernelVersion.get_override() is None
    finally:
        gdb.selected_inferior = original_selected
        kernel.KernelVersion.overrides = original_overrides


def test_layout_kallsyms_refines_guessed_rodata_end():
    original_peek = kernel.Ksym.__dict__["peek"]
    try:
        kernel.Ksym.peek = staticmethod(lambda: ([], {"__end_rodata": [0x5000]}))
        layout = kernel.KernelLayout(
            text_base=None, text_end=None, ro_base=0x2000, ro_end=0x9000,
            rw_base=None, rw_end=None, rwx=True,
        )
        refined = layout.refine_by_kallsyms()
        assert refined is not layout
        assert refined.ro_base == 0x2000
        assert refined.ro_end == 0x5000
        assert layout.ro_end == 0x9000
    finally:
        kernel.Ksym.peek = original_peek


def test_radix_indexed_traversal_and_maple_leaf_cycle_depth():
    original_version = kernel.Kernel.__dict__["version"]
    original_read = kernel.read_int_from_memory
    original_read8 = kernel.read_int8_from_memory
    original_memory = kernel.read_memory
    original_valid = kernel.is_valid_addr
    original_arch = kernel.runtime.current_arch
    maple_layout = (
        KernelMapleTree.ptrsize, KernelMapleTree.num_node_slots,
        KernelMapleTree.offset_node_slot,
    )
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 6, 5, 0))
        kernel.is_valid_addr = lambda address: address >= 0x1000
        kernel.read_int_from_memory = lambda address, safe=False: 0x2001
        kernel.read_int8_from_memory = lambda address, safe=False: 0
        kernel.read_memory = lambda address, size, safe=False: struct.pack("<QQ", 0x5000, 0x6000)
        radix = kernel.KernelRadixTree(0x1000, 8)
        radix.offset_slots = 8
        radix.num_slots = 2
        assert radix.parse_indexed() == [(0, 0x5000), (1, 0x6000)]
        assert radix.broken == {}

        KernelMapleTree.ptrsize = 8
        KernelMapleTree.num_node_slots = 2
        KernelMapleTree.offset_node_slot = 8
        slots = {0x2008: 0x5000, 0x2010: 0}
        kernel.read_int_from_memory = lambda address, safe=False: slots.get(address)
        maple = object.__new__(KernelMapleTree)
        maple.seen = set()
        maple.broken = {}
        maple.max_depth = 1
        assert list(maple.parse_node(0x2002, 1)) == [0x5000]
        assert maple.broken == {}

        maple.seen = {0x2000}
        maple.broken = {}
        assert list(maple.parse_node(0x2002, 1)) == []
        assert maple.broken == {0x2000: "cyclic"}

        maple.seen = set()
        maple.broken = {}
        maple.max_depth = 0
        assert list(maple.parse_node(0x2002, 1)) == []
        assert maple.broken == {0x2000: "depth limit"}
    finally:
        kernel.Kernel.version = original_version
        kernel.read_int_from_memory = original_read
        kernel.read_int8_from_memory = original_read8
        kernel.read_memory = original_memory
        kernel.is_valid_addr = original_valid
        kernel.runtime.current_arch = original_arch
        (KernelMapleTree.ptrsize, KernelMapleTree.num_node_slots,
         KernelMapleTree.offset_node_slot) = maple_layout


def test_percpu_format_state_and_unit_size_fallbacks():
    assert kernel.KernelPerCpu.format_cpus(set()) == "none"
    assert kernel.KernelPerCpu.format_cpus({0, 1, 2, 5, 7, 8}) == "0-2,5,7-8"

    percpu = object.__new__(kernel.KernelPerCpu)
    percpu.get_cpu_masks = lambda: {
        "possible": {0, 1}, "present": {0}, "online": {0},
    }
    assert percpu.cpu_state(0) == "  [possible, present, online]"
    assert percpu.cpu_state(1) == "  [possible, not present, offline]"
    assert percpu.cpu_state(2) == "  [not possible]"

    original_up = kernel.KernelPerCpu.__dict__["is_up_by_banner"]
    original_get_addr = kernel.Ksym.__dict__["get_addr"]
    original_find_size = getattr(kernel.KernelAddressHeuristicFinder, "find_per_cpu_unit_size", None)
    try:
        percpu.offsets = []
        kernel.KernelPerCpu.is_up_by_banner = staticmethod(lambda: True)
        assert percpu.resolve_state() == "up"
        percpu.offsets = [0, 0x2000, 0x6000]
        assert percpu.resolve_state() == "smp"

        kernel.Ksym.get_addr = staticmethod(lambda name: None)
        kernel.KernelAddressHeuristicFinder.find_per_cpu_unit_size = staticmethod(
            lambda offsets, static_size: None
        )
        percpu.start = 0x1000
        percpu.end = 0x2000
        assert percpu.resolve_unit_size() == 0x2000
        percpu.offsets = [0, 0x4000]
        assert percpu.resolve_unit_size() is None
    finally:
        kernel.KernelPerCpu.is_up_by_banner = original_up
        kernel.Ksym.get_addr = original_get_addr
        if original_find_size is None:
            delattr(kernel.KernelAddressHeuristicFinder, "find_per_cpu_unit_size")
        else:
            kernel.KernelAddressHeuristicFinder.find_per_cpu_unit_size = original_find_size


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("\n".join(_failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM KERNEL 7A PASS")
