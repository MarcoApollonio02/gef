#!/usr/bin/env python3
"""Focused upstream kernel configuration and tree regression checks."""

import gzip
import os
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
