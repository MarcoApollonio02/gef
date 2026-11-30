#!/usr/bin/env python3
"""Focused upstream memory I/O regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_memory_io.py
"""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.address import AddressUtil  # noqa: E402
from gef.core.memory import (  # noqa: E402
    MemoryCache,
    read_cstring_from_memory,
    read_memory,
    write_memory,
)

Gef.main()


def build_inferior():
    """Build a tiny real inferior with writable, symbol-addressable bytes."""
    directory = tempfile.TemporaryDirectory(prefix="gef-memory-io-")
    source = os.path.join(directory.name, "memory_io.c")
    binary = os.path.join(directory.name, "memory_io")
    with open(source, "w", encoding="utf-8") as stream:
        stream.write(
            "unsigned char gef_memory_io_buffer[16] = {0x41, 0x42, 0x00, 0xff, 0x00};\n"
            "int main(void) { return gef_memory_io_buffer[0] == 0; }\n"
        )
    subprocess.run(["cc", "-g", "-O0", "-o", binary, source], check=True)
    gdb.execute("file {}".format(binary))
    gdb.execute("start", to_string=True)
    return directory, int(gdb.parse_and_eval("&gef_memory_io_buffer"))


_inferior_dir, BUFFER = build_inferior()


def test_safe_unreadable_address_returns_none():
    # Mutation caught: removing the address-space guard lets GDB truncate/probe
    # an invalid target address instead of honoring the safe-read contract.
    assert read_memory(AddressUtil.get_vmem_end(), 1, safe=True) is None


def test_write_invalidates_the_read_cache():
    # Mutation caught: removing MemoryCache.reset() from write_memory returns the
    # warmed pre-write block on the second read.
    assert read_memory(BUFFER, 2) == b"AB"
    assert write_memory(BUFFER, b"XY") == 2
    assert read_memory(BUFFER, 2) == b"XY"


def test_mips_page_table_translation_retries_an_unreadable_virtual_address():
    # The real QEMU/MIPS boundary is unavailable in this host-only test. Replace
    # only the three hardware operations; read_memory's fallback is exercised.
    saved = (
        MemoryCache.__dict__["read"],
        MemoryCache.__dict__["get_arm32_lpae_root"],
        getattr(MemoryCache, "is_mips_mapped", None),
        getattr(MemoryCache, "read_mips_mapped", None),
    )
    calls = []

    def controlled_read(addr, length, reader=None, namespace=None):
        calls.append((addr, length, reader, namespace))
        if reader is None:
            raise gdb.MemoryError("ordinary virtual read is unavailable")
        return reader(addr, length)

    try:
        MemoryCache.read = staticmethod(controlled_read)
        MemoryCache.get_arm32_lpae_root = staticmethod(lambda: None)
        MemoryCache.is_mips_mapped = staticmethod(lambda addr: True)
        MemoryCache.read_mips_mapped = staticmethod(lambda addr, length: b"M" * length)
        assert read_memory(0xC0001000, 3) == b"MMM"
        assert calls[-1][3] == "mips-page-table"
    finally:
        MemoryCache.read = saved[0]
        MemoryCache.get_arm32_lpae_root = saved[1]
        if saved[2] is None:
            del MemoryCache.is_mips_mapped
        else:
            MemoryCache.is_mips_mapped = saved[2]
        if saved[3] is None:
            del MemoryCache.read_mips_mapped
        else:
            MemoryCache.read_mips_mapped = saved[3]


def test_cstring_raw_and_non_ascii_modes():
    # Mutations caught: dropping raw returns decoded text; dropping
    # allow_non_ascii rejects the byte instead of escaping it.
    raw_value = read_cstring_from_memory(BUFFER + 3, max_length=8, raw=True)
    text_value = read_cstring_from_memory(BUFFER + 3, max_length=8, allow_non_ascii=True)
    assert raw_value == b"\xff", repr(raw_value)
    assert text_value == "\\xff", repr(text_value)


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    raise AssertionError("\n".join(_failures))

gdb.execute("kill", to_string=True)
_inferior_dir.cleanup()
print("UPSTREAM MEMORY IO PASS")
