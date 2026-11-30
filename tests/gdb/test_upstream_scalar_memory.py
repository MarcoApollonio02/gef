#!/usr/bin/env python3
"""Focused upstream scalar pack/unpack regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_scalar_memory.py
"""

import os
import struct
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.cache import Cache  # noqa: E402
from gef.core.memory import p16, p32, p64, p8, u128, u16, u32, u64, u8  # noqa: E402
from gef.core.utils import slice_unpack  # noqa: E402

Gef.main()


PACKERS = ((8, p8, u8), (16, p16, u16), (32, p32, u32), (64, p64, u64))


def set_endian(endian):
    gdb.execute("set endian {}".format(endian))
    Cache.reset_gef_caches(all=True)


def test_signed_and_unsigned_boundaries():
    # Mutation caught: using the signed format for unsigned values (or vice versa)
    # rejects or changes the extrema at each supported width.
    set_endian("little")
    for bits, pack, unpack in PACKERS:
        unsigned_max = (1 << bits) - 1
        signed_min = -(1 << (bits - 1))
        signed_max = (1 << (bits - 1)) - 1
        assert unpack(pack(0)) == 0
        assert unpack(pack(unsigned_max)) == unsigned_max
        assert unpack(pack(signed_min, s=True), s=True) == signed_min
        assert unpack(pack(signed_max, s=True), s=True) == signed_max


def test_endian_conversion_including_u128():
    # Mutation caught: treating a big-endian u128 as two little-endian qwords
    # swaps its high and low halves.
    value64 = 0x0123456789ABCDEF
    value128 = 0x00112233445566778899AABBCCDDEEFF
    for endian, byteorder in (("little", "little"), ("big", "big")):
        set_endian(endian)
        assert p64(value64) == value64.to_bytes(8, byteorder)
        assert u64(value64.to_bytes(8, byteorder)) == value64
        assert u128(value128.to_bytes(16, byteorder)) == value128
        assert slice_unpack(value64.to_bytes(8, byteorder), 4) == (
            int.from_bytes(value64.to_bytes(8, byteorder)[:4], byteorder),
            int.from_bytes(value64.to_bytes(8, byteorder)[4:], byteorder),
        )


def test_truncated_unpack_input_is_rejected():
    # Mutation caught: padding or silently discarding a short final scalar hides
    # a malformed memory buffer.
    set_endian("little")
    for unpack, data in ((u16, b"\x00"), (u32, b"\x00" * 3), (u64, b"\x00" * 7), (u128, b"\x00" * 15)):
        try:
            unpack(data)
        except struct.error:
            pass
        else:
            raise AssertionError("{} accepted truncated input".format(unpack.__name__))

    try:
        slice_unpack(b"\x00\x01\x02", 2)
    except struct.error:
        pass
    else:
        raise AssertionError("slice_unpack accepted a truncated final scalar")


def test_slice_unpack_rejects_an_unsupported_width():
    # Mutation caught: a bare raise outside an exception reports RuntimeError
    # instead of the caller-facing ValueError from upstream.
    try:
        slice_unpack(b"", 3)
    except ValueError as error:
        assert str(error) == "slice_unpack: unsupported size: 3"
    else:
        raise AssertionError("slice_unpack accepted an unsupported width")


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

print("UPSTREAM SCALAR MEMORY PASS")
