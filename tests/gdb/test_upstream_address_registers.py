#!/usr/bin/env python3
"""Focused upstream address and register regression checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_address_registers.py
"""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.address import AddressUtil, Endian, Section  # noqa: E402
from gef.core.cache import Cache  # noqa: E402
from gef.core.config import Config  # noqa: E402
from gef.core.registers import get_register  # noqa: E402

Gef.main()


def test_breakpoint_spec_and_width_helpers():
    assert AddressUtil.breakpoint_spec(0x1234) == "*0x1234"
    assert AddressUtil.breakpoint_spec("0x1234") == "*0x1234"
    assert AddressUtil.breakpoint_spec("main") == "main"
    assert AddressUtil.fits_width(-0x80, 8)
    assert AddressUtil.fits_width(0xFF, 8)
    assert not AddressUtil.fits_width(-0x81, 8)
    assert not AddressUtil.fits_width(0x100, 8)
    assert AddressUtil.pack_str(8) == "Q"
    assert AddressUtil.pack_str(4) == "I"


def test_pointer_width_works_outside_the_c_language():
    Cache.reset_gef_caches(all=True)
    original = gdb.parameter("language")
    try:
        gdb.execute("set language rust")
        assert AddressUtil.ptr_width() in (4, 8)
        assert gdb.parameter("language") == "rust"
    finally:
        gdb.execute("set language {}".format(original))
        Cache.reset_gef_caches(all=True)


def test_invalid_recursive_dereference_blacklist_is_ignored():
    original = Config.get_gef_setting("dereference.blacklist")
    try:
        Config.set_gef_setting("dereference.blacklist", "not valid python")
        Cache.reset_gef_caches(all=True)
        assert AddressUtil.get_recursive_dereference_blacklist() == []
        assert not AddressUtil.is_in_dereference_blacklist(0x1000)
    finally:
        Config.set_gef_setting("dereference.blacklist", original)
        Cache.reset_gef_caches(all=True)


def test_endian_and_section_representation_helpers():
    assert Endian.arrow_str() in ("<", ">")
    assert Endian.endian_str() in ("little", "big")
    section = Section(page_start=0x1000, page_end=0x2000, permission=None, path='a"b')
    assert "path='a\"b'" in repr(section)


def test_register_errors_return_none_and_full_width_is_supported():
    assert get_register("gef_register_that_does_not_exist") is None
    gdb.execute("set $gef_full_width = -1")
    value = gdb.parse_and_eval("$gef_full_width")
    assert get_register("gef_full_width", full_width=True) == (1 << (value.type.sizeof * 8)) - 1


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

print("UPSTREAM ADDRESS REGISTERS PASS")
