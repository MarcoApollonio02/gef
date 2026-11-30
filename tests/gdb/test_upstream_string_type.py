#!/usr/bin/env python3
"""Focused upstream string, generic-type, and libc-version checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_string_type.py
"""

import os
import re
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.cache import Cache  # noqa: E402
from gef.core.config import Config  # noqa: E402
from gef.core.strings import String  # noqa: E402
from gef.core.types import GenericType  # noqa: E402
from gef.core.utils import get_libc_version  # noqa: E402

Gef.main()


class ConcreteType(GenericType):
    @property
    def sizeof(self):
        return 0


def test_string_path_and_morse_rendering():
    # Mutations caught: using repr() loses raw undecodable path bytes, while
    # splitting Morse on arbitrary whitespace loses word and unknown-code boundaries.
    path = b"a'\xff".decode("utf-8", "surrogateescape")
    assert String.repr_os_path(path) == '"a\'\\xff"'
    assert String.morse_decode(b".... ..   .--.-.-") == b"HI [.--.-.-]"
    assert String.morse_encode(b"HI THERE") == b".... ..   - .... . .-. ."


def test_string_validation_and_extended_morse_table():
    # Mutations caught: accepting a prefix-only hexadecimal string or leaving
    # invalid conversions as a bare raise gives callers the old behavior.
    assert not String.is_hex("0x")
    assert String.morse_encode(b"'\"=+@") == b".----. .-..-. -...- .-.-. .--.-."
    for function, value in ((String.str2bytes, 1), (String.bytes2str, 1)):
        try:
            function(value)
        except TypeError as error:
            assert function.__name__ in str(error)
        else:
            raise AssertionError("{} accepted an invalid input".format(function.__name__))


def test_generic_type_arrays_have_the_requested_element_count():
    # Mutation caught: passing length directly to gdb.Type.array creates an
    # inclusive upper bound and therefore one extra element.
    gdb.execute("file /bin/true")
    match = re.search(r"Entry point: (0x[0-9a-f]+)", gdb.execute("info files", to_string=True))
    assert match is not None
    address = int(match.group(1), 16)
    value = ConcreteType(address)
    for array in (
        value.get_size_t_array(address, 3),
        value.get_int_t_array(address, 3),
        value.get_char_t_array(address, 3),
    ):
        assert array.type.range() == (0, 2)
    assert value.get_char_t_array(address, 0).type.range() == (0, -1)


def test_libc_lookup_can_disable_system_fallback_and_tolerate_no_match():
    # Mutations caught: omitting use_system probes the host libc for a target
    # with no maps, and retaining the old terminal raise rejects a no-match result.
    original = Config.get("libc.assume_version")
    try:
        Config.set_gef_setting("libc.assume_version", "()")
        Cache.reset_gef_caches(all=True)
        assert get_libc_version(use_system=False) is None
    finally:
        Config.set_gef_setting("libc.assume_version", original)
        Cache.reset_gef_caches(all=True)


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

print("UPSTREAM STRING TYPE PASS")
