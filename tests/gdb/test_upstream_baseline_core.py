#!/usr/bin/env python3
"""Focused checks for unchanged upstream core behavior missing from the fork."""

import os
import shlex
import sys
import tempfile
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.address import Endian, Permission  # noqa: E402
from gef.core.bitinfo import BitInfo  # noqa: E402
from gef.core.color import gef_print  # noqa: E402
from gef.core.config import Config  # noqa: E402
from gef.core.display import DisplayHook  # noqa: E402
from gef.core.memory import hexdump  # noqa: E402
from gef.core.utils import GefUtil, xor  # noqa: E402

Gef.main()


def test_permission_match_accepts_uppercase_write_only_in_write_position():
    writable = Permission(value=Permission.WRITE)
    assert writable.match("-W-")
    assert not writable.match("-R-")


def test_bits_split_preserves_first_bit_without_a_leading_separator():
    assert BitInfo.bits_split(1, 1) == "0b1"
    assert BitInfo.bits_split(2, 2) == "0b10"


def test_hexdump_preserves_big_endian_multibyte_units():
    original_arch = runtime.current_arch
    original_endian = Endian.__dict__["is_little_endian"]
    Endian.is_little_endian = staticmethod(lambda: False)
    try:
        output = hexdump(b"\x12\x34\x56\x78", color=False, show_symbol=False, unit=2)
        assert "0x1234 0x5678" in output
    finally:
        Endian.is_little_endian = original_endian
        runtime.set_current_arch(original_arch)


def test_xor_rejects_unsupported_operands_with_type_errors():
    try:
        xor(1)
    except TypeError as exc:
        assert "unsupported operand type" in str(exc)
    else:
        raise AssertionError("xor(1) did not raise TypeError")

    try:
        xor("A", b"B")
    except TypeError as exc:
        assert "unsupported operand types" in str(exc)
    else:
        raise AssertionError("mixed xor operands did not raise TypeError")


def test_displayhook_marks_self_recursive_containers():
    value = []
    value.append(value)
    assert DisplayHook.pp(value, 0) == "[...]"
    assert not DisplayHook.visiting


def test_gef_print_pager_adds_newline_and_uses_safe_system_route():
    original_which = GefUtil.__dict__["which"]
    original_mkstemp = GefUtil.__dict__["mkstemp"]
    original_os_system = GefUtil.__dict__["os_system"]
    original_get = Config.__dict__["get_gef_setting"]
    pager_paths = []
    commands = []

    def fake_setting(name, *_args, **_kwargs):
        return {
            "gef.always_no_pager": False,
            "gef.pager_min_lines": 1,
            "gef.less_option": "-R",
            "gef.keep_pager_result": False,
        }[name]

    def fake_mkstemp(**_kwargs):
        fd, path = tempfile.mkstemp(prefix="gef pager 'quoted ", suffix=".txt")
        pager_paths.append(path)
        return fd, path

    def fake_os_system(command):
        commands.append(command)
        path = pager_paths[-1]
        with open(path, "rb") as stream:
            assert stream.read() == b"pager text\n"
        return 0

    GefUtil.which = staticmethod(lambda _name: "/tmp/fake pager")
    GefUtil.mkstemp = staticmethod(fake_mkstemp)
    GefUtil.os_system = staticmethod(fake_os_system)
    Config.get_gef_setting = staticmethod(fake_setting)
    try:
        gef_print("pager text", less=True, skip_color=True)
        assert commands == [
            "{} -R {}".format(shlex.quote("/tmp/fake pager"), shlex.quote(pager_paths[-1]))
        ]
        assert not os.path.exists(pager_paths[-1])
    finally:
        GefUtil.which = original_which
        GefUtil.mkstemp = original_mkstemp
        GefUtil.os_system = original_os_system
        Config.get_gef_setting = original_get
        for path in pager_paths:
            if os.path.exists(path):
                os.unlink(path)


failures = []
for test in (
    test_permission_match_accepts_uppercase_write_only_in_write_position,
    test_bits_split_preserves_first_bit_without_a_leading_separator,
    test_hexdump_preserves_big_endian_multibyte_units,
    test_xor_rejects_unsupported_operands_with_type_errors,
    test_displayhook_marks_self_recursive_containers,
    test_gef_print_pager_adds_newline_and_uses_safe_system_route,
):
    try:
        test()
    except Exception as exc:
        traceback.print_exc()
        failures.append("{}: {}".format(test.__name__, exc))

if failures:
    print("UPSTREAM BASELINE CORE FAIL: {}".format("; ".join(failures)))
    gdb.execute("quit 1")
print("UPSTREAM BASELINE CORE PASS")
gdb.execute("quit 0")
