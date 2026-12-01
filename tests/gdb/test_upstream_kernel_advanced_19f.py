"""Focused upstream parity checks for Task 19F kernel commands."""

import contextlib
import io
import sys
import traceback
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.commands.kernel import advanced
from gef.core import runtime


def unwrap(func):
    while hasattr(func, "__wrapped__"):
        func = func.__wrapped__
    return func


def test_new_command_registrations():
    for cmdline in ("kprocfs", "kcgroup", "kbinder", "klocks", "kpacket", "krcu"):
        assert cmdline in runtime.CommandRegistry.instances


def test_owned_parsers_reject_invalid_arguments_before_target_reads():
    invalid = [
        (advanced.KernelPacketCommand.parser, ["--pid", "not-a-pid"]),
    ]
    for parser, argv in invalid:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            try:
                parser.parse_args(argv)
            except SystemExit as exc:
                assert exc.code == 2
            else:
                raise AssertionError("invalid arguments were accepted: {!r}".format(argv))
        assert "error:" in stderr.getvalue()


def test_dmesg_malformed_ring_stops_without_dumping():
    errors = []
    malformed = SimpleNamespace(meta=[("error", "malformed printk ring")], get_ring=lambda: None)
    command = SimpleNamespace(quiet_info=lambda _line: None)
    args = SimpleNamespace(use_cache=False, meta=False, quiet=True, no_pager=True)
    with patch.object(advanced.Kernel, "dmesg", return_value=malformed), patch.object(
        advanced, "err", side_effect=errors.append
    ):
        unwrap(advanced.KernelDmesgCommand.do_invoke)(command, args)
    assert errors == ["malformed printk ring"]


def test_dmesg_oldest_ring_rejects_malformed_size_before_buffer_read():
    ring = advanced.KernelDmesgOldestRing({})
    with patch.object(
        advanced.KernelAddressHeuristicFinder,
        "get_printk_text_ring_symbols",
        return_value=(0x1000, 0x2000, 0x3000, "test"),
    ), patch.object(
        advanced,
        "read_int32_from_memory",
        side_effect=lambda address, safe=True: {
            0x1000: 0x20,
            0x2000: (1 << 30) + 1,
        }[address],
    ), patch.object(
        advanced.KernelAddressHeuristicFinder,
        "get_log_buffer",
        side_effect=AssertionError("malformed size reached buffer lookup"),
    ), patch.object(
        advanced,
        "read_memory",
        side_effect=AssertionError("malformed size reached target data read"),
    ):
        assert ring.resolve() is False
    assert ring.meta == [("err", "Invalid legacy printk ring metadata")]


def test_dmesg_reader_honors_resolved_target_limit():
    reads = []
    ring = advanced.KernelDmesgOldestRing({})
    ring.address = 0x1000
    ring.buf_len = 0x20
    ring.log_end = 0x29
    ring.log_start = None
    ring.logged_chars = None
    with patch.object(
        advanced, "read_memory",
        side_effect=lambda address, size: reads.append((address, size)) or (b"x" * size),
    ):
        assert ring.dump() is False
    assert sum(size for _address, size in reads) == 0x20
    assert all(0 < size <= 0x20 for _address, size in reads)


def test_netdevice_malformed_optional_fields_render_safely():
    fields = {
        "net_device": 0x1000, "name": None, "ifindex": None, "mtu": None,
        "flags": None, "operstate": None, "state": None, "type": None,
        "hwaddr": None,
    }
    command = SimpleNamespace(
        knetdev=SimpleNamespace(offset_name=0, get_devices=lambda napi=False: [fields]), out=[]
    )
    advanced.KernelNetDeviceCommand.dump_net(command)
    assert command.out[-1].startswith("0x0000000000001000")
    assert command.out[-1].count("-") >= 8


def run_checks():
    test_new_command_registrations()
    test_owned_parsers_reject_invalid_arguments_before_target_reads()
    test_dmesg_malformed_ring_stops_without_dumping()
    test_dmesg_oldest_ring_rejects_malformed_size_before_buffer_read()
    test_dmesg_reader_honors_resolved_target_limit()
    test_netdevice_malformed_optional_fields_render_safely()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL ADVANCED 19F FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL ADVANCED 19F PASS")
gdb.execute("quit 0")
