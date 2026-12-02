"""Focused upstream parity checks for Task 19B kernel commands."""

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


def test_kcfi_hash_registration_and_argument_validation():
    assert "kcfi-hash" in runtime.CommandRegistry.instances
    assert advanced.KernelCfiHashCommand._cmdline_ == "kcfi-hash"

    errors = []
    command = SimpleNamespace(out=[])
    args = SimpleNamespace(location=None, hash=None, limit=0x40)
    with patch.object(advanced, "err", side_effect=errors.append):
        unwrap(advanced.KernelCfiHashCommand.do_invoke)(command, args)
    assert errors == ["Specify a function (LOCATION) or --hash"]


def test_krefs_rejects_bad_arguments_and_bounds_target_reads():
    for text in ("0x1000-0x1000", "0x1000+0", "0x1000"):
        try:
            advanced.KernelRefsCommand.parse_range(text)
            raise AssertionError("accepted invalid range: {:s}".format(text))
        except ValueError:
            pass

    errors = []
    args = SimpleNamespace(tolerance=-1)
    with patch.object(advanced, "err", side_effect=errors.append):
        unwrap(advanced.KernelRefsCommand.do_invoke)(SimpleNamespace(), args)
    assert errors == ["The tolerance must not be negative"]

    original_arch = runtime.current_arch
    runtime.current_arch = SimpleNamespace(ptrsize=8)
    reads = []
    bar = SimpleNamespace(update=lambda _size: None)
    command = SimpleNamespace(lo=0, hi=0)
    command.scan_block = lambda addr, data, label: advanced.KernelRefsCommand.scan_block(
        command, addr, data, label
    )
    try:
        with patch.object(advanced, "get_pagesize", return_value=0x1000), patch.object(
            advanced,
            "read_memory",
            side_effect=lambda addr, size, safe=True: reads.append((addr, size, safe)) or bytes(size),
        ):
            list(advanced.KernelRefsCommand.scan_range(command, 0x1000, 0x20008, "test", bar))
    finally:
        runtime.current_arch = original_arch
    assert reads == [
        (0x1000, 0x10000, True),
        (0x11000, 0x10000, True),
        (0x21000, 8, True),
    ]


def test_bpf_and_lsm_metadata_matches_security_surface():
    syntax = advanced.KernelBpfCommand._syntax_
    assert "--only-maps" in syntax and "--only-progs" in syntax
    assert "--task" in advanced.KernelLsmCommand._syntax_
    assert "PPC32" in advanced.KernelLsmCommand._note_


def run_checks():
    test_kcfi_hash_registration_and_argument_validation()
    test_krefs_rejects_bad_arguments_and_bounds_target_reads()
    test_bpf_and_lsm_metadata_matches_security_surface()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL ADVANCED 19B FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL ADVANCED 19B PASS")
gdb.execute("quit 0")
