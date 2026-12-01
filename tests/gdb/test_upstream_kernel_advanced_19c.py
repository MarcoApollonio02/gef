"""Focused upstream parity checks for Task 19C kernel commands."""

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
from gef.core import kernel as kernel_core


def unwrap(func):
    while hasattr(func, "__wrapped__"):
        func = func.__wrapped__
    return func


def test_new_registrations_and_metadata():
    expected = {
        "kuffd": advanced.KernelUserfaultfdCommand,
        "kepitem": advanced.KernelEpitemCommand,
        "kkvm": advanced.KernelKvmCommand,
    }
    for cmdline, command_type in expected.items():
        assert cmdline in runtime.CommandRegistry.instances
        assert command_type._cmdline_ == cmdline
    assert "--type" in advanced.KernelUserfaultfdCommand._syntax_
    assert "--task-filter" in advanced.KernelEpitemCommand._syntax_
    assert "--walk" in advanced.KernelKvmCommand._syntax_


def test_iouring_rejects_invalid_fd_before_target_reads():
    errors = []
    command = SimpleNamespace()
    args = SimpleNamespace(fd=3, pid=None)
    with patch.object(advanced, "err", side_effect=errors.append), patch.object(
        advanced.Kernel, "io_uring", side_effect=AssertionError("target read attempted")
    ):
        unwrap(advanced.KernelIoUringCommand.do_invoke)(command, args)
    assert errors == ["--fd requires --pid"]

    errors = []
    args = SimpleNamespace(fd=-1, pid=1)
    with patch.object(advanced, "err", side_effect=errors.append), patch.object(
        advanced.Kernel, "io_uring", side_effect=AssertionError("target read attempted")
    ):
        unwrap(advanced.KernelIoUringCommand.do_invoke)(command, args)
    assert errors == ["FD must not be negative"]


def test_epitem_rejects_malformed_structure():
    errors = []
    kepoll = SimpleNamespace(
        context_score=lambda _address: 0,
        path_for_file=lambda _address: "",
        is_anon_inode_path=lambda _path, _name: False,
        epitem_context=lambda _address: None,
    )
    command = SimpleNamespace(kepoll=kepoll, err_add_out=errors.append)
    result = advanced.KernelEpitemCommand.resolve_address(command, 0x1234, "auto")
    assert result == (None, None)
    assert errors == ["Could not identify 0x1234 as eventpoll, epitem or epoll file"]


def test_async_structure_limits_are_bounded():
    assert advanced.Kernel.io_uring().MAX_RESOURCES == 0x10000
    assert advanced.KernelUserfaultfdCommand.PAGEFAULT_FLAGS == {0x1: "WRITE", 0x2: "WP", 0x4: "MINOR"}
    assert advanced.Kernel.epoll().MAX_ITEMS == 0x10000
    assert advanced.Kernel.userfaultfd().MAX_WAITERS == 0x10000

    limits = []

    class EmptyTree:
        def __init__(self, _root):
            pass

        def parse(self, limit=None):
            limits.append(limit)
            return []

    kepoll = advanced.Kernel.epoll()
    with patch.object(kernel_core, "KernelRBTree", EmptyTree):
        assert kepoll.read_epitems(0x1000, {"rbr": 0}) == []
    assert limits == [0x10000]


def run_checks():
    test_new_registrations_and_metadata()
    test_iouring_rejects_invalid_fd_before_target_reads()
    test_epitem_rejects_malformed_structure()
    test_async_structure_limits_are_bounded()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL ADVANCED 19C FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL ADVANCED 19C PASS")
gdb.execute("quit 0")
