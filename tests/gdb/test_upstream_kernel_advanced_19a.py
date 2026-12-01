"""Focused upstream parity checks for Task 19A kernel commands."""

import re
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


def test_config_delegates_bounded_reads_to_core():
    command = SimpleNamespace(
        quiet_info=lambda _line: None,
        out=[],
        print_output=lambda: None,
        quiet_err=lambda _line: None,
        quiet_warn=lambda _line: None,
        quiet=True,
    )
    config = SimpleNamespace(
        quiet=True,
        meta=[],
        get_config=lambda: "CONFIG_ALPHA=y\nCONFIG_BETA=n\n",
    )
    args = SimpleNamespace(rescan=False, quiet=True, filter=[re.compile("ALPHA")])
    with patch.object(advanced.Kernel, "config", return_value=config):
        unwrap(advanced.KernelConfigCommand.do_invoke)(command, args)
    assert command.out == ["CONFIG_ALPHA=y"]
    assert config.quiet is True
    # The command must no longer own an unbounded target-memory scanner.
    assert not hasattr(advanced.KernelConfigCommand, "extract_config")


def test_sysctl_exact_filters_track_each_requested_name():
    command = SimpleNamespace(
        args=SimpleNamespace(filter=[re.compile("a"), re.compile("b")], exact=True),
        exact_found=set(),
    )
    assert advanced.KernelSysctlCommand.should_be_print(command, "a") is True
    assert advanced.KernelSysctlCommand.should_be_print(command, "a") is True
    assert command.exact_found == {"a"}
    assert advanced.KernelSysctlCommand.should_be_print(command, "b") is True
    assert command.exact_found == {"a", "b"}


def test_walkers_report_malformed_structures_and_bound_offset_searches():
    command = SimpleNamespace(
        out=[],
        err_add_out=lambda line: command.out.append("ERR:" + line),
        info_add_out=lambda line: command.out.append("INFO:" + line),
        quiet_info_add_out=lambda line: command.out.append("QINFO:" + line),
        add_entry_out=lambda idx, entry: command.out.append((idx, entry)),
    )
    advanced.KernelWalkCommand.dump_entries(
        command, [0x1000], {0x2000: "invalid child pointer"}
    )
    assert command.out[:2] == [
        "ERR:Tree is broken at 0x2000 (invalid child pointer); results are incomplete",
        "INFO:Partial entries: 1",
    ]

    original_arch = runtime.current_arch
    runtime.current_arch = SimpleNamespace(ptrsize=8)
    try:
        args = SimpleNamespace(address=0x1000, head_offset=None, max_offset=0x18)
        fake = SimpleNamespace(
            broken={}, head_offset=8,
            find_head_offset=lambda limit: limits.append(limit) or None,
        )
        limits = []
        errors = []
        with patch.object(advanced.Kernel, "version", return_value="6.1"), \
             patch.object(advanced, "is_valid_addr", return_value=True), \
             patch.object(advanced, "KernelXArray", return_value=fake), \
             patch.object(advanced, "err", side_effect=errors.append):
            unwrap(advanced.KernelWalkXArrayCommand.do_invoke)(SimpleNamespace(), args)
        assert limits == [0x18]
        assert errors == [
            "Could not find xa_head. Pass --head-offset (required for an empty or single-entry tree) or a larger --max-offset."
        ]
    finally:
        runtime.current_arch = original_arch


def test_walk_list_rejects_negative_dump_sizes():
    errors = []
    args = SimpleNamespace(
        address=0x1000,
        next_offset=0,
        dump_bytes_before=-1,
        dump_bytes_after=0,
    )
    command = SimpleNamespace()
    with patch.object(advanced, "err", side_effect=errors.append):
        unwrap(advanced.KernelWalkListCommand.do_invoke)(command, args)
    assert errors == ["Dump size must be >= 0"]
    assert not hasattr(command, "out")


def run_checks():
    test_config_delegates_bounded_reads_to_core()
    test_sysctl_exact_filters_track_each_requested_name()
    test_walkers_report_malformed_structures_and_bound_offset_searches()
    test_walk_list_rejects_negative_dump_sizes()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL ADVANCED 19A FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL ADVANCED 19A PASS")
gdb.execute("quit 0")
