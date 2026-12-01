"""Focused upstream parity checks for Task 19D kernel commands."""

import inspect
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
from gef.core.kernel import KernelVersion


def unwrap(func):
    while hasattr(func, "__wrapped__"):
        func = func.__wrapped__
    return func


def test_owned_commands_and_expanded_arch_metadata():
    for cmdline in ("ktimer", "kworkqueue", "kirq", "kclock-source"):
        assert cmdline in runtime.CommandRegistry.instances
    source = inspect.getsource(advanced.KernelTimerCommand)
    for architecture in ("MIPS32", "PPC64", "S390X", "LOONGARCH64", "SPARC32"):
        assert architecture in source
    assert "--object" in advanced.KernelWorkqueueCommand._syntax_


def test_workqueue_rejects_bad_ranges_before_target_reads():
    errors = []
    command = SimpleNamespace()
    base = dict(meta=False, quiet=False, no_pager=False)
    with patch.object(advanced.Kernel, "version", return_value=KernelVersion(0, "", 6, 8, 0)), patch.object(
        advanced.Kernel, "workqueue", side_effect=AssertionError("target read attempted")
    ), patch.object(advanced, "err", side_effect=errors.append):
        unwrap(advanced.KernelWorkqueueCommand.do_invoke)(
            command, SimpleNamespace(object=None, size=0x40, **base)
        )
        unwrap(advanced.KernelWorkqueueCommand.do_invoke)(
            command, SimpleNamespace(object=0x1000, size=0, **base)
        )
    assert errors == ["--size needs --object", "--size must be positive"]


def test_workqueue_scan_honors_requested_read_limit():
    scans = []

    class FakeWorkqueue:
        meta = []
        incomplete = []

        def initialize(self):
            return False

        def scan_address_range(self, records, address, size):
            scans.append((records, address, size))

    command = SimpleNamespace(
        quiet_info=lambda _line: None,
        quiet_info_add_out=lambda _line: None,
        warn_add_out=lambda _line: None,
        print_output=lambda **_kwargs: None,
        print_records=lambda records, address: None,
    )
    args = SimpleNamespace(object=0x2000, size=0x40, meta=False, quiet=True, no_pager=True)
    with patch.object(advanced.Kernel, "version", return_value=KernelVersion(0, "", 6, 8, 0)), patch.object(
        advanced.Kernel, "workqueue", return_value=FakeWorkqueue()
    ):
        unwrap(advanced.KernelWorkqueueCommand.do_invoke)(command, args)
    assert scans == [({}, 0x2000, 0x40)]


def test_timer_and_irq_delegate_malformed_target_metadata():
    timer = SimpleNamespace(
        meta=[("warn", "malformed timer metadata")],
        incomplete=[],
        percpu=SimpleNamespace(get_cpu_masks=lambda: {}),
        classic_timer_initialized=False,
        hrtimer_initialized=False,
        initialize=lambda **_kwargs: False,
    )
    messages = []
    command = SimpleNamespace(quiet_info=lambda _line: None, quiet_warn=messages.append, quiet_err=messages.append)
    args = SimpleNamespace(hr_only=False, classic_only=False, meta=True, quiet=True, no_pager=True)
    with patch.object(advanced.Kernel, "version", return_value=KernelVersion(0, "", 6, 8, 0)), patch.object(
        advanced.Kernel, "timer", return_value=timer
    ):
        unwrap(advanced.KernelTimerCommand.do_invoke)(command, args)
    assert messages == ["malformed timer metadata"]

    irq = SimpleNamespace(meta=[("warn", "malformed IRQ metadata")], initialize=lambda: None)
    messages = []
    command = SimpleNamespace(quiet_info=lambda _line: None, quiet_warn=messages.append, quiet_err=messages.append)
    with patch.object(advanced.Kernel, "version", return_value=KernelVersion(0, "", 6, 8, 0)), patch.object(
        advanced.Kernel, "irq", return_value=irq
    ):
        unwrap(advanced.KernelIrqCommand.do_invoke)(command, SimpleNamespace(meta=True, verbose=False, quiet=True, no_pager=True))
    assert messages == ["malformed IRQ metadata"]


def run_checks():
    test_owned_commands_and_expanded_arch_metadata()
    test_workqueue_rejects_bad_ranges_before_target_reads()
    test_workqueue_scan_honors_requested_read_limit()
    test_timer_and_irq_delegate_malformed_target_metadata()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL ADVANCED 19D FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL ADVANCED 19D PASS")
gdb.execute("quit 0")
