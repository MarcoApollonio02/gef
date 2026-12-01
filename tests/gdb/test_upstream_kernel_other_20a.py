"""Focused upstream parity checks for TrustZone and OP-TEE commands."""

import sys
import traceback
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.commands.kernel import trustzone
from gef.core import runtime


def unwrap(func):
    while hasattr(func, "__wrapped__"):
        func = func.__wrapped__
    return func


def test_owned_command_registrations():
    for cmdline in (
        "xsm", "wsm", "bsm", "optee-break-ta", "optee-smc-service-dump",
        "optee-ta-dump", "optee-ta-dump memory", "optee-ta-dump dir",
        "optee-shm-list", "optee-bget-dump",
    ):
        assert cmdline in runtime.CommandRegistry.instances


def test_xsm_uses_bounded_secure_memory_read():
    runtime.current_arch = SimpleNamespace(ptrsize=8)
    area = SimpleNamespace(sm_base=0xE000000, sm_size=0x100, size=0x100)
    args = SimpleNamespace(
        format="/64xb", location=0xF0, phys=False, off=True, virt=False,
        verbose=False,
    )
    command = SimpleNamespace(args=args, redirect_to_xp=lambda *_args: None)
    reads = []
    with patch.object(trustzone.SecureMemory, "get_area", return_value=area), patch.object(
        trustzone.SecureMemory,
        "read",
        side_effect=lambda offset, size, verbose=False: reads.append((offset, size, verbose)) or bytes(size),
    ), patch.object(trustzone, "gef_print"):
        unwrap(trustzone.XSecureMemAddrCommand.do_invoke)(command, args)
    assert reads == [(0xF0, 0x10, False)]


def test_smc_service_dump_stops_after_failed_secure_read():
    area = SimpleNamespace(sm_base=0xE000000, sm_size=0x100, size=0x100)
    errors = []
    command = SimpleNamespace()
    args = SimpleNamespace(verbose=False)
    with patch.object(trustzone.SecureMemory, "get_area", return_value=area), patch.object(
        trustzone.SecureMemory, "read", return_value=None
    ), patch.object(trustzone, "err", side_effect=errors.append):
        unwrap(trustzone.OpteeSmcServiceDumpCommand.do_invoke)(command, args)
    assert errors == ["Memory read error ({:s})".format(trustzone.SecureMemory.PRIVILEGE_HINT)]
    assert not hasattr(command, "out")


def test_ta_breakpoint_waits_then_stops_and_disables():
    bp = SimpleNamespace(
        verbose=False, ta_base=None, misses=0, enabled=True,
        get_ta_loaded_address=lambda verbose, ta_base: None,
    )
    with patch.object(trustzone, "info"), patch.object(trustzone, "err"):
        assert trustzone.OpteeThreadEnterUserModeBreakpoint.stop(bp) is False
        assert bp.misses == 1 and bp.enabled
        assert trustzone.OpteeThreadEnterUserModeBreakpoint.stop(bp) is True
        assert bp.misses == 2 and not bp.enabled


def test_ta_breakpoint_arms_once_and_deletes_itself():
    mapping = SimpleNamespace(vstart=0x4000, vend=0x5000)
    deleted = []
    executed = []
    bp = SimpleNamespace(
        verbose=False, ta_base=0x4000, ta_offset=0x80, persistent=False,
        misses=1, enabled=True, delete=lambda: deleted.append(True),
        get_ta_loaded_address=lambda verbose, ta_base: mapping,
    )
    with patch.object(trustzone.gdb, "execute", side_effect=executed.append), patch.object(
        trustzone.gdb, "post_event", side_effect=lambda callback: callback()
    ), patch.object(trustzone, "info"):
        assert trustzone.OpteeThreadEnterUserModeBreakpoint.stop(bp) is False
    assert executed == ["tbreak *0x4080"]
    assert not bp.enabled
    assert deleted == [True]


def run_checks():
    test_owned_command_registrations()
    test_xsm_uses_bounded_secure_memory_read()
    test_smc_service_dump_stops_after_failed_secure_read()
    test_ta_breakpoint_waits_then_stops_and_disables()
    test_ta_breakpoint_arms_once_and_deletes_itself()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL OTHER 20A FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL OTHER 20A PASS")
gdb.execute("quit 0")
