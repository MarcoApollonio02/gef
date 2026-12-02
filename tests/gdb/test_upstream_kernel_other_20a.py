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
        trustzone.SecureMemory, "read_all", return_value=None
    ), patch.object(trustzone, "err", side_effect=errors.append):
        unwrap(trustzone.OpteeSmcServiceDumpCommand.do_invoke)(command, args)
    assert errors == ["Memory read error ({:s})".format(trustzone.SecureMemory.PRIVILEGE_HINT)]
    assert not hasattr(command, "out")


def test_smc_service_dump_parses_recorded_secure_memory():
    runtime.current_arch = SimpleNamespace(ptrsize=8)
    area = SimpleNamespace(sm_base=0xE000000, sm_size=0x200, size=0x200)
    recorded = bytearray(area.sm_size)

    def put_word(offset, value):
        recorded[offset:offset + 8] = value.to_bytes(8, "little")

    # Representative TF-A rt_svc_desc records captured in their in-memory
    # layout: four pointer-sized words per descriptor, followed by C strings.
    put_word(0x20, 0x00000302)  # start_oen=2, end_oen=3, fast call
    put_word(0x28, area.sm_base + 0x100)
    put_word(0x30, area.sm_base + 0x180)
    put_word(0x38, area.sm_base + 0x188)
    put_word(0x40, 0x00013232)  # start_oen=end_oen=50, yielding call
    put_word(0x48, area.sm_base + 0x110)
    put_word(0x50, 0)
    put_word(0x58, area.sm_base + 0x190)
    recorded[0x100:0x10B] = b"sip_service"
    recorded[0x10B] = 0
    recorded[0x110:0x11B] = b"opteed_fast"
    recorded[0x11B] = 0
    recorded = bytes(recorded)

    command = SimpleNamespace()
    command.find_service = lambda sm, data: trustzone.OpteeSmcServiceDumpCommand.find_service(
        command, sm, data
    )
    command.dump_service = lambda services: trustzone.OpteeSmcServiceDumpCommand.dump_service(
        command, services
    )
    rendered = []
    command.print_output = lambda check_terminal_size: rendered.extend(command.out)
    args = SimpleNamespace(verbose=False)

    parsed = command.find_service(area, recorded)
    assert [(s.address, s.start_oen, s.end_oen, s.call_type, s.name_string) for s in parsed] == [
        (area.sm_base + 0x20, 2, 3, 0, "sip_service"),
        (area.sm_base + 0x40, 50, 50, 1, "opteed_fast"),
    ]

    with patch.object(trustzone.SecureMemory, "get_area", return_value=area), patch.object(
        trustzone.SecureMemory, "read_all", return_value=recorded
    ):
        unwrap(trustzone.OpteeSmcServiceDumpCommand.do_invoke)(command, args)

    assert any("sip_service" in line and "0x0e000180" in line for line in rendered)
    assert any("opteed_fast" in line and "0x0e000190" in line for line in rendered)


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
    test_smc_service_dump_parses_recorded_secure_memory()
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
