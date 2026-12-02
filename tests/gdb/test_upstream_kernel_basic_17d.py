"""Focused upstream parity checks for Task 17D kernel register commands."""

import sys
import traceback
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")

from gef import Gef

Gef.main()

from gef.commands.kernel import register
from gef.core import runtime


def command_instance(name):
    command = runtime.CommandRegistry.get(name)
    if command is None:
        raise AssertionError("{} was not registered".format(name))
    return command


def test_switch_el_rejects_aarch32_execution_state():
    # Mutation caught: rewriting CPSR while bit 4 is set permits an invalid
    # AArch32-to-AArch64 state transition instead of refusing it.
    errors = []
    with patch.object(register, "get_register", return_value=0x10):
        switched = register.SwitchELCommand.switch_el(1, error=errors.append)
    assert switched is False
    assert errors == ["Switching EL requires AArch64 execution state"]


def test_switch_el_rejects_unimplemented_el():
    # Mutation caught: blindly accepting EL2 can put the target into an
    # exception level that its CPU model does not implement.
    values = {"$cpsr": 0x5, "$ID_AA64PFR0_EL1": 0}
    errors = []
    with patch.object(register, "get_register", side_effect=values.get):
        switched = register.SwitchELCommand.switch_el(2, error=errors.append)
    assert switched is False
    assert errors == ["EL2 is not implemented on this CPU"]


def test_qreg_malformed_monitor_response_is_reported():
    # Mutation caught: unpacking regex groups directly crashes when QEMU's
    # monitor returns incomplete system-register text.
    command = command_instance("qreg")
    command.out = []
    command.args = SimpleNamespace(verbose=True, no_pager=True)
    original_arch = runtime.current_arch
    runtime.current_arch = SimpleNamespace(ptrsize=8)
    try:
        with patch.object(register, "get_register", return_value=0):
            command.qregisters_x86_x64(
                "DR0=0 DR1=0 DR2=0 DR3=0 DR4=0 DR5=0 DR6=0 DR7=0"
            )
    finally:
        runtime.current_arch = original_arch
    assert any("Could not find TR" in line for line in command.out), command.out


def test_msr_rejects_constants_outside_architectural_range():
    # Mutation caught: accepting an oversized integer silently truncates the
    # MSR selector when loaded into ECX/RCX.
    command = command_instance("msr")
    assert command.lookup_name2const("0x100000000") is None
    assert command.lookup_name2const("-1") is None


def run_checks():
    test_switch_el_rejects_aarch32_execution_state()
    test_switch_el_rejects_unimplemented_el()
    test_qreg_malformed_monitor_response_is_reported()
    test_msr_rejects_constants_outside_architectural_range()


try:
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM KERNEL BASIC 17D FAIL")
    gdb.execute("quit 1")

print("UPSTREAM KERNEL BASIC 17D PASS")
gdb.execute("quit 0")
