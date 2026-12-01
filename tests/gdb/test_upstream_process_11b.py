"""Focused Task 11B process-info and base-address parity checks."""
import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef
from gef.commands.process import info
from gef.core import runtime


def run_checks():
    Gef.main()

    assert info.AuxvCommand.AT_CONSTANTS[29] == "AT_HWCAP3"
    assert info.AuxvCommand.AT_CONSTANTS[30] == "AT_HWCAP4"

    gdb.execute("file /bin/true")
    gdb.execute("starti")

    output = gdb.execute("argv 0x1", to_string=True)
    assert "Could not read pointer at 0x1" in output, output
    assert "Traceback" not in output, output

    output = gdb.execute("codebase --set 0x1", to_string=True)
    assert "Invalid code base address: 0x1" in output, output

    saved_get_gs = type(runtime.current_arch).get_gs
    try:
        type(runtime.current_arch).get_gs = lambda self: None
        output = gdb.execute("gsbase", to_string=True)
        assert "Failed to get GS base address from this target" in output, output
    finally:
        type(runtime.current_arch).get_gs = saved_get_gs


try:
    run_checks()
except BaseException as exc:
    traceback.print_exc()
    print("UPSTREAM PROCESS 11B FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM PROCESS 11B PASS")
gdb.execute("quit 0")
