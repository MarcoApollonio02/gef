"""Focused Task 11A process-security parity checks."""
import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef
from gef.commands.process import security
from gef.core import runtime


def run_checks():
    Gef.main()

    # Use a live inferior for commands guarded by only_if_gdb_running.
    gdb.execute("file /bin/true")
    gdb.execute("starti")

    # The scan limits reject negative values before attempting to inspect memory.
    output = gdb.execute("canary --max-scan-size -1", to_string=True)
    assert "Maximum scan size must not be negative" in output, output

    output = gdb.execute("search-mangled-ptr --max-results -1", to_string=True)
    assert "Maximum results must not be negative" in output, output

    # A missing explicit target is reported without a traceback.
    output = gdb.execute("checksec --file /definitely/missing/gef-task-11a", to_string=True)
    assert "No such file" in output or "not found" in output.lower(), output
    assert "Traceback" not in output, output

    output = gdb.execute("checksec --file /proc/1/mem", to_string=True)
    assert "checksec is failed" in output, output
    assert "Traceback" not in output, output

    # Pointer mangling validates the target width, and uses the currently selected
    # architecture object rather than a stale imported binding.
    output = gdb.execute("ptr-mangle 0x10000000000000000", to_string=True)
    assert "Value out of range for 64-bit target" in output, output

    saved_arch = runtime.current_arch
    saved_cookie = security.PtrDemangleCommand.get_cookie
    class ReboundArch:
        arch = "X86"
        mode = "32"
        ptrsize = 4
    try:
        runtime.set_current_arch(ReboundArch())
        security.PtrDemangleCommand.get_cookie = staticmethod(lambda force_heuristic=False: 0)
        output = gdb.execute("ptr-mangle 0x100000000", to_string=True)
        assert "Value out of range for 32-bit target" in output, output
    finally:
        security.PtrDemangleCommand.get_cookie = saved_cookie
        runtime.set_current_arch(saved_arch)


try:
    run_checks()
except BaseException as exc:
    traceback.print_exc()
    print("UPSTREAM PROCESS 11A FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM PROCESS 11A PASS")
gdb.execute("quit 0")
