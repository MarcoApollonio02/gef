#!/usr/bin/env python3
"""Focused upstream auxiliary-vector checks with a local inferior."""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.auxv import Auxv  # noqa: E402

Gef.main()


def test_auxiliary_entries_and_initial_arrays_on_local_inferior():
    entries = Auxv.get_auxiliary_entries()
    assert entries
    assert all(isinstance(key, int) and isinstance(value, int) for key, value in entries)
    assert entries[-1][0] == 0

    values = Auxv.get_auxiliary_values()
    assert values["AT_NULL"] == 0
    assert values["AT_ENTRY"] != 0

    arrays = Auxv.get_initial_arrays()
    assert arrays is not None
    argv, envp = arrays
    assert argv != 0 and envp > argv


def test_auxv_command_supports_default_and_forced_heuristic_paths():
    output = gdb.execute("auxv", to_string=True)
    assert "ELF auxiliary vector" in output, repr(output)
    assert "AT_ENTRY:" in output
    assert "AT_NULL:" in output

    forced_output = gdb.execute("auxv --force-heuristic", to_string=True)
    assert "ELF auxiliary vector" in forced_output, repr(forced_output)
    assert "AT_ENTRY:" in forced_output
    assert "AT_NULL:" in forced_output


def _prepare_local_inferior():
    directory = tempfile.mkdtemp(prefix="gef-auxv-")
    source = os.path.join(directory, "inferior.c")
    binary = os.path.join(directory, "inferior")
    with open(source, "w") as stream:
        stream.write("int main(void) { return 0; }\n")
    subprocess.check_call(["gcc", "-g", "-O0", source, "-o", binary])
    gdb.execute("file {}".format(binary))
    gdb.execute("start")


_failures = []
try:
    _prepare_local_inferior()
    for _name, _fn in sorted(globals().items()):
        if not _name.startswith("test_"):
            continue
        try:
            _fn()
        except Exception as _error:
            _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))
finally:
    try:
        gdb.execute("kill")
    except gdb.error:
        pass

if _failures:
    print("\n".join(_failures), file=sys.stderr)
    gdb.execute("quit 1")

print("UPSTREAM AUXV PASS")
