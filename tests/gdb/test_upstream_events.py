#!/usr/bin/env python3
"""Focused upstream stop-thread and event-hook lifecycle checks.

Run from the repository root:
    gdb -q -nx -batch -x tests/gdb/test_upstream_events.py
"""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core.events import EventHandler, EventHooking  # noqa: E402

Gef.main()


def test_stop_event_tracks_thread_and_event_hook_lifecycle():
    assert EventHandler.last_stop_thread == gdb.selected_thread()

    calls = []
    with EventHooking.temporary("stop", calls.append, once=True):
        gdb.execute("continue")
        assert len(calls) == 1
        gdb.execute("continue")
        assert len(calls) == 1


def _prepare_local_inferior():
    directory = tempfile.mkdtemp(prefix="gef-events-")
    source = os.path.join(directory, "inferior.c")
    binary = os.path.join(directory, "inferior")
    with open(source, "w") as stream:
        stream.write(
            "int marker(int value) { return value + 1; }\n"
            "int main(void) { marker(1); marker(2); return 0; }\n"
        )
    subprocess.check_call(["gcc", "-g", "-O0", source, "-o", binary])
    gdb.execute("file {}".format(binary))
    gdb.execute("break marker")
    gdb.execute("run")
    return directory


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

print("UPSTREAM EVENTS PASS")
