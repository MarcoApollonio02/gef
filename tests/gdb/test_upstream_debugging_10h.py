#!/usr/bin/env python3
"""Focused Task 10H live context-render integration checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef


def run_checks():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    Gef.main()

    # Avoid the automatic full context while starti establishes the live inferior.
    gdb.execute("gef config context.enable false")
    gdb.execute("file /bin/true")
    gdb.execute("starti")
    gdb.execute("gef config context.enable true")
    gdb.execute("gef config context.clear_screen false")

    panes = {
        "stack": "stack",
        "mem_access": None,
        "mem_watch": None,
        "threads": "threads",
    }
    for pane, marker in panes.items():
        output = gdb.execute("context {:s}".format(pane), to_string=True)
        assert "NameError" not in output, output
        assert "is not defined" not in output, output
        if marker is not None:
            assert marker in output.lower(), output


try:
    run_checks()
except BaseException as exc:
    traceback.print_exc()
    print("UPSTREAM DEBUGGING 10H FAIL: {}".format(exc))
    gdb.execute("quit 1")

print("UPSTREAM DEBUGGING 10H PASS")
gdb.execute("quit 0")
