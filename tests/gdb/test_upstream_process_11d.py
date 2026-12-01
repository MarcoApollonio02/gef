"""Focused parity checks for Task 11D process, symbol, and mapping commands."""

import os
import sys
import tempfile
import traceback

import gdb

sys.path.insert(0, os.getcwd())

from gef import Gef
from gef.commands.process.general import ProcDumpCommand


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def test_proc_dump_cmdline_preserves_argument_boundaries_and_bytes():
    class Command:
        out = []

    command = Command()
    fd, path = tempfile.mkstemp(prefix="gef-proc-cmdline-")
    try:
        os.write(fd, b"alpha\0two words\0bad\xff\0")
        os.close(fd)
        ProcDumpCommand.dump_cmdline(command, path)
        check(command.out == ["000 'alpha'", "001 'two words'", r"002 'bad\xff'"],
              "cmdline arguments or undecodable bytes were not rendered faithfully")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        os.unlink(path)


def test_live_mapping_and_symbol_errors_are_reported():
    gdb.execute("file /bin/true")
    gdb.execute("starti")

    output = gdb.execute("vmmap --context -1", to_string=True)
    check("Context line counts must not be negative" in output, output)
    check("Traceback" not in output, output)

    output = gdb.execute("xfiles [", to_string=True)
    check("Invalid regex:" in output, output)
    check("Traceback" not in output, output)



def test_missing_symbol_is_rendered_without_a_mapping_lookup():
    from gef.commands.process import symbol

    class Command:
        should_be_print = staticmethod(lambda name: True)

    output = []
    old_print = symbol.gef_print
    symbol.gef_print = output.append
    try:
        symbol.MagicCommand.resolve_and_print(
            Command(), "__gef_definitely_missing_symbol", 0xDEADBEEF
        )
    finally:
        symbol.gef_print = old_print
    check(len(output) == 1 and "Not found" in output[0], repr(output))


tests = [
    test_proc_dump_cmdline_preserves_argument_boundaries_and_bytes,
    test_live_mapping_and_symbol_errors_are_reported,
    test_missing_symbol_is_rendered_without_a_mapping_lookup,
]

failures = []
try:
    Gef.main()
    for test in tests:
        try:
            test()
        except BaseException:
            failures.append((test.__name__, traceback.format_exc()))
except BaseException:
    failures.append(("initialization", traceback.format_exc()))

if failures:
    for name, detail in failures:
        print("FAIL: {}\n{}".format(name, detail))
    print("UPSTREAM PROCESS 11D FAIL ({:d} failures)".format(len(failures)))
    gdb.execute("quit 1")

print("UPSTREAM PROCESS 11D PASS")
gdb.execute("quit 0")
