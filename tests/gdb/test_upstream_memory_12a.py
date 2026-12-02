"""Focused parity checks for Task 12A memory patch commands."""

import os
import sys
import traceback

import gdb

sys.path.insert(0, os.getcwd())

from gef import Gef
from gef.commands.memory.patch import PatchCommand
from gef.core.memory import read_memory


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def reset_history():
    PatchCommand.patch_history[:] = []
    PatchCommand.redo_history[:] = []


def test_integer_patch_rejects_out_of_range_value():
    reset_history()
    address = int(gdb.parse_and_eval("$sp"))
    before = bytes(read_memory(address, 1))
    output = gdb.execute("patch byte $sp 0x100", to_string=True)
    check("BYTE value out of range: 0x100" in output, output)
    check(bytes(read_memory(address, 1)) == before, "out-of-range patch changed memory")
    check(not PatchCommand.get_history(), "out-of-range patch entered history")


def test_undo_and_redo_warn_when_memory_changed():
    reset_history()
    address = int(gdb.parse_and_eval("$sp"))
    before = bytes(read_memory(address, 1))
    gdb.execute("patch byte $sp 0x41", to_string=True)
    gdb.execute("set {unsigned char}$sp = 0x42")
    output = gdb.execute("patch undo", to_string=True)
    check("Memory at {:#x} was changed after the patch".format(address) in output, output)
    check(bytes(read_memory(address, 1)) == before, "undo did not restore pre-patch memory")
    check(len(PatchCommand.get_history(redo=True)) == 1, "undo did not preserve redo history")

    gdb.execute("set {unsigned char}$sp = 0x43")
    output = gdb.execute("patch redo", to_string=True)
    check("Memory at {:#x} was changed after the undo".format(address) in output, output)
    check(bytes(read_memory(address, 1)) == b"\x41", "redo did not restore patched memory")
    check(len(PatchCommand.get_history()) == 1, "redo did not restore patch history")
    check(not PatchCommand.get_history(redo=True), "redo left a stale redo-history entry")


def test_unreadable_target_does_not_create_history():
    reset_history()
    output = gdb.execute("patch byte 0x1 0x41", to_string=True)
    check("Cannot access memory at address 0x1" in output, output)
    check(not PatchCommand.get_history(), "failed patch entered history")


tests = [
    test_integer_patch_rejects_out_of_range_value,
    test_undo_and_redo_warn_when_memory_changed,
    test_unreadable_target_does_not_create_history,
]

failures = []
try:
    Gef.main()
    gdb.execute("file /bin/true")
    gdb.execute("starti")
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
    print("UPSTREAM MEMORY 12A FAIL ({:d} failures)".format(len(failures)))
    gdb.execute("quit 1")

print("UPSTREAM MEMORY 12A PASS")
gdb.execute("quit 0")
