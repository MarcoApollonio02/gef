"""Focused parity checks for Task 14C glibc snapshots and tracing."""

import json
import os
import sys
import tempfile
import traceback
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")
from gef import Gef

Gef.main()

from gef.commands.heap import glibc
from gef.core import runtime


@contextmanager
def captured_errors():
    lines = []
    with patch.object(glibc, "err", side_effect=lambda value="": lines.append(str(value))):
        yield lines


class FakeBreakpoint:
    def __init__(self, valid=True, enabled=True):
        self.valid = valid
        self.enabled = enabled
        self.deleted = False

    def is_valid(self):
        return self.valid

    def delete(self):
        self.deleted = True
        self.valid = False


def command_instance(name):
    command = runtime.CommandRegistry.get(name)
    if command is None:
        raise AssertionError("{} was not registered".format(name))
    return command


def snapshot(heap_base, top, value):
    raw = value.to_bytes(runtime.current_arch.ptrsize, "little") * 2
    info = {
        "heap_base": heap_base,
        "dump_start": heap_base,
        "top": top,
        "ptrsize": runtime.current_arch.ptrsize,
        "endian": glibc.Endian.endian_str(),
        "arena": heap_base - 0x100,
        "chunks": [{"start_offset": 0, "end_offset": 0, "size": len(raw),
                    "used": True, "extra": ""}],
    }
    return raw, info


def test_snapshot_file_pair_and_format_validation():
    command = command_instance("heap snapshot-compare")
    assert hasattr(command, "compare_snapshots")
    assert hasattr(glibc.GlibcHeapSnapshotCommand, "last_dumped_filepaths")
    first = snapshot(0x1000, 0x1000, 1)
    second = snapshot(0x1000, 0x1000, 2)
    command.args = SimpleNamespace(full=True, extra=False, quiet=True, no_pager=True)
    with patch.object(command, "compare") as compare, patch.object(command, "print_output"):
        command.compare_snapshots(first, "one", second, "two", False)
    compare.assert_called_once()
    assert command.compare_ptrsize == runtime.current_arch.ptrsize
    bad = (first[0], dict(first[1], ptrsize=3))
    with captured_errors() as lines:
        command.compare_snapshots(first, "one", bad, "bad", False)
    assert any("Invalid snapshot metadata" in line for line in lines), lines
    with tempfile.TemporaryDirectory() as directory:
        base = os.path.join(directory, "snapshot")
        with open(base + ".raw", "wb") as raw_file:
            raw_file.write(first[0])
        with open(base + ".json", "w") as metadata_file:
            json.dump(first[1], metadata_file)
        assert glibc.GlibcHeapSnapshotCommand.read_snapshot(base) == first


def test_tracer_breakpoint_cleanup_is_inferior_scoped():
    inferior = gdb.selected_inferior()
    state = {"allocated": [], "freed": [], "breakpoints": [], "action_index": 0}
    invalid = FakeBreakpoint(valid=False)
    live = FakeBreakpoint()
    state["breakpoints"][:] = [invalid, live]
    glibc.GlibcHeapTracerCommand.heap_states[inferior] = state
    try:
        glibc.GlibcHeapTracerCommand.clear_disabled_breakpoints(force=True, inferior=inferior)
        assert state["breakpoints"] == []
        assert invalid.deleted is False
        assert live.deleted is True
        assert hasattr(glibc.GlibcHeapTracerCommand, "set_breakpoints")
        assert hasattr(glibc.GlibcHeapTracerCommand, "on_new_objfile")
    finally:
        glibc.GlibcHeapTracerCommand.heap_states.pop(inferior, None)


def run_checks():
    test_snapshot_file_pair_and_format_validation()
    test_tracer_breakpoint_cleanup_is_inferior_scoped()


try:
    gdb.execute("file /bin/sleep")
    gdb.execute("start 30", to_string=True)
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM HEAP 14C FAIL")
    gdb.execute("quit 1")
finally:
    try:
        gdb.execute("kill", to_string=True)
    except gdb.error:
        pass

print("UPSTREAM HEAP 14C PASS")
gdb.execute("quit 0")
