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
from gef.core import display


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
    ptrsize = runtime.current_arch.ptrsize
    endian = glibc.Endian.endian_str()
    raw_size = ptrsize * 2
    raw = value.to_bytes(ptrsize, endian) + raw_size.to_bytes(ptrsize, endian)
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
    output = []
    with patch.object(display, "gef_print", side_effect=lambda value, **_kwargs: output.append(str(value))):
        command.compare_snapshots(first, "one", first, "same", False)
    equal_lines = glibc.Color.remove_color(output.pop()).splitlines()
    equal_data = [line for line in equal_lines if "|" in line]
    assert equal_data and all(not line.startswith("+") for line in equal_data), equal_lines

    with patch.object(display, "gef_print", side_effect=lambda value, **_kwargs: output.append(str(value))):
        command.compare_snapshots(first, "one", second, "two", False)
    different_lines = glibc.Color.remove_color(output.pop()).splitlines()
    assert any(line.startswith("+") for line in different_lines if "|" in line), different_lines
    assert command.compare_ptrsize == runtime.current_arch.ptrsize

    legacy_info = dict(first[1])
    legacy_info.pop("ptrsize")
    legacy_info.pop("endian")
    with patch.object(display, "gef_print", side_effect=lambda value, **_kwargs: output.append(str(value))):
        command.compare_snapshots((first[0], legacy_info), "legacy", first, "current", False)
    assert output and "legacy" in glibc.Color.remove_color(output.pop())

    corrupt_info = dict(first[1], chunks=[dict(first[1]["chunks"][0], size=0)])
    with patch.object(display, "gef_print", side_effect=lambda value, **_kwargs: output.append(str(value))):
        command.compare_snapshots((first[0], corrupt_info), "corrupt", first, "valid", False)
    assert "zero-size chunk" in glibc.Color.remove_color(output.pop())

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
    command = command_instance("heap tracer")
    command.output_filename = ""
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

        glibc.GlibcHeapTracerCommand.heap_states[inferior] = state
        non_exec = SimpleNamespace(new_objfile=SimpleNamespace(
            filename="/tmp/libnew.so",
            progspace=SimpleNamespace(filename="/bin/sleep"),
        ))
        with patch.object(command, "set_breakpoints") as reconnect:
            command.on_new_objfile(non_exec)
        reconnect.assert_called_once_with(verbose=False)

        exec_breakpoint = FakeBreakpoint()
        state["breakpoints"].append(exec_breakpoint)
        other_inferior = object()
        glibc.GlibcHeapTracerCommand.heap_states[other_inferior] = {
            "allocated": [], "freed": [], "breakpoints": [], "action_index": 0,
        }
        exec_event = SimpleNamespace(new_objfile=SimpleNamespace(
            filename="/bin/sleep",
            progspace=SimpleNamespace(filename="/bin/sleep"),
        ))
        running_thread = SimpleNamespace(is_running=lambda: True)
        with patch.object(gdb, "selected_thread", return_value=running_thread):
            command.on_new_objfile(exec_event)
        assert inferior not in glibc.GlibcHeapTracerCommand.heap_states
        assert other_inferior in glibc.GlibcHeapTracerCommand.heap_states
        assert exec_breakpoint.deleted is True
        glibc.GlibcHeapTracerCommand.heap_states.pop(other_inferior)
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
