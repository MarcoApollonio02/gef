"""Focused parity checks for Task 14B glibc heap timeline commands."""

import sys
import traceback
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import gdb

sys.path.insert(0, ".")
from gef import Gef

Gef.main()

from gef.commands.heap import glibc
from gef.core import runtime
from gef.core.config import Config


@contextmanager
def captured_prints():
    lines = []
    sink = lambda value="": lines.append(str(value))
    with patch.object(glibc, "info", side_effect=sink), patch.object(glibc, "err", side_effect=sink):
        yield lines


def undecorated(method):
    while hasattr(method, "__wrapped__"):
        method = method.__wrapped__
    return method


class FakeBreakpoint:
    def __init__(self, name, address, state):
        self.name = name
        self.address = address
        self.state = state
        self.enabled = True

    def is_valid(self):
        return True

    def delete(self):
        self.enabled = False


class FakeServer:
    def __init__(self):
        self.shutdown_calls = 0
        self.close_calls = 0

    def shutdown(self):
        self.shutdown_calls += 1

    def server_close(self):
        self.close_calls += 1


def command_instance():
    command = runtime.CommandRegistry.get("heap timeline")
    if command is None:
        raise AssertionError("heap timeline was not registered")
    return command


def test_registration_and_settings():
    command = command_instance()
    assert Config.get_gef_setting("heap_timeline.listen_address") == "0.0.0.0"
    assert Config.get_gef_setting("heap_timeline.listen_port") == 61234
    assert command._category_ == "05-a. Heap - Glibc"


def test_start_status_stop_on_local_inferior_and_listener_cleanup():
    command = command_instance()
    command.from_tty = False
    inferior = gdb.selected_inferior()
    assert inferior.pid != 0, "test requires a running local inferior"
    glibc.GlibcHeapTimelineCommand.states.clear()
    glibc.GlibcHeapTimelineCommand.exit_hook_installed = False
    glibc.GlibcHeapTimelineCommand.stop_hook_installed = False

    addresses = {"malloc": 0x1000, "__libc_malloc": 0x1000, "free": 0x2000,
                 "calloc": 0x3000, "realloc": 0x4000}
    baseline = {"number": 1}
    server = FakeServer()

    def fake_state(create=False):
        state = glibc.GlibcHeapTimelineCommand.states.get(inferior)
        if state is None and create:
            state = {
                "inferior": inferior, "enabled": False, "breakpoints": [], "returns": set(),
                "active": set(), "skip_remaining": 0, "events": [baseline], "url": None,
                "server": None,
            }
            glibc.GlibcHeapTimelineCommand.states[inferior] = state
        return state

    def fake_start_server(state):
        state["server"] = server
        state["url"] = "http://127.0.0.1:61234/"
        return state["url"]

    args = lambda action: SimpleNamespace(action=action, values=[], skip=0)
    with ExitStack() as stack:
        stack.enter_context(patch.object(command, "get_state", side_effect=fake_state))
        stack.enter_context(patch.object(command, "capture", return_value=baseline))
        stack.enter_context(patch.object(command, "start_server", side_effect=fake_start_server))
        stack.enter_context(patch.object(glibc.Symbol, "resolve_address", side_effect=lambda name: addresses[name]))
        stack.enter_context(patch.object(glibc, "GlibcHeapTimelineEntryBreakpoint", FakeBreakpoint))
        stack.enter_context(patch.object(glibc, "is_alive", return_value=True))
        stack.enter_context(patch.object(glibc, "is_x86", return_value=True))
        stack.enter_context(patch.object(glibc, "is_arm", return_value=False))
        stack.enter_context(patch.object(glibc.EventHooking, "gef_on_exit_hook"))
        stack.enter_context(patch.object(glibc.EventHooking, "gef_on_stop_hook"))
        with captured_prints() as lines:
            undecorated(command.do_invoke)(command, args("start"))
            undecorated(command.do_invoke)(command, args("status"))
            undecorated(command.do_invoke)(command, args("stop"))

    state = glibc.GlibcHeapTimelineCommand.states[inferior]
    assert state["enabled"] is False
    assert len(state["breakpoints"]) == 0
    assert any("Heap timeline started" in line for line in lines), lines
    assert any("Events: 1" in line for line in lines), lines
    assert any("Recording stopped" in line for line in lines), lines

    command.stop_server(state)
    assert server.shutdown_calls == 1
    assert server.close_calls == 1
    assert state["server"] is None
    assert state["url"] is None


def run_checks():
    test_registration_and_settings()
    test_start_status_stop_on_local_inferior_and_listener_cleanup()


try:
    gdb.execute("file /bin/sleep")
    gdb.execute("start 30", to_string=True)
    run_checks()
except BaseException:
    traceback.print_exc()
    print("UPSTREAM HEAP 14B FAIL")
    gdb.execute("quit 1")
finally:
    try:
        gdb.execute("kill", to_string=True)
    except gdb.error:
        pass

print("UPSTREAM HEAP 14B PASS")
gdb.execute("quit 0")
