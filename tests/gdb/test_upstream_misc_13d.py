#!/usr/bin/env python3
"""Focused Task 13D maintenance and alias regression checks."""

import os
import sys
import tempfile

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef
from gef.commands.base import GefAlias
from gef.commands.maintenance import gef_cmds
from gef.core import runtime
from gef.core.config import Config


gdb.execute("set pagination off")
gdb.execute("set confirm off")
Gef.main()


def test_alias_lifecycle_and_cycle_detection():
    GefAlias("task13d-a", "gef version")
    GefAlias("task13d-b", "task13d-a")
    output = gdb.execute("aliases add task13d-a task13d-b", to_string=True)
    assert "circular references" in output, output
    stale = runtime.alias_instances["task13d-a"]
    gdb.execute("aliases rm task13d-a")
    output = gdb.execute("task13d-a", to_string=True)
    assert "has been removed" in output, output
    assert stale is not runtime.alias_instances.get("task13d-a")


def test_reload_disconnects_all_event_handlers():
    source = open(gef_cmds.__file__, encoding="utf-8").read()
    body = source[source.index("class GefReloadCommand"):source.index("class GefResetCacheCommand")]
    assert "EventHandler.disconnect()" in body
    assert "EventHooking.gef_on_" not in body


def test_save_and_restore_use_canonical_config_serialization():
    source = open(gef_cmds.__file__, encoding="utf-8").read()
    save = source[source.index("class GefSaveCommand"):source.index("class GefRestoreCommand")]
    restore = source[source.index("class GefRestoreCommand"):source.index("class GefMissingCommand")]
    assert "Config.save(GEF_RC)" in save
    assert "Config.load(GEF_RC)" in restore
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "gef.rc")
        Config.set("gef.disable_color", True, reset_all=True)
        GefAlias("task13d-roundtrip", "gef version", force_repeat=True)
        Config.save(path)
        saved = open(path, encoding="utf-8").read()
        assert "disable_color = True" in saved, saved
        assert "task13d-roundtrip = gef version" in saved, saved
        Config.set("gef.disable_color", False, reset_all=True)
        runtime.alias_instances["task13d-roundtrip"]._command_ = "gef status"
        Config.load(path)
        assert Config.get("gef.disable_color") is True
        assert runtime.alias_instances["task13d-roundtrip"]._command_ == "gef version"


def test_markdown_rendering_escapes_nested_fences_and_inline_ticks():
    command = runtime.CommandRegistry.get("gef dump-commands")
    block = command.make_code_block("before ``` after", "text")
    assert block.startswith("````text\n"), block
    assert block.endswith("\n````"), block
    assert command.make_inline_code("a`b") == "`a\\`b`"


def test_set_arch_reports_failure_for_unknown_architecture():
    output = gdb.execute("gef set-arch definitely-not-an-architecture", to_string=True)
    assert "failed" in output, output


def test_changed_maintenance_boolean_validation():
    output = gdb.execute("gef config gef.disable_color maybe", to_string=True)
    assert "Expected a boolean value" in output, output


def test_harness_forced_failure():
    assert os.environ.get("GEF_TASK13D_FORCE_FAILURE") != "1", "forced harness failure"


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
    except Exception as _error:
        _failures.append("{}: {}: {}".format(_name, type(_error).__name__, _error))

if _failures:
    print("UPSTREAM MISC 13D FAIL")
    print("\n".join(_failures))
    gdb.execute("quit 1")

print("UPSTREAM MISC 13D PASS")
gdb.execute("quit 0")
