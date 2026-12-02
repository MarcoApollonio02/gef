#!/usr/bin/env python3
"""Focused Task 13D maintenance and alias regression checks."""

import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.getcwd())

import gdb

from gef import Gef
from gef.commands.base import GefAlias, exclude_specific_arch, only_if_specific_arch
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
    assert command.make_inline_code("plain") == "`plain`"
    assert command.make_inline_code("a`b") == "``a`b``"
    assert command.make_inline_code("`edge`") == "`` `edge` ``"
    assert command.make_inline_code("a``b") == "```a``b```"


def test_availability_evaluator_and_arch_table():
    command = runtime.CommandRegistry.get("gef avail-comm-list")
    command.args = SimpleNamespace(verbose=False, only_available=False, only_unavailable=False, sort=True)
    available, reason = command.get_availability([
        ("Decorator.only_if_specific_arch", ("definitely-missing",)),
    ], {})
    assert available is False
    assert reason == "use definitely-missing", reason

    @only_if_specific_arch(arch=("x86",))
    def x86_only(_args):
        return

    @exclude_specific_arch(arch=("arm",))
    def not_arm(_args):
        return

    names = ("task13d-table-x86", "task13d-table-not-arm")
    previous = {name: runtime.CommandRegistry.instances.get(name) for name in names}
    runtime.CommandRegistry.instances[names[0]] = SimpleNamespace(do_invoke=x86_only)
    runtime.CommandRegistry.instances[names[1]] = SimpleNamespace(do_invoke=not_arm)
    try:
        command.out = []
        command.listup_table("Architecture", ["x86", "arm"],
                             "Decorator.only_if_specific_arch", "Decorator.exclude_specific_arch")
        plain = [gef_cmds.Color.remove_color(line) for line in command.out]
        x86_row = next(line for line in plain if line.startswith(names[0]))
        not_arm_row = next(line for line in plain if line.startswith(names[1]))
        assert x86_row.split()[-2:] == ["O", "."], x86_row
        assert not_arm_row.split()[-2:] == ["O", "."], not_arm_row
    finally:
        for name, old in previous.items():
            if old is None:
                runtime.CommandRegistry.instances.pop(name, None)
            else:
                runtime.CommandRegistry.instances[name] = old


def test_csky_architecture_rendering():
    command = runtime.CommandRegistry.get("gef arch-list")
    arch = SimpleNamespace(
        arch="CSKY", mode="32", bit_length=32, endianness="little",
        instruction_length=2, return_register=None, function_parameters=[],
        syscall_register=None, syscall_parameters=None, has_delay_slot=False,
        has_syscall_delay_slot=False, has_ret_delay_slot=False, stack_grow_down=True,
        tls_supported=False, keystone_support=False, capstone_support=False,
        unicorn_support=False,
    )
    command.out = []
    command.dump_arch_info(arch)
    text = "\n".join(command.out)
    assert "ABIv1:$r2 / ABIv2:$r0" in text, text
    assert "ABIv1:$r1 / ABIv2:$r7" in text, text


def test_tmux_setup_success_and_error_paths():
    import atexit
    from gef.core.utils import GefUtil

    command = runtime.CommandRegistry.get("gef tmux-setup")
    original_which = GefUtil.which
    original_check_output = subprocess.check_output
    original_execute = gdb.execute
    original_register = atexit.register
    calls = []
    try:
        GefUtil.which = staticmethod(lambda name: "/usr/bin/tmux")
        command.get_tty_gef_used = lambda: set()
        subprocess.check_output = lambda argv, **kwargs: b"%7:/dev/pts/77\n"
        gdb.execute = lambda text, *args, **kwargs: calls.append(text) or ""
        atexit.register = lambda function: function
        command.tmux_setup()
        assert any("send-keys -t %7" in call for call in calls), calls
        assert any("context.redirect /dev/pts/77" in call for call in calls), calls

        subprocess.check_output = lambda argv, **kwargs: (_ for _ in ()).throw(
            subprocess.CalledProcessError(1, argv, stderr=b"split failed"))
        os.environ["TMUX"] = "test"
        output = gdb.execute
        gdb.execute = original_execute
        rendered = gdb.execute("gef tmux-setup", to_string=True)
        assert "split failed" in rendered, rendered
        gdb.execute = output
    finally:
        GefUtil.which = original_which
        subprocess.check_output = original_check_output
        gdb.execute = original_execute
        atexit.register = original_register
        os.environ.pop("TMUX", None)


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
