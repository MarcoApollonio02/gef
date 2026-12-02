#!/usr/bin/env python3
"""Focused parity checks for remote, secure-world, and architecture selection."""

import contextlib
import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.arch.x86 import X86_64  # noqa: E402
from gef.core import process, runtime  # noqa: E402
from gef.core.cache import Cache  # noqa: E402
from gef.core.color import Color  # noqa: E402
from gef.core.qemu import QemuMonitor  # noqa: E402
from gef.core.utils import GefUtil  # noqa: E402

Gef.main()


@contextlib.contextmanager
def replaced(**values):
    saved = {name: getattr(process, name) for name in values}
    try:
        for name, value in values.items():
            setattr(process, name, value)
        Cache.reset_gef_caches(all=True)
        yield
    finally:
        for name, value in saved.items():
            setattr(process, name, value)
        Cache.reset_gef_caches(all=True)


def test_extended_remote_and_liveness():
    class Connection:
        type = "extended-remote"

    class Inferior:
        num = 401
        connection = Connection()

    selected = gdb.selected_inferior
    try:
        gdb.selected_inferior = lambda: Inferior()
        with replaced(is_alive=lambda: True):
            assert process.is_remote_debug() is True
        with replaced(is_alive=lambda: False):
            assert process.is_remote_debug() is None
    finally:
        gdb.selected_inferior = selected


def test_qiling_excludes_qemu_and_uses_remote_linux_maps():
    calls = []

    def maps(pid, remote=False, with_thread_info=True):
        calls.append((pid, remote, with_thread_info))
        return [type("Map", (), {"path": "[hook_mem]"})()]

    saved = process.ProcessMap.__dict__["get_process_maps_linux"]
    try:
        process.ProcessMap.get_process_maps_linux = staticmethod(maps)
        with replaced(is_alive=lambda: True, is_remote_debug=lambda: True,
                      is_qemu=lambda: True):
            assert process.is_qiling() is False
            assert calls == []
        with replaced(is_alive=lambda: True, is_remote_debug=lambda: True,
                      is_qemu=lambda: False):
            pid = process.Pid.__dict__["get_pid"]
            try:
                process.Pid.get_pid = staticmethod(lambda remote=False: 42001)
                assert process.is_qiling() is True
                assert calls == [(42001, True, False)]
            finally:
                process.Pid.get_pid = pid
    finally:
        process.ProcessMap.get_process_maps_linux = saved


def test_secure_world_uses_canonical_regions():
    saved = QemuMonitor.__dict__["get_mtree_regions"]
    try:
        QemuMonitor.get_mtree_regions = staticmethod(
            lambda: [(0xE000000, 0x10000000, "rw", "platform.secure-ram")]
        )
        with replaced(is_alive=lambda: True, is_arm32=lambda: True,
                      is_arm64=lambda: False, is_qemu_system=lambda: True):
            assert process.is_support_secure_world() is True
        with replaced(is_alive=lambda: False):
            assert process.is_support_secure_world() is None
    finally:
        QemuMonitor.get_mtree_regions = saved


def test_secure_state_reads_live_arm_registers():
    previous = runtime.current_arch
    try:
        runtime.set_current_arch(type("Arch", (), {"flag_register": "cpsr"})())
        registers = {"cpsr": 0b10110, "$SCR": 1}
        with replaced(is_support_secure_world=lambda: True, is_arm32=lambda: True,
                      is_arm64=lambda: False,
                      get_register=lambda name: registers.get(name)):
            assert process.is_in_secure() is True
            registers["cpsr"] = 0b11010
            assert process.is_in_secure() is False
            registers["cpsr"] = 0b10000
            registers["$SCR"] = 0
            assert process.is_in_secure() is True

        runtime.current_arch.flag_register = "pstate"
        registers = {"pstate": 0b01100, "$SCR_EL3": 1}
        with replaced(is_support_secure_world=lambda: True, is_arm32=lambda: False,
                      is_arm64=lambda: True,
                      get_register=lambda name: registers.get(name)):
            assert process.is_in_secure() is True
    finally:
        runtime.set_current_arch(previous)


def test_get_arch_cache_is_per_inferior():
    state = {"inferior": 501, "name": "aarch64"}

    class Inferior:
        @property
        def num(self):
            return state["inferior"]

    class Architecture:
        def name(self):
            return state["name"]

    selected = gdb.selected_inferior
    architecture = GefUtil.__dict__["get_architecture"]
    try:
        gdb.selected_inferior = lambda: Inferior()
        GefUtil.get_architecture = staticmethod(lambda: Architecture())
        with replaced(is_alive=lambda: True):
            assert process.get_arch() == "aarch64"
            state.update(inferior=502, name="i386:x86-64")
            assert process.get_arch() == "i386:x86-64"
    finally:
        gdb.selected_inferior = selected
        GefUtil.get_architecture = architecture


def test_set_arch_clears_stale_state_and_returns_selection():
    selected = process.set_arch("x86-64")
    assert selected is runtime.current_arch
    assert isinstance(selected, X86_64)

    assert process.set_arch("not-an-architecture") is None
    assert runtime.current_arch is None


def test_set_arch_no_elf_returns_gdb_selection():
    saved = (process.Path.__dict__["get_filepath"], process.get_arch)
    try:
        process.Path.get_filepath = staticmethod(lambda *args, **kwargs: None)
        process.get_arch = lambda: "i386:x86-64"
        selected = process.set_arch()
        assert selected is runtime.current_arch
        assert isinstance(selected, X86_64)
    finally:
        process.Path.get_filepath, process.get_arch = saved
        Cache.reset_gef_caches(all=True)


def test_set_arch_command_reports_pinned_results():
    output = Color.remove_color(gdb.execute("gef set-arch x86-64", to_string=True))
    assert output.splitlines()[-1] == "[+] set_arch(x86-64) succeeded", output

    output = Color.remove_color(
        gdb.execute("gef set-arch not-an-architecture", to_string=True)
    )
    assert output.splitlines()[-1] == "[!] set_arch(not-an-architecture) failed", output


for _name, _fn in sorted(globals().items()):
    if _name.startswith("test_"):
        _fn()

print("UPSTREAM PROCESS MODES 4E2 PASS")
