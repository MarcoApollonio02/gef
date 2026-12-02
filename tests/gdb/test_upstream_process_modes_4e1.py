#!/usr/bin/env python3
"""Focused upstream process-mode cache and liveness checks."""

import os
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import process  # noqa: E402
from gef.core.utils import GefUtil  # noqa: E402

Gef.main()


OWNED_MODE_HELPERS = (
    process.is_attach,
    process.is_container_attach,
    process.is_kdb,
    process.is_kvm_enabled,
    process.is_normal_run,
    process.is_over_serial,
    process.is_pin,
    process.is_qemu,
    process.is_qemu_system,
    process.is_qemu_user,
    process.is_rr,
    process.is_smp_enabled,
    process.is_vmware,
    process.is_wine,
)


class FakeInferior:
    was_attached = False
    connection = None


class FakeProgspace:
    filename = None


def test_mode_results_are_isolated_by_inferior_identity():
    state = {"inferior": 1, "running": False}
    saved = (process.Cache.inferior_context, process.is_alive, gdb.execute)
    try:
        process.Cache.inferior_context = staticmethod(lambda: state["inferior"])
        process.is_alive = lambda: True
        gdb.execute = lambda command, **kwargs: (
            "Using the running image of child" if state["running"] else ""
        )
        process.Cache.reset_gef_caches(all=True)

        assert process.is_normal_run() is False
        state.update(inferior=2, running=True)
        assert process.is_normal_run() is True
    finally:
        process.Cache.inferior_context, process.is_alive, gdb.execute = saved
        process.Cache.reset_gef_caches(all=True)


def test_no_live_inferior_returns_none_without_caching_it():
    state = {"alive": False}
    saved = (
        process.Cache.inferior_context,
        process.is_alive,
        gdb.execute,
        gdb.selected_inferior,
        gdb.current_progspace,
        process.Pid.get_pid,
        process.Pid.get_pid_from_tcp_session,
    )
    try:
        process.Cache.inferior_context = staticmethod(lambda: 1)
        process.is_alive = lambda: state["alive"]
        gdb.execute = lambda command, **kwargs: (
            "Using the running image of child" if state["alive"] else ""
        )
        gdb.selected_inferior = lambda: FakeInferior()
        gdb.current_progspace = lambda: FakeProgspace()
        process.Pid.get_pid = lambda *args, **kwargs: None
        process.Pid.get_pid_from_tcp_session = lambda *args, **kwargs: None
        process.Cache.reset_gef_caches(all=True)

        for helper in OWNED_MODE_HELPERS:
            assert helper() is None, helper.__name__

        state["alive"] = True
        assert process.is_normal_run() is True
    finally:
        (
            process.Cache.inferior_context,
            process.is_alive,
            gdb.execute,
            gdb.selected_inferior,
            gdb.current_progspace,
            process.Pid.get_pid,
            process.Pid.get_pid_from_tcp_session,
        ) = saved
        process.Cache.reset_gef_caches(all=True)


def test_live_serial_detection_uses_canonical_device_lookup():
    saved = (process.is_alive, GefUtil.get_serial_device)
    try:
        process.is_alive = lambda: True
        GefUtil.get_serial_device = staticmethod(lambda: "/dev/ttyACM0")
        process.Cache.reset_gef_caches(all=True)

        assert process.is_over_serial() is True
    finally:
        process.is_alive, GefUtil.get_serial_device = saved
        process.Cache.reset_gef_caches(all=True)


def test_rr_and_wine_reject_core_files_before_pid_lookup():
    saved = (process.is_alive, process.is_core_file, process.Pid.get_pid_from_tcp_session)
    try:
        process.is_alive = lambda: True
        process.is_core_file = lambda: True

        def unexpected_lookup(*args, **kwargs):
            raise AssertionError("PID lookup reached for a core file")

        process.Pid.get_pid_from_tcp_session = unexpected_lookup
        process.Cache.reset_gef_caches(all=True)

        assert process.is_rr() is False
        assert process.is_wine() is False
    finally:
        process.is_alive, process.is_core_file, process.Pid.get_pid_from_tcp_session = saved
        process.Cache.reset_gef_caches(all=True)


def test_rr_and_wine_use_pid_lookup_for_non_core_inferiors():
    saved = (process.is_alive, process.is_core_file, process.Pid.get_pid_from_tcp_session)
    try:
        process.is_alive = lambda: True
        process.is_core_file = lambda: False
        process.Pid.get_pid_from_tcp_session = lambda filepath: 1234 if filepath == "rr" else None
        process.Cache.reset_gef_caches(all=True)

        assert process.is_rr() is True
        assert process.is_wine() is False
    finally:
        process.is_alive, process.is_core_file, process.Pid.get_pid_from_tcp_session = saved
        process.Cache.reset_gef_caches(all=True)


_failures = []
for _name, _fn in sorted(globals().items()):
    if not _name.startswith("test_"):
        continue
    try:
        _fn()
        print("PASS: {}".format(_name))
    except Exception as _exc:
        _failures.append((_name, _exc))
        print("FAIL: {}: {!r}".format(_name, _exc))

if _failures:
    raise AssertionError(_failures)
print("UPSTREAM PROCESS MODES 4E1 PASS")
