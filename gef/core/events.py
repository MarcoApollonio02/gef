"""GDB event handlers and hooking helpers (Layer 1).

`only_if_events_supported` is the decorator that guards hook functions when
the running GDB lacks the corresponding `gdb.events.*` attribute.
`EventHandler` holds the GDB-side event handlers (stop/new_objfile/exit/
memory/reg changed); `EventHooking` holds the static connect/disconnect
helpers.

Reads of the mutable global `current_arch` go through `runtime.current_arch`.
References to `gef.commands.*` (e.g. BreakRelativeVirtualAddressCommand) are
late-imported inside the referencing method.
"""
import contextlib
import os
import re

import gdb

from gef.core import runtime
from gef.core.cache import Cache
from gef.core.color import err, warn
from gef.core.process import (get_arch_context, is_arm32_cortex_m, is_cris, is_in_kpti_transition,
                              is_kgdb, is_or1k, is_over_serial, is_pin, is_qemu_system, is_qemu_user,
                              is_vmware, set_arch)


def only_if_events_supported(event_type):
    """Decorator for checking if GDB supports events without crashing."""

    def wrap(f):

        def wrapped_f(*args, **kwargs):
            if hasattr(gdb.events, event_type):
                return f(*args, **kwargs)
            warn("GDB events cannot be set")

        return wrapped_f

    return wrap


def _update_inferior_call(event):
    """Compatibility handler until the context-register command owns this state."""
    from gef.commands.debugging.context import ContextRegistersCommand
    ContextRegistersCommand.in_inferior_call = isinstance(event, gdb.InferiorCallPreEvent)
    return


class EventHandler:
    """A collection of handler functions that are called when the specified events occur."""

    @staticmethod
    def continue_handler(event):
        """GDB event handler for new object continue cases."""
        from gef.core.exec import ExecAsm
        ExecAsm.clear_queued_signal(event)
        thread = getattr(event, "inferior_thread", None) or gdb.selected_thread()
        if gdb.parameter("non-stop"):
            context = thread
        else:
            context = gdb.selected_inferior()
        ExecAsm.stop_reasons.pop(context, None)
        return

    __gef_check_once__ = True # the flag to process only once at startup
    __gef_check_target_once__ = True # the flag to detect MIPS, PPC and s390x only once, since the first stop is too late
    continue_hooks_enabled = False
    kpti_transition_active = False
    last_stop_thread = None # `info program` of gdb 13 and older does not tell the thread
    qemu_pipe_pids = {}
    __gef_check_disabled_bp__ = False # the flag to remove unnecessary breakpoints

    @staticmethod
    def hook_stop_handler(event):
        """GDB event handler for stop cases."""
        from gef.commands.debugging.context import ContextCommand, ContextRegistersCommand
        from gef.commands.debugging.other import ContinueForQemuUserCommand
        from gef.core.exec import ExecAsm
        from gef.core.utils import GefUtil
        stop_monitor = getattr(ContinueForQemuUserCommand, "stop_monitor", None)
        if stop_monitor is not None:
            stop_monitor()
        Cache.reset_gef_caches()
        thread = getattr(event, "inferior_thread", None) or gdb.selected_thread()
        EventHandler.last_stop_thread = thread
        if isinstance(event, gdb.SignalEvent):
            ExecAsm.queued_signals[thread] = event.stop_signal
        else:
            ExecAsm.queued_signals.pop(thread, None)
        reason = getattr(event, "details", {}).get("reason")
        if reason == "syscall-entry":
            ContextRegistersCommand.no_syscall_result_thread = thread
        elif reason == "syscall-return" and is_qemu_user():
            ContextRegistersCommand.no_syscall_result_thread = thread
        else:
            ContextRegistersCommand.no_syscall_result_thread = None
        EventHandler.track_qemu_pipe()

        # There appears to be a bug on some architectures (e.g., i386) where temporary breakpoints
        # are not deleted even after being hit. The conditions under which this occurs are unknown,
        # so any remaining breakpoints are removed manually by GEF.
        if EventHandler.__gef_check_disabled_bp__:
            for bp in gdb.breakpoints():
                if not bp.visible and bp.temporary:
                    if not bp.enabled:
                        bp.delete()
            EventHandler.__gef_check_disabled_bp__ = False

        # when kgdb, assume x86-64 if /dev/ttyS
        if EventHandler.__gef_check_once__:
            if is_over_serial():
                dev = GefUtil.get_serial_device()
                if dev.startswith("/dev/ttyS"):
                    gdb.execute("set architecture i386:x86-64:intel", to_string=True)
                else:
                    # In the case of /dev/ttyAMA, it is not clear whether it is ARM64 or ARM32.
                    # In some cases, /dev/ttyUSB is used.
                    pass
                Cache.reset_gef_caches()

        # GEF will resolve the architecture if it is unknown or the target has changed.
        if runtime.current_arch is None or runtime.current_arch_context != get_arch_context():
            set_arch()

        auto_switch = ContextCommand.__dict__.get("i386_auto_switch")
        if isinstance(auto_switch, staticmethod):
            ContextCommand.i386_auto_switch()

        kpti_transition = is_in_kpti_transition()
        if kpti_transition and not EventHandler.kpti_transition_active:
            warn("Stopped during a KPTI page-table transition; continue briefly and retry.")
        EventHandler.kpti_transition_active = kpti_transition

        # set `c`, `ni` and `si` command hooks for qemu-user and pin
        if EventHandler.__gef_check_once__:
            if is_qemu_user() or is_pin():
                try:
                    ContinueForQemuUserCommand("c")
                except TypeError:
                    gdb.execute("define c\n"
                                "if $argc == 0\n"
                                "continue-for-qemu-user\n"
                                "else\n"
                                "if $argc == 1\n"
                                "continue-for-qemu-user $arg0\n"
                                "else\n"
                                "continue-for-qemu-user $arg0 $arg1\n"
                                "end\n"
                                "end\n"
                                "end")
                if is_or1k() or is_cris():
                    gdb.execute("define si\nif $argc == 0\n"
                                "stepi-for-qemu-user\nelse\n"
                                "stepi-for-qemu-user $arg0\nend\nend")
                    gdb.execute("define ni\nif $argc == 0\n"
                                "nexti-for-qemu-user\nelse\n"
                                "nexti-for-qemu-user $arg0\nend\nend")

            # disable for cortex-m
            if is_arm32_cortex_m():
                gdb.execute("gef config context.disable_vmmap True")
                gdb.execute("gef config context.disable_auxv True")

        if EventHandler.should_show_stop_context(event):
            gdb.execute("context")

        # Message if file is not loaded.
        if EventHandler.__gef_check_once__:
            if not (is_qemu_system() or is_kgdb() or is_vmware()):
                if not gdb.current_progspace().filename:
                    err("Missing info about architecture, please set: `file /path/to/target_binary`")
                    err("If the architecture isn't automatically detected, use: `set architecture YOUR_ARCH`")
            EventHandler.__gef_check_once__ = False
        return

    @staticmethod
    def new_objfile_handler(_event):
        """GDB event handler for new object file cases."""
        from gef.commands.memory.patch import PatchCommand
        from gef.core.utils import GefUtil
        objfile = getattr(_event, "new_objfile", None)
        if objfile is not None and objfile.filename == objfile.progspace.filename:
            thread = gdb.selected_thread()
            if thread is not None and thread.is_running():
                PatchCommand.invalidate_history(progspace=objfile.progspace)
            GefUtil.clear_user_bases(progspace=objfile.progspace)
        Cache.reset_gef_caches(new_objfile=True)
        if runtime.current_arch is None:
            set_arch()

        return

    @staticmethod
    def exit_handler(_event):
        """GDB event handler for exit cases."""
        from gef.commands.memory.patch import PatchCommand
        from gef.commands.debugging.context import ContextExtraCommand
        from gef.commands.debugging.other import ContinueForQemuUserCommand
        from gef.core.exec import ExecAsm
        from gef.core.kernel import KernelVersion
        from gef.core.utils import GefUtil
        stop_monitor = getattr(ContinueForQemuUserCommand, "stop_monitor", None)
        if stop_monitor is not None:
            stop_monitor()
        Cache.reset_gef_caches(all=True)
        PatchCommand.invalidate_history(getattr(_event, "inferior", None))
        KernelVersion.clear_override(inferior=getattr(_event, "inferior", None))
        GefUtil.clear_user_bases(inferior=getattr(_event, "inferior", None))
        ContextExtraCommand.empty_extra_messages(_event)
        EventHandler.kpti_transition_active = False
        ExecAsm.queued_signals = {thread: sig for thread, sig in ExecAsm.queued_signals.items() if thread.is_valid()}
        for context in list(ExecAsm.stop_reasons):
            if not context.is_valid() or context == _event.inferior or getattr(context, "inferior", None) == _event.inferior:
                ExecAsm.stop_reasons.pop(context, None)
        return

    @staticmethod
    def memchanged_handler(_event):
        """GDB event handler for mem changes cases."""
        Cache.reset_gef_caches()
        return

    @staticmethod
    def regchanged_handler(_event):
        """GDB event handler for reg changes cases."""
        Cache.reset_gef_caches()
        return

    @staticmethod
    def get_handlers():
        from gef.commands.debugging.context import ContextRegistersCommand
        update_inferior_call = getattr(ContextRegistersCommand, "update_inferior_call", None)
        if update_inferior_call is None:
            update_inferior_call = _update_inferior_call
        handlers = [
            ("stop", EventHandler.hook_stop_handler),
            ("new_objfile", EventHandler.new_objfile_handler),
            ("free_objfile", EventHandler.del_objfile_handler),
            ("clear_objfiles", EventHandler.del_objfile_handler),
            ("exited", EventHandler.exit_handler),
            ("gdb_exiting", EventHandler.gdb_exiting_handler),
            ("connection_removed", EventHandler.connection_removed_handler),
            ("new_thread", EventHandler.detect_target_handler),
            ("memory_changed", EventHandler.state_changed_handler),
            ("register_changed", EventHandler.state_changed_handler),
            ("inferior_call", update_inferior_call),
            ("inferior_call", EventHandler.inferior_call_handler),
        ]
        if hasattr(gdb.events, "selected_context"):
            handlers.extend([
                ("selected_context", EventHandler.selected_context_handler),
                ("new_thread", EventHandler.new_thread_handler),
            ])
        return handlers

    @staticmethod
    def connect():
        EventHandler.set_continue_hooks(True)
        for name, handler in EventHandler.get_handlers():
            registry = getattr(gdb.events, name, None)
            if registry is not None:
                registry.connect(handler)
        if hasattr(gdb.events, "selected_context"):
            EventHandler.update_continue_hooks()
        return

    @staticmethod
    def set_continue_hooks(enabled):
        from gef.commands.debugging.context import ContextExtraCommand, ContextRegistersCommand
        if enabled == EventHandler.continue_hooks_enabled:
            return

        handlers = (
            ContextRegistersCommand.update_registers,
            ContextExtraCommand.empty_extra_messages,
            EventHandler.continue_handler,
        )
        if enabled:
            hook = EventHooking.gef_on_continue_hook
        else:
            hook = EventHooking.gef_on_continue_unhook
        for handler in handlers:
            hook(handler)
        EventHandler.continue_hooks_enabled = enabled
        return

    @staticmethod
    def update_continue_hooks():
        return EventHandler.set_continue_hooks(gdb.selected_thread() is not None)

    @staticmethod
    def del_objfile_handler(_event):
        from gef.core.utils import GefUtil
        """GDB event handler for removed object file cases.
        `remove-symbol-file`, an actual shared library unload and `file` replacing the whole
        symbol file set stale the same caches as loading a new one does."""
        progspace = getattr(_event, "progspace", None)
        if progspace is not None and not progspace.objfiles():
            GefUtil.clear_user_bases(progspace=progspace)
        Cache.reset_gef_caches(new_objfile=True)
        return

    @staticmethod
    def gdb_exiting_handler(event):
        """Stop QEMU children launched through a pipe before GDB waits for them."""
        for inferior in gdb.inferiors():
            connection = inferior.connection
            if connection is None or connection.type not in ("remote", "extended-remote"):
                continue
            if not (connection.details or "").lstrip().startswith("|"):
                continue
            if inferior != gdb.selected_inferior():
                gdb.execute("inferior {:d}".format(inferior.num), to_string=True)
            Cache.reset_gef_caches(all=True)
            EventHandler.track_qemu_pipe()
            if connection.num not in EventHandler.qemu_pipe_pids:
                continue
            try:
                gdb.execute("kill", to_string=True)
            except gdb.error:
                pass
        return

    @staticmethod
    def connection_removed_handler(_event):
        from gef.commands.memory.patch import PatchCommand
        from gef.core.kernel import KernelVersion
        from gef.core.utils import GefUtil
        """GDB event handler for removed target connections."""
        child = EventHandler.qemu_pipe_pids.pop(_event.connection.num, None)
        if child is not None:
            import signal
            pid, started = child
            try:
                current = open("/proc/{:d}/stat".format(pid)).read().rsplit(")", 1)[1].split()[19]
                if current == started:
                    os.kill(pid, signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
        PatchCommand.invalidate_history(connection_num=_event.connection.num)
        KernelVersion.clear_override(connection_num=_event.connection.num)
        GefUtil.clear_user_bases(connection_num=_event.connection.num)
        Cache.reset_gef_caches(all=True)
        return

    @staticmethod
    def state_changed_handler(_event):
        """Invalidate caches after memory or register changes."""
        Cache.reset_gef_caches()
        return

    @staticmethod
    def selected_context_handler(_event):
        """Enable continue handlers only when the selected inferior has a thread."""
        from gef.commands.debugging.context import ContextCommand
        auto_switch = ContextCommand.__dict__.get("i386_auto_switch")
        if isinstance(auto_switch, staticmethod):
            ContextCommand.i386_auto_switch()
        return EventHandler.update_continue_hooks()

    @staticmethod
    def new_thread_handler(_event):
        gdb.post_event(EventHandler.update_continue_hooks)
        return

    @staticmethod
    def detect_target_handler(_event):
        from gef.core.qemu import QemuMonitor
        if EventHandler.__gef_check_target_once__:
            EventHandler.__gef_check_target_once__ = False
            if gdb.selected_thread() is not None:
                return
            for name in (
                "set_mips_architecture", "set_ppc_endian", "set_s390x_endian",
                "set_loongarch_architecture", "set_sparc64_architecture",
                "set_sparc32_architecture",
            ):
                handler = getattr(QemuMonitor, name, None)
                if handler is not None:
                    handler()
        return

    @staticmethod
    def track_qemu_pipe():
        from gef.core.process import Pid, is_qemu_system
        inferior = gdb.selected_inferior()
        connection = getattr(inferior, "connection", None)
        if connection is None or connection.type not in ("remote", "extended-remote"):
            return
        if connection.num in EventHandler.qemu_pipe_pids:
            return
        if not (connection.details or "").lstrip().startswith("|") or not is_qemu_system():
            return
        qemu_pid = pid = Pid.get_pid()
        while pid and pid != os.getpid():
            try:
                status = open("/proc/{:d}/status".format(pid), errors="backslashreplace").read()
            except OSError:
                return
            parent = re.search(r"^PPid:\s+(\d+)$", status, re.MULTILINE)
            if parent:
                pid = int(parent.group(1))
            else:
                pid = None
        if pid == os.getpid():
            try:
                started = open("/proc/{:d}/stat".format(qemu_pid)).read().rsplit(")", 1)[1].split()[19]
            except OSError:
                return
            EventHandler.qemu_pipe_pids[connection.num] = (qemu_pid, started)
        return

    @staticmethod
    def should_show_stop_context(event):
        if EventHandler.kpti_transition_active:
            return False
        if isinstance(event, gdb.BreakpointEvent):
            for bp in event.breakpoints:
                if not bp.is_valid():
                    return True
                if not bp.commands:
                    return True
                if not bp.commands.startswith("silent"):
                    return True
            return False
        return True

    @staticmethod
    def inferior_call_handler(event):
        if isinstance(event, gdb.InferiorCallPostEvent):
            Cache.reset_gef_caches()
        return

    @staticmethod
    def disconnect():
        EventHandler.set_continue_hooks(False)
        for name, handler in EventHandler.get_handlers():
            registry = getattr(gdb.events, name, None)
            if registry is not None:
                registry.disconnect(handler)
        return


class EventHooking:
    """A collection of utility functions that hook up specified events."""

    @staticmethod
    @contextlib.contextmanager
    def temporary(event_name, callback, once=False):
        registry = getattr(gdb.events, event_name, None)
        if registry is None:
            warn("GDB events cannot be set: {:s}".format(event_name))
            yield
            return

        connected = True

        def dispatch(event):
            nonlocal connected
            if once:
                registry.disconnect(dispatch)
                connected = False
            callback(event)
            return

        registry.connect(dispatch)
        try:
            yield
        finally:
            if connected:
                registry.disconnect(dispatch)
        return

    @staticmethod
    @only_if_events_supported("cont")
    def gef_on_continue_hook(func):
        return gdb.events.cont.connect(func)

    @staticmethod
    @only_if_events_supported("cont")
    def gef_on_continue_unhook(func):
        return gdb.events.cont.disconnect(func)

    @staticmethod
    @only_if_events_supported("stop")
    def gef_on_stop_hook(func):
        return gdb.events.stop.connect(func)

    @staticmethod
    @only_if_events_supported("stop")
    def gef_on_stop_unhook(func):
        return gdb.events.stop.disconnect(func)

    @staticmethod
    @only_if_events_supported("exited")
    def gef_on_exit_hook(func):
        return gdb.events.exited.connect(func)

    @staticmethod
    @only_if_events_supported("exited")
    def gef_on_exit_unhook(func):
        return gdb.events.exited.disconnect(func)

    @staticmethod
    @only_if_events_supported("new_objfile")
    def gef_on_new_hook(func):
        return gdb.events.new_objfile.connect(func)

    @staticmethod
    @only_if_events_supported("new_objfile")
    def gef_on_new_unhook(func):
        return gdb.events.new_objfile.disconnect(func)

    @staticmethod
    @only_if_events_supported("memory_changed")
    def gef_on_memchanged_hook(func):
        return gdb.events.memory_changed.connect(func)

    @staticmethod
    @only_if_events_supported("memory_changed")
    def gef_on_memchanged_unhook(func):
        return gdb.events.memory_changed.disconnect(func)

    @staticmethod
    @only_if_events_supported("register_changed")
    def gef_on_regchanged_hook(func):
        return gdb.events.register_changed.connect(func)

    @staticmethod
    @only_if_events_supported("register_changed")
    def gef_on_regchanged_unhook(func):
        return gdb.events.register_changed.disconnect(func)
