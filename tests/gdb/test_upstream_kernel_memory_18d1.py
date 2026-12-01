"""Focused parity checks for kernel trace/allocation breakpoint ownership."""

import sys
from types import SimpleNamespace

sys.path.insert(0, ".")

from gef import *  # noqa: F401,F403

Gef.main()

from gef.commands.kernel import dynamic


EXPECTED = {
    "AllocPagesBreakpoint",
    "AllocPagesRetBreakpoint",
    "CallUsermodehelperSetupBreakpoint",
    "FreePagesBreakpoint",
    "KernelTraceCommand",
    "KernelWatchBreakpoint",
    "KernelWatchRetBreakpoint",
    "KfreeBreakpoint",
    "KmallocAllocatedByCommand",
    "KmallocAllocatedBy_UserlandHardwareBreakpoint",
    "KmallocBreakpoint",
    "KmallocRetBreakpoint",
    "KmallocTracerCommand",
    "KtraceBreakpoint",
    "KtraceRetBreakpoint",
    "ThunkBreakpoint",
    "ThunkTracerCommand",
    "UsermodehelperTracerCommand",
}

missing = sorted(name for name in EXPECTED if not hasattr(dynamic, name))
assert not missing, "missing Task 18D1 classes: {!r}".format(missing)

def patch(obj, name, value, undo):
    old = getattr(obj, name)
    setattr(obj, name, value)
    undo.append((obj, name, old))


def unwrap(func):
    while hasattr(func, "__wrapped__"):
        func = func.__wrapped__
    return func


undo = []
try:
    # Compatibility bridge for the D2/D3 watch families delegates to canonical helpers.
    sentinel = object()
    patch(dynamic.Kernel, "get_return_address", staticmethod(lambda: 0x1234), undo)
    patch(dynamic.Kernel, "get_ith_parameter", staticmethod(lambda index: ("arg", index + 10)), undo)
    patch(dynamic.KernelAllocTracer, "get_task", staticmethod(lambda: (0xAA, "task")), undo)
    patch(dynamic.KernelAllocTracer, "virt2name_and_size", staticmethod(lambda addr: ("cache", addr)), undo)
    patch(dynamic.KernelAllocTracer, "get_kmalloc_kfree_syms", staticmethod(lambda: sentinel), undo)
    patch(dynamic.KernelAllocTracerOutput, "print_backtrace", staticmethod(lambda enabled: enabled), undo)
    assert dynamic.KmallocTracerCommand.get_return_address() == 0x1234
    assert dynamic.KmallocTracerCommand.get_ith_parameter(2) == 12
    assert dynamic.KmallocTracerCommand.get_task() == (0xAA, "task")
    assert dynamic.KmallocTracerCommand.virt2name_and_size(7) == ("cache", 7)
    assert dynamic.KmallocTracerCommand.get_kmalloc_kfree_syms() is sentinel
    assert dynamic.KmallocTracerCommand.print_backtrace(True) is True

    # Disabled cleanup is owner-filtered: only the disabled owned matching class is deleted.
    def fake_init(self, enabled):
        self.enabled = enabled
        self.deleted = False

    def fake_delete(self):
        self.deleted = True

    breakpoint_double = type("KmallocRetBreakpoint", (), {"__init__": fake_init, "delete": fake_delete})
    disabled = breakpoint_double(False)
    enabled = breakpoint_double(True)
    other = SimpleNamespace(enabled=False, deleted=False)
    other.delete = lambda: setattr(other, "deleted", True)
    patch(dynamic.GefUtil, "get_owned_breakpoints", staticmethod(lambda owner: [disabled, enabled, other]), undo)
    dynamic.KmallocTracerCommand.clear_disabled_breakpoints("KmallocRetBreakpoint", owner=sentinel)
    assert disabled.deleted
    assert not enabled.deleted
    assert not other.deleted

    # Return breakpoints remain live for a nonmatching call context and retire on a match.
    patch(dynamic.Kernel, "get_call_context", staticmethod(lambda task, at_return=False: "other"), undo)
    patch(dynamic.KernelAllocTracer, "get_task", staticmethod(lambda: (0xAA, "task")), undo)
    fake_ret = SimpleNamespace(call_context="match", enabled=True)
    assert dynamic.KmallocRetBreakpoint.stop(fake_ret) is False
    assert fake_ret.enabled
    patch(dynamic.Kernel, "get_call_context", staticmethod(lambda task, at_return=False: "match"), undo)
    patch(dynamic.AddressUtil, "parse_address", staticmethod(lambda reg: 0), undo)
    patch(dynamic.runtime, "current_arch", SimpleNamespace(return_register="$ret"), undo)
    patch(dynamic.Color, "colorify_hex", staticmethod(lambda value, setting: str(value)), undo)
    patch(dynamic.Color, "boldify", staticmethod(lambda value: value), undo)
    patch(dynamic.Config, "get", staticmethod(lambda key: ""), undo)
    patch(dynamic.KernelAllocTracerOutput, "print_backtrace", staticmethod(lambda enabled: None), undo)
    patch(dynamic.KernelAllocTracerOutput, "dump_chunk", staticmethod(lambda enabled, addr: None), undo)
    fake_ret.size = 8
    fake_ret.sym = "kmalloc"
    fake_ret.option = SimpleNamespace(filter=[], backtrace=False, dump_chunk=False)
    fake_ret.extra = None
    assert dynamic.KmallocRetBreakpoint.stop(fake_ret) is False
    assert not fake_ret.enabled

    # Command exceptions still clean every breakpoint owned by the command.
    deleted = []
    patch(dynamic.Ksym, "get_kallsyms", staticmethod(lambda: ([(0x1000, "target", "t")], None)), undo)
    patch(dynamic, "is_x86_32", lambda: False, undo)
    patch(dynamic, "KtraceBreakpoint", lambda addr, name, owner, asmlinkage: sentinel, undo)
    patch(dynamic.gdb, "execute", lambda command: (_ for _ in ()).throw(RuntimeError("stop")), undo)
    patch(dynamic.GefUtil, "delete_breakpoints", staticmethod(lambda owner, report_pending=False: deleted.append(owner)), undo)
    command = SimpleNamespace()
    command.call_ids = None
    try:
        unwrap(dynamic.KernelTraceCommand.do_invoke)(command, SimpleNamespace(function=["target"], asmlinkage=False))
        raise AssertionError("command exception was not propagated")
    except RuntimeError as exc:
        assert str(exc) == "stop"
    assert deleted == [command]
finally:
    for obj, name, old in reversed(undo):
        setattr(obj, name, old)

print("UPSTREAM KERNEL MEMORY 18D1 PASS")
