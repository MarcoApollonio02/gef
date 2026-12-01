"""Focused parity checks for kernel trace/allocation breakpoint ownership."""

import inspect
import sys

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

# Every temporary breakpoint family is explicitly owner-scoped in pinned upstream.
for cls_name in (
    "CallUsermodehelperSetupBreakpoint",
    "ThunkBreakpoint",
    "KtraceBreakpoint",
    "KtraceRetBreakpoint",
):
    source = inspect.getsource(getattr(dynamic, cls_name))
    assert "owner" in source, "{} is not owner-scoped".format(cls_name)

for cls_name in ("KernelWatchBreakpoint", "KernelWatchRetBreakpoint"):
    source = inspect.getsource(getattr(dynamic, cls_name))
    assert "watcher" in source, "{} is not watcher-scoped".format(cls_name)

for cls_name in ("KmallocRetBreakpoint", "AllocPagesRetBreakpoint"):
    source = inspect.getsource(getattr(dynamic, cls_name))
    assert "owner=self.option" in source, "{} cleanup is not option-owner scoped".format(cls_name)

# The changed commands must bound breakpoint lifetime with owner cleanup.
for cls_name in (
    "UsermodehelperTracerCommand",
    "ThunkTracerCommand",
    "KmallocTracerCommand",
    "KernelTraceCommand",
):
    source = inspect.getsource(getattr(dynamic, cls_name))
    assert "finally:" in source
    assert "GefUtil.delete_breakpoints(" in source

assert "GefUtil.delete_breakpoints(option_info" in inspect.getsource(dynamic.KmallocTracerCommand)

print("UPSTREAM KERNEL MEMORY 18D1 PASS")
