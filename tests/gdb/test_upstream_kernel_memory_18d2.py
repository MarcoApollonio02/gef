"""Focused behavioral parity checks for the kernel page-watch family."""

import sys
from types import SimpleNamespace

sys.path.insert(0, ".")

from gef import *  # noqa: F401,F403

Gef.main()

from gef.commands.kernel import dynamic


EXPECTED = {
    "KpageWatchAllocBreakpoint",
    "KpageWatchAllocBulkBreakpoint",
    "KpageWatchAllocBulkRetBreakpoint",
    "KpageWatchAllocRetBreakpoint",
    "KpageWatchBatchFreeBreakpoint",
    "KpageWatchCommand",
    "KpageWatchFreeBreakpoint",
    "KpageWatchSlabBreakpoint",
    "KpageWatchSlabFreeBreakpoint",
    "KpageWatchSlabRetBreakpoint",
}

missing = sorted(name for name in EXPECTED if not hasattr(dynamic, name))
assert not missing, "missing Task 18D2 classes: {!r}".format(missing)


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
    # Page-watch hooks use the common owner-aware bases and canonical tuple-valued
    # kernel argument helper. Entry hooks start disabled until setup is complete.
    assert issubclass(dynamic.KpageWatchAllocBreakpoint, dynamic.KernelWatchBreakpoint)
    assert issubclass(dynamic.KpageWatchAllocRetBreakpoint, dynamic.KernelWatchRetBreakpoint)
    created = []
    patch(dynamic.KernelAllocTracer, "get_task", staticmethod(lambda: (0xAA, "task")), undo)
    patch(dynamic.Kernel, "get_ith_parameter", staticmethod(lambda index: ("arg{}".format(index), 0x20 + index)), undo)
    patch(dynamic.Kernel, "get_return_address", staticmethod(lambda: 0x4444), undo)
    patch(dynamic.GefUtil, "is_nested_call", staticmethod(lambda owner, names, task: False), undo)
    patch(dynamic, "is_riscv", lambda: False, undo)
    patch(dynamic, "KpageWatchAllocRetBreakpoint", lambda *args: created.append(args), undo)
    alloc = SimpleNamespace(index_of_order_arg=2, sym="alloc_pages", watcher=object())
    assert dynamic.KpageWatchAllocBreakpoint.stop(alloc) is False
    assert created == [(0x4444, "alloc_pages", 0x22, 0x4444, 0xAA, alloc.watcher)]

    # Nested hooked free paths are suppressed so one physical free produces one event.
    recorded = []
    watcher = SimpleNamespace(record=lambda *args, **kwargs: recorded.append((args, kwargs)) or True)
    patch(dynamic.KernelAllocTracer, "is_called_from_hooks", staticmethod(lambda caller, owner, names, current: True), undo)
    free = SimpleNamespace(index_of_page_arg=0, index_of_order_arg=1, sym="free_pages", watcher=watcher)
    assert dynamic.KpageWatchFreeBreakpoint.stop(free) is False
    assert recorded == []

    # Bulk returns ignore pages present at entry, report only newly allocated pages,
    # and retire themselves only when the matching call context returns.
    patch(dynamic.Kernel, "get_call_context", staticmethod(lambda task, at_return=False: "match"), undo)
    bulk_events = []
    bulk_watcher = SimpleNamespace(
        watched_pages_in_bulk=lambda page_list, page_array, count: [0x1000, 0x2000],
        record=lambda *args, **kwargs: bulk_events.append((args, kwargs)) or False,
    )
    bulk_ret = SimpleNamespace(
        call_context="match", enabled=True, page_list=0, page_array=0x9000,
        nr_pages=2, pages_at_entry=[0x1000], watcher=bulk_watcher,
        sym="alloc_pages_bulk", caller_pc=0x5555,
    )
    assert dynamic.KpageWatchAllocBulkRetBreakpoint.stop(bulk_ret) is False
    assert not bulk_ret.enabled
    assert bulk_events == [(('alloc', 'alloc_pages_bulk', 0x2000), {'order': 0, 'caller_pc': 0x5555})]

    # Command setup registers each allocator/free/slab/batch hook and always cleans
    # owner breakpoints if continuing raises.
    hooks = []
    deleted = []
    sentinel_bp = SimpleNamespace(enabled=False)
    patch(dynamic.Kernel, "version", staticmethod(lambda: "6.13"), undo)
    patch(dynamic.Kernel, "get_slab_type", staticmethod(lambda: "SLUB"), undo)
    patch(dynamic.KernelAddressHeuristicFinder, "consts", staticmethod(lambda: SimpleNamespace(PAGE_SHIFT=12, sizeof_struct_page=64)), undo)
    patch(dynamic.Kernel, "phys2page", staticmethod(lambda phys: 0xA000 + (phys >> 12) * 64), undo)
    patch(dynamic.KernelPage, "get_direct_map_virt", staticmethod(lambda page, phys: 0xFFFF0000 + phys), undo)
    patch(dynamic.KernelAllocTracer, "get_kmem_cache_name_offset", staticmethod(lambda allocator: 8), undo)
    patch(dynamic.KernelAllocTracer, "get_page_alloc_syms", staticmethod(lambda version: [("alloc", 1)]), undo)
    patch(dynamic.KernelAllocTracer, "get_page_bulk_alloc_syms", staticmethod(lambda version: ("bulk", True)), undo)
    patch(dynamic.KernelAllocTracer, "get_page_free_syms", staticmethod(lambda version: [("free", 0, 1)]), undo)
    patch(dynamic.KernelAllocTracer, "get_slab_page_syms", staticmethod(lambda allocator, version: ({"slab_alloc": "page"}, {"slab_free": "page"})), undo)
    patch(dynamic.KernelAllocTracer, "get_page_batch_free_syms", staticmethod(lambda version: ("batch", "folio_batch")), undo)
    patch(dynamic.KernelAllocTracer, "first_resolvable", staticmethod(lambda syms, match=None: (next(iter(syms)), 0x7000)), undo)
    patch(dynamic.Ksym, "get_addr", staticmethod(lambda sym: 0x6000), undo)
    for name in (
        "KpageWatchAllocBreakpoint", "KpageWatchAllocBulkBreakpoint", "KpageWatchFreeBreakpoint",
        "KpageWatchSlabBreakpoint", "KpageWatchSlabFreeBreakpoint", "KpageWatchBatchFreeBreakpoint",
    ):
        patch(dynamic, name, lambda *args, _name=name: hooks.append((_name, args)) or sentinel_bp, undo)
    patch(dynamic.gdb, "execute", lambda command: (_ for _ in ()).throw(RuntimeError("stop")), undo)
    patch(dynamic.GefUtil, "delete_breakpoints", staticmethod(lambda owner, report_pending=False: deleted.append((owner, report_pending))), undo)
    command = SimpleNamespace()
    args = SimpleNamespace(pfn=[3], page=[], address=[], stop_on_reuse=False, backtrace=False)
    try:
        unwrap(dynamic.KpageWatchCommand.do_invoke)(command, args)
        raise AssertionError("continue exception was not propagated")
    except RuntimeError as exc:
        assert str(exc) == "stop"
    assert [name for name, _args in hooks] == [
        "KpageWatchAllocBreakpoint", "KpageWatchAllocBulkBreakpoint", "KpageWatchFreeBreakpoint",
        "KpageWatchSlabBreakpoint", "KpageWatchSlabFreeBreakpoint", "KpageWatchBatchFreeBreakpoint",
    ]
    assert sentinel_bp.enabled
    assert deleted == [(command, True)]
finally:
    for obj, name, old in reversed(undo):
        setattr(obj, name, old)

print("UPSTREAM KERNEL MEMORY 18D2 PASS")
