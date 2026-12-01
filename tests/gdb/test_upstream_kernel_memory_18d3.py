"""Focused behavioral parity checks for the kernel UAF-watch family."""

import sys
from types import SimpleNamespace

sys.path.insert(0, ".")

from gef import *  # noqa: F401,F403

Gef.main()

from gef.commands.kernel import dynamic


EXPECTED = {
    "KuafWatchAllocBreakpoint",
    "KuafWatchAllocRetBreakpoint",
    "KuafWatchBulkAllocBreakpoint",
    "KuafWatchBulkAllocRetBreakpoint",
    "KuafWatchBulkFreeBreakpoint",
    "KuafWatchCommand",
    "KuafWatchFreeBreakpoint",
}

missing = sorted(name for name in EXPECTED if not hasattr(dynamic, name))
assert not missing, "missing Task 18D3 classes: {!r}".format(missing)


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
    assert issubclass(dynamic.KuafWatchAllocBreakpoint, dynamic.KernelWatchBreakpoint)
    assert not hasattr(dynamic.KmallocTracerCommand, "get_return_address")

    created = []
    patch(dynamic.KernelAllocTracer, "get_task", staticmethod(lambda: (0xAA, "task")), undo)
    patch(dynamic.GefUtil, "is_nested_call", staticmethod(lambda owner, names, task: False), undo)
    patch(dynamic.Kernel, "get_return_address", staticmethod(lambda: 0x4444), undo)
    patch(dynamic.Kernel, "get_ith_parameter", staticmethod(lambda index: ("arg", 0x1000)), undo)
    patch(dynamic, "KuafWatchAllocRetBreakpoint", lambda *args: created.append(args), undo)
    watcher = SimpleNamespace()
    alloc = SimpleNamespace(sym="krealloc", watcher=watcher)
    assert dynamic.KuafWatchAllocBreakpoint.stop(alloc) is False
    assert created == [(0x4444, "krealloc", 0x4444, 0xAA, 0x1000, watcher)]
    obj, name, old = undo.pop()
    setattr(obj, name, old)

    # A return breakpoint is bounded to its entry context and suppresses krealloc
    # when the allocator returns the unchanged old object.
    patch(dynamic.Kernel, "get_call_context", staticmethod(lambda task, at_return=False: "match"), undo)
    patch(dynamic.AddressUtil, "parse_address", staticmethod(lambda register: 0xAB001000), undo)
    dynamic.runtime.current_arch = SimpleNamespace(return_register="$ret", ptrsize=8)
    handled = []
    ret_watcher = SimpleNamespace(
        reset_tag=lambda address: address & 0xFFFFFF,
        handle_alloc=lambda *args: handled.append(args) or True,
    )
    ret = SimpleNamespace(
        call_context="match", enabled=True, old=0x1000, watcher=ret_watcher,
        sym="krealloc", caller_pc=0x4444,
    )
    assert dynamic.KuafWatchAllocRetBreakpoint.stop(ret) is False
    assert not ret.enabled
    assert handled == []

    # Bulk returns read in bounded chunks, normalize tags before filtering, and
    # report only non-null watched objects.
    reads = []
    bulk_events = []
    patch(dynamic.Kernel, "version", staticmethod(lambda: "7.2"), undo)
    patch(dynamic.AddressUtil, "parse_address", staticmethod(lambda register: 1), undo)
    patch(dynamic, "read_memory", lambda address, size: reads.append((address, size)) or bytes(size), undo)
    patch(dynamic, "slice_unpack", lambda data, ptrsize: [0xAB001000, 0], undo)
    bulk_watcher = SimpleNamespace(
        cache_name=None,
        watched={0x1000: "cache"},
        reset_tag=lambda address: address & 0xFFFFFF,
        handle_alloc=lambda *args: bulk_events.append(args) or True,
    )
    bulk = SimpleNamespace(
        call_context="match", enabled=True, size=300, objects=0x8000,
        watcher=bulk_watcher, sym="kmem_cache_alloc_bulk", caller_pc=0x5555,
    )
    assert dynamic.KuafWatchBulkAllocRetBreakpoint.stop(bulk) is True
    assert reads == [(0x8000, 2048), (0x8800, 352)]
    assert bulk_events == [(0xAB001000, "kmem_cache_alloc_bulk", 0x5555)] * 2
    assert not bulk.enabled

    # Free events normalize tags and preserve RCU as a distinct lifecycle tag.
    events = []
    command = SimpleNamespace(
        cache_name=None, watched={0x1000: "cache"}, freed_slots=set(),
        reset_tag=lambda address: address & 0xFFFFFF,
        emit_event=lambda *args: events.append(args),
    )
    assert dynamic.KuafWatchCommand.handle_free(command, 0xAB001000, "kvfree_call_rcu", 0x7777, "RCU") is False
    assert command.freed_slots == {0x1000}
    assert events == [("RCU", 0x1000, "cache", 0x7777, "kvfree_call_rcu")]

    # Setup includes scalar alloc/free, bulk alloc/free, version-gated sheaf/RCU
    # hooks, and cleans every owner breakpoint when continuing exits.
    hooks = []
    deleted = []
    sentinel_bp = SimpleNamespace(enabled=False)
    patch(dynamic.Kernel, "version", staticmethod(lambda: "6.18"), undo)
    patch(dynamic.Kernel, "get_slab_type", staticmethod(lambda: "SLUB"), undo)
    patch(dynamic.KernelAllocTracer, "get_offset_pid", staticmethod(lambda: 4), undo)
    patch(dynamic.Kernel, "get_slab_caches", staticmethod(lambda names: (None, [0x9000])), undo)
    patch(dynamic.KernelAllocTracer, "get_kmalloc_kfree_syms", staticmethod(lambda: ([['kmalloc', 0]], [['kfree', 0]])), undo)
    patch(dynamic.Ksym, "get_addr", staticmethod(lambda sym: 0x6000), undo)
    for name in ("KuafWatchAllocBreakpoint", "KuafWatchBulkAllocBreakpoint", "KuafWatchFreeBreakpoint", "KuafWatchBulkFreeBreakpoint"):
        patch(dynamic, name, lambda *args, _name=name, **kwargs: hooks.append((_name, args, kwargs)) or sentinel_bp, undo)
    patch(dynamic.gdb, "execute", lambda command: (_ for _ in ()).throw(RuntimeError("stop")), undo)
    patch(dynamic.GefUtil, "delete_breakpoints", staticmethod(lambda owner, report_pending=False: deleted.append((owner, report_pending))), undo)
    invoke_command = SimpleNamespace()
    args = SimpleNamespace(cache="kmalloc-64", address=[], stop_on_reuse=False, backtrace=False)
    try:
        unwrap(dynamic.KuafWatchCommand.do_invoke)(invoke_command, args)
        raise AssertionError("continue exception was not propagated")
    except RuntimeError as exc:
        assert str(exc) == "stop"
    assert [name for name, _args, _kwargs in hooks] == [
        "KuafWatchAllocBreakpoint", "KuafWatchAllocBreakpoint",
        "KuafWatchBulkAllocBreakpoint", "KuafWatchBulkAllocBreakpoint",
        "KuafWatchFreeBreakpoint", "KuafWatchFreeBreakpoint", "KuafWatchFreeBreakpoint",
        "KuafWatchBulkFreeBreakpoint",
    ]
    assert hooks[6][2] == {"tag": "RCU"}
    assert sentinel_bp.enabled
    assert deleted == [(invoke_command, True)]
finally:
    for obj, name, old in reversed(undo):
        setattr(obj, name, old)

print("UPSTREAM KERNEL MEMORY 18D3 PASS")
