#!/usr/bin/env python3
"""Focused upstream procfs, cgroup, and binder reader checks."""

import os
import sys
import traceback

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402,F401

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel, runtime  # noqa: E402

Gef.main()


class FakeArch:
    arch = "X86"
    mode = "64"
    ptrsize = 8


runtime.set_current_arch(FakeArch())


def test_procfs_list_reader_rejects_cycle_and_unreadable_child():
    reader = kernel.KernelProcfs()
    reader.layout = {"subdir": 0x10, "sibling": 0x20, "link": "list"}
    original_read = kernel.read_int_from_memory
    original_valid = kernel.is_valid_addr
    links = {0x1010: 0x2000, 0x2020: 0x3000, 0x3020: 0x2000}
    kernel.read_int_from_memory = lambda address, safe=False: links.get(address)
    kernel.is_valid_addr = lambda address: address in (0x2000, 0x3000)
    try:
        assert reader.read_children(0x1000) == ([0x2000, 0x3000], True)
        links[0x2020] = 0x4000
        assert reader.read_children(0x1000) == ([0x2000], True)
    finally:
        kernel.read_int_from_memory = original_read
        kernel.is_valid_addr = original_valid


def test_cgroup_tree_rejects_cycle_and_bad_parent():
    reader = kernel.KernelCgroup()
    reader.layout = {"cgrp_children": 0x20, "cgrp_parent": 0x18}
    reader.paths = {}
    reader.warnings = []
    reader.MAX_CGROUPS = 8
    reader.get_children = lambda cgroup: {0x1000: [0x2000, 0x3000], 0x2000: [0x1000], 0x3000: []}[cgroup]
    reader.get_cgroup_name = lambda cgroup: {0x2000: "ok", 0x3000: "bad", 0x1000: "root"}[cgroup]
    original_read = kernel.read_int_from_memory
    parents = {0x2018: 0x1000, 0x3018: 0x9999, 0x1018: 0x2000}
    kernel.read_int_from_memory = lambda address, safe=False: parents.get(address)
    hierarchy = {"cgroups": []}
    try:
        reader.walk_tree(hierarchy, 0x1000, None, 0, "/", "/", "")
    finally:
        kernel.read_int_from_memory = original_read
    assert [entry["cgroup"] for entry in hierarchy["cgroups"]] == [0x1000, 0x2000]
    assert len(reader.warnings) == 2
    assert all("not linked consistently" in warning for warning in reader.warnings)


def test_cgroup_deep_tree_is_iterative_and_preserves_sibling_order():
    reader = kernel.KernelCgroup()
    reader.layout = {"cgrp_children": 0x20, "cgrp_parent": 0x18}
    reader.paths = {}
    reader.warnings = []
    reader.MAX_CGROUPS = 0x1000
    depth = 2000
    root = 0x1000
    chain = [root + index * 0x100 for index in range(depth + 1)]
    children = {node: [chain[index + 1]] for index, node in enumerate(chain[:-1])}
    children[chain[-1]] = []
    children[root] = [chain[1], 0x900000, 0x800000]
    children[0x800000] = []
    children[0x900000] = []
    parents = {child + 0x18: parent for parent, items in children.items() for child in items}
    names = {node: "n{:04d}".format(index) for index, node in enumerate(chain)}
    names.update({0x800000: "aaa", 0x900000: "zzz"})
    reader.get_children = lambda cgroup: children[cgroup]
    reader.get_cgroup_name = lambda cgroup: names[cgroup]
    original_read = kernel.read_int_from_memory
    kernel.read_int_from_memory = lambda address, safe=False: parents.get(address)
    hierarchy = {"cgroups": []}
    try:
        reader.walk_tree(hierarchy, root, None, 0, "/", "/", "")
    finally:
        kernel.read_int_from_memory = original_read
    visited = [entry["cgroup"] for entry in hierarchy["cgroups"]]
    assert len(visited) == depth + 3
    assert visited[:3] == [root, 0x800000, chain[1]]
    assert visited[-1] == 0x900000
    assert reader.warnings == []

    reader.paths = {}
    reader.warnings = []
    reader.MAX_CGROUPS = 3
    hierarchy = {"cgroups": []}
    kernel.read_int_from_memory = lambda address, safe=False: parents.get(address)
    try:
        reader.walk_tree(hierarchy, root, None, 0, "/", "/", "")
    finally:
        kernel.read_int_from_memory = original_read
    assert [entry["cgroup"] for entry in hierarchy["cgroups"]] == [root, 0x800000, chain[1]]
    assert reader.warnings == ["Stopped at the cgroup limit (0x3)"]


def test_binder_hlist_is_bounded_and_cycle_safe():
    reader = kernel.KernelBinder()
    reader.MAX_ITEMS = 3
    original_read = kernel.read_int_from_memory
    links = {0x8000: 0x9000, 0x9000: 0x9010, 0x9010: 0x9020, 0x9020: 0x9030}
    kernel.read_int_from_memory = lambda address, safe=False: links.get(address)
    try:
        assert reader.read_hlist(0x8000) == [0x9000, 0x9010, 0x9020]
        reader.MAX_ITEMS = 8
        links[0x9020] = 0x9000
        assert reader.read_hlist(0x8000) == [0x9000, 0x9010, 0x9020]
    finally:
        kernel.read_int_from_memory = original_read


def test_procfs_and_binder_rbtree_reads_are_bounded():
    original_tree = kernel.KernelRBTree
    limits = []

    class FakeTree:
        def __init__(self, _root):
            self.broken = {}

        def parse(self, limit=None):
            limits.append(limit)
            return [0x2100]

    kernel.KernelRBTree = FakeTree
    try:
        procfs = kernel.KernelProcfs()
        procfs.MAX_ENTRIES = 7
        procfs.layout = {"subdir": 0x10, "sibling": 0x100, "link": "rb"}
        assert procfs.read_children(0x1000) == ([0x2000], False)

        binder = kernel.KernelBinder()
        binder.MAX_ITEMS = 5
        original_read = kernel.read_int_from_memory
        kernel.read_int_from_memory = lambda address, safe=False: 0x8000
        try:
            assert binder.read_tree(0x8000, 0x20, 0x10) == [0x2100]
        finally:
            kernel.read_int_from_memory = original_read
    finally:
        kernel.KernelRBTree = original_tree
    assert limits == [7, 5]


try:
    test_procfs_list_reader_rejects_cycle_and_unreadable_child()
    test_cgroup_tree_rejects_cycle_and_bad_parent()
    test_cgroup_deep_tree_is_iterative_and_preserves_sibling_order()
    test_binder_hlist_is_bounded_and_cycle_safe()
    test_procfs_and_binder_rbtree_reads_are_bounded()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM KERNEL 7H3 FAIL: {}".format(exc))
    gdb.execute("quit 1")
print("UPSTREAM KERNEL 7H3 PASS")
gdb.execute("quit 0")
