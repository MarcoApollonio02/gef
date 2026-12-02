#!/usr/bin/env python3
"""Focused upstream module/task/nftables/keyring regression checks."""

import os
import re
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402
from gef.commands import base as command_base  # noqa: E402

Gef.main()


def test_module_name_read_is_bounded_and_kernel_text_lookup_uses_ranges():
    original_cstring = kernel.read_cstring_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        calls = []
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.read_cstring_from_memory = lambda address, max_length=None: (
            calls.append((address, max_length)) or "demo"
        )
        modules = object.__new__(kernel.KernelModule)
        modules.offset_name = 0x18
        assert modules.get_name(0x1000) == "demo"
        assert calls == [(0x1018, 56)]

        layout = type("Layout", (), {"text_base": 0x1000, "text_end": 0x2000})()
        text = kernel.KernelText(layout)
        text.module_text_ranges = [(0x3000, 0x3800, 0x2800, "demo")]
        original_valid = kernel.is_valid_addr
        kernel.is_valid_addr = lambda address: address in (0x1800, 0x3400)
        try:
            assert text.contains(0x1800) is True
            assert text.find_module(0x3400) == "demo"
            assert text.contains(0x4000) is False
        finally:
            kernel.is_valid_addr = original_valid
    finally:
        kernel.read_cstring_from_memory = original_cstring
        kernel.runtime.current_arch = original_arch


def test_task_lookup_interfaces_filter_entries_and_find_pid_safely():
    entries = [(0x1000, 1, "init", 0x5000), (0x2000, 22, "worker", 0x6000)]
    assert kernel.KernelTask.filter_task_entries(
        entries, pid=22, comm_filter=[re.compile("work")], cred_filter=[0x6000]
    ) == [entries[1]]

    original_read32 = kernel.read_int32_from_memory
    original_task_list = kernel.KernelTask.__dict__["get_task_list"]
    try:
        task = object.__new__(kernel.KernelTask)
        task.init_task = 0x1000
        task.offset_tasks = 0x10
        task.offset_pid = 4
        task.enabled = {"threads": False}
        kernel.KernelTask.get_task_list = staticmethod(lambda init_task, offset_tasks: [0x1000, 0x2000])
        kernel.read_int32_from_memory = lambda address, safe=False: {
            0x1004: 1, 0x2004: 22,
        }.get(address)
        assert task.get_task_by_pid(22, safe=True) == 0x2000
        assert task.get_task_by_pid(99, safe=True) is None
    finally:
        kernel.read_int32_from_memory = original_read32
        kernel.KernelTask.get_task_list = original_task_list


def test_task_comm_offset_retries_other_non_x86_cpus():
    original_arm = kernel.is_arm
    original_riscv = kernel.is_riscv
    original_mips = kernel.is_mips
    original_ppc = kernel.is_ppc
    original_s390x = kernel.is_s390x
    original_loongarch64 = kernel.is_loongarch64
    original_sparc32 = kernel.is_sparc32
    original_in_kernel = kernel.is_in_kernel
    original_selected_thread = kernel.gdb.selected_thread
    original_cpu_threads = kernel.KernelPerCpu.__dict__["get_cpu_threads"]
    original_resolver = kernel.KernelTask.__dict__["resolve_offset_comm"]
    original_context_manager = command_base.ContextManager
    selected = object()
    first_cpu = object()
    second_cpu = object()
    entered = []

    class FakeContextManager:
        @staticmethod
        def threads(threads):
            candidates = list(threads)

            class ThreadContext:
                def __enter__(self):
                    entered.extend(candidates)
                    return iter(candidates)

                def __exit__(self, exc_type, exc_value, traceback):
                    return False

            return ThreadContext()

    offsets = iter((None, None, 0x2a0))
    try:
        kernel.is_arm = lambda: True
        kernel.is_riscv = kernel.is_mips = kernel.is_ppc = lambda: False
        kernel.is_s390x = kernel.is_loongarch64 = kernel.is_sparc32 = lambda: False
        kernel.is_in_kernel = lambda: True
        kernel.gdb.selected_thread = lambda: selected
        kernel.KernelPerCpu.get_cpu_threads = staticmethod(
            lambda: [selected, first_cpu, second_cpu]
        )
        kernel.KernelTask.resolve_offset_comm = staticmethod(lambda: next(offsets))
        command_base.ContextManager = FakeContextManager
        assert kernel.KernelTask.resolve_offset_comm_on_any_cpu() == 0x2a0
        assert entered == [first_cpu, second_cpu]
    finally:
        kernel.is_arm = original_arm
        kernel.is_riscv = original_riscv
        kernel.is_mips = original_mips
        kernel.is_ppc = original_ppc
        kernel.is_s390x = original_s390x
        kernel.is_loongarch64 = original_loongarch64
        kernel.is_sparc32 = original_sparc32
        kernel.is_in_kernel = original_in_kernel
        kernel.gdb.selected_thread = original_selected_thread
        kernel.KernelPerCpu.get_cpu_threads = original_cpu_threads
        kernel.KernelTask.resolve_offset_comm = original_resolver
        command_base.ContextManager = original_context_manager


def test_malformed_nftables_and_keyring_inputs_are_rejected():
    nft_set = object.__new__(kernel.KernelNftablesSet)
    nft_set.knft = type("Nft", (), {"read_bytes": staticmethod(lambda *args: b"x")})()
    assert nft_set.read_set_element(0x1000, "hash", 0, 0) is None
    assert nft_set.read_set_element(0x1000, "hash", 0x100, 0) is None

    original_valid = kernel.is_valid_addr
    try:
        kernel.is_valid_addr = lambda address: False
        keyring = object.__new__(kernel.KernelKeyring)
        assert keyring.type_name(0) is None
        assert keyring.type_name(0xdead) is None
        keyring.reset_walk(max_depth=3, max_keys=5)
        assert (keyring.collect_count, keyring.key_limit_reached,
                keyring.depth_limit_reached, keyring.walk_errors) == (0, False, False, [])
    finally:
        kernel.is_valid_addr = original_valid


def test_sysctl_and_nftables_safe_decode_boundaries():
    original_memory = kernel.read_memory
    original_read64 = kernel.read_int64_from_memory
    original_typed = kernel.GefUtil.__dict__["typed_struct"]
    original_field = kernel.GefUtil.__dict__["field_int"]
    original_offsetof = kernel.GefUtil.__dict__["offsetof"]
    try:
        sysctl = object.__new__(kernel.KernelSysctl)
        sysctl.init_net = None
        reads = []
        kernel.read_memory = lambda address, size, safe=False: (
            reads.append((address, size, safe)) or bytes(range(size))
        )
        data = kernel.KernelSysctl.Data(0x100, 0x2000, 0x3000, None, None)
        assert sysctl.decode_value(data, None).startswith("raw:")
        assert reads == [(0x2000, 0x10, False)]

        assert kernel.KernelNftables.read_bytes(0, 8) is None
        assert kernel.KernelNftables.read_bytes(0x1000, 0) is None
        assert kernel.KernelNftables.read_bytes(0x1000, 4) == b"\x00\x01\x02\x03"
        assert reads[-1] == (0x1000, 4, True)

        rule = object.__new__(kernel.KernelNftablesRule)
        kernel.GefUtil.typed_struct = staticmethod(lambda address, type_name: None)
        kernel.GefUtil.field_int = staticmethod(lambda value, member: None)
        kernel.GefUtil.offsetof = staticmethod(lambda type_name, member: None)
        kernel.read_int64_from_memory = lambda address, safe=False: None
        assert rule.blob_rule_header(0xdead) is None
    finally:
        kernel.read_memory = original_memory
        kernel.read_int64_from_memory = original_read64
        kernel.GefUtil.typed_struct = original_typed
        kernel.GefUtil.field_int = original_field
        kernel.GefUtil.offsetof = original_offsetof


test_module_name_read_is_bounded_and_kernel_text_lookup_uses_ranges()
test_task_lookup_interfaces_filter_entries_and_find_pid_safely()
test_task_comm_offset_retries_other_non_x86_cpus()
test_malformed_nftables_and_keyring_inputs_are_rejected()
test_sysctl_and_nftables_safe_decode_boundaries()
print("UPSTREAM KERNEL 7D PASS")
gdb.execute("quit")
