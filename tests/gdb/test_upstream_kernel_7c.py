#!/usr/bin/env python3
"""Focused upstream IPC/network/security/scheduler model regression checks."""

import os
import struct
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402
from gef.commands.kernel.advanced import KernelPipeCommand  # noqa: E402

Gef.main()


def test_pipe_model_and_command_preserve_all_file_owners():
    original_user_files = getattr(kernel.KernelTask, "get_user_files", None)
    original_slab_type = kernel.Kernel.__dict__["get_slab_type"]
    original_layout = kernel.Kernel.__dict__["layout"]
    original_pipe = kernel.Kernel.__dict__["pipe"]
    command = kernel.runtime.CommandRegistry.get("kpipe")
    assert isinstance(command, KernelPipeCommand)
    missing = object()
    original_command_state = {
        name: getattr(command, name, missing) for name in (
            "args", "out", "kpipe", "quiet_info", "quiet_err", "print_output",
        )
    }
    try:
        kernel.KernelTask.get_user_files = staticmethod(lambda: ([
            ({"comm": "writer", "pid": 11}, {"path": "pipe:[7]", "file": 0x1000, "inode": 0x2000, "fd": 3}),
            ({"comm": "reader", "pid": 12}, {"path": "pipe:[7]", "file": 0x1000, "inode": 0x2000, "fd": 4}),
            ({"comm": "other", "pid": 13}, {"path": "/tmp/x", "file": 0x3000, "inode": 0x4000, "fd": 5}),
        ], None))
        model = object.__new__(kernel.KernelPipe)
        files, owners, error = model.get_pipe_files()
        assert files == [(0x1000, 0x2000)] and error is None
        assert owners == {0x1000: [("writer", 11, 3), ("reader", 12, 4)]}

        command.args = type("Args", (), {"inode_filter": [], "file_filter": []})()
        command.out = []
        command.kpipe = type("Pipe", (), {
            "ring_buffer": True,
            "get_pipe": staticmethod(lambda inode: {
                "pipe_inode_info": 0x5000, "bufs": 0x6000,
                "head": 0, "tail": 0, "max_usage": 1, "ring_size": 1,
                "buffers": [], "watch_queue": 0, "notification": False,
            }),
        })()
        command.dump_pipe(files, owners)
        assert command.out[0] == (
            "inode: 0x2000 (related struct file: 0x1000 "
            "(writer[11] fd=3, reader[12] fd=4))"
        )

        invoked = []
        model.get_pipe = command.kpipe.get_pipe
        model.ring_buffer = True
        model.meta = []
        model.initialize = lambda pipe_files, force=False: invoked.append((pipe_files, force)) or True
        kernel.Kernel.get_slab_type = staticmethod(lambda: "SLUB")
        kernel.Kernel.layout = staticmethod(lambda: type("Layout", (), {"is_complete": True})())
        kernel.Kernel.pipe = staticmethod(lambda: model)
        command.quiet_info = lambda message: None
        command.quiet_err = lambda message: None
        command.print_output = lambda check_terminal_size=False: invoked.append(check_terminal_size)
        args = type("Args", (), {"rescan": True, "meta": False,
                                  "inode_filter": [], "file_filter": []})()
        invoke = KernelPipeCommand.do_invoke
        while hasattr(invoke, "__wrapped__"):
            invoke = invoke.__wrapped__
        invoke(command, args)
        assert invoked == [([(0x1000, 0x2000)], True), True]
        assert "writer[11] fd=3, reader[12] fd=4" in command.out[0]
    finally:
        if original_user_files is None:
            del kernel.KernelTask.get_user_files
        else:
            kernel.KernelTask.get_user_files = staticmethod(original_user_files)
        kernel.Kernel.get_slab_type = original_slab_type
        kernel.Kernel.layout = original_layout
        kernel.Kernel.pipe = original_pipe
        for name, value in original_command_state.items():
            if value is missing:
                delattr(command, name)
            else:
                setattr(command, name, value)


def test_pipe_rejects_malformed_ring_boundaries():
    pipe = object.__new__(kernel.KernelPipe)
    pipe.ring_buffer = True
    assert pipe.is_valid_ring_state((4, 0, 4, 4, 4)) is True
    assert pipe.is_valid_ring_state((5, 0, 5, 4, 4)) is False
    assert pipe.is_valid_ring_state((0, 0, 0, 1, 0)) is False


def test_socket_decodes_ipv4_endpoints_from_synthetic_sock_common():
    original_memory = kernel.read_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8, "arch": "X86"})()
        sock = object.__new__(kernel.KernelSocket)
        sock.dwarf = {"sock." + name: None for name in (
            "skc_daddr", "skc_rcv_saddr", "skc_dport", "skc_num",
            "skc_v6_daddr", "skc_v6_rcv_saddr",
        )}
        sock.meta = []
        sock.add_meta = lambda *args: None
        data = {
            0x1000: b"\x08\x08\x08\x08",
            0x1004: b"\x7f\x00\x00\x01",
            0x100c: struct.pack(">H", 443) + struct.pack("<H", 31337),
        }
        kernel.read_memory = lambda address, size, safe=False: data.get(address)
        assert sock.find_addresses(0x1000, 2, 0x10, None) == (
            "127.0.0.1:31337", "8.8.8.8:443",
        )
    finally:
        kernel.read_memory = original_memory
        kernel.runtime.current_arch = original_arch


def test_socket_empty_queue_has_stable_shape():
    sock = object.__new__(kernel.KernelSocket)
    sock.is_sk_buff_head = lambda head: 0
    assert sock.get_queue(0x1000, 0x80) == {
        "address": 0x1080, "qlen": 0, "skbs": [], "truncated": False,
    }


def test_ipc_invalid_idr_head_is_reported_without_traversal():
    original_read = kernel.read_int_from_memory
    try:
        ipcs = object.__new__(kernel.KernelIpcs)
        ipcs.offset_xa_head = 0x20
        ipcs.is_ipc_pointer = lambda address: False
        kernel.read_int_from_memory = lambda address, safe=False: 0xdead
        assert ipcs.get_ipc_entries(0x4000) == (
            [], ["the IDR head 0xdead of ipc_ids 0x4000 is invalid"],
        )
    finally:
        kernel.read_int_from_memory = original_read


def test_ipc_permissions_honor_four_byte_mode_layout():
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    try:
        ipcs = object.__new__(kernel.KernelIpcs)
        ipcs.offset_id, ipcs.offset_key = 0, 4
        ipcs.offset_uid, ipcs.offset_gid, ipcs.offset_mode = 8, 12, 16
        ipcs.sizeof_mode = 4
        kernel.read_int_from_memory = lambda address, safe=False: 1
        values = {0x1000: 7, 0x1004: 8, 0x1008: 9, 0x100c: 10, 0x1010: 0x12345678}
        kernel.read_int32_from_memory = lambda address, safe=False: values[address]
        assert ipcs.get_permissions(0x1000) == {
            "address": 0x1000, "id": 7, "key": 8, "uid": 9,
            "gid": 10, "mode": 0x12345678,
        }
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32


def test_skb_geometry_and_unreadable_linear_read_are_bounded():
    original_read = kernel.read_memory
    original_valid = kernel.is_valid_addr
    try:
        kernel.is_valid_addr = lambda address: address in (0x1000, 0x1010, 0x1100)
        assert kernel.KernelSkbuff.is_valid_geometry(0x1000, 0x1010, 0x40, 0x100) is True
        assert kernel.KernelSkbuff.is_valid_geometry(0x1000, 0x1110, 0x40, 0x100) is False
        calls = []
        kernel.read_memory = lambda address, size, safe=False: calls.append((address, size, safe))
        info = kernel.KernelSkbuff.get_data({
            "head_value": 0x1000, "data_value": 0x1010, "tail_value": 0x110,
        })
        assert calls == [(0x1010, 0x40, True)]
        assert info == {"address": 0x1010, "headlen": 0x100, "size": 0x40, "data": None}
        assert kernel.KernelSkbuff.get_data_dump(info) == [
            "data: ??? (unreadable @ 0x0000000000001010)",
        ]
    finally:
        kernel.read_memory = original_read
        kernel.is_valid_addr = original_valid


def test_dmabuf_fallback_list_decodes_one_buffer():
    original_read = kernel.read_int_from_memory
    try:
        dmabuf = object.__new__(kernel.KernelDmabuf)
        dmabuf.db_list = None
        dmabuf.list_name = "db_list"
        dmabuf.offset_size, dmabuf.offset_file = 0, 8
        dmabuf.offset_priv = dmabuf.offset_exp_name = dmabuf.offset_name = None
        dmabuf.get_file_buffers = lambda: [0x2000]
        dmabuf.get_system_heap_sgl = lambda dma_buf, size, priv: None
        kernel.read_int_from_memory = lambda address, safe=False: {0x2000: 0x80, 0x2008: 0x3000}[address]
        assert dmabuf.get_buffers() == {
            "buffers": [{
                "address": 0x2000, "size": 0x80, "exp_name": "<unknown>",
                "name": "<unknown>", "file": 0x3000, "priv": None, "system_heap": None,
            }],
            "incomplete": ["db_list is unavailable, so only the buffers held by file descriptors are shown"],
        }
    finally:
        kernel.read_int_from_memory = original_read


def test_bpf_empty_idr_fallback_does_not_traverse():
    bpf = object.__new__(kernel.KernelBpf)
    bpf.resolve_head_offset = lambda: False
    assert bpf.parse_idr(0x4000) == []


def test_bpf_prog_offsets_cover_new_bitfield_layout():
    original_version = kernel.Kernel.__dict__["version"]
    original_offsetof = kernel.GefUtil.__dict__["offsetof"]
    original_arch = kernel.runtime.current_arch
    try:
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 7, 2, 6))
        kernel.GefUtil.offsetof = staticmethod(lambda type_name, member: None)
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        get_offsets = kernel.KernelBpf.get_prog_offsets
        while hasattr(get_offsets, "__wrapped__"):
            get_offsets = get_offsets.__wrapped__
        offsets = get_offsets()
        expected = {
            "type": 8, "expected_attach_type": 12, "len": 16,
            "jited_len": 20, "tag": 24, "aux": 80,
            "orig_prog": 88, "bpf_func": 72, "insnsi": 96,
        }
        assert offsets == expected, offsets
    finally:
        kernel.Kernel.version = original_version
        kernel.GefUtil.offsetof = original_offsetof
        kernel.runtime.current_arch = original_arch


def test_seccomp_cycle_count_and_filter_iteration_are_bounded():
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_valid = kernel.is_valid_addr
    try:
        seccomp = object.__new__(kernel.KernelSeccomp)
        seccomp.offset_seccomp = 0x20
        seccomp.offset_filter = 8
        seccomp.offset_prev = 0
        seccomp.offset_prog = 8
        seccomp.offset_bpf_func = 0x10
        seccomp.offset_orig_prog = 0x18
        seccomp.offset_jited_len = None
        seccomp.has_filter_count = False
        kernel.is_valid_addr = lambda address: address in (0x5000,)
        words = {0x1028: 0x5000, 0x5000: 0x5000, 0x5008: 0x6000, 0x6010: 0x7000, 0x6018: 0x8000}
        kernel.read_int_from_memory = lambda address, safe=False: words[address]
        kernel.read_int32_from_memory = lambda address, safe=False: 2
        info = seccomp.parse_task(0x1000)
        assert info.filter_count == 1 and info.mode_name == "SECCOMP_MODE_FILTER"
        filters = list(seccomp.iter_filters(info))
        assert len(filters) == 1 and filters[0].previous == 0x5000
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.is_valid_addr = original_valid


def test_scheduler_state_decode_tracks_versioned_bits():
    bits = kernel.KernelSched.get_state_bits(kernel.KernelVersion(0, "", 6, 1, 0))
    assert bits["TASK_INTERRUPTIBLE"] == 0x1
    assert bits["TASK_FREEZABLE"] == 0x2000

    sched = object.__new__(kernel.KernelSched)
    sched.state_bits = bits
    sched.report_idle = True
    assert sched.state_to_letter(bits["TASK_UNINTERRUPTIBLE"] | bits["TASK_NOLOAD"]) == "I"
    for name in (
        "offset_state", "offset_exit_state", "offset_sched_class", "offset_prio",
        "offset_policy", "offset_on_rq", "offset_on_cpu", "offset_cpu",
    ):
        setattr(sched, name, None)
    assert sched.parse(0x1000) == kernel.KernelSched.Info(*([None] * 13))


for test in (
    test_pipe_model_and_command_preserve_all_file_owners,
    test_pipe_rejects_malformed_ring_boundaries,
    test_socket_decodes_ipv4_endpoints_from_synthetic_sock_common,
    test_socket_empty_queue_has_stable_shape,
    test_ipc_invalid_idr_head_is_reported_without_traversal,
    test_ipc_permissions_honor_four_byte_mode_layout,
    test_skb_geometry_and_unreadable_linear_read_are_bounded,
    test_dmabuf_fallback_list_decodes_one_buffer,
    test_bpf_empty_idr_fallback_does_not_traverse,
    test_bpf_prog_offsets_cover_new_bitfield_layout,
    test_seccomp_cycle_count_and_filter_iteration_are_bounded,
    test_scheduler_state_decode_tracks_versioned_bits,
):
    test()

print("UPSTREAM KERNEL 7C PASS")
gdb.execute("quit")
