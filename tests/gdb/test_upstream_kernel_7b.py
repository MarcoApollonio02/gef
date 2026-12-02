#!/usr/bin/env python3
"""Focused upstream path/filesystem/process-state regression checks."""

import os
import struct
import sys

sys.path.insert(0, os.getcwd())

import gdb  # noqa: E402

gdb.execute("set pagination off")

from gef import Gef  # noqa: E402
from gef.core import kernel  # noqa: E402

Gef.main()


def test_path_and_filesystem_helpers_match_kernel_encodings():
    assert kernel.KernelPath.mode_string(0o100755) == "-rwxr-xr-x"
    assert kernel.KernelPath.mode_string(0o104755) == "-rwsr-xr-x"
    assert kernel.KernelPath.mode_string(0o042770) == "drwxrws---"
    assert kernel.KernelDevice.split_devt((8 << 20) | 17) == (8, 17)
    assert kernel.KernelFileSystem.FsEntry._fields == (
        "fst", "name", "super_block", "devname", "major", "minor",
        "mount", "parsed_mount", "mount_point",
    )


def test_malformed_vfs_object_is_rejected_without_leaking_exceptions():
    original_read = kernel.read_int_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        path = object.__new__(kernel.KernelPath)
        path.offset_mount_mnt = 0x20
        path.offset_vfsmount_mnt_root = 0
        path.offset_file_mnt = 0
        path.offset_file_dentry = 8
        path.is_vfsmount = lambda address: True
        path.is_dentry = lambda address, strict=True: True

        def malformed_read(address, safe=False):
            raise OverflowError("wrapped inferior address")

        kernel.read_int_from_memory = malformed_read
        assert path.resolve_object(0xffffffffffffffff, "path") == []
        assert path.resolve_object(0xffffffffffffffff, "mount") == []
        assert path.resolve_object(0xffffffffffffffff, "unknown") == []
    finally:
        kernel.read_int_from_memory = original_read
        kernel.runtime.current_arch = original_arch


def test_process_state_helpers_cover_arch_signals_and_warning_lifecycle():
    original_mips = kernel.is_mips
    try:
        kernel.is_mips = lambda: True
        assert kernel.KernelSighand.get_nsig() == 128
        kernel.is_mips = lambda: False
        assert kernel.KernelSighand.get_nsig() == 64
    finally:
        kernel.is_mips = original_mips

    mm = object.__new__(kernel.KernelMM)
    mm.warnings = ["broken VMA", "cyclic VMA"]
    assert mm.pop_warnings() == ["broken VMA", "cyclic VMA"]
    assert mm.pop_warnings() == []


def test_filesystem_walk_stops_at_the_registered_type_limit():
    original_read = kernel.read_int_from_memory
    original_valid = kernel.is_valid_addr
    try:
        fs = object.__new__(kernel.KernelFileSystem)
        fs.file_systems = 0x1000
        fs.offset_hlist_node = 0
        fs.offset_link = 0
        fs.parse_file_system_type = lambda fst, skip=False: iter(())
        kernel.is_valid_addr = lambda address: True
        reads = [0]

        def bounded_reader(address, safe=False):
            reads[0] += 1
            assert reads[0] <= fs.MAX_FILE_SYSTEM_TYPES + 1
            return address + 8

        kernel.read_int_from_memory = bounded_reader
        output = list(fs.parse_file_systems())
        assert output == [(
            "warn",
            "Stopped at file_system_type traversal limit: 0x3008",
        )]
    finally:
        kernel.read_int_from_memory = original_read
        kernel.is_valid_addr = original_valid


def test_mount_instance_self_cycle_returns_partial_result_and_warning():
    fs = object.__new__(kernel.KernelFileSystem)
    fs.kpath_ready = True
    fs.offset_mount_mnt = 0x20
    fs.offset_vfsmount_mnt_root = 0
    fs.meta = []
    fs.get_mount = lambda entry: entry - 0x10
    fs.get_next_mnt_instance = lambda entry: entry
    fs.kpath = type("Path", (), {
        "is_mount": staticmethod(lambda mount: True),
        "prepend_path": staticmethod(lambda dentry, vfsmnt, unknown="":
            kernel.KernelPath.PathInfo("/", None, False, None)),
    })()
    original_read = kernel.read_int_from_memory
    original_valid = kernel.is_valid_addr
    try:
        kernel.read_int_from_memory = lambda address, safe=False: 0x5000
        kernel.is_valid_addr = lambda address: True
        assert fs.get_mount_point(0x4000) == ("-", "-")
        assert fs.meta == [("warn", "Stopped at cyclic mount instance: 0x4000")]

        fs.meta = []
        fs.MAX_MOUNT_INSTANCES = 2
        fs.get_next_mnt_instance = lambda entry: entry + 0x10
        assert fs.get_mount_point(0x4000) == ("-", "-")
        assert fs.meta == [("warn", "Stopped at mount instance traversal limit: 0x4020")]
    finally:
        kernel.read_int_from_memory = original_read
        kernel.is_valid_addr = original_valid


def test_vm_mm_offset_scan_is_bounded_and_stops_on_unreadable_words():
    original_offsetof = kernel.GefUtil.__dict__["offsetof"]
    original_read = kernel.read_int_from_memory
    original_arch = kernel.runtime.current_arch
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8})()
        kernel.GefUtil.offsetof = staticmethod(lambda struct_name, member: None)
        mm = object.__new__(kernel.KernelMM)
        mm.task_addrs = (0x1000,)
        mm.offset_task_mm = 0x10
        mm.get_vm_area_struct = lambda address: (0x3000, None)
        reads = []

        def no_match(address, safe=False):
            reads.append((address, safe))
            if address == 0x1010:
                return 0x2000
            return 0x7777

        kernel.read_int_from_memory = no_match
        assert mm.get_offset_vm_mm() is None
        scan_reads = [item for item in reads if item[0] >= 0x3000]
        assert len(scan_reads) == kernel.KernelMM.MAX_VM_MM_SCAN_WORDS
        assert all(safe for _, safe in scan_reads)

        reads[:] = []
        kernel.read_int_from_memory = lambda address, safe=False: (
            0x2000 if address == 0x1010 else None
        )
        assert mm.get_offset_vm_mm() is None
    finally:
        kernel.GefUtil.offsetof = original_offsetof
        kernel.read_int_from_memory = original_read
        kernel.runtime.current_arch = original_arch


def test_owned_process_models_decode_synthetic_layouts():
    original_read = kernel.read_int_from_memory
    original_read32 = kernel.read_int32_from_memory
    original_memory = kernel.read_memory
    original_valid = kernel.is_valid_addr
    original_arch = kernel.runtime.current_arch
    original_offsetof = kernel.GefUtil.__dict__["offsetof"]
    original_alignment = kernel.AddressUtil.__dict__["get_memory_alignment"]
    original_version = kernel.Kernel.__dict__["version"]
    original_devices = kernel.KernelAddressHeuristicFinder.__dict__["get_devices_kset"]
    try:
        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 8, "arch": "X86"})()
        words = {
            0x1010: 64, 0x1008: 0x1010,  # files_struct fdt/max_fds
            0x2000: 0, 0x2008: 0x3000, 0x2010: 0x3010,  # signal thread_head candidate
        }
        kernel.read_int_from_memory = lambda address, safe=False: words.get(address, 0)
        kernel.read_int32_from_memory = lambda address, safe=False: words.get(address, 0)
        kernel.AddressUtil.get_memory_alignment = staticmethod(lambda in_bits=False: 64 if in_bits else 8)
        assert kernel.KernelFiles.is_files_struct(0x1000) is True

        kernel.GefUtil.offsetof = staticmethod(lambda struct_name, member: None)
        kernel.is_valid_addr = lambda address: address in (0x3000, 0x3010)
        assert kernel.KernelSignal.get_offset_thread_head(0x2000) == 8

        kernel.runtime.current_arch = type("Arch", (), {"ptrsize": 4, "arch": "X86"})()
        sigwords = {0x4000: 0x80000001, 0x4004: 2}
        kernel.read_int_from_memory = lambda address, safe=False: sigwords[address]
        assert kernel.KernelSighand.read_sigset(0x4000) == 0x0000000280000001

        cred = object.__new__(kernel.KernelCred)
        cred.sizeof_usage = 4
        cred.offset_usage = 0
        cred.offset_ids = [4, 8]
        cred.offset_securebits = 12
        cred.offset_caps = [16]
        cred.offset_security = None
        cred.offset_user_ns = 24
        cred.offset_group_info = 28
        cred.cap_is_u32_array = True
        values32 = {
            0x5000: 2, 0x5004: 1000, 0x5008: 1001, 0x500c: 1,
            0x5010: 5, 0x5014: 0,
        }
        values = {0x5010: 5, 0x5018: 0x6000, 0x501c: 0x7000}
        kernel.read_int32_from_memory = lambda address, safe=False: values32[address]
        kernel.read_int_from_memory = lambda address, safe=False: values[address]
        kernel.read_memory = lambda address, size, safe=False: struct.pack("<Q", values[address])[:size]
        info = cred.parse(0x5000)
        assert info.usage == 2 and info.ids == [1000, 1001]
        assert info.caps == [5] and info.user_ns == 0x6000 and info.group_info == 0x7000
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 5, 15, 0))
        values32.update({0x7004: 2, 0x7008: 10, 0x700c: 11})
        assert cred.get_groups_str(0x7000) == "ngroups: 2, gid: 10,11"

        device = kernel.KernelDevice()
        kernel.KernelAddressHeuristicFinder.get_devices_kset = staticmethod(lambda: 0x8000)
        kernel.GefUtil.offsetof = staticmethod(lambda struct_name, member: {
            ("kset", "list"): 0, ("kobject", "entry"): 8, ("device", "kobj"): 0,
            ("device", "devt"): 16, ("device", "class"): 24, ("class", "name"): 0,
        }.get((struct_name, member)))
        kernel.read_int_from_memory = lambda address, safe=False: 0x8100 if address == 0x8000 else 0xdead
        kernel.is_valid_addr = lambda address: address != 0xdead
        assert device.initialize() is True
        assert device.devices == []
        assert device.meta[-1] == ("warn", "Stopped at broken devices_kset list: 0xdead")
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int32_from_memory = original_read32
        kernel.read_memory = original_memory
        kernel.is_valid_addr = original_valid
        kernel.runtime.current_arch = original_arch
        kernel.GefUtil.offsetof = original_offsetof
        kernel.AddressUtil.get_memory_alignment = original_alignment
        kernel.Kernel.version = original_version
        kernel.KernelAddressHeuristicFinder.get_devices_kset = original_devices


def test_path_decoration_and_mm_vma_cycle_behavior():
    original_read = kernel.read_int_from_memory
    original_read16 = kernel.read_int16_from_memory
    original_version = kernel.Kernel.__dict__["version"]
    original_find_virtual = kernel.AddrMap.__dict__["find_virtual"]
    original_physmem = kernel.SecureMemory.__dict__["read_phys"]
    try:
        path = object.__new__(kernel.KernelPath)
        path.offset_d_inode = 0
        path.offset_i_mode = 0
        path.offset_i_sb = None
        path.get_ino = lambda dentry: 42
        kernel.read_int_from_memory = lambda address, safe=False: 0x9100
        kernel.read_int16_from_memory = lambda address, safe=False: 0o140000
        assert path.decorate_pseudo_path("UNIX", 0x9000) == "socket:[42]"

        mm = object.__new__(kernel.KernelMM)
        mm.warnings = []
        mm.offset_vm_start = 0
        mm.get_vm_area_struct = lambda address: (0xa000, lambda current: 0xa000)
        kernel.Kernel.version = staticmethod(lambda: kernel.KernelVersion(0, "", 5, 15, 0))
        assert list(mm.iter_vmas(0xb000)) == [0xa000]
        assert mm.warnings == ["VMA traversal of mm 0xb000 is incomplete: cycle at 0xa000"]

        mapping = type("Map", (), {"vstart": 0x1000, "vend": 0x1004, "pstart": 0x2000})()
        kernel.AddrMap.find_virtual = staticmethod(
            lambda address, maps=None: mapping if 0x1000 <= address < 0x1004 else None
        )
        kernel.SecureMemory.read_phys = staticmethod(
            lambda address, size: b"ABCD"[address - 0x2000:address - 0x2000 + size]
        )
        assert kernel.KernelMM.read_task_memory([mapping], 0x1000, 6) == b"ABCD"
    finally:
        kernel.read_int_from_memory = original_read
        kernel.read_int16_from_memory = original_read16
        kernel.Kernel.version = original_version
        kernel.AddrMap.find_virtual = original_find_virtual
        kernel.SecureMemory.read_phys = original_physmem


for test in (
    test_path_and_filesystem_helpers_match_kernel_encodings,
    test_malformed_vfs_object_is_rejected_without_leaking_exceptions,
    test_process_state_helpers_cover_arch_signals_and_warning_lifecycle,
    test_filesystem_walk_stops_at_the_registered_type_limit,
    test_mount_instance_self_cycle_returns_partial_result_and_warning,
    test_vm_mm_offset_scan_is_bounded_and_stops_on_unreadable_words,
    test_owned_process_models_decode_synthetic_layouts,
    test_path_decoration_and_mm_vma_cycle_behavior,
):
    test()

print("UPSTREAM KERNEL 7B PASS")
gdb.execute("quit 0")
