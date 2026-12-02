"""Focused checks for the Task 7H1 kernel reader foundations."""

import sys
import traceback

sys.path.insert(0, ".")

import gef.core.kernel as kernel
from gef.core import runtime


class FakeArch:
    arch = "X86"
    mode = "64"
    ptrsize = 8


runtime.set_current_arch(FakeArch())


def check_cfi_decoding():
    assert kernel.KernelCfi.decode_bytes(b"\xb8\x78\x56\x34\x12" + b"\x90" * 6) == (0x12345678, "kcfi")
    assert kernel.KernelCfi.decode_bytes(b"\xf3\x0f\x1e\xfa\x2d\x04\x03\x02\x01\x90\x90") == (0x01020304, "fineibt")
    assert kernel.KernelCfi.decode_bytes(b"\xf3\x0f\x1e\xfa\x41\x81\xea\xef\xbe\xad\xde") == (0xDEADBEEF, "fineibt")
    assert kernel.KernelCfi.decode_bytes(b"too short") == (None, "unreadable")


def check_cfi_bulk_reads_are_bounded():
    original = kernel.read_memory
    sizes = []

    def fake_read_memory(_address, size, safe=False):
        assert safe
        sizes.append(size)
        return bytes(size)

    kernel.read_memory = fake_read_memory
    try:
        result = kernel.KernelCfi().read_preambles(range(0, 0x200001, 0x1000))
    finally:
        kernel.read_memory = original
    assert len(result) == 0x201
    assert max(sizes) <= kernel.KernelCfi.MAX_PREAMBLE_BULK

    calls = []
    kernel.read_memory = lambda *args, **kwargs: calls.append((args, kwargs))
    try:
        for invalid_size in (-1, 0, kernel.KernelCfi.MAX_PREAMBLE_BULK + 1):
            try:
                kernel.KernelCfi().read_preambles([0x1000], size=invalid_size)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid kCFI preamble size was accepted: {!r}".format(invalid_size))
    finally:
        kernel.read_memory = original
    assert calls == []


def check_lsm_string_reader_rejects_malformed_data():
    original_valid = kernel.is_valid_addr
    original_read = kernel.read_memory
    blobs = {0x1000: b"selinux\0ignored", 0x2000: b"bad\x01label\0"}
    kernel.is_valid_addr = lambda address: address in blobs
    kernel.read_memory = lambda address, _size, safe=False: blobs.get(address) if safe else None
    try:
        lsm = kernel.KernelLsm()
        assert lsm.read_cstring(0x1000) == "selinux"
        assert lsm.read_cstring(0x2000) == ""
        assert lsm.read_cstring(0x3000) == ""
    finally:
        kernel.is_valid_addr = original_valid
        kernel.read_memory = original_read


def check_layout_reader_uses_readable_prefix():
    original = kernel.read_memory
    calls = []

    def fake_read_memory(address, size, safe=False):
        calls.append((address, size, safe))
        if size > 16:
            return None
        return bytes(range(size))

    kernel.read_memory = fake_read_memory
    try:
        words = kernel.KernelLayoutReader.read_words(0x1000, 40)
    finally:
        kernel.read_memory = original
    assert calls == [(0x1000, 40, True), (0x1000, 16, True)]
    assert words == (0x0706050403020100, 0x0F0E0D0C0B0A0908)


def check_broken_list_is_rejected():
    original = kernel.KernelListHead
    original_space = kernel.KernelAddressHeuristicFinderUtil.is_kernel_space

    class BrokenList:
        def __init__(self, _head):
            self.broken = True

        def iter_entries(self):
            return iter((0xFFFF800000001000,))

    kernel.KernelListHead = BrokenList
    kernel.KernelAddressHeuristicFinderUtil.is_kernel_space = staticmethod(lambda _address: True)
    try:
        assert kernel.KernelLayoutReader.read_list(0xFFFF800000000000) is None
    finally:
        kernel.KernelListHead = original
        kernel.KernelAddressHeuristicFinderUtil.is_kernel_space = original_space


def check_malformed_task_file_state():
    class Scanner(kernel.KernelTaskFileScanner):
        def __init__(self):
            self.meta = []
            self.task_command = False

        def validate_context(self, _ctx):
            return 1

    original_task = kernel.Kernel.task

    class BrokenTask:
        meta = [("warn", "broken files")]

        def initialize(self, **_kwargs):
            return False

    kernel.Kernel.task = staticmethod(lambda: BrokenTask())
    try:
        scanner = Scanner()
        assert scanner.get_task_command() is None
        assert scanner.get_task_command() is None
        assert scanner.meta == [("warn", "broken files")]
        assert scanner.path_for_file(0) == ""
    finally:
        kernel.Kernel.task = original_task


try:
    check_cfi_decoding()
    check_cfi_bulk_reads_are_bounded()
    check_lsm_string_reader_rejects_malformed_data()
    check_layout_reader_uses_readable_prefix()
    check_broken_list_is_rejected()
    check_malformed_task_file_state()
except Exception as exc:
    traceback.print_exc()
    print("UPSTREAM KERNEL 7H1 FAIL: {}".format(exc))
    gdb.execute("quit 1")

print("UPSTREAM KERNEL 7H1 PASS")
gdb.execute("quit 0")
