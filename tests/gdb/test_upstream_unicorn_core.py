"""Focused parity checks for the pinned upstream Unicorn helpers."""

import os
import sys
import types

sys.path.insert(0, os.getcwd())

from gef import Gef  # noqa: E402

Gef.main()

from gef.core import runtime  # noqa: E402
from gef.core.unicorn import UnicornEmulator, UnicornKeystoneCapstone  # noqa: E402
import gef.core.unicorn as unicorn_core  # noqa: E402


class FakeCapstone(types.SimpleNamespace):
    __name__ = "capstone"

    @staticmethod
    def cs_version():
        return (6, 0, 0)


for name, value in {
    "CS_ARCH_ARM": 1,
    "CS_MODE_ARM": 2,
    "CS_MODE_V8": 4,
    "CS_MODE_LITTLE_ENDIAN": 8,
}.items():
    setattr(FakeCapstone, name, value)


saved_capstone = sys.modules.get("capstone")
saved_get_arch = getattr(unicorn_core, "get_arch", None)
saved_cortex_m = getattr(unicorn_core, "is_arm32_cortex_m", None)
try:
    sys.modules["capstone"] = FakeCapstone
    unicorn_core.get_arch = lambda: "armv8-a"
    unicorn_core.is_arm32_cortex_m = lambda: False
    arch, mode = UnicornKeystoneCapstone.get_capstone_arch.__wrapped__(
        arch="ARM", mode="ARM", endian=False,
    )
    assert arch == FakeCapstone.CS_ARCH_ARM
    assert mode == (
        FakeCapstone.CS_MODE_ARM | FakeCapstone.CS_MODE_V8 | FakeCapstone.CS_MODE_LITTLE_ENDIAN
    )
finally:
    if saved_capstone is None:
        sys.modules.pop("capstone", None)
    else:
        sys.modules["capstone"] = saved_capstone
    if saved_get_arch is None:
        del unicorn_core.get_arch
    else:
        unicorn_core.get_arch = saved_get_arch
    if saved_cortex_m is None:
        del unicorn_core.is_arm32_cortex_m
    else:
        unicorn_core.is_arm32_cortex_m = saved_cortex_m


root = UnicornEmulator.Node(0x1000, kind="root")
call = UnicornEmulator.Node(
    0x2000, insn_address=0x1004, args=[0x11, None], label="callee",
)
call.children.append(
    UnicornEmulator.Node(0x1008, insn_address=0x2004, kind="ret", retval=0x33),
)
root.children.append(call)
lines = root.lines()
assert lines[0][0] == 0x1000
assert lines[0][1].startswith("(start)")
assert lines[1] == (0x1004, "└─ call callee(0x11, ?)")
assert lines[2] == (0x2004, "   └─ ret = 0x33")


emu = UnicornEmulator.Emulator.__new__(UnicornEmulator.Emulator)
assert emu.is_arm64_mops("setp")
assert emu.is_arm64_mops("cpyfme")
assert not emu.is_arm64_mops("ldr")
assert emu.is_x86_avx2("vzeroupper", "")
assert emu.is_x86_avx2("vmovdqu", "ymm0, ymm1")
assert not emu.is_x86_avx2("vmovdqu", "xmm0, xmm1")


class FakeUcError(Exception):
    pass


class FakeUc:
    def __init__(self):
        self.protected = []
        self.unmapped = []

    def mem_map(self, _address, _size, _permission):
        return

    def mem_write(self, _address, _data):
        return

    def mem_protect(self, address, size, permission):
        self.protected.append((address, size, permission))

    def mem_unmap(self, address, size):
        self.unmapped.append((address, size))


class FakeSection:
    permission = types.SimpleNamespace(value=5)


saved_kernel = unicorn_core.is_in_kernel
saved_core = unicorn_core.is_core_file
saved_lookup = unicorn_core.ProcessMap.process_lookup_address
try:
    unicorn_core.is_in_kernel = lambda: False
    unicorn_core.is_core_file = lambda: False
    unicorn_core.ProcessMap.process_lookup_address = lambda _address: FakeSection()
    emu = UnicornEmulator.Emulator.__new__(UnicornEmulator.Emulator)
    emu.page_size = 0x1000
    emu.page_mask = -0x1000
    emu.memalign_size = None
    emu.mapped = set()
    emu.unicorn = types.SimpleNamespace(UcError=FakeUcError)
    emu.emu = FakeUc()
    emu.to_emu = lambda address: address
    emu.from_emu = lambda address: address
    emu.read_page = lambda _page: (b"A" * 0x1000, None)
    emu.translate_pointers = lambda data: data
    emu.arm64_kernel_address_candidates = lambda _page, allow_low=False: []
    assert emu.map_page(0x2345)
    assert emu.emu.protected == [(0x2000, 0x1000, 5)]

    unicorn_core.ProcessMap.process_lookup_address = lambda _address: None
    emu.mapped.clear()
    emu.emu = FakeUc()
    emu.read_page = lambda _page: (None, "unreadable")
    assert not emu.map_page(0x3456, zero_fill=True)
    assert emu.last_map_error == "unreadable"
    assert emu.emu.unmapped == [(0x3000, 0x1000)]
finally:
    unicorn_core.is_in_kernel = saved_kernel
    unicorn_core.is_core_file = saved_core
    unicorn_core.ProcessMap.process_lookup_address = saved_lookup


class FakeEntry:
    def __init__(self, nr, argc):
        self.nr = nr
        self.arg_regs = list(range(argc))
        self.ret_regs = [99]


class FakeSyscallUc:
    def __init__(
        self, values, fail_write=False, fail_map_at=None, fail_unmap=False,
        memory=None, permissions=None, fail_read_at=None,
    ):
        self.values = values
        self.fail_write = fail_write
        self.fail_map_at = fail_map_at
        self.fail_unmap = fail_unmap
        self.map_calls = []
        self.unmap_calls = []
        self.memory = dict(memory or {})
        self.permissions = dict(permissions or {})
        self.fail_read_at = fail_read_at

    def reg_read(self, reg):
        return self.values[reg]

    def reg_write(self, _reg, _value):
        if self.fail_write:
            raise FakeUcError("reg_write failed")

    def mem_regions(self):
        regions = [(address, address + len(data) - 1, self.permissions.get(address, 7))
                   for address, data in self.memory.items()]
        return regions or [(0x100000, 0x100fff, 7)]

    def mem_map(self, address, size, permission):
        self.map_calls.append((address, size, permission))
        if self.fail_map_at is not None and len(self.map_calls) == self.fail_map_at:
            raise FakeUcError("mem_map failed")
        self.memory[address] = b"\x00" * size
        self.permissions[address] = permission

    def mem_unmap(self, address, size):
        self.unmap_calls.append((address, size))
        if self.fail_unmap:
            raise FakeUcError("mem_unmap failed")
        self.memory.pop(address, None)
        self.permissions.pop(address, None)

    def mem_read(self, address, size):
        if address == self.fail_read_at:
            raise FakeUcError("mem_read failed")
        return self.memory[address][:size]

    def mem_write(self, address, data):
        self.memory[address] = bytes(data)


def make_syscall_emulator(engine):
    emulator = UnicornEmulator.Emulator.__new__(UnicornEmulator.Emulator)
    emulator.emu = engine
    emulator.regs = {index: index for index in range(100)}
    emulator.page_size = 0x1000
    emulator.page_mask = -0x1000
    emulator.mapped = set()
    emulator.synthetic_pages = set()
    emulator.kwargs = {"quiet": True}
    emulator.current_brk = 0x1000
    return emulator


saved_maps = unicorn_core.ProcessMap.get_process_maps
saved_is_64bit = unicorn_core.is_64bit
saved_arch = runtime.current_arch
try:
    unicorn_core.ProcessMap.get_process_maps = lambda: []
    unicorn_core.is_64bit = lambda: False
    runtime.current_arch = types.SimpleNamespace(ptrsize=8)

    engine = FakeSyscallUc({0: 0, 1: 0x1000, 2: 7, 3: 0x22, 4: 0xffffffff, 5: 0}, fail_write=True)
    emulator = make_syscall_emulator(engine)
    emulator.mmap_entry = FakeEntry(9, 6)
    assert not emulator.emulate_mmap(9)
    assert len(engine.map_calls) == 1
    assert engine.unmap_calls == [(engine.map_calls[0][0], 0x1000)]
    assert emulator.mapped == set()
    assert emulator.synthetic_pages == set()

    engine = FakeSyscallUc({0: 0, 1: 0x2000_0000})
    emulator = make_syscall_emulator(engine)
    emulator.page_size = 0x1000_0000
    emulator.page_mask = -0x1000_0000
    emulator.munmap_entry = FakeEntry(11, 2)
    assert not emulator.emulate_munmap(11)
    assert engine.map_calls == []
    assert engine.unmap_calls == []

    engine = FakeSyscallUc({0: (1 << 64) - 0x800, 1: 0x1000})
    emulator = make_syscall_emulator(engine)
    emulator.munmap_entry = FakeEntry(11, 2)
    assert not emulator.emulate_munmap(11)
    assert engine.map_calls == []
    assert engine.unmap_calls == []

    engine = FakeSyscallUc({0: 0x2000_1000})
    emulator = make_syscall_emulator(engine)
    emulator.brk_entry = FakeEntry(12, 1)
    assert not emulator.emulate_brk(12)
    assert engine.map_calls == []
    assert engine.unmap_calls == []

    engine = FakeSyscallUc({0: (1 << 64) - 1})
    emulator = make_syscall_emulator(engine)
    emulator.brk_entry = FakeEntry(12, 1)
    assert not emulator.emulate_brk(12)
    assert engine.map_calls == []
    assert engine.unmap_calls == []

    engine = FakeSyscallUc({0: 0x4000}, fail_map_at=2)
    emulator = make_syscall_emulator(engine)
    emulator.brk_entry = FakeEntry(12, 1)
    assert not emulator.emulate_brk(12)
    assert [call[0] for call in engine.map_calls] == [0x1000, 0x2000]
    assert engine.unmap_calls == [(0x1000, 0x1000)]
    assert emulator.mapped == set()
    assert emulator.current_brk == 0x1000

    engine = FakeSyscallUc(
        {0: 0, 1: 0x1000, 2: 7, 3: 0x22, 4: 0xffffffff, 5: 0},
        fail_write=True,
        fail_unmap=True,
    )
    emulator = make_syscall_emulator(engine)
    emulator.mmap_entry = FakeEntry(9, 6)
    assert not emulator.emulate_mmap(9)
    leaked_page = engine.map_calls[0][0]
    assert emulator.mapped == {leaked_page}
    assert emulator.synthetic_pages == {leaked_page}
    assert "mmap rollback" in emulator.last_map_error

    engine = FakeSyscallUc({0: 0x4000}, fail_map_at=2, fail_unmap=True)
    emulator = make_syscall_emulator(engine)
    emulator.brk_entry = FakeEntry(12, 1)
    assert not emulator.emulate_brk(12)
    assert emulator.mapped == {0x1000}
    assert "brk rollback" in emulator.last_map_error
    assert emulator.current_brk == 0x1000

    original_memory = {
        0x1000: b"A" * 0x1000,
        0x2000: b"B" * 0x1000,
        0x3000: b"C" * 0x1000,
    }
    original_permissions = {0x1000: 1, 0x2000: 3, 0x3000: 5}
    engine = FakeSyscallUc(
        {0: 0x1000}, fail_write=True,
        memory=original_memory, permissions=original_permissions,
    )
    emulator = make_syscall_emulator(engine)
    emulator.current_brk = 0x4000
    emulator.mapped = {0x1000, 0x2000, 0x3000}
    emulator.synthetic_pages = {0x2000}
    emulator.brk_entry = FakeEntry(12, 1)
    assert not emulator.emulate_brk(12)
    assert emulator.mapped == {0x1000, 0x2000, 0x3000}
    assert [call[0] for call in engine.unmap_calls] == [0x1000, 0x2000, 0x3000]
    assert [call[0] for call in engine.map_calls] == [0x3000, 0x2000, 0x1000]
    assert engine.memory == original_memory
    assert engine.permissions == original_permissions
    assert emulator.synthetic_pages == {0x2000}
    assert emulator.current_brk == 0x4000

    engine = FakeSyscallUc(
        {0: 0x1000}, memory=original_memory,
        permissions=original_permissions, fail_read_at=0x2000,
    )
    emulator = make_syscall_emulator(engine)
    emulator.current_brk = 0x4000
    emulator.mapped = {0x1000, 0x2000, 0x3000}
    emulator.synthetic_pages = {0x2000}
    emulator.brk_entry = FakeEntry(12, 1)
    assert not emulator.emulate_brk(12)
    assert engine.unmap_calls == []
    assert engine.memory == original_memory
    assert emulator.mapped == {0x1000, 0x2000, 0x3000}
    assert emulator.synthetic_pages == {0x2000}
    assert "brk snapshot" in emulator.last_map_error
finally:
    unicorn_core.ProcessMap.get_process_maps = saved_maps
    unicorn_core.is_64bit = saved_is_64bit
    runtime.current_arch = saved_arch

print("UPSTREAM UNICORN CORE PASS")
