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

print("UPSTREAM UNICORN CORE PASS")
