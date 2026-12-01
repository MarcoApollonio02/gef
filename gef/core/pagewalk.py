"""Page-table walk / kernel-object heuristic finders (Layer 1).

`PageMap` collects (virtual, physical) memory maps obtained by walking page
tables (x86/x64/ARM64 via the `pagewalk` command, plus the OP-TEE secure
memory heuristic for qemu-system). `KernelAddressHeuristicFinder` (and its
`KernelAddressHeuristicFinderUtil` alias) locate Linux-kernel objects
(`init_task`, `init_cred`, syscall tables, `selinux_state`, etc.) by memory
scanning.

Reads of the mutable global `runtime.current_arch` go through `runtime.current_arch`.
References to not-yet-extracted modules (gef.core.kernel `Kernel*` constants,
gef.commands `TlsCommand` / `XSecureMemAddrCommand`) are late-imported inside
the referencing method.
"""
import bisect
import collections
import functools
import gdb
import itertools
import math
import re
import struct
import sys

from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.display import BufferingOutput, ProgressBar
from gef.core.elf import Elf
from gef.core.exec import ExecAsm
from gef.core.memory import (MemoryCache, is_ascii_string, is_valid_addr, is_valid_addr_addr, p16, p32, p64,
                             read_cstring_from_memory, read_int32_from_memory, read_int64_from_memory,
                             read_int8_from_memory, read_int_from_memory, read_memory, u32)
from gef.core.process import (get_pagesize, is_32bit, is_64bit, is_arm, is_arm32, is_arm64, is_in_kernel, is_in_secure, is_in_smm,
                              is_kgdb, is_loongarch64, is_mips, is_mips32, is_mips64, is_ppc, is_qemu_system, is_riscv, is_s390x,
                              is_ppc32, is_ppc64, is_sparc32, is_support_secure_world, is_riscv32, is_riscv64, is_vmware, is_x86,
                              is_x86_16, is_x86_32, is_x86_64)
from gef.core.registers import get_register
from gef.core.qemu import QemuMonitor, SystemManagementMemory, read_physmem
from gef.core.registers import to_unsigned_long
from gef.core.symbols import Symbol
from gef.core.utils import (GefUtil, align, align_to_ptrsize, is_double_link_list, is_single_link_list,
                            slice_unpack, switch_to_intel_syntax, u2i)


class _LateKernelModule:
    """Proxy for the kernel model layer, imported on first attribute access.

    `gef.core.kernel` imports this module, so importing it here at module scope
    would be circular. The ported finder bodies stay verbatim and reach
    `Kernel`/`Ksym`/`AddrMap`/`KernelPerCpu` through this proxy instead.
    """

    def __init__(self, name):
        self._name = name

    def __getattr__(self, item):
        import importlib
        module = importlib.import_module("gef.core.kernel")
        return getattr(getattr(module, self._name), item)

    def __call__(self, *args, **kwargs):
        import importlib
        module = importlib.import_module("gef.core.kernel")
        return getattr(module, self._name)(*args, **kwargs)


Kernel = _LateKernelModule("Kernel")
Ksym = _LateKernelModule("Ksym")
AddrMap = _LateKernelModule("AddrMap")
KernelPerCpu = _LateKernelModule("KernelPerCpu")
KernelTask = _LateKernelModule("KernelTask")
KernelNamespace = _LateKernelModule("KernelNamespace")
KernelXArray = _LateKernelModule("KernelXArray")
KernelSysctl = _LateKernelModule("KernelSysctl")
KernelResourceLayout = _LateKernelModule("KernelResourceLayout")
KernelDmesgLegacyRing = _LateKernelModule("KernelDmesgLegacyRing")
KernelConstsX86 = _LateKernelModule("KernelConstsX86")
KernelConstsX64 = _LateKernelModule("KernelConstsX64")
KernelConstsArm32 = _LateKernelModule("KernelConstsArm32")
KernelConstsArm64 = _LateKernelModule("KernelConstsArm64")
KernelConstsRiscv = _LateKernelModule("KernelConstsRiscv")
KernelConstsMips = _LateKernelModule("KernelConstsMips")
KernelConstsPpc = _LateKernelModule("KernelConstsPpc")
KernelConstsS390x = _LateKernelModule("KernelConstsS390x")
KernelConstsLoongarch = _LateKernelModule("KernelConstsLoongarch")
KernelConstsSparc32 = _LateKernelModule("KernelConstsSparc32")


class PageMap:
    """A collection of utility functions that are related to memory map from page tables."""

    @staticmethod
    @Cache.cache_until_next
    def get_page_maps_by_pagewalk(command):
        if is_kgdb():
            info("Start `pagewalk`")
        res = gdb.execute(command, to_string=True)
        if 'Exception raised' in res:
            gef_print(res)
        return res

    @staticmethod
    @Cache.cache_until_next
    def get_page_maps_arm64_optee_secure_memory(verbose=False):
        from gef.commands.kernel.trustzone import XSecureMemAddrCommand
        # heuristic search of qemu-system memory
        sm = QemuMonitor.get_secure_memory_map(verbose)
        if sm is None:
            err("Could not find secure memory maps")
            return None
        data = XSecureMemAddrCommand.read_secure_memory(sm, 0x0, sm.size, verbose)
        data_list = slice_unpack(data, 8)

        """
        enum teecore_memtypes {
            MEM_AREA_TEE_RAM = 1,
            MEM_AREA_TEE_RAM_RX,
            MEM_AREA_TEE_RAM_RO,
            MEM_AREA_TEE_RAM_RW,
            MEM_AREA_INIT_RAM_RO,
            MEM_AREA_INIT_RAM_RX,
            MEM_AREA_NEX_RAM_RO,
            MEM_AREA_NEX_RAM_RW,
            MEM_AREA_NEX_DYN_VASPACE,
            MEM_AREA_TEE_DYN_VASPACE,
            MEM_AREA_TEE_COHERENT,
            MEM_AREA_TEE_ASAN,
            MEM_AREA_IDENTITY_MAP_RX,
            MEM_AREA_NSEC_SHM,
            MEM_AREA_NEX_NSEC_SHM,
            MEM_AREA_RAM_NSEC,
            MEM_AREA_RAM_SEC,
            MEM_AREA_ROM_SEC,
            MEM_AREA_IO_NSEC,
            MEM_AREA_IO_SEC,
            MEM_AREA_EXT_DT,
            MEM_AREA_MANIFEST_DT,
            MEM_AREA_TRANSFER_LIST,
            MEM_AREA_RES_VASPACE,
            MEM_AREA_SHM_VASPACE,
            MEM_AREA_TS_VASPACE,
            MEM_AREA_PAGER_VASPACE,
            MEM_AREA_SDP_MEM,
            MEM_AREA_DDR_OVERALL,
            MEM_AREA_SEC_RAM_OVERALL,
            MEM_AREA_MAXTYPE
        };
        struct tee_mmap_region {
            unsigned int type; /* enum teecore_memtypes */
            unsigned int region_size;
            paddr_t pa;
            vaddr_t va;
            size_t size;
            uint32_t attr; /* TEE_MATTR_* above */
        };
        """
        maps = []
        old_i = -1
        for i in range(len(data_list) - 4):
            type_ = data_list[i] & 0xffff_ffff
            region_size = (data_list[i] >> 32) & 0xffff_ffff
            if type_ == 0 or 30 < type_: # enum teecore_memtypes
                continue
            if region_size & 0xfff or region_size < 0x1000 or 0xffff_f000 < region_size:
                continue
            pa, va, size, attr = data_list[i + 1:i + 5]
            if pa & 0xfff or 0xffff_f000 < pa:
                continue
            if va & 0xfff or 0xffff_f000 < va:
                continue
            if size & 0xfff or size < 0x1000 or 0xffff_f000 < size:
                continue
            if len(maps) > 0 and old_i + 5 != i: # Judging continuity
                continue
            maps.append([va, va + size, pa, pa + size])
            old_i = i
        return maps

    @staticmethod
    def get_page_maps(FORCE_PREFIX_S, verbose=False):
        if is_arm64():
            if FORCE_PREFIX_S is True:
                return PageMap.get_page_maps_arm64_optee_secure_memory(verbose) # already parsed
            else:
                res = PageMap.get_page_maps_by_pagewalk("pagewalk 1 --quiet --no-pager --no-merge --disable-color")
        else:
            if FORCE_PREFIX_S is None:
                res = PageMap.get_page_maps_by_pagewalk("pagewalk --quiet --no-pager --no-merge --disable-color")
            elif FORCE_PREFIX_S is True:
                res = PageMap.get_page_maps_by_pagewalk("pagewalk -S --quiet --no-pager --no-merge --disable-color")
            elif FORCE_PREFIX_S is False:
                res = PageMap.get_page_maps_by_pagewalk("pagewalk -s --quiet --no-pager --no-merge --disable-color")
        res = sorted(set(res.splitlines()))
        res = list(filter(lambda line: line.endswith("]"), res))
        res = list(filter(lambda line: "[+]" not in line, res))
        maps = []
        for line in res:
            vrange, prange, *_ = line.split()
            vstart, vend = [int(x, 16) for x in vrange.split("-")]
            pstart, pend = [int(x, 16) for x in prange.split("-")]
            maps.append((vstart, vend, pstart, pend))
        if maps == []:
            if is_x86():
                warn("Make sure you are in ring0 (=kernel mode)")
            elif is_arm32():
                warn("Make sure you are in supervisor mode (=kernel mode)")
                warn("Make sure qemu 3.x or higher")
            elif is_arm64():
                warn("Make sure you are in EL1 (=kernel mode)")
                warn("Make sure qemu 3.x or higher")
            return None
        return maps

    @staticmethod
    def v2p_from_map(address, maps):
        for vstart, vend, pstart, _pend in maps:
            if vstart <= address < vend:
                offset = address - vstart
                paddr = pstart + offset
                return paddr
        return None

    @staticmethod
    def p2v_from_map(address, maps): # return list
        vaddrs = []
        for vstart, _vend, pstart, pend in maps:
            if pstart <= address < pend:
                offset = address - pstart
                vaddr = vstart + offset
                vaddrs.append(vaddr)
        return vaddrs



class KernelAddressHeuristicFinderUtil:
    """A class that has utility for KernelAddressHeuristicFinder."""

    MAX_CANDIDATE_ANCHORS = 0x1000

    @staticmethod
    def is_kernel_space(v):
        # s390x has separate address spaces for the kernel and the user, and the kernel uses the low addresses
        if is_s390x():
            return True
        if AddressUtil.is_msb_on(v):
            return True
        # VMSPLIT_1G and VMSPLIT_2G_OPT place the kernel space below the MSB
        if not is_32bit():
            return False
        if is_riscv32():
            return v >= 0xc000_0000
        constants = KernelAddressHeuristicFinder.consts()
        if constants:
            task_size = constants.TASK_SIZE
        else:
            task_size = None
        return task_size is not None and task_size <= v

    @staticmethod
    def common_addr_gen(res, regexp, skip, skip_msb_check, read_valid):
        for line in res.splitlines():
            m = re.search(regexp, line)
            if not m:
                continue
            v = AddressUtil.normalize_address(int(m.group(1), 16))
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(v):
                continue
            if read_valid and not is_valid_addr_addr(v): # not is_valid_addr, but is_valid_addr_addr
                continue
            if skip > 0:
                skip -= 1
                continue
            yield v

    @staticmethod
    def x64_x86_any_const(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"(?:# |,)(0x\w{8,})"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_x86_mov_reg_const(res, reg=r"\w+", skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"mov\s+" + reg + r"\s*,\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_x86_add_reg_const(res, reg=r"\w+", skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"add\s+" + reg + r"\s*,\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_lea_reg_const(res, reg=r"\w+", skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"lea\s+" + reg + r"\s*,\s*\[.*([+-]0x\w+)\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_x86_cmp_const(res, reg=r"\w+", skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"cmp\s+" + reg + r"\s*,\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_x86_dword_ptr_src(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r",\s*DWORD PTR \[.*([+-]0x\w+)\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_x86_byte_ptr(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"BYTE PTR \[.*([+-]0x\w+)\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_ds_absolute(res, skip=0, skip_msb_check=False, read_valid=False):
        # x86_32 uses absolute addressing for globals. (e.g., `test BYTE PTR ds:0xc2c0cbec,0x1`)
        regexp = r"\bds:(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_dword_ptr_rip_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"DWORD PTR \[rip\+0x\w+\].*#\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_byte_ptr_rip_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"BYTE PTR \[rip\+0x\w+\].*#\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_rip_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"QWORD PTR \[rip\+0x\w+\].*#\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ref(res, skip=0, skip_msb_check=False, read_valid=False):
        # A word-sized global, either accessed rip-relative or passed by address (e.g., to memcpy).
        # An int (`DWORD PTR`) is skipped. (e.g., `mov QWORD PTR [rip+0x...],rax  # 0x...`, `mov rdi,0x...`)
        regexp = r"(?:(?:QWORD|XMMWORD|YMMWORD) PTR \[rip\+0x\w+\].*#\s*|\bmov\s+\w+\s*,\s*)(0x\w{8,})\b"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_any_ptr_rip_base(res, skip=0, skip_msb_check=False, read_valid=False):
        # Use this when the C type of the global changes between versions. (e.g., `bool` -> `int`)
        regexp = r"(?:BYTE|WORD|DWORD|QWORD) PTR \[rip\+0x\w+\].*#\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_rip_base_store(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"QWORD PTR \[rip\+0x\w+\],[^#]*#\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_disp_load(res, skip=0, skip_msb_check=False, read_valid=False):
        # The load side of `x64_qword_ptr_disp_store`.
        # (e.g., `mov rsi,QWORD PTR [rax-0x7df3ef38]` where rax is an array index already scaled)
        regexp = r",\s*QWORD PTR \[(?!rip)\w+([-+]0x\w{8,})\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_disp_store(res, skip=0, skip_msb_check=False, read_valid=False):
        # Use this when the symbol is folded into the displacement of a store.
        # (e.g., `mov QWORD PTR [rax-0x63ea2fe0],r14` where rax is a per-cpu base)
        # The 8 digits keep the stack slots (`[rbp-0x20]`) out, and rip-relative belongs to
        # `x64_qword_ptr_rip_base_store` because there the displacement is not the address.
        regexp = r"QWORD PTR \[(?!rip)\w+([-+]0x\w{8,})\]\s*,"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_gs_rip_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"QWORD PTR gs:\[rip\+0x\w+\].*#\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_array_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"QWORD PTR \[.*\*8([-+]0x\w+)\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_lea_array_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"lea\s+\w+\s*,\s*\[.*\*8([-+]0x\w+)\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_dword_ptr_array4_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"DWORD PTR \[.*\*4([+-]0x\w+)\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_dword_ptr_array8_base(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"DWORD PTR \[.*\*8([+-]0x\w+)\]"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_ds(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"QWORD PTR ds:\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x64_qword_ptr_gs(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"QWORD PTR gs:\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_dword_ptr_ds(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"DWORD PTR ds:\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_dword_ptr_fs(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"(?:DWORD PTR |mov\s+eax,\s*)fs:\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_noptr_ds(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"ds:\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_noptr_ds_store(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"ds:\s*(0x\w+)\s*,"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def x86_mov_noptr_ds(res, skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"mov.*ds:\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def aarch64_cmp_const(res, reg=r"\w+", skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"cmp\s+" + reg + r"\s*,\s*#(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def drop_clobbered_regs(line, *regmaps):
        """Forget the bases whose register the instruction in `line` overwrites."""
        m = re.search(r":\s*(\S+)\s+(\w+)", line)
        if not m:
            return
        mnemonic, dst = m.group(1), m.group(2)
        if mnemonic in ("bl", "blr", "blx"):
            regs = ["x{:d}".format(i) for i in range(19)] + ["r0", "r1", "r2", "r3", "r12", "ip"] # caller-saved
        elif mnemonic.startswith(("ld", "mov", "mrs")):
            regs = [re.sub(r"^w", "x", dst)] # the bases are keyed by the `x` name
        else:
            return
        for reg in regs:
            for regmap in regmaps:
                regmap.pop(reg, None)
        return

    @staticmethod
    def aarch64_adrp_ldr(res, skip=0, skip_msb_check=False, read_valid=False, allow_add=False):
        bases = {}
        for line in res.splitlines():
            m = re.search(r"adrp\s+(\w+),\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                continue
            if allow_add:
                # A displacement too large for the ldr is folded into an add first. Unlike
                # `aarch64_adrp_add_ldr` this keeps the candidates in instruction order, which
                # matters when the same function also has a plain adrp + ldr.
                m = re.search(r"add\s+(\w+),\s*(\w+),\s*#(0x\w+)", line)
                if m:
                    dstreg = m.group(1)
                    srcreg = m.group(2)
                    v = int(m.group(3), 16)
                    if srcreg in bases:
                        bases[dstreg] = bases[srcreg] + v
                    else:
                        bases.pop(dstreg, None)
                    continue
            w = None
            m = re.search(r"ldr\s+\w+,\s*\[(\w+),\s*#(\d+)\]", line)
            if m:
                srcreg = m.group(1)
                v = int(m.group(2), 0)
                if srcreg in bases:
                    w = AddressUtil.normalize_address(bases[srcreg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def aarch64_adrp_ldrb(res, skip=0, skip_msb_check=False, read_valid=False):
        # Use this when the global is a `bool`/`u8`, which is loaded by `ldrb` instead of `ldr`.
        bases = {}
        for line in res.splitlines():
            m = re.search(r"adrp\s+(\w+),\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                continue
            w = None
            m = re.search(r"ldrb\s+\w+,\s*\[(\w+)(?:,\s*#(\d+))?\]", line)
            if m:
                srcreg = m.group(1)
                if m.group(2):
                    v = int(m.group(2), 0)
                else:
                    v = 0
                if srcreg in bases:
                    w = AddressUtil.normalize_address(bases[srcreg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def aarch64_adrp_ldrsw(res, skip=0, skip_msb_check=False, read_valid=False):
        # Use this when the global is an `int` that feeds a 64-bit operand, which makes the
        # compiler load it by `ldrsw` instead of `ldr`.
        bases = {}
        for line in res.splitlines():
            m = re.search(r"adrp\s+(\w+),\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                continue
            w = None
            m = re.search(r"ldrsw\s+\w+,\s*\[(\w+)(?:,\s*#(\d+))?\]", line)
            if m:
                srcreg = m.group(1)
                if m.group(2):
                    v = int(m.group(2), 0)
                else:
                    v = 0
                if srcreg in bases:
                    w = AddressUtil.normalize_address(bases[srcreg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def aarch64_adrp_str(res, skip=0, skip_msb_check=False, read_valid=False):
        bases = {}
        for line in res.splitlines():
            m = re.search(r"adrp\s+(\w+),\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                continue
            w = None
            m = re.search(r"str\s+\w+,\s*\[(\w+)(?:,\s*#(\d+))?\]", line)
            if m:
                dstreg = m.group(1)
                if m.group(2):
                    v = int(m.group(2), 0)
                else:
                    v = 0
                if dstreg in bases:
                    w = AddressUtil.normalize_address(bases[dstreg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def aarch64_adrp_add(res, skip=0, skip_msb_check=False, read_valid=False):
        bases = {}
        for line in res.splitlines():
            m = re.search(r"adrp\s+(\w+),\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                continue
            w = None
            m = re.search(r"add\s+(\w+),\s*(\w+),\s*#(0x\w+)", line)
            if m:
                dstreg = m.group(1)
                srcreg = m.group(2)
                v = int(m.group(3), 16)
                if srcreg in bases:
                    w = AddressUtil.normalize_address(bases[srcreg] + v)
                # the add leaves a page offset in dstreg, so a following add must not restart
                # from the adrp page (`aarch64_adrp_add_add` handles that sequence)
                bases.pop(dstreg, None)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def aarch64_adrp_add_add(res, skip=0, skip_msb_check=False, read_valid=False):
        bases = {}
        add1time = {}
        for line in res.splitlines():
            m = re.search(r"adrp\s+(\w+),\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                base = int(m.group(2), 16)
                bases[reg] = base
                add1time.pop(reg, None) # adrp overwrites reg, so the pending add1time is stale
                continue
            m = re.search(r"add\s+(\w+),\s*(\w+),\s*#(0x\w+)", line)
            if m:
                dstreg = m.group(1)
                srcreg = m.group(2)
                v = int(m.group(3), 16)
                if srcreg in add1time:
                    w = AddressUtil.normalize_address(add1time[srcreg] + v)
                    if skip_msb_check or KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                        if not read_valid or is_valid_addr_addr(w):
                            if skip <= 0:
                                yield w
                            skip -= 1
                if srcreg in bases:
                    add1time[dstreg] = bases[srcreg] + v
                continue
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases, add1time)

    @staticmethod
    def aarch64_adrp_add_ldr(res, skip=0, skip_msb_check=False, read_valid=False, reg=r"\w+", with_pc=False):
        bases = {}
        add1time = {}
        for line in res.splitlines():
            m = re.search(r"adrp\s+(\w+),\s*(0x\w+)", line)
            if m:
                base_reg = m.group(1)
                v = int(m.group(2), 16)
                bases[base_reg] = v
                add1time.pop(base_reg, None)
                continue
            m = re.search(r"add\s+(\w+),\s*(\w+),\s*#(0x\w+)", line)
            if m:
                dstreg = m.group(1)
                srcreg = m.group(2)
                v = int(m.group(3), 16)
                if srcreg in bases:
                    add1time[dstreg] = bases[srcreg] + v
                    bases.pop(dstreg, None)
                    continue
            w = None
            m = re.search(r"ldr\s+" + reg + r",\s*\[(\w+),\s*#(\d+)\]", line)
            if m:
                srcreg = m.group(1)
                v = int(m.group(2), 0)
                if srcreg in add1time:
                    w = AddressUtil.normalize_address(add1time[srcreg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases, add1time)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            if with_pc:
                m = re.search(r"^\s*(?:=>\s*)?(0x[0-9a-f]+)", line)
                if m:
                    yield int(m.group(1), 16), w
            else:
                yield w

    @staticmethod
    def aarch64_adrp_use(res, skip=0, skip_msb_check=False, read_valid=False):
        """Yield the `adrp` based addresses where a 64-bit datum is accessed through them.

        This follows a section anchor, whose `adrp` + `add` is not the variable itself:
            adrp x1, 0xffffffc008988000; add x1, x1, #0x658; stp x2, x3, [x1, #32]  <-- anchor+0x678
            adrp x19, ...; add x19, x19, #0x210; add x0, x19, #0x8; bl memcpy         <-- the argument
        A 32-bit access (`ldr w20, [x1, #704]`, an int such as `nr_cpu_ids`) is skipped."""
        bases = {}
        for line in res.splitlines():
            m = re.search(r":\s*(\S+)\s*(.*)", line)
            if not m:
                continue
            mnemonic, operands = m.group(1), m.group(2)
            m = re.match(r"(x\d+),\s*(0x\w+)", operands)
            if mnemonic == "adrp" and m:
                bases[m.group(1)] = int(m.group(2), 16)
                continue
            found = []
            m = re.match(r"(x\d+),\s*(x\d+|sp),\s*(?:#(0x\w+|\d+)(,\s*lsl\s*#12)?|[xw]\d+)", operands)
            if mnemonic == "add" and m:
                # an index register (`add x0, x4, x0, lsl #3`) keeps the base of the array
                if m.group(2) in bases:
                    if m.group(3):
                        v = int(m.group(3), 0)
                        if m.group(4):
                            v <<= 12
                    else:
                        v = 0
                    bases[m.group(1)] = bases[m.group(2)] + v
                else:
                    bases.pop(m.group(1), None)
                continue
            m = re.fullmatch(r"(x\d+),\s*(x\d+)", operands)
            if mnemonic == "mov" and m:
                if m.group(2) in bases:
                    bases[m.group(1)] = bases[m.group(2)]
                else:
                    bases.pop(m.group(1), None)
                continue
            m = re.match(r"x\d+,.*\[(x\d+)(?:,\s*#(-?0x\w+|-?\d+))?(?:,\s*[xw]\d+[^\]]*)?\]", operands)
            if m and m.group(1) in bases and mnemonic != "prfm":
                base = bases[m.group(1)]
                if m.group(2):
                    found.append(base + int(m.group(2), 0))
                else:
                    found.append(base)
            if mnemonic in ("bl", "blr"):
                found += [bases[reg] for reg in ("x0", "x1") if reg in bases]
                for i in range(19): # caller-saved
                    bases.pop("x{:d}".format(i), None)
            elif not re.fullmatch(
                r"st(?!l?xr)\w*|b|br|b\.\w+|bti|cbn?z|tbn?z|cmp|cmn|tst|ccmp|ccmn|prfm|ret|nop|dmb|dsb|isb|\w*asp|udf|\.inst",
                mnemonic,
            ):
                m = re.match(r"([xw])(\d+)", operands)
                if m:
                    bases.pop("x" + m.group(2), None)
            for w in found:
                w = AddressUtil.normalize_address(w)
                if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                    continue
                if read_valid and not is_valid_addr_addr(w):
                    continue
                if skip > 0:
                    skip -= 1
                    continue
                yield w

    @staticmethod
    def arm32_movw_movt(res, skip=0, skip_msb_check=False, read_valid=False, allow_cc=False):
        bases = {}
        for line in res.splitlines():
            if allow_cc:
                m = re.search(r"movw(?:cc)?\s+(\w+),\s*#(0x[0-9a-f]+|\d+)", line)
            else:
                m = re.search(r"movw\s+(\w+),\s*#(0x[0-9a-f]+|\d+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 0)
                bases[reg] = v
                continue
            if allow_cc:
                m = re.search(r"movt(?:cc)?\s+(\w+),\s*#(0x[0-9a-f]+|\d+)", line)
            else:
                m = re.search(r"movt\s+(\w+),\s*#(0x[0-9a-f]+|\d+)", line)
            w = None
            if m:
                reg = m.group(1)
                v = int(m.group(2), 0) << 16
                if reg in bases:
                    w = AddressUtil.normalize_address(bases[reg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def arm32_movw_movt_ldr(res, skip=0, skip_msb_check=False, read_valid=False, allow_cc=False, mnemonic="ldr"):
        bases = {}
        add1time = {}
        for line in res.splitlines():
            if allow_cc:
                m = re.search(r"movw(?:cc)?\s+(\w+),.+[;@]\s*(0x\w+)", line)
            else:
                m = re.search(r"movw\s+(\w+),.+[;@]\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                add1time.pop(reg, None)
                continue
            if allow_cc:
                m = re.search(r"movt(?:cc)?\s+(\w+),.+[;@]\s*(0x\w+)", line)
            else:
                m = re.search(r"movt\s+(\w+),.+[;@]\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16) << 16
                if reg in bases:
                    add1time[reg] = bases[reg] + v
                    continue
            m = re.search(r"add\s+(\w+),\s*(\w+),\s*\w+,\s*lsl\s*#\d+", line)
            if m:
                dstreg = m.group(1)
                srcreg = m.group(2)
                if srcreg in add1time:
                    add1time[dstreg] = add1time[srcreg]
                    continue
            w = None
            m = re.search(mnemonic + r"\s+\w+,\s*\[(\w+)(?:,\s*#(\d+))?\]", line)
            if m:
                reg = m.group(1)
                if m.group(2):
                    v = int(m.group(2), 0)
                else:
                    v = 0
                if reg in add1time:
                    w = AddressUtil.normalize_address(add1time[reg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases, add1time)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def arm32_movw_movt_str(res, skip=0, skip_msb_check=False, read_valid=False, allow_cc=False):
        bases = {}
        add1time = {}
        for line in res.splitlines():
            if allow_cc:
                m = re.search(r"movw(?:cc)?\s+(\w+),.+[;@]\s*(0x\w+)", line)
            else:
                m = re.search(r"movw\s+(\w+),.+[;@]\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                add1time.pop(reg, None)
                continue
            if allow_cc:
                m = re.search(r"movt(?:cc)?\s+(\w+),.+[;@]\s*(0x\w+)", line)
            else:
                m = re.search(r"movt\s+(\w+),.+[;@]\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16) << 16
                if reg in bases:
                    add1time[reg] = bases[reg] + v
                    continue
            w = None
            m = re.search(r"str\s+\w+,\s*\[(\w+)(?:,\s*#(\d+))?\]", line)
            if m:
                reg = m.group(1)
                if m.group(2):
                    v = int(m.group(2), 0)
                else:
                    v = 0
                if reg in add1time:
                    w = AddressUtil.normalize_address(add1time[reg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases, add1time)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def arm32_movw_movt_add(res, skip=0, skip_msb_check=False, read_valid=False):
        bases = {}
        add1time = {}
        for line in res.splitlines():
            m = re.search(r"movw\s+(\w+),.+[;@]\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16)
                bases[reg] = v
                add1time.pop(reg, None)
                continue
            m = re.search(r"movt\s+(\w+),.+[;@]\s*(0x\w+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 16) << 16
                if reg in bases:
                    add1time[reg] = bases[reg] + v
                    continue
            w = None
            m = re.search(r"add\s+\w+,\s*(\w+),\s*#(\d+)", line)
            if m:
                reg = m.group(1)
                v = int(m.group(2), 0)
                if reg in add1time:
                    w = AddressUtil.normalize_address(add1time[reg] + v)
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases, add1time)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield w

    @staticmethod
    def arm32_ldr_reg_const(res, reg=r"\w+", skip=0, skip_msb_check=False, read_valid=False):
        regexp = r"ldr\s+" + reg + r",.*[;@]\s*(0x\w+)"
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def arm32_ldr_pc_relative(res, skip=0, read_valid=False):
        for line in res.splitlines():
            m = re.search(r"ldr\s+\w+,\s*\[pc,\s*#(\d+)\]", line)
            if m:
                ofs = AddressUtil.normalize_address(int(m.group(1), 0))
                pos = AddressUtil.normalize_address(int(line.split()[0].replace(":", ""), 16))
                v = read_int_from_memory(pos + 4 * 2 + ofs)
                if is_valid_addr(v):
                    if skip <= 0:
                        yield v
                    skip -= 1
                    continue
            m = re.search(r"ldr\s+\w+,\s*\[pc\]", line)
            if m:
                pos = AddressUtil.normalize_address(int(line.split()[0].replace(":", ""), 16))
                v = read_int_from_memory(pos + 4 * 2)
                if is_valid_addr(v):
                    if read_valid and not is_valid_addr_addr(v):
                        continue
                    if skip <= 0:
                        yield v
                    skip -= 1
                    continue

    @staticmethod
    def arm32_ldr_pc_relative_ldr(res, skip=0, read_valid=False):
        bases = {}
        for line in res.splitlines():
            m = re.search(r"ldr\s+(\w+),\s*\[pc,\s*#(\d+)\]", line)
            if m:
                reg = m.group(1)
                ofs = AddressUtil.normalize_address(int(m.group(2), 0))
                pos = AddressUtil.normalize_address(int(line.split()[0].replace(":", ""), 16))
                v = read_int_from_memory(pos + 4 * 2 + ofs)
                bases[reg] = v
                continue
            w = None
            m = re.search(r"ldr\s+\w+,\s*\[(\w+),\s*#(\d*)\]", line)
            if m:
                reg = m.group(1)
                ofs = AddressUtil.normalize_address(int(m.group(2), 0))
                if reg in bases:
                    w = AddressUtil.normalize_address(bases[reg] + ofs)
            else:
                m = re.search(r"ldr\s+\w+,\s*\[(\w+)\]", line)
                if m:
                    reg = m.group(1)
                    if reg in bases:
                        w = AddressUtil.normalize_address(bases[reg])
                        if read_valid and not is_valid_addr_addr(w):
                            w = None
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if skip <= 0:
                yield w
            skip -= 1

    @staticmethod
    def arm32_ldr_pc_relative_str(res, skip=0, read_valid=False):
        bases = {}
        for line in res.splitlines():
            m = re.search(r"ldr\s+(\w+),\s*\[pc,\s*#(\d+)\]", line)
            if m:
                reg = m.group(1)
                ofs = AddressUtil.normalize_address(int(m.group(2), 0))
                pos = AddressUtil.normalize_address(int(line.split()[0].replace(":", ""), 16))
                v = read_int_from_memory(pos + 4 * 2 + ofs)
                bases[reg] = v
                continue
            w = None
            m = re.search(r"str\s+\w+,\s*\[(\w+)(?:,\s*#(\d+))?\]", line)
            if m:
                reg = m.group(1)
                if m.group(2):
                    ofs = AddressUtil.normalize_address(int(m.group(2), 0))
                else:
                    ofs = 0
                if reg in bases:
                    w = AddressUtil.normalize_address(bases[reg] + ofs)
                    if read_valid and not is_valid_addr_addr(w):
                        w = None
            KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, bases)
            if w is None:
                continue
            if skip <= 0:
                yield w
            skip -= 1

    @staticmethod
    def arm32_const_use(res, skip=0, skip_msb_check=False, read_valid=False):
        """Yield the constant based addresses where memory is accessed through them.

        The constant is `movw` + `movt` or a literal pool (`ldr r3, [pc, #4]`), and it is
        usually a section anchor rather than the variable itself:
            movw r3, #19496; movt r3, #32944; str r2, [r3, #4]  <-- 0x80b04c28+4
            movw r4, ...; movt r4, ...; mov r1, r4; bl _test_and_set_bit  <-- the argument"""
        bases = {}
        movw = {}
        for line in res.splitlines():
            m = re.search(r"^\s*(?:=>\s*)?(0x[0-9a-f]+)(?:\s+<[^>]*>)?:\s*(\S+)\s*(.*)", line)
            if not m:
                continue
            pos, mnemonic, operands = int(m.group(1), 16), m.group(2), m.group(3)
            m = re.match(r"(\w+),.+[;@]\s*(0x\w+)", operands)
            if mnemonic == "movw" and m:
                movw[m.group(1)] = int(m.group(2), 16)
                bases.pop(m.group(1), None)
                continue
            if mnemonic == "movt" and m:
                if m.group(1) in movw:
                    bases[m.group(1)] = movw.pop(m.group(1)) + (int(m.group(2), 16) << 16)
                continue
            m = re.match(r"(\w+),\s*\[pc(?:,\s*#(-?\d+))?\]", operands)
            if mnemonic == "ldr" and m:
                v = read_int_from_memory(pos + 4 * 2 + int(m.group(2) or 0), safe=True)
                if v is None:
                    bases.pop(m.group(1), None)
                else:
                    bases[m.group(1)] = v
                continue
            m = re.fullmatch(r"(\w+),\s*(\w+),\s*#(\d+)", operands)
            if mnemonic == "add" and m:
                if m.group(2) in bases:
                    bases[m.group(1)] = bases[m.group(2)] + int(m.group(3))
                else:
                    bases.pop(m.group(1), None)
                continue
            m = re.fullmatch(r"(\w+),\s*(\w+)", operands)
            if mnemonic == "mov" and m:
                if m.group(2) in bases:
                    bases[m.group(1)] = bases[m.group(2)]
                else:
                    bases.pop(m.group(1), None)
                continue
            found = []
            m = re.search(r"\[(\w+)(?:,\s*#(-?\d+))?\]", operands)
            if m and m.group(1) in bases and re.match(r"(?:ldr|str)", mnemonic):
                found.append(bases[m.group(1)] + int(m.group(2) or 0))
            if mnemonic in ("b", "bl", "blx"): # including a tail call
                found += [bases[reg] for reg in ("r0", "r1") if reg in bases]
                if mnemonic != "b":
                    for reg in ("r0", "r1", "r2", "r3", "r12", "ip", "lr"): # caller-saved
                        bases.pop(reg, None)
            elif not re.fullmatch(
                r"str(?!ex)\w*|stm\w*|push|cmp\w*|cmn\w*|tst\w*|teq\w*|pld|pli|nop|dmb|dsb|isb|udf"
                r"|bx?(?:eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(?:\.[wn])?", mnemonic
            ):
                m = re.match(r"(\w+)", operands)
                if m:
                    bases.pop(m.group(1), None)
            for w in found:
                w = AddressUtil.normalize_address(w)
                if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                    continue
                if read_valid and not is_valid_addr_addr(w):
                    continue
                if skip > 0:
                    skip -= 1
                    continue
                yield w

    @staticmethod
    def riscv_auipc_gen(
        res, use_addi, use_mem, skip, skip_msb_check, read_valid,
        word_only=False, follow_addi=False, load_mnemonic=None, with_pc=False, include_lui=False,
        follow_index=False
    ):
        """Yield the addresses built from `auipc rd, hi20` and the following `lo12(rd)`.
        `use_addi` takes `addi rX, rd, lo12` (the address itself), and `use_mem` takes the
        displacement of a load/store such as `ld rX, lo12(rd)` or `sd rX, lo12(rd)`.
        `word_only` limits the latter to the accesses as wide as a pointer.
        `follow_addi` keeps the result of `addi` as a base, for a member accessed at an offset
        from the address of the whole object (e.g. `addi s4, s4, lo12` then `ld s2, 176(s4)`).
        `load_mnemonic` selects a load width and also includes gp-relative loads.
        `follow_index` ignores a variable array index added to a known base.
        `include_lui` also accepts absolute addresses constructed with `lui`."""
        bases = {}
        for line in res.splitlines():
            m = re.match(r"\s*(?:=>\s*)?(0x[0-9a-f]+)(?:\s+<[^>]*>)?:\s*(\S+)\s*(.*)", line)
            if not m:
                continue
            pc, mnemonic = int(m.group(1), 16), m.group(2)
            ops = [x.strip() for x in m.group(3).split("#", 1)[0].split(",")]
            if (mnemonic == "auipc" or (include_lui and mnemonic == "lui")) and len(ops) == 2:
                try:
                    hi20 = int(ops[1], 0) & 0xfffff
                except ValueError:
                    bases.pop(ops[0], None)
                    continue
                if hi20 & 0x80000:
                    hi20 -= 0x100000
                if mnemonic == "auipc":
                    bases[ops[0]] = pc + (hi20 << 12)
                else:
                    bases[ops[0]] = hi20 << 12
                continue
            w = None
            if follow_index and mnemonic == "add" and len(ops) == 3 and ops[1] in bases and ops[2] not in bases:
                bases[ops[0]] = bases[ops[1]]
                continue
            if mnemonic == "addi" and len(ops) == 3 and ops[1] in bases:
                try:
                    offset = int(ops[2], 0)
                except ValueError:
                    bases.pop(ops[0], None)
                    continue
                if use_addi:
                    w = AddressUtil.normalize_address(bases[ops[1]] + offset)
                if follow_addi:
                    bases[ops[0]] = bases[ops[1]] + offset
            elif use_mem and (
                not word_only or (is_64bit() and mnemonic in ("ld", "sd"))
                or (not is_64bit() and mnemonic in ("lw", "sw"))
            ) \
                    and (load_mnemonic is None or mnemonic == load_mnemonic):
                mm = re.fullmatch(r"(-?\d+)\((\w+)\)", ops[-1])
                if mm and mm.group(2) in bases:
                    w = AddressUtil.normalize_address(bases[mm.group(2)] + int(mm.group(1)))
                elif mm and mm.group(2) == "gp" and load_mnemonic is not None:
                    w = next(KernelAddressHeuristicFinderUtil.riscv_gp_relative(line), None)
            # a store, a branch and a fence write no register; anything else overwrites the first operand
            if mnemonic in ("jal", "jalr", "call", "tail"):
                if follow_addi:
                    # a whole object is usually kept in a callee-saved register across calls
                    bases = {k: v for k, v in bases.items() if re.fullmatch(r"s\d+|fp", k)}
                else:
                    bases.clear()
            elif follow_addi and mnemonic == "addi" and len(ops) == 3 and ops[1] in bases:
                pass
            elif not re.fullmatch(r"(?:c\.)?(?:f?s[bhwdq]|b\w+|j|jr|ret|fence\S*|nop|wfi)", mnemonic):
                bases.pop(ops[0], None)
            if w is None:
                continue
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(w):
                continue
            if read_valid and not is_valid_addr_addr(w):
                continue
            if skip > 0:
                skip -= 1
                continue
            if with_pc:
                yield pc, w
            else:
                yield w

    @staticmethod
    def riscv_auipc_addi(res, skip=0, skip_msb_check=False, read_valid=False, include_lui=False):
        return KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
            res, True, False, skip, skip_msb_check, read_valid, include_lui=include_lui,
        )

    @staticmethod
    def riscv_auipc_use(res, skip=0, skip_msb_check=False, read_valid=False, include_lui=False):
        # `addi` or a pointer-sized load/store, in order. An int (`lw` on RV64) is skipped.
        return KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
            res, True, True, skip, skip_msb_check, read_valid, word_only=True, include_lui=include_lui,
        )

    @staticmethod
    def riscv_load(res, mnemonic="lw", skip=0, include_lui=False, follow_index=False):
        return KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
            res, False, True, skip, False, False, follow_addi=True, load_mnemonic=mnemonic, include_lui=include_lui,
            follow_index=follow_index,
        )

    @staticmethod
    def riscv_load_store(res, base_register=None):
        """Map (base register, member offset, width) to the global load source."""
        loads = {}
        for mnemonic in ("lw", "ld"):
            loads.update(KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
                res, False, True, 0, False, False, follow_addi=True, load_mnemonic=mnemonic, with_pc=True,
            ))
        registers = {}
        if base_register:
            pointers = {base_register: 0}
        else:
            pointers = {}
        stores = {}
        for line in res.splitlines():
            match = re.match(r"\s*(?:=>\s*)?(0x[0-9a-f]+)(?:\s+<[^>]*>)?:\s*(\S+)\s*(.*)", line)
            if not match:
                continue
            pc, mnemonic = int(match.group(1), 16), match.group(2)
            ops = [part.strip() for part in match.group(3).split("#", 1)[0].split(",")]
            pointer = None
            if mnemonic == "mv" and len(ops) == 2:
                pointer = pointers.get(ops[1])
            elif mnemonic == "addi" and len(ops) == 3 and ops[1] in pointers:
                try:
                    pointer = pointers[ops[1]] + int(ops[2], 0)
                except ValueError:
                    pass
            if mnemonic in ("sw", "sd") and len(ops) == 2:
                target = re.fullmatch(r"(-?\d+)\((\w+)\)", ops[1])
                if target:
                    base, offset = target.group(2), int(target.group(1))
                    if base_register:
                        if base not in pointers:
                            continue
                        offset += pointers[base]
                        base = base_register
                    if mnemonic == "sw":
                        width = 4
                    else:
                        width = 8
                    key = (base, offset, width)
                    stores.pop(key, None)
                    if ops[0] in registers and registers[ops[0]][1] == key[2]:
                        stores[key] = registers[ops[0]][0]
            elif pc in loads:
                if mnemonic == "lw":
                    width = 4
                else:
                    width = 8
                registers[ops[0]] = (loads[pc], width)
            elif mnemonic == "mv" and len(ops) == 2 and ops[1] in registers:
                registers[ops[0]] = registers[ops[1]]
            elif re.fullmatch(r"jalr?|call|tail|b\w+|j|jr|ret", mnemonic):
                registers.clear()
                pointers.clear()
            elif not re.fullmatch(r"(?:c\.)?(?:f?s[bhwdq]|fence\S*|nop|wfi)", mnemonic):
                registers.pop(ops[0], None)
            if not re.fullmatch(r"(?:c\.)?(?:f?s[bhwdq]|b\w+|j|jr|ret|fence\S*|nop|wfi)", mnemonic):
                pointers.pop(ops[0], None)
            if pointer is not None:
                pointers[ops[0]] = pointer
        return stores

    @staticmethod
    def riscv_gp_relative(res):
        """Yield the addresses built from `gp` with `addi rX, gp, lo12` or accessed as `lw/ld rX, lo12(gp)`.
        The linker relaxes an access near `__global_pointer$` to a gp-relative one, and the
        kernel keeps `__global_pointer$` in `gp` while it runs."""
        gp = Ksym.get_addr("__global_pointer$")
        if not gp:
            try:
                gp = get_register("$gp")
            except gdb.error:
                return
        if not gp or not KernelAddressHeuristicFinderUtil.is_kernel_space(gp):
            return
        for line in res.splitlines():
            line = line.split("#", 1)[0].rstrip()
            m = re.search(r"\baddi\s+\w+,\s*gp,\s*(-?\d+)$", line) or re.search(r"\b(?:lw|ld)\s+\w+,\s*(-?\d+)\(gp\)", line)
            if m:
                yield AddressUtil.normalize_address(gp + int(m.group(1)))
        return

    @staticmethod
    def filter_addr_gen(addrs, skip, skip_msb_check, read_valid):
        """Apply the common filters of the address generators below to the addresses built from the code."""
        for v in addrs:
            v = AddressUtil.normalize_address(v)
            if not skip_msb_check and not KernelAddressHeuristicFinderUtil.is_kernel_space(v):
                continue
            if read_valid and not is_valid_addr_addr(v):
                continue
            if skip > 0:
                skip -= 1
                continue
            yield v
        return

    @staticmethod
    def parse_insn_line(line, comment):
        """Return (pc, mnemonic, operands) of a line of `x/i`, or None. `comment` starts the comment of the arch."""
        m = re.match(r"\s*(?:=>\s*)?(0x[0-9a-f]+)(?:\s+<[^>]*>)?:\s*(\S+)\s*(.*)", line)
        if not m:
            return None
        ops = [x.strip() for x in m.group(3).split(comment, 1)[0].split(",")]
        return int(m.group(1), 16), m.group(2), ops

    @staticmethod
    def mips_lui_use(res, skip=0, skip_msb_check=False, read_valid=False, access=None):
        """Yield the addresses built from `lui rd, hi16` and the following `(d)addiu rX, rd, lo16` or
        a pointer-sized load/store such as `lw rX, lo16(rd)` (`ld`/`sd` on 64-bit).
        `access` replaces the pointer-sized load/store (e.g., `("lw",)` for an int on 64-bit).
        A 64-bit kernel in CKSEG0 is built with `-msym32`, so the same pair builds a sign-extended address."""

        def gen():
            no_write = r"s[bhwdc]\w*|b\w*|j|jr|t\w+|nop|ssnop|ehb|sync\w*|cache|pref|eret|wait|d?mt\w+"
            if access:
                pointer_access = access
            elif is_64bit():
                pointer_access = ("ld", "sd")
            else:
                pointer_access = ("lw", "sw")
            bases = {}
            call_pending = False
            for line in res.splitlines():
                insn = KernelAddressHeuristicFinderUtil.parse_insn_line(line, "#")
                if insn is None:
                    continue
                _, mnemonic, ops = insn
                try:
                    if mnemonic == "lui" and len(ops) == 2:
                        bases[ops[0]] = u2i((int(ops[1], 0) & 0xffff) << 16, 32)
                        continue
                    if mnemonic in ("addiu", "daddiu") and len(ops) == 3 and ops[1] in bases:
                        yield bases[ops[1]] + int(ops[2], 0)
                    elif mnemonic in pointer_access:
                        m = re.fullmatch(r"(-?\d+)\((\w+)\)", ops[-1])
                        if m and m.group(2) in bases:
                            yield bases[m.group(2)] + int(m.group(1))
                except ValueError:
                    pass
                # the callee keeps s0-s7 and fp (s8), but the instruction in the delay slot
                # (e.g., `jal seq_puts` + `lw a1,8200(v0)`) runs before it
                if call_pending:
                    bases = {k: v for k, v in bases.items() if re.fullmatch(r"s[0-8]|fp", k)}
                    call_pending = False
                # a store, a branch and a trap write no register; anything else overwrites the first operand
                if mnemonic in ("jal", "jalr", "bal"):
                    call_pending = True
                elif not re.fullmatch(no_write, mnemonic):
                    bases.pop(ops[0], None)
            return

        return KernelAddressHeuristicFinderUtil.filter_addr_gen(gen(), skip, skip_msb_check, read_valid)

    @staticmethod
    def mips_lui_use_built_first(res):
        """Return the addresses of `mips_lui_use`, those built by `(d)addiu` (or accessed by ll/sc) first.
        An int on 32-bit is loaded by `lw` as a pointer is (e.g., nr_cpu_ids and __stack_chk_guard), while an object
        passed by its address is built (e.g., `addiu a0,a0,1600` for &selinux_state)."""
        built = list(KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("ll", "sc")))
        return built + [x for x in KernelAddressHeuristicFinderUtil.mips_lui_use(res) if x not in built]

    @staticmethod
    def ppc_addis_use_anchored(res):
        """Return the addresses of `ppc_addis_use`, those built from the result of `addi` first.
        GCC may build the section anchor first (e.g., `addi r3,r10,lo16` and `addi r3,r3,8`), which is only a base."""
        direct = list(KernelAddressHeuristicFinderUtil.ppc_addis_use(res))
        followed = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
        return [x for x in followed if x not in direct] + direct

    @staticmethod
    def ppc_addis_use(res, skip=0, skip_msb_check=False, read_valid=False, follow_addi=False, access=None):
        """Yield the addresses built from `addis rd, r2, hi16` (TOC-relative, 64-bit) or `lis rd, hi16`, and the
        following `addi rX, rd, lo16` or a pointer-sized load/store such as `ld rX, lo16(rd)` (`lwz`/`stw` on 32-bit).
        The TOC of 64-bit is built by the global entry of the function, `addis r2, r12, hi16` and
        `addi r2, r2, lo16`, where r12 is the function address. Otherwise r2 already holds it.
        `follow_addi` also yields the addresses built from the result of `addi`, as GCC accesses the variables
        of a file from the first (the section anchor), such as `addi r10, r10, 8` after `addi r10, r10, lo16`.
        `access` replaces the pointer-sized load/store (e.g., `("lwz",)` for an int on 64-bit)."""

        def gen():
            no_write = r"st\w*|b\w*|cmp\w*|t[wd]\w*|mt\w+|\w*sync|eieio|nop|dcb\w+|icbi"
            if access:
                pointer_access = access
            elif is_64bit():
                pointer_access = ("ld", "std")
            else:
                pointer_access = ("lwz", "stw")
            bases = {}
            if is_64bit():
                toc = get_register("$r2")
                if toc:
                    bases["r2"] = toc
            first = True
            for line in res.splitlines():
                insn = KernelAddressHeuristicFinderUtil.parse_insn_line(line, "#")
                if insn is None:
                    continue
                pc, mnemonic, ops = insn
                try:
                    if first and mnemonic == "addis" and ops[:2] == ["r2", "r12"]:
                        bases["r2"] = pc + (u2i(int(ops[2], 0) & 0xffff, 16) << 16)
                        first = False
                        continue
                    first = False
                    if mnemonic == "addis" and len(ops) == 3 and ops[1] in bases:
                        bases[ops[0]] = bases[ops[1]] + (u2i(int(ops[2], 0) & 0xffff, 16) << 16)
                        continue
                    if mnemonic == "lis" and len(ops) == 2:
                        bases[ops[0]] = u2i((int(ops[1], 0) & 0xffff) << 16, 32)
                        continue
                    if mnemonic == "addi" and ops[:2] == ["r2", "r2"]:
                        bases["r2"] += int(ops[2], 0)
                        continue
                    if mnemonic == "addi" and len(ops) == 3 and ops[1] in bases:
                        address = bases[ops[1]] + int(ops[2], 0)
                        yield address
                        if follow_addi:
                            bases[ops[0]] = address
                            continue
                    elif mnemonic in pointer_access:
                        m = re.fullmatch(r"(-?\d+)\((\w+)\)", ops[-1])
                        if m and m.group(2) in bases:
                            yield bases[m.group(2)] + int(m.group(1))
                except ValueError:
                    pass
                # r2 is the TOC all the time (`ori r2,r2,0` after a call is a nop)
                if mnemonic in ("bl", "bctrl", "blrl"):
                    # the callee keeps r14-r31
                    bases = {k: v for k, v in bases.items() if re.fullmatch(r"r2|r1[4-9]|r2\d|r3[01]", k)}
                elif ops[0] != "r2" and not re.fullmatch(no_write, mnemonic):
                    bases.pop(ops[0], None)
            return

        return KernelAddressHeuristicFinderUtil.filter_addr_gen(gen(), skip, skip_msb_check, read_valid)

    @staticmethod
    def s390x_larl_use(res, skip=0, skip_msb_check=False, read_valid=False, access=None):
        """Yield the addresses of `larl rX, addr` and of the pointer-sized PC-relative accesses (`lgrl`, `stgrl`).
        `access` replaces them (e.g., `("lrl", "llgfrl", "lgfrl")` for the loads of an int)."""
        regexp = r"\b(?:{:s})\s+%r\d+,\s*(0x[0-9a-f]+)".format("|".join(access or ("larl", "lgrl", "stgrl")))
        return KernelAddressHeuristicFinderUtil.common_addr_gen(res, regexp, skip, skip_msb_check, read_valid)

    @staticmethod
    def loongarch_pcalau12i_use_anchored(res):
        """Return the addresses of `loongarch_pcalau12i_use`, those built from the result of `addi.d` first.
        GCC may build the section anchor first (e.g., `addi.d $s2,$s2,8` and `addi.d $s2,$s2,376`), which is only a base."""
        direct = list(KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res))
        followed = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
        return [x for x in followed if x not in direct] + direct

    @staticmethod
    def loongarch_pcalau12i_use(res, skip=0, skip_msb_check=False, read_valid=False, follow_addi=False, access=None):
        """Yield the addresses built from `pcalau12i rd, hi20` (the 4KB page of PC + hi20 << 12) and the following
        `addi.d rX, rd, lo12` or a pointer-sized load/store such as `ld.d rX, rd, lo12` (`ldptr.d` too).
        `follow_addi` also yields the addresses built from the result of `addi.d`, as GCC accesses the variables
        of a file from the first (the section anchor), such as `addi.d $a1, $a1, 16` after `addi.d $a1, $a1, lo12`.
        `access` replaces the pointer-sized load/store (e.g., `("ld.w", "ld.wu", "ldptr.w")` for an int)."""

        def gen():
            pointer_access = access or ("ld.d", "st.d", "ldptr.d", "stptr.d")
            bases = {}
            for line in res.splitlines():
                insn = KernelAddressHeuristicFinderUtil.parse_insn_line(line, "#")
                if insn is None:
                    continue
                pc, mnemonic, ops = insn
                try:
                    if mnemonic == "pcalau12i" and len(ops) == 2:
                        hi20 = int(ops[1], 0) & 0xfffff
                        if hi20 & 0x80000:
                            hi20 -= 0x100000
                        bases[ops[0]] = (pc & ~0xfff) + (hi20 << 12)
                        continue
                    if mnemonic == "addi.d" and len(ops) == 3 and ops[1] in bases:
                        address = bases[ops[1]] + int(ops[2], 0)
                        yield address
                        if follow_addi:
                            bases[ops[0]] = address
                            continue
                    elif mnemonic in pointer_access and len(ops) == 3 and ops[1] in bases:
                        yield bases[ops[1]] + int(ops[2], 0)
                except ValueError:
                    pass
                # a store and a branch write no register; anything else overwrites the first operand
                if mnemonic in ("bl", "jirl"):
                    # the callee keeps s0-s8 and fp
                    bases = {k: v for k, v in bases.items() if re.fullmatch(r"\$(?:s[0-8]|fp)", k)}
                elif not re.fullmatch(r"f?st\w*|b\w*|nop|[di]bar|ertn|idle|break|syscall|cacop|preld\w*", mnemonic):
                    bases.pop(ops[0], None)
            return

        return KernelAddressHeuristicFinderUtil.filter_addr_gen(gen(), skip, skip_msb_check, read_valid)

    @staticmethod
    def sparc32_sethi_use(res, skip=0, skip_msb_check=False, read_valid=False, access=None):
        """Yield the addresses built from `sethi %hi(addr), rd` and the following `or rd, lo10, rX`
        (`add` too) or a word-sized load/store such as `ld [ rd + lo10 ], rX`.
        `access` replaces the word-sized load/store (e.g., `("ldub",)` for a bool)."""

        def gen():
            pointer_access = access or ("ld", "st")
            bases = {}
            call_pending = False
            for line in res.splitlines():
                insn = KernelAddressHeuristicFinderUtil.parse_insn_line(line, "!")
                if insn is None:
                    continue
                _, mnemonic, ops = insn
                try:
                    if mnemonic == "sethi" and len(ops) == 2:
                        m = re.fullmatch(r"%hi\((0x[0-9a-f]+)\)", ops[0])
                        if m:
                            bases[ops[1]] = int(m.group(1), 16)
                            continue
                    # `or rd, 0, rX` is shown as `mov rd, rX` when %lo() is 0 (e.g., `sethi %hi(0xf07a0400), %g1`)
                    if mnemonic == "mov" and len(ops) == 2 and ops[0] in bases:
                        yield bases[ops[0]]
                        bases[ops[1]] = bases[ops[0]]
                        continue
                    if mnemonic in ("or", "add") and len(ops) == 3 and ops[0] in bases:
                        yield bases[ops[0]] + int(ops[1], 0)
                    elif mnemonic in pointer_access:
                        m = re.search(r"\[\s*(%\w+)\s*(?:([+-])\s*(\w+)\s*)?\]", ",".join(ops))
                        if m and m.group(1) in bases:
                            offset = int(m.group(3) or "0", 0)
                            if m.group(2) == "-":
                                offset = -offset
                            yield bases[m.group(1)] + offset
                except ValueError:
                    pass
                # the callee keeps the locals and the ins of this window, but the instruction in the delay slot
                # (e.g., `call f` + `ld [ %g1 + 0x3b4 ], %o1`) runs before it
                if call_pending:
                    bases = {k: v for k, v in bases.items() if re.fullmatch(r"%[li]\d", k)}
                    call_pending = False
                # the destination is the last operand. `save` and `restore` switch the register window.
                if mnemonic in ("save", "restore"):
                    bases.clear()
                elif mnemonic in ("call", "jmpl"):
                    call_pending = True
                elif not re.fullmatch(r"st\w*|clr|b\w*|cmp|tst|ret|retl|jmp|nop|t\w+|unimp", mnemonic):
                    bases.pop(ops[-1], None)
            return

        return KernelAddressHeuristicFinderUtil.filter_addr_gen(gen(), skip, skip_msb_check, read_valid)

    @staticmethod
    def get_kernel_image_range():
        """Return [start, end) of the kernel image (.text/.rodata/.data/.bss), or None if unknown."""
        try:
            klayout = Kernel.layout()
        except Exception:
            return None
        # `rw_end` is 0 when the RW area of an old (=RWX) kernel could not be detected.
        if not klayout.text_base or not klayout.text_size or not klayout.rw_end:
            return None
        # The detected RW area may be truncated because .bss can be mapped as another region,
        # or because a page freed from an alignment gap of the image was reused and had its
        # permission changed, which splits the RW area into pieces at a boot-dependent offset.
        # Merge the regions that are contiguous with .text, but stop at a region larger than
        # the image merged so far, because it is the linear map, not a part of the kernel image.
        end = klayout.text_base
        for entry in klayout.maps:
            if entry.vstart < end:
                continue
            if entry.vstart != end or entry.vsize > max(klayout.text_size, (end - klayout.text_base) * 2):
                break
            if entry.vstart < klayout.rw_end < entry.vend:
                # The RW area ending inside a region is not detected from the mapping but refined from the iomem
                # resource tree or kallsyms, so it is the exact end. The rest of the region is not a part of the
                # image, e.g. the brk area of x86, which is freed after boot and reused by the heap.
                return klayout.text_base, klayout.rw_end
            end = entry.vend
        return klayout.text_base, max(end, klayout.rw_end)

    @staticmethod
    def is_in_kernel_image(x):
        """Sanity check for a symbol that is statically allocated in the kernel image.
        `init_task`, `slab_caches`, `modprobe_path` and so on are always in the kernel image,
        so a candidate outside of it is always wrong and must not be adopted.
        It returns True when the kernel layout is unknown, to keep the legacy behavior."""
        if x is None:
            return False
        image_range = KernelAddressHeuristicFinderUtil.get_kernel_image_range()
        if image_range is None:
            return True
        return image_range[0] <= x < image_range[1]

    @staticmethod
    def is_in_freed_init_region(x):
        """True when `x` lies in the [__init_begin, __init_end) area that is freed after boot.
        A symbol placed there (e.g. `apparmor_initialized`, which is `__initdata` before v4.12)
        is discarded at runtime, so its value is meaningless and it has no live code reference
        to anchor a heuristic search."""
        if x is None:
            return False
        begin = Ksym.get_addr("__init_begin")
        end = Ksym.get_addr("__init_end")
        if begin and not end:
            # `__init_end` is an absolute symbol out of kallsyms in old kernels. Old ARM kernels (e.g., v3.0)
            # place .init right before `_text`, while `_text` is below `__init_begin` in the other layouts.
            end = Ksym.get_addr("_text")
        if not begin or not end:
            return False
        return begin <= x < end

    @staticmethod
    def filter_in_kernel_image(gen):
        """Drop the candidates that are not in the kernel image."""
        for x in gen:
            if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                yield x

    @staticmethod
    def select_idr(candidates):
        """Return the candidate that is really a `struct idr`, not the adjacent `*_idr_lock`.
        The anchor functions take the lock before touching the idr, so newer kernels
        materialize `&*_idr_lock` first. The lock lives in .bss and the idr in .data,
        so adopting the lock is not a slight deviation the caller can absorb.
        Return None if no candidate can be verified."""
        def is_idr(x):
            """Return True if `x` is the base of a `struct idr` whose xarray is populated.
            `xa_node->array` points back to the xarray itself, so it identifies the base address.
            It cannot decide anything while the xarray is empty or holds a single entry."""
            cls = KernelXArray
            cls.initialize_layout()
            for offset in range(0, runtime.current_arch.ptrsize * 20, cls.ptrsize):
                if not is_valid_addr(x + offset):
                    return False
                value = read_int_from_memory(x + offset, safe=True)
                if value is None:
                    return False
                if cls.cache_head_offset(x + offset, value):
                    return True
            return False

        def idr_marker_offset(x):
            """Return the offset of IDR_RT_MARKER that IDR_INIT() stores into xa_flags, or None.
            The marker is ROOT_IS_IDR plus the free mark of the empty tree, so only the
            low flag bits and one or two bits at __GFP_BITS_SHIFT (23 to 29 depending on
            the version, CONFIG_LOCKDEP and CONFIG_CMA) are ever set, and xa_head follows it.
            This recognizes an idr that `is_idr()` cannot see because it is still empty.
            The offset of xa_flags depends on sizeof(spinlock_t), which grows a lot with
            CONFIG_DEBUG_SPINLOCK or CONFIG_PREEMPT_RT, so it is searched instead of assumed."""
            for offset in range(0, runtime.current_arch.ptrsize * 20, 4):
                if not is_valid_addr(x + offset):
                    return None
                data = read_memory(x + offset, 4, safe=True)
                if data is None:
                    return None
                v = u32(data)
                marker = v & ~0xFF
                if (
                    (v & 0xFF) not in (0, 4)
                    or not any(marker == bits << shift for bits in (1, 3) for shift in range(23, 30))
                ):
                    continue
                head_addr = x + align_to_ptrsize(offset + 4)
                if not is_valid_addr(head_addr):
                    return None
                head = read_int_from_memory(head_addr, safe=True)
                if head is None:
                    return None
                if head == 0 or is_valid_addr(head):
                    return offset
            return None

        # An adjacent lock can reach the same marker, but the idr is closer to it.
        best_offset = runtime.current_arch.ptrsize * 20
        best = None
        for x in candidates:
            offset = idr_marker_offset(x)
            if offset is not None and offset < best_offset:
                best_offset, best = offset, x
        if best is not None:
            return best
        for x in candidates:
            if is_idr(x):
                return x
        return None

    @staticmethod
    @Cache.cache_until_next
    def get_list_head_array_stride(addr, count, max_stride=0x200):
        """Return the element size of the array at `addr` whose `count` elements start with a list_head, or None.
        The lock and the padding that follow a list_head never look like a list_head, so the smallest stride
        that makes every element a list_head is the element size. A broken list is accepted if a link
        points back to the head or both links are unreadable, so that the caller can report it."""
        ptrsize = runtime.current_arch.ptrsize

        def is_list_head(head):
            links = (read_int_from_memory(head, safe=True), read_int_from_memory(head + ptrsize, safe=True))
            if links == (head, head):
                return True
            # the lock and the padding never hold aligned kernel pointers that are unreadable or do not point back
            if not all(x and x % ptrsize == 0 and KernelAddressHeuristicFinderUtil.is_kernel_space(x) for x in links):
                return False
            back = (read_int_from_memory(links[0] + ptrsize, safe=True), read_int_from_memory(links[1], safe=True))
            return head in back or back == (None, None)

        if not is_list_head(addr):
            return None
        for stride in range(ptrsize * 2, max_stride + 1, ptrsize):
            if all(is_list_head(addr + stride * i) for i in range(1, count)):
                return stride
        return None

    @staticmethod
    def disassemble_until_next_symbol(addr, count):
        """Disassemble up to `count` instructions from `addr`, dropping what belongs to the next symbol.
        A window wide enough for a KCOV build overruns a short function, and the
        constants of the neighbors are indistinguishable from the ones of the anchor."""
        res = gdb.execute("x/{:d}i {:#x}".format(count, addr), to_string=True)
        end = Ksym.get_next_addr(addr)
        if end is None:
            return res
        lines = []
        for line in res.splitlines():
            m = re.match(r"\s*(?:=>)?\s*(0x[0-9a-f]+)", line)
            if m and int(m.group(1), 16) >= end:
                break
            lines.append(line)
        return "\n".join(lines)

    @staticmethod
    def has_networking_symbols():
        ret = Ksym.get_kallsyms()
        if ret is None or not ret[0]:
            return None
        names = (
            "init_net", "__ksymtab_init_net", "net_initial_ns", "alloc_netdev_mqs", "net_ns_init", "sock_init",
        )
        return any(Ksym.get_addrs(name, match="split") for name in names)

    @staticmethod
    def collect_idr_candidates(prefix):
        """Return the address constants materialized by the functions whose name starts with `prefix`."""
        candidates = []
        for addr in itertools.islice(Ksym.get_addrs(prefix, match="prefix"),
                                     KernelAddressHeuristicFinderUtil.MAX_CANDIDATE_ANCHORS):
            # KCOV builds interleave __sanitizer_cov_trace_* calls, pushing the idr past 40 insns
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 60)
            if is_x86():
                g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
            elif is_arm64():
                # gcc splits the page offset into two adds in some builds
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                )
            elif is_arm32():
                # ARMv7 builds materialize the address with movw/movt instead of a literal pool
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                )
            elif is_riscv():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use_anchored(res)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use_anchored(res)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                return []
            candidates += list(g)
        return candidates





class KernelAddressHeuristicFinder:
    """A class that heuristically finds a specific symbol in the kernel."""

    USE_DIRECTLY = True # for debug
    USE_KSYSCTL = True # for debug
    DEBUG_CONTEXT = False # for debug; report which CPU context resolved each cpu-dependent heuristic

    # the syscall tables of `get_sys_call_table_other(abi)` that are not "sys_call_table"
    SYS_CALL_TABLE_OTHER_NAMES = {
        "n32": "sysn32_call_table", "mips64_o32": "sys32_call_table", "ppc64_32": "compat_sys_call_table",
        "s390x_emu": "sys_call_table_emu",
    }

    def cpu_context_dependent(f):
        """Decorator for the heuristics whose answer depends on which CPU (= gdb thread) is selected.
        The result is memoized per CPU context, so an answer resolved on one CPU is never reused
        on another one. If `KF.DEBUG_CONTEXT` is set, each resolution is reported together with
        the CPU context it was resolved in."""

        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            ret = f(*args, **kwargs)
            if KernelAddressHeuristicFinder.DEBUG_CONTEXT:
                thread = gdb.selected_thread()
                if thread:
                    cpu = KernelPerCpu.get_cpu_label(thread)
                else:
                    cpu = "cpu?"
                if ret is None:
                    value = "None"
                else:
                    value = "{:#x}".format(ret)
                # Report to the real stderr, not via gef_print. These heuristics are often called
                # from a nested `gdb.execute(..., to_string=True)`, which swallows gef_print().
                sys.__stderr__.write("{} {:s}: {:s}() -> {:s}\n".format(
                    Color.colorify("[D]", "bold magenta"), cpu, f.__qualname__, value,
                ))
            return ret

        return Cache.cache_until_next(wrapper, cache_None=False, per_cpu=True)

    @staticmethod
    @Cache.cache_this_session(cache_None=False, until_new_objfile=True)
    def consts():
        # each property memoizes its own value on the returned object, so dropping the
        # object here drops every one of them
        if Kernel.version() is None:
            return None
        if is_x86_64():
            return KernelConstsX64()
        elif is_x86_32():
            return KernelConstsX86()
        elif is_arm64():
            return KernelConstsArm64()
        elif is_arm32():
            return KernelConstsArm32()
        elif is_riscv():
            return KernelConstsRiscv()
        elif is_mips():
            return KernelConstsMips()
        elif is_ppc():
            return KernelConstsPpc()
        elif is_s390x():
            return KernelConstsS390x()
        elif is_loongarch64():
            return KernelConstsLoongarch()
        elif is_sparc32():
            return KernelConstsSparc32()
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_saved_command_line():
        # Do not use Ksym.get_addr since this function is used to discover KPTI,
        # because Ksym.get_addr uses a cache.

        kversion = Kernel.version()

        # plan 1 (available v2.6.28 or later)
        if kversion and "2.6.28" <= kversion:
            # This is OK since we are not looking for `saved_command_line` directly.
            addr = Ksym.get_addr("cmdline_proc_show")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                g = ()
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    # auipc/lui + ld/lw, or a gp-relative load after linker relaxation
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=True),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_current_task():
        if not is_x86():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("current_task")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.1 or later)
        if kversion and "4.1" <= kversion:
            addr = Ksym.get_addr("common_cpu_up")
            if addr:
                res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    # Some builds fold `per_cpu(current_task, cpu) = idle` into the store displacement
                    # instead of materializing `&current_task` first. The store is the more specific
                    # form, so try it before the plain constant (which may be a UBSAN descriptor).
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_disp_store(res),
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, skip_msb_check=True),
                    )
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, skip_msb_check=True)
                for x in g:
                    if x < 0x100:
                        continue
                    if is_x86_64():
                        if x & 0x7:
                            continue
                        if not AddressUtil.is_msb_on(x) and x > 0x10_0000:
                            continue
                    elif is_x86_32():
                        if x & 0x3:
                            continue
                    return x

        # plan 3 (available v2.5.33 or later)
        if kversion and "2.5.33" <= kversion:
            anchors = ["setup_arg_pages"]
            if is_x86_32():
                # gettid reads current without the stack canary load of setup_arg_pages on UP builds.
                anchors = ["__ia32_sys_gettid", "sys_gettid"] + anchors
            addrs = itertools.chain.from_iterable(Ksym.get_addrs(name, match="split") for name in anchors)
            for addr in addrs:
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
                if is_x86_64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_ds(res),
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_gs(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_gs_rip_base(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res),
                    )
                elif is_x86_32():
                    # SMP reads `current` through %fs, and a later plain global (e.g. mmap_min_addr) is not it.
                    # UP has no %fs read, so the plain global is used.
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x86_dword_ptr_fs(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res),
                        KernelAddressHeuristicFinderUtil.x86_mov_noptr_ds(res),
                    )
                for x in g:
                    if x < 0x100:
                        continue
                    if is_x86_64():
                        if x & 0x7:
                            continue
                    elif is_x86_32():
                        if x & 0x3:
                            continue
                    return x
        return None

    @staticmethod
    def dereference_current_task(current_task, cpu_base=None):
        if cpu_base is not None:
            current_task = AddressUtil.normalize_address(cpu_base + current_task)
        task = read_int_from_memory(current_task, safe=True)
        if task and is_valid_addr(task):
            return task
        return None

    @staticmethod
    @cpu_context_dependent
    def get_current_task_for_current_thread():
        if is_kgdb():
            cpu = KernelPerCpu.get_cpu_index(gdb.selected_thread())
            if cpu is not None:
                # `kgdb_info` needs the type information (e.g., not KDB without symbols, or vmlinux-to-elf)
                try:
                    task = to_unsigned_long(gdb.parse_and_eval("kgdb_info[{:d}].task".format(cpu)))
                except gdb.error:
                    task = None
                if task:
                    return task

        if is_arm32():
            # plan 1 (from special register)
            page_offset = KernelAddressHeuristicFinder.get_PAGE_OFFSET()
            if page_offset is None:
                return None
            r = get_register("$TPIDRURO")
            if r and r >= page_offset and is_valid_addr(r):
                return r
            r = get_register("$TPIDRURO_S")
            if r and r >= page_offset and is_valid_addr(r):
                return r

            # plan 2 (from stack top)
            # We need to consider the case where Linux and RTOS are running on different CPUs at the same time.
            # If the stack is not the address the kernel expects to use, it should not be interpreted as a task.

            # The kernel stack of the current task is banked to SVC mode. In the other modes `sp` is
            # either the user stack (USR, SYS) or the small per-CPU exception stack that cpu_init()
            # allocates in the kernel .data (FIQ, IRQ, ABT, UND, MON), so it is not a thread_info.
            cpsr = get_register(runtime.current_arch.flag_register)
            if cpsr is not None and (cpsr & 0b11111) != 0b10011:
                return None

            """
            struct thread_info {
                unsigned long flags;
                int preempt_count;
                mm_segment_t addr_limit; // ~v5.14
                struct task_struct *task; // ~v5.17
                ...
            }
            """
            kversion = Kernel.version()
            if kversion and kversion < "5.15":
                offset_task = runtime.current_arch.ptrsize * 3
            elif kversion and kversion < "5.18":
                offset_task = runtime.current_arch.ptrsize * 2
            else:
                return None

            # THREAD_SIZE is 8 KiB, or 16 KiB if CONFIG_KASAN=y (v5.11 or later). A candidate is accepted only if
            # its task links back to it by `task_struct.stack`. 8 KiB goes first, since the 16 KiB mask on an
            # 8 KiB stack may hit the thread_info of the neighbor task, which also links back.
            for thread_size in [0x2000, 0x4000]:
                current_thread_info = runtime.current_arch.sp & ~(thread_size - 1)
                # check if valid kernel address or not
                if current_thread_info < page_offset:
                    return None
                try:
                    v = read_int_from_memory(current_thread_info + offset_task)
                    if not v or v < page_offset or not is_valid_addr(v):
                        continue
                    # `stack` follows `state` at the top of task_struct, unless the layout is randomized.
                    head = slice_unpack(read_memory(v, runtime.current_arch.ptrsize * 0x10), runtime.current_arch.ptrsize)
                except gdb.MemoryError:
                    # In some threads, $sp points to an invalid address.
                    return None
                if current_thread_info in head:
                    return v
        elif is_riscv():
            # plan 1 (from tp or sscratch)
            # The kernel keeps the current task in tp, and in sscratch while the hart is in U-mode. # codespell:ignore
            # Around the swap at the exception entry, either of them may hold the user tp or 0.
            priv = get_register("priv")
            if priv == 1:
                candidates = [get_register("$tp"), get_register("$sscratch")]
            elif priv == 0:
                candidates = [get_register("$sscratch")]
            else:
                return None
            for r in candidates:
                if not r:
                    continue
                if is_riscv64() and not AddressUtil.is_msb_on(r):
                    continue
                # PAGE_OFFSET is fixed to 0xc0000000 on RV32
                if is_riscv32() and r < 0xc000_0000:
                    continue
                # A U-mode hart cannot reach the kernel pages, so it is not validated by reading. # codespell:ignore
                if priv == 0 or is_valid_addr(r):
                    return r
        elif is_arm64():
            if not is_in_kernel():
                return None
            kversion = Kernel.version()
            if kversion and kversion < "4.5":
                sp = runtime.current_arch.sp
                if kversion < "3.11":
                    thread_size = 0x2000
                else:
                    thread_size = 0x4000
                if sp is not None:
                    r = sp & ~(thread_size - 1)
                else:
                    r = None
            else:
                r = get_register("$SP_EL0")
            if not r or not AddressUtil.is_msb_on(r) or not is_valid_addr(r):
                return None
            if kversion and kversion < "4.10":
                offset_task = GefUtil.offsetof("thread_info", "task")
                if offset_task is None:
                    offset_task = runtime.current_arch.ptrsize * 2
                task = read_int_from_memory(r + offset_task, safe=True)
                if not task or not AddressUtil.is_msb_on(task) or not is_valid_addr(task):
                    return None
                offset_stack = GefUtil.offsetof("task_struct", "stack")
                if offset_stack is not None and read_int_from_memory(task + offset_stack, safe=True) != r:
                    return None
                return task
            return r
        elif is_mips() or is_sparc32() or is_loongarch64():
            # The kernel keeps the thread_info of the current task in $28 (gp) on MIPS, in %g6 on SPARC32 and in $tp
            # on LoongArch (e.g., v6.6). It is at the bottom of the kernel stack, and has `task` at the top (after
            # `uwinmask` on SPARC32). The user has its own value there.
            if not is_in_kernel():
                return None
            if is_sparc32():
                current_thread_info = get_register("$g6")
                offset_task = runtime.current_arch.ptrsize
            elif is_loongarch64():
                current_thread_info = get_register("$tp")
                offset_task = 0
            else:
                current_thread_info = get_register("$gp")
                offset_task = 0
            if not current_thread_info or not KernelAddressHeuristicFinderUtil.is_kernel_space(current_thread_info):
                return None
            # The exception entry from the user sets the register after the kernel mode starts. A candidate is
            # accepted only if its task links back to it by `task_struct.stack`, which follows `state` at the top
            # of task_struct, unless the layout is randomized.
            try:
                v = read_int_from_memory(current_thread_info + offset_task)
                head = None
                if v and KernelAddressHeuristicFinderUtil.is_kernel_space(v) and is_valid_addr(v):
                    head = slice_unpack(read_memory(v, runtime.current_arch.ptrsize * 0x10), runtime.current_arch.ptrsize)
            except gdb.MemoryError:
                return None
            if head is not None and current_thread_info in head:
                return v
            # LoongArch with CONFIG_THREAD_INFO_IN_TASK (e.g., v7.2) keeps the task itself in $tp
            if is_loongarch64() and is_valid_addr(current_thread_info):
                return current_thread_info
        elif is_ppc32():
            # The kernel keeps the current task in r2. The user has its own value there, and the exception entry
            # from the user sets it after the kernel mode starts.
            if not is_in_kernel():
                return None
            r = get_register("$r2")
            if r and KernelAddressHeuristicFinderUtil.is_kernel_space(r) and is_valid_addr(r):
                return r
        elif is_ppc64() or is_s390x():
            # The per-CPU area has the current task followed by the kernel stack pointer of the task,
            # i.e., `paca_struct.__current` and `kstack` on PPC64, and `lowcore.current_task` and `kernel_stack`
            # on s390x (`thread_info` is between them ~v4.9). Their offsets depend on the version and the config.
            if is_ppc64():
                # The kernel keeps the paca in r13, and in SPRG1 also while the user runs (HSPRG0 too as the HV).
                if is_in_kernel():
                    candidates = [get_register("$r13"), get_register("$sprg1"), get_register("$hsprg0")]
                else:
                    candidates = [get_register("$sprg1"), get_register("$hsprg0")]
                data = None
                for paca in dict.fromkeys(candidates):
                    if paca and AddressUtil.is_msb_on(paca):
                        data = read_memory(paca, 0x1000, safe=True)
                        if data is not None:
                            break
            else:
                # The user runs in its own address space (the primary space), where the kernel is not readable.
                if not is_in_kernel():
                    return None
                # The lowcore is at the prefix of the CPU in the absolute address.
                prefix = get_register("$prefix")
                if prefix is None:
                    return None
                data = read_physmem(prefix + 0x300, 0x100)
            if not data:
                return None
            # A pair is accepted only if its task has the base of the stack in `task_struct.stack`, which follows
            # thread_info (THREAD_INFO_IN_TASK, 0x108 bytes on PPC64 v6.6) and `state` at the top of task_struct,
            # unless the layout is randomized. THREAD_SIZE is 8 KiB to 64 KiB (e.g., CONFIG_KASAN=y).
            words = slice_unpack(data, 8)
            for i, task in enumerate(words):
                if not task or task & 0x7:
                    continue
                if not KernelAddressHeuristicFinderUtil.is_kernel_space(task):
                    continue
                for kstack in words[i + 1:i + 3]:
                    if not kstack or kstack & 0x7 or not KernelAddressHeuristicFinderUtil.is_kernel_space(kstack):
                        continue
                    head = read_memory(task, 8 * 0x40, safe=True)
                    if head is None:
                        break
                    head = slice_unpack(head, 8)
                    for thread_size in [0x2000, 0x4000, 0x8000, 0x10000]:
                        stack = kstack & ~(thread_size - 1)
                        # `thread_info` of s390x ~v4.9 is the base itself, not a stack pointer
                        if stack != kstack and stack in head:
                            return task
        return None

    @staticmethod
    @cpu_context_dependent
    @switch_to_intel_syntax
    def get_init_task():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("init_task")
            if x:
                return x

        kversion = Kernel.version()

        # Detecting `init_task` is very difficult.
        # This is because `init_task` itself is rarely used, while `init_task.tasks` is used in most cases.
        # On x86/x64, only one case has been found where detection is stable.
        # However, there appear to be cases where it cannot be detected.

        def looks_like_init_task(task):
            # Only `init_task` has comm == "swapper/0" (or "swapper" when CONFIG_SMP=n),
            # so this rejects another statically allocated object in the same section.
            # For example, `task_struct.scx.tasks_node` (v6.12 or later) also links every task
            # and its head `scx_tasks` is in the kernel .data section, but it is located
            # before `tasks`, so it is found first.
            # init_task also points to itself through real_parent, parent and group_leader.
            data = read_memory(task, get_pagesize(), safe=True)
            if data is None:
                return False
            return (b"swapper/0\0" in data or b"swapper\0" in data) \
                and slice_unpack(data, runtime.current_arch.ptrsize).count(task) >= 3

        # plan 2 (available v3.4 or later)
        if kversion and "3.4" <= kversion:
            if is_x86():
                for addr in Ksym.get_addrs("do_exit", match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 600)
                    if is_x86_64():
                        g = KernelAddressHeuristicFinderUtil.x64_x86_cmp_const(res)
                    elif is_x86_32():
                        g = KernelAddressHeuristicFinderUtil.x64_x86_cmp_const(res)
                    for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                        # `do_exit` also compares against `&init_mm` and `&init_pid_ns`, so the
                        # candidates must be told apart by what they are, not by their contents.
                        # `init_mm` starts with the live refcount `mm_count` (v6.12 or later),
                        # which is temporarily not 2 right after boot.
                        if not is_valid_addr(x):
                            continue
                        if not looks_like_init_task(x):
                            continue
                        return x

        # On arm32/arm64, that pattern could not be found.
        # However, there is a method to locate `current_task` with 100% stability on arm32/arm64
        # using a special register.
        # In addition, `init_task` is always located in the kernel .data section.
        # Therefore, the following method is implemented:
        # 1. Traverse the linked list `current_task.tasks` starting from `current_task`
        #    and collect all task addresses.
        # 2. Select the task with the smallest distance from the kernel .data section.
        # This method can also be applied to x86/x64 as long as `current_task` can be obtained.

        def get_offset_tasks(current_task, require_init_task=False):
            # search for init_task->tasks
            # On CPU1, the task list is doubly linked, but on others it is not.
            # For example:
            #   CPU1: cpu1_current_task <-> task1 <-> task2 <-> ... <-> cpu1_current_task
            #   CPU2: cpu2_current_task  -> task1 <-> task2 <-> ... <-> cpu1_current_task
            # Therefore, we should read one element at a time and verify the linkage.
            if require_init_task:
                klayout = Kernel.layout()
            else:
                klayout = None
            for i in range(0x200):
                offset_tasks = runtime.current_arch.ptrsize * i
                current_task_tasks = current_task + offset_tasks
                if not is_valid_addr(current_task_tasks):
                    return None
                if require_init_task and klayout.rw_base and klayout.rw_size:
                    task_list = KernelTask.get_task_list(current_task, offset_tasks)
                    rw_end = klayout.rw_base + klayout.rw_size
                    has_init_task = len(task_list) > 5 and any(
                        (klayout.rw_base <= task < rw_end
                         or (is_64bit() and task >= klayout.rw_base))
                        and looks_like_init_task(task)
                        for task in task_list
                    )
                    if has_init_task:
                        return offset_tasks
                    continue
                task1 = read_int_from_memory(current_task_tasks)
                if is_double_link_list(task1, min_len=5):
                    return offset_tasks
            return None

        def get_init_task_from_current(current):
            if current is None:
                return None
            klayout = Kernel.layout()
            # `init_task` may sit below `rw_base` (e.g. `.data..init_task` placed before `.data`),
            # so accept `current` on the boot CPU whenever it is in the image and its comm matches.
            if KernelAddressHeuristicFinderUtil.is_in_kernel_image(current) and looks_like_init_task(current):
                return current

            offset_tasks = get_offset_tasks(current, require_init_task=True)
            if offset_tasks:
                # `current` itself is also a task, so it is included.
                task_list = KernelTask.get_task_list(current, offset_tasks)
                min_distance_task = (None, 0xffff_ffff_ffff_ffff)
                for task in task_list:
                    # Only `init_task` is statically allocated. The others are on the slab.
                    if not KernelAddressHeuristicFinderUtil.is_in_kernel_image(task):
                        continue
                    distance = abs((klayout.rw_base or klayout.text_base) - task)
                    if min_distance_task[1] > distance:
                        min_distance_task = (task, distance)
                if min_distance_task[0] is not None:
                    return min_distance_task[0]
            return None

        # plan 3 (from current)
        current = None
        if is_arm() or is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            current = KernelAddressHeuristicFinder.get_current_task_for_current_thread()
        elif is_x86():
            current_task = KernelAddressHeuristicFinder.get_current_task()
            if current_task:
                p = KernelAddressHeuristicFinder.get_per_cpu_offset()
                if p and is_valid_addr(p):
                    cpu_base = read_int_from_memory(p)
                    current = KernelAddressHeuristicFinder.dereference_current_task(current_task, cpu_base)
                elif KernelAddressHeuristicFinderUtil.is_kernel_space(current_task) and is_valid_addr(current_task):
                    current = KernelAddressHeuristicFinder.dereference_current_task(current_task)

        init_task = get_init_task_from_current(current)
        if init_task is not None:
            return init_task

        # Except on x86, another CPU may have a readable current task and a complete task list.
        if is_arm() or is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            from gef.commands.base import ContextManager
            orig_thread = gdb.selected_thread()
            threads = (thread for thread in KernelPerCpu.get_cpu_threads() if thread != orig_thread)
            with ContextManager.threads(threads) as threads:
                for _thread in threads:
                    current = KernelAddressHeuristicFinder.get_current_task_for_current_thread()
                    init_task = get_init_task_from_current(current)
                    if init_task is not None:
                        break
            if init_task is not None:
                return init_task

        # plan 4 (from init_task.comm and init_thread_union on arm32)
        # Before v5.15, thread_info is stored at the bottom of the kernel stack and
        # contains a backlink to task_struct.  This also works when every CPU is in
        # user mode and no current kernel stack is visible through $sp.
        if is_arm32() and kversion and kversion < "5.15":
            klayout = Kernel.layout()
            if klayout.rw_base and klayout.rw_size:
                rw_data = read_memory(klayout.rw_base, min(klayout.rw_size, 0x100_0000), safe=True) or b""

                page_offset = KernelAddressHeuristicFinder.get_PAGE_OFFSET()
                pos = -1
                while page_offset:
                    pos = rw_data.find(b"swapper/0\0", pos + 1)
                    if pos == -1:
                        break

                    comm = klayout.rw_base + pos
                    start = max(0, pos - 0x2000)
                    task_data = rw_data[start:pos]
                    for i in range(0, len(task_data) - runtime.current_arch.ptrsize + 1, runtime.current_arch.ptrsize):
                        stack = u32(task_data[i:i + runtime.current_arch.ptrsize])
                        if stack < page_offset or stack & 0x1fff:
                            continue
                        task = read_int_from_memory(stack + runtime.current_arch.ptrsize * 3, safe=True)
                        if task is None:
                            continue
                        if not klayout.rw_base + start <= task < comm:
                            continue

                        offset_tasks = get_offset_tasks(task)
                        if offset_tasks is None:
                            continue

                        # Verify the inferred comm offset against several tasks so a
                        # coincidental aligned pointer cannot be accepted as init_task.
                        offset_comm = comm - task
                        task_pos = task + offset_tasks
                        try:
                            for _ in range(5):
                                name_addr = task_pos - offset_tasks + offset_comm
                                name = read_memory(name_addr, 16).split(b"\0", 1)[0]
                                if not name or any(c < 0x20 or c >= 0x7f for c in name):
                                    break
                                task_pos = read_int_from_memory(task_pos)
                            else:
                                return task
                        except gdb.MemoryError:
                            continue

        # plan 5 (from the self-references in init_task)
        # `real_parent`, `parent` and `group_leader` of `init_task` all point to `init_task`
        # itself, so its own address appears at least 3 times inside the object, while the
        # self-pointing list_heads (children, sibling, thread_group, ...) hit only twice.
        # Only the pointers stored after the address they hold are counted. That drops both
        # the structures that are merely pointed at from the objects in front of them and
        # the `next` of a self-pointing list_head, which sits at the address it holds.
        # This needs no `current`, so it also works when every CPU is halted outside the
        # kernel (user mode, or the secure world on OP-TEE targets).
        klayout = Kernel.layout()
        # `init_task` is statically allocated just after .rodata, so the search area is the
        # detected RW range plus, as a fallback, the writable tail of the image starting at
        # the end of .rodata. The latter is needed when the RW range is missing (an old
        # single RWX image) or when it sits above `init_task` (the .rodata->.data gap).
        scan_regions = []
        if klayout.rw_base and klayout.rw_size:
            scan_regions.append((klayout.rw_base, min(klayout.rw_size, 0x100_0000)))
        ro_end = None
        if klayout.ro_base and klayout.ro_size:
            ro_end = klayout.ro_base + klayout.ro_size
        elif klayout.text_base and klayout.text_size:
            ro_end = klayout.text_base + klayout.text_size
        if ro_end is not None and not any(base <= ro_end < base + size for base, size in scan_regions):
            scan_regions.append((ro_end, 0x100_0000))

        unpack = GefUtil.get_unpack()
        for scan_base, scan_size in scan_regions:
            data = GefUtil.read_memory_padded(scan_base, scan_size, chunk_size=0x1_0000)

            for needle in [b"swapper/0\0", b"swapper\0"]:
                pos = -1
                while True:
                    pos = data.find(needle, pos + 1)
                    if pos == -1:
                        break

                    # `comm` is in the latter half of task_struct, so the object starts
                    # somewhere in the window right before it.
                    start = max(0, pos - 0x2000)
                    start += -(scan_base + start) % runtime.current_arch.ptrsize
                    counter = collections.Counter()
                    for i in range(start, pos - runtime.current_arch.ptrsize + 1, runtime.current_arch.ptrsize):
                        v = unpack(data[i:i + runtime.current_arch.ptrsize])
                        if scan_base + start <= v < scan_base + i:
                            counter[v] += 1

                    for task in sorted(counter):
                        if counter[task] < 3:
                            continue
                        if get_offset_tasks(task) is not None:
                            return task
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_init_cred():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("init_cred")
            if x:
                return x

        # plan 2 (from init_task->cred)
        ktask = Kernel.task()
        if ktask.initialize():
            return read_int_from_memory(ktask.init_task + ktask.offset_cred)
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_init_net():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("init_net")
            if x:
                return x

        kversion = Kernel.version()
        candidate = None

        def looks_like_init_net(x):
            if not KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                return False
            if candidate is not None and not x <= candidate < x + get_pagesize():
                return False
            net_namespace_list = Ksym.get_addr("net_namespace_list")
            if net_namespace_list is None:
                return True
            first_net = read_int_from_memory(net_namespace_list)
            if first_net == net_namespace_list:
                return True
            return x <= first_net < x + get_pagesize()

        # plan 2 (available v2.6.35 or later)
        if kversion and "2.6.35" <= kversion:
            for addr in Ksym.get_addrs("net_initial_ns", match="split"):
                # `net_initial_ns` is only 3 instructions long, so the window reaches the neighbors
                # and `aarch64_adrp_add` pairs the adrp of this function with their add.
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    if looks_like_init_net(x):
                        if Ksym.get_addr("net_namespace_list") is not None:
                            return x
                        # Newer net_initial_ns() returns &init_net.ns; prefer a base reference.
                        candidate = x

        # plan 3 (available v2.6.24 or later)
        if kversion and "2.6.24" <= kversion:
            addr = Ksym.get_addr("netdev_boot_base")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res)
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    if not is_valid_addr(x):
                        continue
                    if read_cstring_from_memory(x) == "%s%d":
                        continue
                    if looks_like_init_net(x):
                        return x

        # plan 4 (available v2.6.35 or later)
        if kversion and "2.6.35" <= kversion:
            for addr in Ksym.get_addrs("alloc_netdev_mqs", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 200)
                if is_x86():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    if looks_like_init_net(x):
                        return x

        # plan 5 (exported symbol, absolute or PREL32)
        for addr in Ksym.get_addrs("__ksymtab_init_net", match="split"):
            x = read_int_from_memory(addr, safe=True)
            if x is not None and looks_like_init_net(x):
                return x
            offset = read_int32_from_memory(addr, signed=True, safe=True)
            if offset is not None:
                x = AddressUtil.normalize_address(addr + offset)
                if looks_like_init_net(x):
                    return x
        return candidate

    @staticmethod
    @switch_to_intel_syntax
    def get_init_user_ns():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("init_user_ns")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.6.39 or later)
        # has_capability() is inlined since v6.15, so prefer has_capability_noaudit()
        # which loads &init_user_ns the same way and is always present in kallsyms.
        if kversion and "2.6.39" <= kversion:
            for sym in ("has_capability_noaudit", "has_capability"):
                addr = Ksym.get_addr(sym)
                if not addr:
                    continue
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    return x
        return None

    @staticmethod
    def get_init_ipc_ns():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("init_ipc_ns")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v3.8 or later)
        # init_task.nsproxy is init_nsproxy, whose uts, ipc and pid namespaces are all in the kernel image,
        # and the initial ipc namespace has the fixed inode number.
        if kversion and "3.8" <= kversion:
            init_task = KernelAddressHeuristicFinder.get_init_task()
        else:
            init_task = None
        if init_task:
            is_in_kernel_image = KernelAddressHeuristicFinderUtil.is_in_kernel_image
            members = dict(KernelTask.get_nsproxy_members())
            data = KernelNamespace.read_object(init_task, 0x4000)
            for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(slice_unpack(data, runtime.current_arch.ptrsize)):
                namespaces = [
                    read_int_from_memory(x + members[name], safe=True) for name in ["uts_ns", "ipc_ns", "pid_ns_for_children"]
                ]
                if not all(ns and is_in_kernel_image(ns) for ns in namespaces):
                    continue
                ipc_ns = namespaces[1]
                if KernelNamespace.INIT_INUMS["ipc"] in slice_unpack(KernelNamespace.read_object(ipc_ns, 0x1000), 4):
                    return ipc_ns
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_modules():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("modules")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (find_module was replaced by find_module_all in v3.7.5)
        if kversion:
            if "3.7.5" <= kversion:
                symbol = "find_module_all"
            else:
                symbol = "find_module"
            for addr in Ksym.get_addrs(symbol, match="split"):
                # KCOV builds interleave __sanitizer_cov_trace_* calls, pushing &modules past 40 insns
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 60)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    # &modules is not always folded into the ldr displacement; newer gcc
                    # materializes it with adrp + add (+ add) and loads with no displacement
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                    )
                elif is_riscv():
                    # auipc/lui + addi/lw, or a gp-relative addi after linker relaxation
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    # GCC may access `modules` from the section anchor of the file (e.g., v6.1)
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in g:
                    # modules is a list_head, so it passes even when no module is loaded
                    if is_double_link_list(x):
                        return x
                    # ARM32-LPAE may leave a part of the module area unmapped in the halted context,
                    # so the readable neighbors must link back to the head instead of the whole list
                    ptrsize = runtime.current_arch.ptrsize
                    neighbors = [read_int_from_memory(x + i * ptrsize, safe=True) for i in range(2)]
                    if None in neighbors or any(y & (ptrsize - 1) for y in neighbors):
                        continue
                    links = [
                        read_int_from_memory(y + (1 - i) * ptrsize, safe=True) == x
                        for i, y in enumerate(neighbors) if is_valid_addr(y)
                    ]
                    if links and all(links):
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_chrdevs():

        def is_chrdevs(x):
            # Each of the 255 buckets is NULL or a chain of char_device_struct hashed by major % 255.
            try:
                if not is_valid_addr(x):
                    return False
                found = False
                for i in range(255):
                    v = read_int_from_memory(x + runtime.current_arch.ptrsize * i)
                    seen = set()
                    while v:
                        if v in seen or not is_valid_addr(v):
                            return False
                        seen.add(v)
                        if read_int32_from_memory(v + runtime.current_arch.ptrsize) % 255 != i:
                            return False
                        found = True
                        v = read_int_from_memory(v)
                return found
            except gdb.MemoryError:
                return False

        def get_candidates(res):
            if is_x86_64():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res),
                    KernelAddressHeuristicFinderUtil.x64_lea_array_base(res),
                    KernelAddressHeuristicFinderUtil.x64_qword_ptr_disp_load(res),
                    KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res),
                )
            elif is_x86_32():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.x86_dword_ptr_array4_base(res),
                    KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res),
                )
            elif is_arm64():
                # gcc splits the page offset into two adds in some builds
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                )
            elif is_arm32():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    # Older ARM32 kernels load a section anchor 8 bytes before chrdevs.
                    (x + 8 for x in KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res)),
                )
            elif is_riscv():
                mnemonic = "lw"
                if is_riscv64():
                    mnemonic = "ld"
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    KernelAddressHeuristicFinderUtil.riscv_load(
                        res, mnemonic=mnemonic, include_lui=is_riscv32(), follow_index=True,
                    ),
                )
            elif is_mips():
                return KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                # clang adds the index to a section anchor before the displacement of chrdevs
                # 0xc0000000004f6bcc <chrdev_show+108>: addis r4,r2,187
                # 0xc0000000004f6bd4 <chrdev_show+116>: addi  r4,r4,-20256    <-- cdev_lock (the anchor)
                # 0xc0000000004f6bdc <chrdev_show+124>: add   r3,r4,r3
                # 0xc0000000004f6be0 <chrdev_show+128>: ld    r26,16(r3)       <-- chrdevs[i]
                candidates = list(KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True))
                for x in list(candidates):
                    for offset in range(runtime.current_arch.ptrsize, 0x40, runtime.current_arch.ptrsize):
                        candidates.append(x + offset)
                return candidates
            elif is_s390x():
                return KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                return KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
            elif is_sparc32():
                return KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            return []

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("chrdevs")
            if x:
                return x
            # the address from the debug information is not relocated by KASLR
            try:
                x = Symbol.resolve_address("chrdevs")
                if x is not None and is_chrdevs(x):
                    return x
            except gdb.error:
                pass

        kversion = Kernel.version()

        # plan 2 (available v2.6.16.12 or later, if CONFIG_PROC_FS=y)
        tried = set()
        if kversion and "2.6.17" <= kversion:
            addr = Ksym.get_addr("chrdev_show")
            if addr:
                res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
                for x in get_candidates(res):
                    if x in tried:
                        continue
                    tried.add(x)
                    if is_chrdevs(x):
                        return x

        # plan 3 (available v2.6.x or later)
        # Unlike chrdev_show, the registration functions exist even when CONFIG_PROC_FS=n.
        anchors = [
            "__register_chrdev_region", "__unregister_chrdev_region", "find_dynamic_major",
            "register_chrdev_region", "alloc_chrdev_region", "unregister_chrdev_region",
        ]
        for anchor in anchors:
            for addr in Ksym.get_addrs(anchor, match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 200)
                for x in get_candidates(res):
                    if x in tried:
                        continue
                    tried.add(x)
                    if is_chrdevs(x):
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_cdev_map():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("cdev_map")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.5.70 or later)
        if kversion and "2.5.70" <= kversion:
            addr = Ksym.get_addr("cdev_del")
            if addr:
                if is_arm32():
                    # KASAN pushes the cdev_map load beyond the first 30 instructions.
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
                else:
                    res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_devices_kset():

        def is_devices_kset(x):
            # *x is a kset, and its embedded kobject is named "devices".
            # spinlock_t before the kobject is empty on UP kernels.
            try:
                kset = read_int_from_memory(x)
                if not is_valid_addr(kset):
                    return False
                for i in range(2, 0x20):
                    name = read_int_from_memory(kset + runtime.current_arch.ptrsize * i)
                    if is_valid_addr(name) and read_cstring_from_memory(name) == "devices":
                        return True
            except gdb.MemoryError:
                return False
            return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("devices_kset")
            if x:
                return x
            # the address from the debug information is not relocated by KASLR
            try:
                x = Symbol.resolve_address("devices_kset")
                if x is not None and is_devices_kset(x):
                    return x
            except gdb.error:
                pass

        # plan 2 (available v2.6.25 or later)
        for anchor in ["device_initialize", "devices_kset_move_last"]:
            addr = Ksym.get_addr(anchor)
            if not addr:
                continue
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 30)
            if is_x86_64():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res),
                    KernelAddressHeuristicFinderUtil.x64_qword_ptr_ds(res),
                )
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
            elif is_arm64():
                # devices_kset may be loaded from the address of its neighbor (e.g., `add x20, x20, #0x1c0; ldr x2, [x20, #8]`)
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res),
                )
            elif is_arm32():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                )
            elif is_riscv():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                g = []
            for x in g:
                if is_devices_kset(x):
                    return x
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    @switch_to_intel_syntax
    def get_sys_call_table_x64():
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sys_call_table")
            if x:
                return x

        kversion = Kernel.version()

        if kversion and "6.6.26" <= kversion:
            # On x64, each entry is embedded in `x64_sys_call` as call instruction.
            # So sys_call_table is no longer in use, but it still remains.
            # We won't return yet because we may be able to detect this in plan 5.
            pass

        # plan 2 (available v4.6 ~ v6.6.26)
        if kversion and "4.6" <= kversion < "6.6.26":
            for addr in Ksym.get_addrs("do_syscall_64", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 40)
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res)
                for x in g:
                    return x

        # plan 3 (available v4.2 ~ v4.13)
        if kversion and "4.2" <= kversion < "4.14":
            addr = Ksym.get_addr("entry_SYSCALL_64_fastpath")
            if addr:
                res = gdb.execute("x/10i {:#x}".format(addr), to_string=True)
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res)
                for x in g:
                    return x

        # plan 4 (available v2.6.27 ~ v4.1)
        if kversion and "2.6.27" <= kversion < "4.2":
            addr = Ksym.get_addr("system_call_fastpath")
            if addr:
                res = gdb.execute("x/10i {:#x}".format(addr), to_string=True)
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res)
                for x in g:
                    return x

        # KGDB uses the symbols of vmlinux, so the table is absent here, and reading the image is too slow.
        if is_kgdb():
            return None

        # plan 5 (search for the memory)
        sys_read = Ksym.get_addr("__x64_sys_read")
        sys_write = Ksym.get_addr("__x64_sys_write")
        sys_open = Ksym.get_addr("__x64_sys_open")
        sys_close = Ksym.get_addr("__x64_sys_close")
        if None not in [sys_read, sys_write, sys_open, sys_close]:
            seq_to_find = p64(sys_read) + p64(sys_write) + p64(sys_open) + p64(sys_close)
            klayout = Kernel.layout()
            if klayout.ro_base:
                ro_data = read_memory(klayout.ro_base, klayout.ro_size)
                sys_call_table_offset = ro_data.find(seq_to_find)
                if sys_call_table_offset >= 0:
                    return klayout.ro_base + sys_call_table_offset
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    @switch_to_intel_syntax
    def get_sys_call_table_x32():
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("x32_sys_call_table")
            if x:
                return x

        kversion = Kernel.version()

        if kversion and kversion < "5.4":
            # Not introduced
            return None

        # x32_sys_call_table was replaced by the `x32_sys_call` switch in mainline v6.9
        # (backported to stable trees from v6.6.26), but non-LTS branches such as v6.7
        # still keep the array. Do not gate on the version: plan 2 disassembles
        # do_syscall_64 and only matches when the array actually exists.

        # plan 2 (available v5.4 or later)
        if kversion and "5.4" <= kversion:
            for addr in Ksym.get_addrs("do_syscall_64", match="split"):
                # The x32 dispatch (2nd array-base access) follows the 64-bit one and
                # the possibly inlined exit-work path, so disassemble the whole function
                # to reach it without spilling into the next symbol.
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 200)
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res, skip=1)
                for x in g:
                    return x
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    @switch_to_intel_syntax
    def get_sys_call_table_x86():
        if not is_x86():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            if is_x86_64():
                x = Ksym.get_addr("ia32_sys_call_table")
            elif is_x86_32():
                x = Ksym.get_addr("sys_call_table")
            if x:
                return x

        kversion = Kernel.version()

        if kversion and "6.6.26" <= kversion:
            if is_x86_64():
                # ia32_sys_call_table was replaced by the `ia32_sys_call` switch in
                # mainline v6.9 (backported to stable trees from v6.6.26), but non-LTS
                # branches such as v6.7 still keep the array. Fall through to plan 3,
                # which only matches when the array actually exists.
                pass
            else:
                # On i386, each entry is embedded in `ia32_sys_call` as call instruction.
                # So sys_call_table is no longer in use, but it still remains.
                # We won't return yet because we may be able to detect this in plan 3.
                pass

        # plan 2 (available v2.6.24 ~ v6.6.26)
        if kversion and "6.6.7" <= kversion < "6.6.26":
            if is_x86_64():
                # ia32_sys_call_table is still used, but no detection logic.
                addrs = []
            else:
                addrs = Ksym.get_addrs("do_int80_syscall_32", match="split")
        elif kversion and "4.6" <= kversion < "6.6.7":
            addrs = Ksym.get_addrs("do_int80_syscall_32", match="split")
        elif kversion and "4.4" <= kversion < "4.6":
            if is_x86_64():
                addrs = Ksym.get_addrs("do_syscall_32_irqs_off", match="split")
            else:
                addrs = Ksym.get_addrs("do_syscall_32_irqs_on", match="split")
        elif kversion and "2.6.24" <= kversion < "4.4":
            addrs = Ksym.get_addrs("syscall_call", match="split")
        else:
            addrs = []
        for addr in addrs:
            res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_array4_base(res)
            for x in g:
                return x

        # KGDB uses the symbols of vmlinux, so the table is absent here, and reading the image is too slow.
        if is_kgdb():
            return None

        # plan 3 (search for the memory)
        # Since v4.17, syscall wrappers use the __ia32_sys_* names.  Keep the
        # legacy sys_* sequence as a fallback for older kernels.
        symbol_sequences = [
            ("__ia32_sys_restart_syscall", "__ia32_sys_exit", "__ia32_sys_fork", "__ia32_sys_read"),
            ("sys_restart_syscall", "sys_exit", "sys_fork", "sys_read"),
        ]
        address_sequences = []
        for symbol_sequence in symbol_sequences:
            syscall_addrs = [Ksym.get_addr(symbol) for symbol in symbol_sequence]
            if None not in syscall_addrs:
                address_sequences.append(syscall_addrs)
        if not address_sequences:
            return None

        klayout = Kernel.layout()
        if klayout.ro_base:
            ro_data = read_memory(klayout.ro_base, klayout.ro_size)
            if is_x86_64():
                pack = p64
            else:
                pack = p32
            for syscall_addrs in address_sequences:
                seq_to_find = b"".join(pack(addr) for addr in syscall_addrs)
                sys_call_table_offset = ro_data.find(seq_to_find)
                if sys_call_table_offset >= 0:
                    return klayout.ro_base + sys_call_table_offset
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def get_sys_call_table_arm32():
        if not is_arm32():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sys_call_table")
            if x:
                return x

        # KGDB uses the symbols of vmlinux, so the table is absent here, and reading the image is too slow.
        if is_kgdb():
            return None

        # plan 2 (search for the memory)
        sys_restart_syscall = Ksym.get_addr("sys_restart_syscall")
        sys_exit = Ksym.get_addr("sys_exit")
        sys_forks = (Ksym.get_addr("sys_fork"), Ksym.get_addr("sys_fork_wrapper"))
        sys_read = Ksym.get_addr("sys_read")
        if None not in (sys_restart_syscall, sys_exit, sys_read) and any(addr is not None for addr in sys_forks):
            klayout = Kernel.layout()
            # `sys_call_table` is embedded in the .text area even if `CONFIG_KALLSYMS_ALL=n`
            if klayout.text_base:
                text_data = read_memory(klayout.text_base, klayout.text_size)
                for sys_fork in sys_forks:
                    if sys_fork is None:
                        continue
                    for thumb_bit in (0, 1):
                        syscalls = (sys_restart_syscall, sys_exit, sys_fork, sys_read)
                        seq_to_find = b"".join(p32(addr & ~1 | thumb_bit) for addr in syscalls)
                        sys_call_table_offset = text_data.find(seq_to_find)
                        if sys_call_table_offset >= 0:
                            return klayout.text_base + sys_call_table_offset
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def get_sys_call_table_arm64():
        if not is_arm64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sys_call_table")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v3.7 or later)
        if kversion and "5.6" <= kversion:
            addr = Ksym.get_addr("do_el0_svc")
        elif kversion and "4.18" <= kversion < "5.6":
            addr = Ksym.get_addr("el0_svc_handler")
        elif kversion and "3.7" <= kversion < "4.18":
            addr = Ksym.get_addr("el0_svc")
        else:
            addr = None
        if addr:
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
            g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, read_valid=True)
            if kversion < "4.18":
                # The assembly entry keeps the page-aligned table in x27 without an add.
                g = itertools.chain(g, KernelAddressHeuristicFinderUtil.common_addr_gen(
                    res, r"adrp\s+x27,\s*(0x\w+)", 0, False, True,
                ))
            for x in g:
                return x

        # KGDB uses the symbols of vmlinux, so the table is absent here, and reading the image is too slow.
        if is_kgdb():
            return None

        # plan 3 (search for the memory)
        sys_io_setup = Ksym.get_addr("__arm64_sys_io_setup")
        sys_io_destroy = Ksym.get_addr("__arm64_sys_io_destroy")
        sys_io_submit = Ksym.get_addr("__arm64_sys_io_submit")
        sys_io_cancel = Ksym.get_addr("__arm64_sys_io_cancel")
        if None not in [sys_io_setup, sys_io_destroy, sys_io_submit, sys_io_cancel]:
            seq_to_find = p64(sys_io_setup) + p64(sys_io_destroy) + p64(sys_io_submit) + p64(sys_io_cancel)
            klayout = Kernel.layout()
            if klayout.ro_base:
                ro_data = read_memory(klayout.ro_base, klayout.ro_size)
                sys_call_table_offset = ro_data.find(seq_to_find)
                if sys_call_table_offset >= 0:
                    return klayout.ro_base + sys_call_table_offset
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def get_sys_call_table_riscv(compat=False):
        if not is_riscv():
            return None
        if compat and is_riscv32():
            return None

        if compat:
            name = "compat_sys_call_table"
        else:
            name = "sys_call_table"
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            address = Ksym.get_addr(name)
            if address:
                return address

        if is_kgdb():
            return None

        if compat:
            sequences = (
                (0, ("compat_sys_io_setup", "sys_io_destroy", "compat_sys_io_submit", "sys_io_cancel")),
                (0, ("__riscv_compat_sys_io_setup", "__riscv_sys_io_destroy",
                     "__riscv_compat_sys_io_submit", "__riscv_sys_io_cancel")),
            )
        else:
            sequences = (
                (0, ("sys_io_setup", "sys_io_destroy", "sys_io_submit", "sys_io_cancel")),
                (0, ("__riscv_sys_io_setup", "__riscv_sys_io_destroy",
                     "__riscv_sys_io_submit", "__riscv_sys_io_cancel")),
            )
        return KernelAddressHeuristicFinder.find_sys_call_table(sequences)

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def get_sys_call_table_other(abi):
        """Return the syscall table of `abi` of MIPS, PowerPC, s390x, LoongArch and SPARC32, or None."""
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            address = Ksym.get_addr(KernelAddressHeuristicFinder.SYS_CALL_TABLE_OTHER_NAMES.get(abi, "sys_call_table"))
            if address:
                return address

        if is_kgdb():
            return None

        # (index, functions of the entries from index); the prefixes are of CONFIG_ARCH_HAS_SYSCALL_WRAPPER=y
        # PPC64 ~v4.x interleaves the native and compat entries (`SYSCALL(read)` is `.8byte sys_read,sys_read`),
        # so the compat table begins at the second entry of sys_call_table
        ppc64_interleaved = (
            "sys_read", "sys_read", "sys_write", "sys_write", "sys_open", "compat_sys_open", "sys_close", "sys_close",
        )
        if abi in ("o32", "sparc32"):
            sequences = [(3, ("sys_read", "sys_write", "sys_open", "sys_close"))]
        elif abi in ("ppc32", "ppc64"):
            sequences = [
                (3, ("sys_read", "sys_write", "sys_open", "sys_close")),
                (3, ("__powerpc_sys_read", "__powerpc_sys_write", "__powerpc_sys_open", "__powerpc_sys_close")),
            ]
            if abi == "ppc64":
                sequences.append((6, ppc64_interleaved))
        elif abi in ("mips64_o32", "ppc64_32"):
            # the compat open
            sequences = [
                (3, ("sys_read", "sys_write", "compat_sys_open", "sys_close")),
                (3, ("__powerpc_sys_read", "__powerpc_sys_write", "__powerpc_compat_sys_open", "__powerpc_sys_close")),
            ]
            if abi == "ppc64_32":
                sequences.append((5, ppc64_interleaved))
        elif abi == "n64":
            # n32 also begins with read, write, open and close, but uses the compat rt_sigaction and ioctl
            sequences = [(12, ("sys_brk", "sys_rt_sigaction", "sys_rt_sigprocmask", "sys_ioctl"))]
        elif abi == "n32":
            sequences = [(12, ("sys_brk", "compat_sys_rt_sigaction", "compat_sys_rt_sigprocmask", "compat_sys_ioctl"))]
        elif abi == "s390x":
            # the entries of ~v4.x are 32-bit, which is not supported
            sequences = [(3, ("__s390x_sys_read", "__s390x_sys_write", "__s390x_sys_open", "__s390x_sys_close"))]
        elif abi == "s390x_emu":
            # sys_call_table_emu for 31-bit, which follows sys_call_table (CONFIG_COMPAT=y)
            sequences = [(3, ("__s390_compat_sys_s390_read", "__s390_compat_sys_s390_write", "__s390_compat_sys_open"))]
        elif abi == "loongarch64":
            sequences = [(0, ("sys_io_setup", "sys_io_destroy", "sys_io_submit", "sys_io_cancel"))]
        else:
            return None
        return KernelAddressHeuristicFinder.find_sys_call_table(tuple(sequences))

    @staticmethod
    def find_sys_call_table(sequences):
        """Return the syscall table that holds one of `sequences`, i.e. (index, (function name, ...)) of the
        consecutive entries from index, or None."""
        layout = Kernel.layout()
        if is_32bit():
            pack = p32
        else:
            pack = p64
        for index, sequence in sequences:
            addresses = [Ksym.get_addr(symbol) for symbol in sequence]
            if None in addresses:
                continue
            pattern = b"".join(pack(address) for address in addresses)
            # MIPS puts the tables in .text
            ranges = [(layout.ro_base, layout.ro_size), (layout.rw_base, layout.rw_size)]
            if is_mips():
                ranges.append((layout.text_base, layout.text_size))
            for base, size in ranges:
                if base is None or size is None:
                    continue
                try:
                    data = read_memory(base, size)
                except gdb.MemoryError:
                    continue
                offset = data.find(pattern)
                if offset >= 0:
                    return base + offset - runtime.current_arch.ptrsize * index
        return None

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def get_sys_call_table_arm64_compat():
        if not is_arm64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("compat_sys_call_table")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v3.7 or later)
        if kversion and "5.6" <= kversion:
            addr = Ksym.get_addr("do_el0_svc_compat")
        elif kversion and "4.18" <= kversion < "5.6":
            addr = Ksym.get_addr("el0_svc_compat_handler")
        elif kversion and "3.7" <= kversion < "4.18":
            addr = Ksym.get_addr("el0_svc_compat")
        else:
            addr = None
        if addr:
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
            g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, read_valid=True)
            if kversion < "4.18":
                g = itertools.chain(g, KernelAddressHeuristicFinderUtil.common_addr_gen(
                    res, r"adrp\s+x27,\s*(0x\w+)", 0, False, True,
                ))
            for x in g:
                return x

        # KGDB uses the symbols of vmlinux, so the table is absent here, and reading the image is too slow.
        if is_kgdb():
            return None

        # plan 3 (search for the memory)
        sys_restart_syscall = Ksym.get_addr("__arm64_sys_restart_syscall")
        sys_exit = Ksym.get_addr("__arm64_sys_exit")
        sys_fork = Ksym.get_addr("__arm64_sys_fork")
        sys_read = Ksym.get_addr("__arm64_sys_read")
        sys_write = Ksym.get_addr("__arm64_sys_write")
        sys_open = Ksym.get_addr("__arm64_compat_sys_open")
        if None not in [sys_restart_syscall, sys_exit, sys_fork, sys_read, sys_write, sys_open]:
            seq_to_find = (
                p64(sys_restart_syscall) + p64(sys_exit) + p64(sys_fork) + p64(sys_read) + p64(sys_write) + p64(sys_open)
            )
            klayout = Kernel.layout()
            if klayout.ro_base:
                ro_data = read_memory(klayout.ro_base, klayout.ro_size)
                sys_call_table_offset = ro_data.find(seq_to_find)
                if sys_call_table_offset >= 0:
                    return klayout.ro_base + sys_call_table_offset
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_per_cpu_offset():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("__per_cpu_offset")
            if x:
                return x

        kversion = Kernel.version()

        # CONFIG_SMP=n has none, and `cpu_rq()` in nr_iowait_cpu() is `runqueues` itself, whose first word
        # (e.g., nr_running) looks like an offset
        if KernelPerCpu.is_up_by_banner():
            return None

        # plan 2 (available v3.0 or later)
        if kversion and "3.0" <= kversion:
            addr = Ksym.get_addr("nr_iowait_cpu")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                g = ()
                if is_x86_64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res),
                        KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res),
                    )
                elif is_x86_32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x86_dword_ptr_array4_base(res),
                        KernelAddressHeuristicFinderUtil.x64_x86_dword_ptr_src(res),
                    )
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=True)
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    if not is_valid_addr(x):
                        continue
                    cpu0 = read_int_from_memory(x)
                    if cpu0 and (cpu0 & 0xfff) == 0:
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def find_per_cpu_static_range(offsets):
        """Return (`__per_cpu_start`, `__per_cpu_end`), or (None, None) if they are unknown.
        Both are data symbols, so a CONFIG_KALLSYMS_ALL=n kernel keeps neither, but
        `__is_kernel_percpu_address` (`is_kernel_percpu_address` before v4.14) materializes
        both of them as constants:
            static_size = __per_cpu_end - __per_cpu_start;
            base = __addr_to_pcpu_ptr(pcpu_base_addr); // folds to `__per_cpu_start`
            for_each_possible_cpu(cpu) { start = base + __per_cpu_offset[cpu]; ... }
        `__per_cpu_start` is page aligned, and `__per_cpu_end` is the nearest
        completed address above it, which is enough to tell them apart.
        CONFIG_SMP=n compiles the body away to `return false`, so nothing is found.
        `offsets` is `__per_cpu_offset[]`, which the caller already has."""
        # the static area never fills a whole unit, which may exceed 1MB (e.g., about 2MB with CONFIG_LOCK_STAT=y),
        # and 1MB covers every kernel of the corpus when the unit size is unknown
        limit = 0x10_0000
        if len(offsets) >= 2:
            unit_size = AddressUtil.normalize_address(offsets[1] - offsets[0])
            if 0 < unit_size < 0x1000_0000:
                limit = unit_size

        for name in ["__is_kernel_percpu_address", "is_kernel_percpu_address"]:
            for anchor in Ksym.get_addrs(name, match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(anchor, 60)
                if is_x86():
                    # x86-64 links the section at 0 before v6.15, so the usual msb filter
                    # would throw both constants away
                    g = (int(m.group(1), 16) for m in re.finditer(r"(?:mov|sub)\s+\w+\s*,\s*(0x\w+)\s*$", res, re.MULTILINE))
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = list(itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    ))
                    zero_regs = set(re.findall(r"\bmovw\s+(\w+),\s*#0[ \t]*$", res, re.MULTILINE))
                    matches = re.finditer(r"\bmovt\s+(\w+),\s*#(\d+)", res)
                    g.extend(int(m.group(2)) << 16 for m in matches if m.group(1) in zero_regs)
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    # PPC64 may load `__per_cpu_start` from the TOC (e.g., `ld r28,-32080(r2)`)
                    g = []
                    for x in KernelAddressHeuristicFinderUtil.ppc_addis_use(res):
                        g.append(x)
                        v = read_int_from_memory(x, safe=True)
                        if v:
                            g.append(v)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                consts = sorted({AddressUtil.normalize_address(x) for x in g})
                starts = set(consts)
                if is_riscv32():
                    matches = re.finditer(r"\blui\s+\w+,\s*(0x[0-9a-f]+)\s*$", res, re.MULTILINE)
                    starts.update(AddressUtil.normalize_address(int(m.group(1), 16) << 12) for m in matches)

                for start in sorted(starts):
                    if start % 0x1000: # `__per_cpu_start` is `. = ALIGN(PAGE_SIZE)` in the linker script
                        continue
                    if start == 0:
                        if not is_x86_64():
                            continue
                    elif not KernelAddressHeuristicFinderUtil.is_in_kernel_image(start):
                        # old ARM kernels (e.g., v3.0) place .init, which holds the static area, before `_text`
                        if not KernelAddressHeuristicFinderUtil.is_in_freed_init_region(start):
                            continue
                    end = next((x for x in consts if 0x1000 <= x - start <= limit), None)
                    if end is None:
                        continue
                    # `__per_cpu_start + __per_cpu_offset[cpu]` is the base of the unit of `cpu`,
                    # so a wrong candidate points at nothing
                    bases = [AddressUtil.normalize_address(start + off) for off in offsets or [0]]
                    if not all(is_valid_addr(base) for base in bases):
                        continue
                    return start, end
        return None, None

    @staticmethod
    def find_per_cpu_unit_size(offsets, static_size):
        """Recover pcpu_unit_size from pcpu_chunk_slot when the data symbol is absent.
        pcpu_chunk_slot is inlined into pcpu_chunk_relocate in newer kernels (e.g., v6.19)."""
        if not is_arm32() or not offsets:
            return None
        sorted_offsets = sorted(set(offsets))
        gaps = [b - a for a, b in zip(sorted_offsets, sorted_offsets[1:])]
        limit = min(gaps, default=0x1000_0000)
        anchors = Ksym.get_addrs("pcpu_chunk_slot", match="split") + Ksym.get_addrs("pcpu_chunk_relocate", match="split")
        for anchor in anchors:
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(anchor, 60)
            addresses = itertools.chain(
                KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
            )
            for addr in addresses:
                if not KernelAddressHeuristicFinderUtil.is_in_kernel_image(addr):
                    continue
                size = read_int32_from_memory(addr, safe=True)
                if (
                    size is not None and static_size <= size <= min(limit, 0x1000_0000)
                    and size % get_pagesize() == 0
                    and all((off - offsets[0]) % size == 0 for off in offsets)
                ):
                    return size
        return None

    @staticmethod
    def get_cpu_possible_mask(percpu=None):
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = KernelAddressHeuristicFinder.get_cpu_mask_directly("possible")
            if x:
                return x

        # plan 2 (available v3.0 or later)
        return KernelAddressHeuristicFinder.find_cpu_mask("possible", ["init_cpu_possible"], percpu)

    @staticmethod
    def get_cpu_present_mask():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = KernelAddressHeuristicFinder.get_cpu_mask_directly("present")
            if x:
                return x

        # plan 2 (available v3.2 or later)
        return KernelAddressHeuristicFinder.find_cpu_mask("present", ["init_cpu_present"])

    @staticmethod
    def get_cpu_online_mask():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = KernelAddressHeuristicFinder.get_cpu_mask_directly("online")
            if x:
                return x

        # plan 2 (available v3.2 or later)
        # `init_cpu_online()` is gone since v6.16, while `set_cpu_online()` is out of line
        # before v4.5 and since v5.6
        return KernelAddressHeuristicFinder.find_cpu_mask("online", ["init_cpu_online", "set_cpu_online"])

    @staticmethod
    def get_cpu_mask_directly(kind):
        """Return the address of the cpu mask bitmap of `kind` from the symbols, or None."""
        # v4.5~: `struct cpumask __cpu_possible_mask`
        # ~v4.4: `static DECLARE_BITMAP(cpu_possible_bits, CONFIG_NR_CPUS)`
        for name in ["__cpu_{:s}_mask", "cpu_{:s}_bits"]:
            x = Ksym.get_addr(name.format(kind))
            if x:
                return x
        # ~v4.4: `const struct cpumask *const cpu_possible_mask = to_cpumask(cpu_possible_bits)`,
        # where the static bitmap may be missing from kallsyms
        x = Ksym.get_addr("cpu_{:s}_mask".format(kind))
        if x:
            x = read_int_from_memory(x, safe=True)
            if x and is_valid_addr(x):
                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def find_cpu_mask(kind, anchors, percpu=None):
        """Return the address of the cpu mask bitmap of `kind` found in the code of `anchors`, or None.
        `init_cpu_possible()`, `init_cpu_present()` and `init_cpu_online()` are
        `cpumask_copy(&__cpu_<kind>_mask, src)` (`cpu_<kind>_bits` before v4.5), and
        `set_cpu_online()` sets or clears a bit of it, so the bitmap is the first word-sized datum
        they access. A kernel with a large NR_CPUS reads `nr_cpu_ids` for the length first, which
        is an int, so the helpers below skip the int-sized accesses. A candidate is verified as
        a bitmap too: the boot cpu is always cpu0, `nr_cpu_ids` is the last possible cpu + 1,
        and the other masks are subsets of the possible one."""
        if percpu is None:
            percpu = Kernel.per_cpu()
        if kind != "possible":
            possible = percpu.read_cpu_mask(KernelAddressHeuristicFinder.get_cpu_possible_mask())
        else:
            possible = None

        for name in anchors:
            for anchor in Ksym.get_addrs(name):
                try:
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(anchor, 40)
                except gdb.error:
                    continue
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ref(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_ds_absolute(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_use(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_const_use(res)
                elif is_riscv():
                    # A section anchor shared by several variables is built once and the bitmap is at an offset from it
                    # (`lui s1, 0xc16dc; addi s1, s1, -1712` for cpu_mitigations, then `addi a0, s1, 8`), so try such
                    # addresses before the ones built directly.
                    direct = list(KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()))
                    followed = KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
                        res, True, True, 0, False, False, word_only=True, follow_addi=True, include_lui=is_riscv32(),
                    )
                    g = itertools.chain(
                        [x for x in followed if x not in direct],
                        direct,
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    # init_cpu_*() loads nr_cpu_ids for the length of memcpy() and builds the address of the bitmap
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use_built_first(res)
                elif is_ppc() or is_loongarch64():
                    # The same as RISC-V: the bitmap may be at an offset from a section anchor
                    # (`addi r31,r31,-8032` and `stw r9,12(r31)` of PPC32, `addi.d $a0,$s0,8` of LoongArch).
                    ints = collections.Counter()
                    if is_loongarch64():
                        direct = list(KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res))
                        followed = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                    else:
                        direct = list(KernelAddressHeuristicFinderUtil.ppc_addis_use(res))
                        followed = list(KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True))
                    if is_ppc64():
                        # nr_cpu_ids is an int read from the address of `addi` (`addi r10,r9,-24128` and
                        # `lwz r31,0(r10)`), while the bitmap is accessed by `ld`/`std`. Both yield the address of
                        # `addi`, so the int accesses are what the int loads yield more than the pointer loads.
                        ints.update(KernelAddressHeuristicFinderUtil.ppc_addis_use(
                            res, follow_addi=True, access=("lwz", "lwa", "stw"),
                        ))
                        ints.subtract(followed)
                    # PPC64 builds each variable from the TOC, and the offsets from it reach the next ones
                    # (`addi r8,r8,744` and `addi r8,r8,784` for __num_online_cpus)
                    if is_ppc64():
                        g = direct + [x for x in followed if x not in direct]
                    else:
                        g = [x for x in followed if x not in direct] + direct
                    g = [x for x in g if ints[x] <= 0]
                elif is_s390x():
                    # set_cpu_online() reads the address of the bitmap from the literal (`larl %r5,X` and `ag %r1,0(%r5)`)
                    g = []
                    for x in KernelAddressHeuristicFinderUtil.s390x_larl_use(res):
                        g.append(x)
                        v = read_int_from_memory(x, safe=True)
                        if v:
                            g.append(v)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                    if x % runtime.current_arch.ptrsize:
                        continue
                    cpus = percpu.read_cpu_mask(x)
                    if not cpus:
                        continue
                    # cpu0 can be offline, but never absent
                    if kind != "online" and 0 not in cpus:
                        continue
                    if (
                        kind == "possible" and percpu.is_smp and percpu.nr_cpu_ids is not None
                        and max(cpus) != percpu.nr_cpu_ids - 1
                    ):
                        continue
                    if possible is not None and not cpus <= possible:
                        continue
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_slab_caches():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("slab_caches")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.9 or later)
        if kversion and "4.9" <= kversion:
            addr = Ksym.get_addr("slub_cpu_dead")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res, skip=1)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res, skip=1)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, skip=1)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                    if is_double_link_list(x):
                        return x

        # plan 3 (available v5.9 or later)
        if kversion and "5.9" <= kversion:
            for addr in Ksym.get_addrs("find_mergeable", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 50)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_cmp_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_cmp_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_add(res)
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                    if is_double_link_list(x):
                        return x

        # plan 4 (available v4.10 or before and CONFIG_MEMCG=y)
        if kversion and kversion < "4.11":
            addr = Ksym.get_addr("memcg_update_all_caches")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                    if is_double_link_list(x):
                        return x

        # plan 5 (available v3.11 ~ v4.10 and CONFIG_SLABINFO=y)
        if kversion and "3.11" <= kversion < "4.11":
            addr = Ksym.get_addr("slab_next")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                    if is_double_link_list(x):
                        return x

        # plan 6 (available if CONFIG_SLAB=y)
        addr = Ksym.get_addr("cache_reap")
        if addr:
            res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
            elif is_arm64():
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
            elif is_arm32():
                g = KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res, skip=1)
            elif is_riscv():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                if is_double_link_list(x):
                    return x

        # plan 7 (available v2.6.24 ~ v3.10 and CONFIG_SLABINFO=y)
        if kversion and "2.6.24" <= kversion < "3.11":
            addrs = Ksym.get_addrs("s_next")
            if addrs:
                for s_next in addrs:
                    res = gdb.execute("x/20i {:#x}".format(s_next), to_string=True)
                    if is_x86_64():
                        g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, read_valid=True)
                    elif is_x86_32():
                        g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, read_valid=True)
                    elif is_arm64():
                        g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                    elif is_arm32():
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                            KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                        )
                    elif is_riscv():
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                            KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                        )
                    elif is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                    elif is_s390x():
                        g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    for x in KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g):
                        if is_double_link_list(x):
                            return x

        # plan 8 (available v4.11 ~ v6.11)
        if kversion and "4.11" <= kversion < "6.12":
            addr = Ksym.get_addr("slab_caches_to_rcu_destroy_workfn")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                mutexes = list(KernelAddressHeuristicFinderUtil.filter_in_kernel_image(g))
                # GCC puts slab_caches after slab_mutex, and clang before it (the order of the source)
                for step in (runtime.current_arch.ptrsize, -runtime.current_arch.ptrsize):
                    for slab_mutex in mutexes:
                        for i in range(16):
                            x = slab_mutex + step * i
                            if is_double_link_list(x, min_len=10):
                                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_slab_kset():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("slab_kset")
            if x:
                return x

        # plan 2
        for addr in Ksym.get_addrs("sysfs_slab_add", match="split"):
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res)
            elif is_arm64():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res),
                )
            elif is_arm32():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                )
            elif is_riscv():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                g = []
            for x in g:
                if is_valid_addr(x):
                    y = read_int_from_memory(x)
                    if is_double_link_list(y):
                        return x
                    for i in range(0x40):
                        kobj_name = y + runtime.current_arch.ptrsize * i
                        if not is_valid_addr(kobj_name):
                            continue
                        name_ptr = read_int_from_memory(kobj_name)
                        if read_cstring_from_memory(name_ptr) != "slab":
                            continue
                        if is_double_link_list(kobj_name + runtime.current_arch.ptrsize):
                            return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_modprobe_path():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("modprobe_path")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.modprobe")
            if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                return x

        # plan 3 (from a referencing function; used when register_sysctl is inlined away so ksysctl cannot start)
        # call_modprobe() reads modprobe_path as argv[0]; it is inlined into __request_module in some builds.
        # Only x86 has a byte-selective pattern here; on other arches the array base is indistinguishable
        # from unrelated globals, so plan 3 is skipped and ksysctl (plan 2) is relied upon.
        if is_x86():
            for name in ["call_modprobe", "__request_module"]:
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 40)
                    if is_x86_64():
                        g = KernelAddressHeuristicFinderUtil.x64_byte_ptr_rip_base(res)
                    elif is_x86_32():
                        g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                    for x in g:
                        if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                            return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_poweroff_cmd():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("poweroff_cmd")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.poweroff_cmd")
            if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                return x

        # plan 3 (from a referencing function; used when register_sysctl is inlined away so ksysctl cannot start)
        # __orderly_poweroff() runs poweroff_cmd via run_cmd(); when run_cmd is inlined it appears as
        # `mov reg, poweroff_cmd` inside poweroff_work_func. Only x86 loads the array base as an immediate;
        # poweroff_cmd points at a command-line string, so it is picked out by the ASCII-string check.
        if is_x86():
            for name in ["poweroff_work_func", "__orderly_poweroff"]:
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 60)
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                    for x in g:
                        if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x) and is_ascii_string(x):
                            return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_core_pattern():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("core_pattern")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.core_pattern")
            if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                return x

        # plan 3 (from a referencing function; used when register_sysctl is inlined away so ksysctl cannot start)
        # format_corename() parses core_pattern; it is inlined into do_coredump in some builds, where the
        # reference sits deep in the function, so use a wider window for the fallback. Only x86 has a
        # byte-selective pattern here; on other arches the array base is indistinguishable from unrelated
        # globals, so plan 3 is skipped and ksysctl (plan 2) is relied upon.
        if is_x86():
            for name, n in [("format_corename", 30), ("do_coredump", 200)]:
                addr = Ksym.get_addr(name)
                if addr is None:
                    continue
                res = gdb.execute("x/{:d}i {:#x}".format(n, addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_byte_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                for x in g:
                    if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_phys_base():
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("phys_base")
            if x:
                return read_int_from_memory(x)

        kversion = Kernel.version()

        # plan 2 (available v2.6.24 or later)
        if kversion and "2.6.24" <= kversion:
            addr = Ksym.get_addr("secondary_startup_64")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                for x in g:
                    return read_int_from_memory(x)

        # plan 3 (available v2.6.25 ~ v5.5)
        if kversion and "2.6.25" <= kversion < "5.5":
            addr = Ksym.get_addr("arch_crash_save_vmcoreinfo")
            if addr:
                res = gdb.execute("x/10i {:#x}".format(addr), to_string=True)
                g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                for x in g:
                    s = read_cstring_from_memory(x)
                    if not s:
                        return read_int_from_memory(x)

        # plan 4 (available v3.9 or later)
        if kversion and "3.9" <= kversion:
            for addr in Ksym.get_addrs("__virt_addr_valid", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 50)
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                for x in g:
                    return read_int_from_memory(x)
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_PAGE_OFFSET_base():
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("page_offset_base")
            if x:
                return x

        # plan 2 (from pagewalk)
        klayout = Kernel.layout()
        if not klayout.maps or not klayout.ro_base or not klayout.ro_size:
            return None
        page_offset_base_raw = klayout.maps[0].vstart
        ro_data = read_memory(klayout.ro_base, klayout.ro_size)
        ro_data = slice_unpack(ro_data, runtime.current_arch.ptrsize)
        # ~v4.15 keeps page_offset_base in .data, and the same value may be elsewhere in .rodata.
        # vmalloc_base or vmemmap_base (aligned to 1 GiB) is next to the real one.
        areas = [(klayout.ro_base, ro_data)]
        if klayout.rw_base and klayout.rw_size:
            try:
                rw_data = read_memory(klayout.rw_base, klayout.rw_size)
                areas.append((klayout.rw_base, slice_unpack(rw_data, runtime.current_arch.ptrsize)))
            except gdb.MemoryError:
                pass
        for base, data in areas:
            for index, value in enumerate(data):
                if value != page_offset_base_raw:
                    continue
                neighbors = data[max(index - 1, 0):index] + data[index + 1:index + 2]
                if any(x > page_offset_base_raw and x & 0x3fff_ffff == 0 for x in neighbors):
                    return base + index * runtime.current_arch.ptrsize
        try:
            index = ro_data.index(page_offset_base_raw)
            return klayout.ro_base + index * runtime.current_arch.ptrsize
        except ValueError:
            pass
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_PAGE_OFFSET():
        return KernelAddressHeuristicFinder.consts().PAGE_OFFSET

    @staticmethod
    @switch_to_intel_syntax
    def _get_PAGE_OFFSET():
        if is_x86_64():
            # plan 1 (fixed address)
            kversion = Kernel.version()
            if kversion and kversion < "4.8":
                # kASLR and Level5 pagetable is unsupported, so fixed address
                return 0xffff_8800_0000_0000

            # plan 2 (from get_PAGE_OFFSET_base)
            page_offset_base = KernelAddressHeuristicFinder.get_PAGE_OFFSET_base()
            if page_offset_base:
                return read_int_from_memory(page_offset_base)

            # plan 3 (from pagewalk)
            klayout = Kernel.layout()
            if klayout.maps:
                page_offset_base_raw = klayout.maps[0].vstart
                return page_offset_base_raw
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_PAGE_OFFSET_END():
        return KernelAddressHeuristicFinder.consts().PAGE_OFFSET_END

    @staticmethod
    @switch_to_intel_syntax
    def get_VMALLOC_START():
        return KernelAddressHeuristicFinder.consts().VMALLOC_START

    @staticmethod
    @switch_to_intel_syntax
    def _get_VMALLOC_START():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            vmalloc_base = Ksym.get_addr("vmalloc_base")
            if vmalloc_base:
                return read_int_from_memory(vmalloc_base)

        kversion = Kernel.version()
        vmalloc_start = None
        if is_x86_64():
            # plan 2 (fixed address)
            if kversion and kversion < "4.8":
                # kASLR and Level5 pagetable is unsupported, so fixed address
                return 0xffff_c900_0000_0000

            # plan 3 (from get_PAGE_OFFSET_base)
            page_offset_base = KernelAddressHeuristicFinder.get_PAGE_OFFSET_base()
            if page_offset_base:
                """
                [v6.13.9]
                0xffffffff8d1f0198|+0x0018|+003: 0x0000000100000027  // ?
                0xffffffff8d1f01a0|+0x0020|+004: 0xffff9d9080000000  // page_offset_base
                0xffffffff8d1f01a8|+0x0028|+005: 0xffffaeed80000000  // vmalloc_base
                0xffffffff8d1f01b0|+0x0030|+006: 0xffffec7a80000000  // vmemmap_base

                [v6.2.8]
                0xffffffffa5549a68|+0x0000|+000: 0xffffea0000000000  // vmemmap_base
                0xffffffffa5549a70|+0x0008|+001: 0xffffc90000000000  // vmalloc_base
                0xffffffffa5549a78|+0x0010|+002: 0xffff888000000000  // page_offset_base
                0xffffffffa5549a80|+0x0018|+003: 0x0000002700000001  // ?
                """
                page_offset_base_b = read_int_from_memory(page_offset_base - runtime.current_arch.ptrsize)
                page_offset_base_0 = read_int_from_memory(page_offset_base)
                page_offset_base_a = read_int_from_memory(page_offset_base + runtime.current_arch.ptrsize)
                if page_offset_base_0 < page_offset_base_b:
                    vmalloc_start = page_offset_base_b
                elif page_offset_base_0 < page_offset_base_a:
                    vmalloc_start = page_offset_base_a

                # vmemmap_base may be adjacent to page_offset_base instead.  If
                # the used vmap tree is available, make sure it is contained in
                # the candidate vmalloc range before accepting the candidate.
                if vmalloc_start is not None:
                    result = Kernel.vmalloc().get_areas(only_used=True)
                    if result and result["areas"]:
                        _, s, _, _, _ = result["areas"][0]
                        vmalloc_size_tb = KernelAddressHeuristicFinder.consts().VMALLOC_SIZE_TB
                        if vmalloc_size_tb is not None:
                            vmalloc_size = vmalloc_size_tb << 40
                            if vmalloc_start <= s < vmalloc_start + vmalloc_size:
                                return vmalloc_start
                            vmalloc_start = None

        # plan 4 (from the free vmap areas)
        if kversion and "5.2" <= kversion:
            result = Kernel.vmalloc().get_areas(only_freed=True)
            """
            #    state  virtual address                       size               flags
            0    freed  0x0000000000000001-0xffffc90000000000 0xffffc8ffffffffff
            """
            if result and result["areas"]:
                _, s, e, _, _ = result["areas"][0]
                if s == 1:
                    return e

        # plan 5 (from the used vmap areas and the kernel memory map)
        if kversion:
            result = Kernel.vmalloc().get_areas(only_used=True)
            """
            [vmalloc-dump; x64]
            #    state  virtual address                       size               flags
            0    in-use 0xffffa1c040000000-0xffffa1c040002000 0x2000             VM_IOREMAP

            [pagewalk; x64]
            0xffff9927bfe00000-0xffff9927bffe0000 0x1e0000 0x1000 480 [RW- KERN ACCESSED DIRTY]
            0xffffa1c040000000-0xffffa1c040001000 0x1000   0x1000 1   [RW- KERN ACCESSED DIRTY]

            [vmalloc-dump; x86]
            #    state  virtual address                       size               flags
            0    in-use 0x00000000e07e0000-0x00000000e07e2000 0x2000             VM_IOREMAP

            [pagewalk; x86]
            0x00000000c1b83000-0x00000000dffe0000 - 0x1e45d000 - - [RWX KERN]
            0x00000000e07e0000-0x00000000e07e1000 - 0x1000     - - [RWX KERN]
            """
            if result and result["areas"]:
                _, s, _, _, _ = result["areas"][0]

                # incontinuity check
                klayout = Kernel.layout()
                prev = None
                for entry in klayout.maps:
                    if entry.vstart == s:
                        break
                    prev = entry.vstart

                if prev is not None:
                    if is_64bit():
                        mask = 0xffff_ff00_0000_0000
                        if (prev & mask) != (s & mask):
                            if (s & 0x0fff_ffff) == 0:
                                return s
                    else:
                        mask = 0xff00_0000
                        if (prev & mask) != (s & mask):
                            if (s & 0x0fff) == 0:
                                return s
                else:
                    return s
        if is_x86_64():
            return vmalloc_start
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_VMALLOC_END():
        return KernelAddressHeuristicFinder.consts().VMALLOC_END

    @staticmethod
    @switch_to_intel_syntax
    def get_VMEMMAP_START():
        if is_x86_64() or is_arm64() or is_riscv():
            return KernelAddressHeuristicFinder.consts().VMEMMAP_START
        if is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            return KernelAddressHeuristicFinder.consts().VMEMMAP_START
        return None

    @staticmethod
    @switch_to_intel_syntax
    def _get_VMEMMAP_START():
        if is_x86_64():
            # plan 1 (fixed address)
            kversion = Kernel.version()
            if kversion and kversion < "4.8":
                # kASLR and Level5 pagetable is unsupported, so fixed address
                return 0xffff_ea00_0000_0000

            # plan 2 (directly)
            if KernelAddressHeuristicFinder.USE_DIRECTLY:
                vmemmap_base = Ksym.get_addr("vmemmap_base")
                if vmemmap_base:
                    return read_int_from_memory(vmemmap_base)

            # plan 3 (from the slab pages of kmalloc caches)
            # page = vmemmap_base + pfn * sizeof(struct page), and vmemmap_base is aligned to PUD (1GiB)
            pairs = set()
            first_valid = None
            for pages in Kernel.get_kmalloc_pages():
                valid = [(page, virt) for page, virt in pages if is_valid_addr(page)]
                if not valid:
                    continue
                # CONFIG_SLAB_VIRTUAL lists `struct slab` in the slab-meta area, whose `backing_folio` is in vmemmap
                if Kernel.get_slab_type() == "SLUB" and Kernel.slub().slab_virtual_enabled:
                    kslabv = Kernel.slab_virtual()
                    if not kslabv.initialize():
                        return None
                    folios = []
                    for slab, virt in valid:
                        folio, _ = kslabv.slab_to_page(slab)
                        if is_valid_addr(folio):
                            folios.append((folio, virt))
                    valid = folios
                if valid and first_valid is None:
                    first_valid = valid
                for page, virt in valid:
                    if virt is None:
                        continue
                    phys = AddrMap.v2p(virt)
                    if phys is not None:
                        pairs.add((page, phys >> 12))
                if len(pairs) >= 32:
                    break
            bases = {}
            for (page1, pfn1), (page2, pfn2) in itertools.combinations(pairs, 2):
                if pfn1 == pfn2:
                    continue
                size, remainder = divmod(page2 - page1, pfn2 - pfn1)
                if remainder or not 24 <= size <= 256 or size % runtime.current_arch.ptrsize:
                    continue
                base = page1 - pfn1 * size
                if base & 0x3fff_ffff:
                    continue
                bases[base] = bases.get(base, 0) + 1
            if bases:
                return max(bases, key=bases.get)
            # without two pages of different pfns, assume that a page is in the first 1GiB (pfn < 64GiB / sizeof)
            if first_valid:
                return min(page for page, _ in first_valid) & 0xffff_ffff_c000_0000 # ~((1 << PUD_SHIFT) - 1)
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_VMEMMAP_END():
        if is_x86_64() or is_arm64() or is_riscv():
            return KernelAddressHeuristicFinder.consts().VMEMMAP_END
        if is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            return KernelAddressHeuristicFinder.consts().VMEMMAP_END
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_end_of_fixed_addresses():
        if not is_x86() and not is_arm64():
            return

        kversion = Kernel.version()

        # plan 1 (available v2.6.27 ~)
        if is_x86():
            if kversion and "2.6.27" <= kversion:
                for addr in Ksym.get_addrs("__native_set_fixmap", match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
                    m = re.search(r"\bcmp\s+\w+,\s*(0x\w+)\s*\n[^\n]*\b(jae|jbe|ja|jb)\b", res)
                    if m:
                        return int(m.group(1), 16) + int(m.group(2) in ("ja", "jbe"))

        # plan 2 (available v3.19 ~)
        if is_arm64():
            if kversion and "3.19" <= kversion:
                addr = Ksym.get_addr("__set_fixmap")
                if addr:
                    res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                    g = KernelAddressHeuristicFinderUtil.aarch64_cmp_const(res, skip_msb_check=True)
                    for x in g:
                        if x <= 1:
                            continue
                        return x
        return None

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    @switch_to_intel_syntax
    def get_end_of_permanent_fixed_addresses():
        if not is_x86():
            return None

        # plan 1 (from type information)
        end = GefUtil.enum_value("enum fixed_addresses", "__end_of_permanent_fixed_addresses")
        if end is not None:
            return end

        kversion = Kernel.version()

        # plan 2 (available v2.6.30 ~)
        if is_x86_32() and kversion and "2.6.30" <= kversion:
            for addr in Ksym.get_addrs("__virt_addr_valid", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 30)
                # `x >= FIXADDR_START` loads `__FIXADDR_TOP` and subtracts `FIXADDR_SIZE` from it
                for load in re.finditer(r"\bmov\s+(\w+),\s*(?:DWORD PTR )?ds:(0x\w+)", res):
                    m = re.search(r"\bsub\s+" + load.group(1) + r",\s*(0x\w+)", res[load.end():])
                    if not m:
                        continue
                    top = read_int32_from_memory(int(load.group(2), 16), safe=True)
                    size = int(m.group(1), 16)
                    if top and size and (top | size) % get_pagesize() == 0:
                        return size // get_pagesize()

        # plan 3 (available v4.14.10 ~, needs CONFIG_PTDUMP_CORE)
        if is_x86_64():
            top = KernelAddressHeuristicFinder.consts().FIXADDR_TOP
            klayout = Kernel.layout(use_iomem=False)
            if top and klayout.ro_base and klayout.ro_size and klayout.rw_base and klayout.rw_size:
                if is_valid_addr(klayout.ro_base) and is_valid_addr(klayout.rw_base):
                    try:
                        ro_data = read_memory(klayout.ro_base, klayout.ro_size)
                        rw_data = read_memory(klayout.rw_base, min(klayout.rw_size, 0x100_0000))
                    except gdb.MemoryError:
                        ro_data = rw_data = b""
                    pos = -1
                    while True:
                        pos = ro_data.find(b"Fixmap Area\x00", pos + 1)
                        if pos == -1:
                            break
                        name_ptr = p64(klayout.ro_base + pos)
                        pos2 = -1
                        while True:
                            pos2 = rw_data.find(name_ptr, pos2 + 1)
                            if pos2 == -1:
                                break
                            if pos2 % 8 or not 8 <= pos2 <= len(rw_data) - 32:
                                continue
                            # address_markers[] ends with {FIXADDR_START, "Fixmap Area", 0} and {-1, NULL, 0}
                            start, name, max_lines, end_start, end_name = slice_unpack(rw_data[pos2 - 8:pos2 + 32], 8)
                            if max_lines != 0 or end_start != 0xffff_ffff_ffff_ffff or end_name != 0:
                                continue
                            size = top - start
                            if 0 < size and size % get_pagesize() == 0:
                                return size // get_pagesize()

            # plan 4 (from the last permanent fixmap users)
            names = ("native_set_fixmap", "__native_set_fixmap", "__set_fixmap")
            setters = {addr for name in names for addr in Ksym.get_addrs(name, match="split")}
            if not setters:
                return None
            for name in ("ghes_ioremap_pfn_nmi", "text_poke"):
                if name == "text_poke":
                    if not kversion or kversion < "4.14.9" or Ksym.get_addrs("ghes_init", match="split"):
                        return None
                indices = set()
                for addr in Ksym.get_addrs(name, match="split"):
                    try:
                        res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 300)
                    except gdb.error:
                        continue
                    index = None
                    for line in res.splitlines():
                        load = re.search(r"\bmov\s+edi,\s*(0x\w+)\b", line)
                        call = re.search(r"\b(?:call|jmp)\s+(0x\w+)\b", line)
                        if load:
                            index = int(load.group(1), 16)
                        elif call:
                            if index is not None and int(call.group(1), 16) in setters:
                                indices.add(index)
                            index = None
                        elif re.search(r"\b(?:call|j\w+|ret)\b|\b\w+\s+(?:rdi|edi|di|dil)\b", line):
                            index = None
                if name == "ghes_ioremap_pfn_nmi" and len(indices) == 1:
                    return indices.pop() + 1
                if name == "text_poke" and len(indices) == 2 and max(indices) - min(indices) == 1:
                    return max(indices) + 1 + bool(Ksym.get_addrs("vrtc_set_mmss", match="split"))
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_cpu_entry_area_base():
        if not is_x86_32():
            return None

        kversion = Kernel.version()
        if kversion and "4.14.10" <= kversion:
            addr = Ksym.get_addr("get_cpu_entry_area")
            if addr:
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 40)
                for load in re.finditer(r"\bmov\s+(\w+),\s*(?:DWORD PTR )?ds:(0x\w+)", res):
                    reg = load.group(1)
                    code = res[load.end():]
                    patterns = (
                        r"\blea\s+(\w+),\s*\[" + reg + r"-(0x\w+)\]",
                        r"\bsub\s+(" + reg + r"),\s*(0x\w+)",
                    )
                    for pattern in patterns:
                        offset = re.search(pattern, code)
                        if not offset:
                            continue
                        mask = re.search(r"\band\s+" + offset.group(1) + r",\s*(0xff[ce]00000)\b", code[offset.end():])
                        if not mask:
                            continue
                        top = read_int32_from_memory(int(load.group(2), 16), safe=True)
                        if top is not None:
                            return (top - int(offset.group(2), 16)) & int(mask.group(1), 16)
        return None

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def get_arm64_sparsemem():
        configs = Kernel.config().get_configs()
        if configs and configs.get("CONFIG_SPARSEMEM_VMEMMAP") == "y":
            return None
        pair = Kernel.get_page_virt_pair()
        if not pair:
            return None
        page, virt = pair
        phys = AddrMap.v2p(virt)
        flags = read_int_from_memory(page, safe=True)
        if phys is None or flags is None:
            return None
        consts = KernelAddressHeuristicFinder.consts()
        pfn = phys >> consts.PAGE_SHIFT
        sizeof_page = GefUtil.sizeof("page")
        if sizeof_page:
            page_sizes = [sizeof_page]
        else:
            page_sizes = range(32, 257, runtime.current_arch.ptrsize)
        sizeof_section = GefUtil.sizeof("mem_section")
        if sizeof_section:
            section_sizes = [sizeof_section]
        else:
            section_sizes = [16, 32]
        if not sizeof_section and configs:
            # page_ext (v3.19~) or page_cgroup of memcg with pad (~v3.18, CGROUP_MEM_RES_CTLR before v3.6) adds 2 words
            page_cgroup = "y" in (configs.get("CONFIG_MEMCG"), configs.get("CONFIG_CGROUP_MEM_RES_CTLR"))
            if configs.get("CONFIG_PAGE_EXTENSION") == "y":
                section_size = 32
            elif consts.kversion < "3.19" and page_cgroup:
                section_size = 32
            else:
                section_size = 16
            section_sizes = [section_size]
        candidates = []
        section_strides = set()
        section_pgshifts = set()
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            addr = Ksym.get_addr("mem_section")
            if addr:
                candidates.append(addr)
        for name in ("__get_free_pages", "free_pages", "__free_pages"):
            addr = Ksym.get_addr(name)
            if not addr:
                continue
            code = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
            if name == "__get_free_pages":
                shifts = [int(shift) for shift in re.findall(r"(?:ubfx|lsr)\s+x\d+,\s*x\d+,\s*#(\d+)", code)]
                shifts = [shift for shift in shifts if 32 <= shift < 64]
                if shifts:
                    section_pgshifts.add(min(shifts))
            candidates.extend(KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(code, allow_add=True))
            candidates.extend(KernelAddressHeuristicFinderUtil.aarch64_adrp_add(code))
            for shift in re.findall(r"add\s+x\d+,\s*x\d+,\s*x\d+,\s*lsl\s*#(4|5)\b", code):
                section_strides.add(1 << int(shift))
        if not sizeof_section and not configs and section_strides:
            section_sizes = sorted(section_strides)
        layouts = []
        for section_bits in (27, 29, 30):
            section_id = phys >> section_bits
            section_shift = section_bits - consts.PAGE_SHIFT
            map_mask = AddressUtil.normalize_address(-1 << min(section_shift, consts.PAGE_SHIFT))
            pa_bits = (configs or {}).get("CONFIG_ARM64_PA_BITS")
            if pa_bits:
                shifts = [64 - (int(pa_bits) - section_bits)]
            else:
                shifts = [shift for shift in range(1, 64) if section_id and flags >> shift == section_id]
            if len(shifts) != 1 or flags >> shifts[0] != section_id:
                continue
            section_pgshift = shifts[0]
            if section_pgshifts and section_pgshift not in section_pgshifts:
                continue
            for addr in dict.fromkeys(candidates):
                if configs:
                    extreme_values = (configs.get("CONFIG_SPARSEMEM_EXTREME") == "y",)
                else:
                    extreme_values = (False, True)
                for extreme in extreme_values:
                    if extreme:
                        tables = [addr, read_int_from_memory(addr, safe=True)]
                    else:
                        tables = [addr]
                    for table in tables:
                        if not table:
                            continue
                        for size in section_sizes:
                            if extreme:
                                per_root = consts.PAGE_SIZE // size
                            else:
                                per_root = 1
                            if extreme:
                                root = read_int_from_memory(
                                    table + section_id // per_root * runtime.current_arch.ptrsize, safe=True,
                                )
                                if not root:
                                    continue
                                section = root + section_id % per_root * size
                            else:
                                section = table + section_id * size
                            encoded = read_int_from_memory(section, safe=True)
                            if encoded is None or not encoded & 2:
                                continue
                            biased_map = encoded & map_mask
                            for page_size in page_sizes:
                                if AddressUtil.normalize_address(biased_map + pfn * page_size) != page:
                                    continue
                                layouts.append({
                                    "mem_section": table, "sizeof_mem_section": size, "sections_per_root": per_root,
                                    "sizeof_struct_page": page_size, "SECTIONS_PGSHIFT": section_pgshift,
                                    "SECTIONS_MASK": (1 << (64 - section_pgshift)) - 1, "SECTION_MAP_MASK": map_mask,
                                    "SECTION_HAS_MEM_MAP": 2, "PFN_SECTION_SHIFT": section_shift,
                                    "NR_MEM_SECTIONS": 1 << (64 - section_pgshift), "mode": "SPARSEMEM",
                                })
        unique = [layout for index, layout in enumerate(layouts) if layout not in layouts[:index]]
        if len(unique) == 1:
            return unique[0]
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_mem_section():
        # Since mem_map and mem_section are mutually exclusive, make sure that mem_map is not being used
        if KernelAddressHeuristicFinder.get_mem_map() is not None:
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            addr = Ksym.get_addr("mem_section")
            if addr:
                return addr

        # the following plans are for x86_32 and ARM32
        if not is_x86_32() and not is_arm32():
            return None

        kversion = Kernel.version()

        # plan 2 (available v2.4.0 or later)
        if kversion and "2.4" <= kversion:
            for addr in Ksym.get_addrs("free_pages", match="split"):
                try:
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 40)
                except gdb.MemoryError:
                    return None
                if is_x86_32():
                    # 0xc12f491b <free_pages+27>:  mov    eax,DWORD PTR [eax*8-0x3d19e3a0]
                    # gef> x/w -0x3d19e3a0
                    # 0xc2e61c60 <mem_section>:       0xf708000f
                    g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_array8_base(res)
                elif is_arm32():
                    # 0xc0501dd4 <free_pages+8>:   movw    r3, #45144      @ 0xb058
                    # 0xc0501dd8 <free_pages+12>:  movt    r3, #49664      @ 0xc200
                    # 0xc0501df0 <free_pages+36>:  movwcc  r2, #17344      @ 0x43c0
                    # 0xc0501df4 <free_pages+40>:  movtcc  r2, #49707      @ 0xc22b
                    # gef> x/w 0xc200b058
                    # 0xc200b058 <__pv_phys_pfn_offset>:   0x00060000
                    # gef> x/w 0xc22b43c0
                    # 0xc22b43c0 <mem_section>:   0x00000000
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, allow_cc=True)
                for x in g:
                    v = read_int_from_memory(x, safe=True)
                    if v is None:
                        continue
                    if v and not is_valid_addr(v):
                        continue
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_mem_map():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            addr = Ksym.get_addr("mem_map")
            if addr:
                v = read_int_from_memory(addr, safe=True)
                if v is None:
                    return None
                if v != 0:
                    return v
                return None

        # the following plans are for x86_32 and ARM32
        if not is_x86_32() and not is_arm32():
            return None

        kversion = Kernel.version()

        # plan 2 (available v2.4.0 or later)
        if kversion and "2.4" <= kversion:
            for addr in Ksym.get_addrs("free_pages", match="split"):
                try:
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 40)
                except gdb.MemoryError:
                    return None
                if is_x86_32():
                    g = itertools.chain(
                        # 0xd3bf91d9 <free_pages+13>:  mov    ecx,DWORD PTR ds:0xd4f337c4
                        # gef> x/w 0xd4f337c4
                        # 0xd4f337c4 <mem_map>:   0xf67fe000
                        KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res),
                        KernelAddressHeuristicFinderUtil.x86_noptr_ds(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        # 0xc049f880 <free_pages+8>:   movw    r3, #46272      @ 0xb4c0
                        # 0xc049f884 <free_pages+12>:  movt    r3, #49625      @ 0xc1d9
                        # gef> x/w 0xc1d9b4c0
                        # 0xc1d9b4c0 <mem_map>:   0xcbdd9000
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        # The literal must be dereferenced; a bare `ldr rX, [pc, #N]` in a slow path
                        # just materializes an unrelated pointer (e.g. a __FILE__ string).
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                    )
                for x in g:
                    v = read_int_from_memory(x, safe=True)
                    if v is None:
                        continue
                    if v != 0 and is_valid_addr(v):
                        return v
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_page_address_htable():
        if not is_x86_32() and not is_arm32():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("page_address_htable")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.5.41 or later)
        if kversion and "2.5.41" <= kversion:
            # page_address() refers to no list_head-like object but the table. set_page_address() also refers to
            # page_address_pool (~v3.7) or page_address_maps[] (v3.8~), and ~v3.7 refer to the table after 100+ insns.
            for name in ("page_address", "set_page_address"):
                addr = Ksym.get_addr(name)
                if not addr:
                    continue
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 300)
                if is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                for x in g:
                    # PA_HASH_ORDER is 7
                    if KernelAddressHeuristicFinderUtil.get_list_head_array_stride(x, 2 ** 7):
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_clocksource_tsc():
        if not is_x86():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("clocksource_tsc")
            if x:
                return x

        def looks_like_clocksource_tsc(addr):
            for offset in range(0, 0x80, runtime.current_arch.ptrsize):
                if not is_valid_addr(addr + offset):
                    return False
                name_addr = read_int_from_memory(addr + offset)
                if not is_valid_addr(name_addr):
                    continue
                if read_cstring_from_memory(name_addr, safe=True) == "tsc":
                    return True
            return False

        # plan 2
        # The compiler-split bodies may hold the actual clocksource_tsc reference.
        # `&clocksource_tsc` is passed after the pr_info() call and after
        # `&clocksource_tsc_early`, so the position of the candidate is not stable.
        # Tell them apart by the `name` member instead.
        for addr in Ksym.get_addrs("mark_tsc_unstable", match="split"):
            res = gdb.execute("x/40i {:#x}".format(addr), to_string=True)
            for x in KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res):
                if looks_like_clocksource_tsc(x):
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_clocksource_list():

        ptrsize = runtime.current_arch.ptrsize
        if is_x86_32():
            base_mask_offsets = (4, 8)
        elif is_arm32():
            base_mask_offsets = (8, 4)
        elif is_riscv32() or is_mips32() or is_ppc32() or is_sparc32():
            base_mask_offsets = (8,)
        else:
            base_mask_offsets = (ptrsize,)
        mask_offsets = tuple(dict.fromkeys(
            offset for base in base_mask_offsets for offset in (base, base + 8)
        ))

        def looks_like_clocksource(current, i, offset_mask):
            clocksource = current - ptrsize * i
            read = read_int_from_memory(clocksource, safe=True)
            if not is_valid_addr(read):
                return False
            mask = read_int64_from_memory(clocksource + offset_mask, safe=True)
            mult = read_int32_from_memory(clocksource + offset_mask + 8, safe=True)
            shift = read_int32_from_memory(clocksource + offset_mask + 12, safe=True)
            if not mask or mask & (mask + 1) or not mult or shift is None or shift > 64:
                return False
            name_addr = read_int_from_memory(current - ptrsize, safe=True)
            if is_valid_addr(name_addr):
                name = read_cstring_from_memory(name_addr, safe=True)
            else:
                name = None
            return bool(name and len(name) <= 64 and name.isprintable())

        def looks_like_clocksource_list(addr):
            if not is_double_link_list(addr, min_len=1):
                return False

            nodes = []
            current = read_int_from_memory(addr)
            while current != addr:
                nodes.append(current)
                current = read_int_from_memory(current)

            # A corrupted node is tolerated only when the other nodes agree on the layout,
            # since a single node of an unrelated list (e.g., kobject.entry) may look like a clocksource.
            if len(nodes) >= 2:
                tolerance = 1
            else:
                tolerance = 0
            for i in range(5, 64):
                for offset_mask in mask_offsets:
                    failed = 0
                    for current in nodes:
                        if not looks_like_clocksource(current, i, offset_mask):
                            failed += 1
                            if failed > tolerance:
                                break
                    else:
                        return True
            return False

        def is_empty_clocksource_list(addr):
            return (
                read_int_from_memory(addr, safe=True) == addr
                and read_int_from_memory(addr + runtime.current_arch.ptrsize, safe=True) == addr
            )

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("clocksource_list")
            if x:
                try:
                    if is_empty_clocksource_list(x) or looks_like_clocksource_list(x):
                        return x
                    first = read_int_from_memory(x, safe=True)
                    last = read_int_from_memory(x + ptrsize, safe=True)
                    if (
                        first and is_valid_addr(first) and read_int_from_memory(first + ptrsize, safe=True) == x
                        or last and is_valid_addr(last) and read_int_from_memory(last, safe=True) == x
                    ):
                        return x
                except gdb.MemoryError:
                    pass

        kversion = Kernel.version()

        # plan 2 (available v2.6.21 or later / v2.6.32 or later)
        if kversion and "2.6.21" <= kversion:
            for addr in (
                Ksym.get_addrs("clocksource_enqueue", match="split")
                or Ksym.get_addrs("clocksource_resume", match="split")
            ):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    # the section anchor is followed by a second add for &clocksource_list
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    # the section anchor is often used as `ldr r3, [r5, #off]!`
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in g:
                    if is_x86():
                        if looks_like_clocksource_list(x):
                            return x
                        continue
                    if looks_like_clocksource_list(x):
                        return x
                    if is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                        continue

                    # ARM compilers may materialize a nearby base address and use an immediate offset for
                    # clocksource_list. Recover the actual list head instead of returning the unadjusted base.
                    for offset in range(runtime.current_arch.ptrsize, 0x1000, runtime.current_arch.ptrsize):
                        for candidate in (x + offset, x - offset):
                            if candidate > 0 and looks_like_clocksource_list(candidate):
                                return candidate
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_current_clocksource(clocksource_addresses):
        """Return the clocksource `curr_clocksource` points to."""
        clocksource_addresses = set(clocksource_addresses)
        if not clocksource_addresses:
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            addr = Ksym.get_addr("curr_clocksource")
            if addr:
                current = read_int_from_memory(addr, safe=True)
                if current in clocksource_addresses:
                    return current

        def pointer_locations(res):
            if is_x86_64():
                return KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
            if is_x86_32():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res),
                    KernelAddressHeuristicFinderUtil.x86_noptr_ds(res),
                )
            if is_arm64():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                )
            if is_arm32():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                )
            if is_riscv64():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="ld", include_lui=True),
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=True),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_riscv32():
                return itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw", include_lui=True),
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=True),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                return KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                return KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
            elif is_s390x():
                return KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                return KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
            elif is_sparc32():
                return KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                return []

        def first_listed_clocksource(res):
            seen = set()
            for location in pointer_locations(res):
                if location in seen:
                    continue
                seen.add(location)
                current = read_int_from_memory(location, safe=True)
                if current is None:
                    continue
                if current in clocksource_addresses:
                    return current
            return None

        # plan 2: functions that dereference `curr_clocksource` itself.
        # `current_clocksource_show()` prints `curr_clocksource->name`, so the pointer is the
        # first global it loads. It is named `sysfs_show_current_clocksources()` before v5.9 and
        # both need CONFIG_SYSFS. `__clocksource_watchdog_kthread()` (v5.13 or later, needs
        # CONFIG_CLOCKSOURCE_WATCHDOG) also loads it first, for the per-cpu skew check.
        for name in (
            "current_clocksource_show", "sysfs_show_current_clocksources",
            "__clocksource_watchdog_kthread"
        ):
            # These are small, so a fixed window would spill into the next symbol.
            for addr in Ksym.get_addrs(name, match="split"):
                try:
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 200)
                except gdb.error:
                    continue
                current = first_listed_clocksource(res)
                if current is not None:
                    return current

        # plan 3: timekeeping_notify() compares its argument with timekeeper.tkr_mono.clock.
        # Recover that referenced pointer and only accept it when it points to an entry in
        # clocksource_list. timekeeping is switched over after `curr_clocksource` is updated,
        # so while the selector is still moving (refined-jiffies -> tsc-early -> tsc during
        # boot) this lags behind plan 1/2. Keep it last for kernels without the anchors above.
        addr = Ksym.get_addr("timekeeping_notify")
        if not addr:
            return None
        try:
            res = gdb.execute("x/80i {:#x}".format(addr), to_string=True)
        except gdb.error:
            return None
        return first_listed_clocksource(res)

    @staticmethod
    @switch_to_intel_syntax
    def get_capability_hooks():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("capability_hooks")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (search for the memory; available v4.2 or later)
        # `capability_hooks` is referenced only from `capability_init()`, which is __init and
        # already freed, so there is no instruction to follow. Search the data area for the
        # `hook` members instead. The head of the array is always these 3 entries.
        if kversion and "4.2" <= kversion:
            hooks = ["cap_capable", "cap_settime", "cap_ptrace_access_check"]
            hooks = [Ksym.get_addr(x) for x in hooks]
            image_range = KernelAddressHeuristicFinderUtil.get_kernel_image_range()
            klayout = Kernel.layout(use_iomem=False)
            start = klayout.ro_base or klayout.text_base # `capability_hooks` is never in .text
            if all(hooks) and start:
                if image_range and start < image_range[1]:
                    end = image_range[1]
                else:
                    # An old (=RWX) kernel has no detectable .data range. Scan a bounded area
                    # following .rodata, where `capability_hooks` is defined.
                    end = (klayout.ro_end or start) + 0x1000000
                ptrsize = runtime.current_arch.ptrsize
                if ptrsize == 4:
                    pack = p32
                else:
                    pack = p64
                hooks = [pack(x) for x in hooks]
                chunk_size = 0x100000
                # The area has unmapped holes, so read it chunk by chunk and pad the
                # unreadable pages with zero to keep the offset of the readable pages.
                for addr in range(start, end, chunk_size - ptrsize * 40):
                    size = min(chunk_size, end - addr)
                    data = GefUtil.read_memory_padded(addr, size)
                    pos = -1
                    while True:
                        pos = data.find(hooks[0], pos + 1)
                        if pos == -1:
                            break
                        if pos % ptrsize:
                            continue
                        # sizeof(security_hook_list) is 3 pointers from v6.12 (`scalls`, `hook`,
                        # `lsmid`), otherwise 4 pointers or more (`list`, `head`, `hook`,
                        # optional `lsm` and padding), so detect it from the array itself.
                        for stride in range(ptrsize * 3, ptrsize * 17, ptrsize):
                            if data[pos + stride:pos + stride + ptrsize] != hooks[1]:
                                continue
                            if data[pos + stride * 2:pos + stride * 2 + ptrsize] != hooks[2]:
                                continue
                            if stride == ptrsize * 3:
                                offset_hook = ptrsize
                            else:
                                offset_hook = ptrsize * 3
                            return addr + pos - offset_hook
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_n_tty_ops():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("n_tty_ops")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.6 or later)
        if kversion and "4.6" <= kversion:
            addr = Ksym.get_addr("n_tty_inherit_ops")
            if addr:
                # KASAN/KCOV builds interleave instrumentation, pushing &n_tty_ops past 20 insns
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 40)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_x86_dword_ptr_src(res),
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res),
                    )
                elif is_arm64():
                    # &n_tty_ops may be built as adrp + add + add
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use_anchored(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    # n_tty_ops is copied in a loop, and is loaded from after it is built (`ldptr.d $t6,$t0,0`).
                    # It may be built from the section anchor (`addi.d $t0,$t2,80`), and the end of the loop is
                    # built from it (`addi.d $t2,$t0,128`)
                    built = list(KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True))
                    g = (x for i, x in enumerate(built) if x in built[:i])
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    return None
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_tty_ldiscs():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("tty_ldiscs")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.6.37 or later)
        if kversion and "2.6.37" <= kversion:
            addr = Ksym.get_addr("tty_register_ldisc")
            if addr:
                if is_arm32():
                    # KASAN checks the shadow first and puts a redzone after tty_ldiscs_lock, so `tty_ldiscs`
                    # is loaded from the literal pool beyond the 30th instruction.
                    # 0x8130d2f8 <tty_register_ldisc+136>: ldr r0,[pc,#140] @ 0x8130d38c <-- tty_ldiscs
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
                else:
                    # PPC64 builds the array after the lock and a call (the 21st instruction with lockdep),
                    # and LoongArch with KASAN after the lock, a call and the checks (the 20th instruction)
                    if is_x86_64() or is_ppc64() or is_loongarch64():
                        instruction_count = 40
                    else:
                        instruction_count = 20
                    res = gdb.execute("x/{:d}i {:#x}".format(instruction_count, addr), to_string=True)
                if is_x86_64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res),
                        KernelAddressHeuristicFinderUtil.x64_lea_array_base(res),
                    )
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_array4_base(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    # the array follows the lock (`addi.d $s0,$s0,-448` and `addi.d $a0,$s0,64`)
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use_anchored(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    return None
                for x in g:
                    # a small displacement (e.g. `[rax*8-0x28]`) normalizes to an unreadable address
                    if not is_valid_addr(x):
                        continue
                    # x may be tty_ldiscs_lock, which tty_ldiscs follows
                    # (e.g., `std r31,8(r30)` of PPC64, `stg %r11,8(%r4,%r2)` of s390x, `st.d $s0,$t0,8` of LoongArch)
                    for i in range(2):
                        v = read_int_from_memory(x + runtime.current_arch.ptrsize * i)
                        # 0 (e.g., an unlocked spinlock) is a valid address on s390x
                        if not v or not is_valid_addr(v):
                            continue
                        if kversion < "5.13":
                            w = read_int32_from_memory(v)
                            if w == 0x00005403: # magic
                                return x + runtime.current_arch.ptrsize * i
                        else:
                            w = read_int_from_memory(v)
                            if not is_valid_addr(w):
                                continue
                            s = read_cstring_from_memory(w) # name
                            if s and len(s) > 2:
                                return x + runtime.current_arch.ptrsize * i
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_sysctl_table_root():

        def is_sysctl_table_root(x):
            # Since v3.4, default_set (the first member) has dir.header.root and dir.header.set in a row,
            # and both point back to the root. Slot 0 (is_seen) is skipped so that an empty list_head does not pass.
            data = read_memory(x, 0x80, safe=True)
            if data is None:
                return False
            values = slice_unpack(data, runtime.current_arch.ptrsize)
            return any(a == b == x for a, b in zip(values[1:], values[2:]))

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sysctl_table_root")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.6.25 or later)
        # register_sysctl() is added in v3.4, and register_sysctl_paths() passes the same root until v3.3.
        if kversion:
            if "3.4" <= kversion:
                addr = Ksym.get_addr("register_sysctl") or Ksym.get_addr("register_sysctl_sz")
            else:
                addr = Ksym.get_addr("register_sysctl_paths")
            if addr:
                # register_sysctl() is a short wrapper, and the next function builds other addresses with adrp + add + add
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "rdi")
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "e[a-d]x")
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    # a section anchor (`addi r9,r9,-9856` and `addi r3,r9,36`)
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in g:
                    if kversion < "3.4" or is_sysctl_table_root(x):
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_proc_root():

        def is_proc_root(x):
            # proc_root is its own parent, and its name is "/proc": a pointer (~v3.9, v4.17~),
            # or an inline array after `u8 namelen` (v3.10~v4.16)
            if not is_valid_addr(x) or x % runtime.current_arch.ptrsize:
                return False
            data = read_memory(x, 0x400, safe=True)
            if data is None:
                return False
            ptrsize = runtime.current_arch.ptrsize
            words = slice_unpack(data, ptrsize)
            # parent points to itself, and the child linked from the next slot (subdir) points back to it.
            # subdir points to the first child (~v3.18) or its subdir_node (v3.19~), which is 1 or 2 pointers
            # (rb_root_cached in v4.14~v4.16) after subdir. An empty list_head also points to itself.
            linked = False
            for index in range(1, len(words) - 1):
                subdir = words[index + 1]
                if words[index] != x or words[index - 1] == x or subdir == x:
                    continue
                if not KernelAddressHeuristicFinderUtil.is_kernel_space(subdir):
                    continue
                offset = index * ptrsize
                for child in [subdir, subdir - offset - ptrsize * 2, subdir - offset - ptrsize * 3]:
                    if read_int_from_memory(child + offset, safe=True) == x:
                        linked = True
            if not linked:
                return False
            # S_IFDIR | S_IRUGO | S_IXUGO
            if p16(0o40555) not in data:
                return False
            if b"\x05/proc\x00" in data:
                return True
            for word in words:
                if KernelAddressHeuristicFinderUtil.is_kernel_space(word) and read_memory(word, 6, safe=True) == b"/proc\x00":
                    return True
            return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("proc_root")
            if x:
                return x

        # plan 2 (available v3.0 or later)
        # proc_fill_super() passes &proc_root to proc_get_inode(), at about 300th instruction with KASAN and KCOV
        for addr in Ksym.get_addrs("proc_fill_super", match="split"):
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 600)
            if is_x86():
                g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
            elif is_arm64():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                )
            elif is_arm32():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                )
            elif is_riscv():
                g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                g = []
            for x in g:
                if is_proc_root(x):
                    return x
                # ARM32 builds the address from the one of a member (e.g., refcnt for pde_get())
                data = read_memory(x - 0x200, 0x400, safe=True)
                if data is None:
                    continue
                for index, word in enumerate(slice_unpack(data, runtime.current_arch.ptrsize)):
                    address = x - 0x200 + index * runtime.current_arch.ptrsize
                    if word <= x and address - word < 0x400 and address >= word and is_proc_root(word):
                        return word
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_selinux_state():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("selinux_state")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.19 ~ v6.3, while the callee still takes &selinux_state as 1st arg)
        # show_sid() is a plain static helper and is inlined away in some builds, but
        # selinux_capset() is an LSM hook whose address is taken, so it always stays a symbol.
        if kversion and "4.19" <= kversion < "6.4":
            for name in ["show_sid", "selinux_capset"]:
                addr = Ksym.get_addr(name)
                if addr is None:
                    continue
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "rdi")
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "e[a-d]x")
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_ldr_reg_const(res, "r0")
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    # show_sid() loads __stack_chk_guard first
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use_built_first(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use_anchored(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use_anchored(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    continue
                for x in g:
                    if not is_valid_addr(x):
                        continue
                    if is_arm32():
                        v = read_int32_from_memory(x)
                        if is_valid_addr(v):
                            return v
                    else:
                        return x

        # plan 3 (available v6.4 or later)
        # v6.4 dropped the `struct selinux_state *` argument, so show_sid() no longer holds the
        # address. avc_denied() reads `selinux_state.enforcing` (= offset 0) via enforcing_enabled().
        if kversion and "6.4" <= kversion:
            for addr in Ksym.get_addrs("avc_denied", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 32)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_any_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldrb(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lbu", include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lbu",))
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lbz",))
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True, access=("ld.bu",))
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, access=("ldub",))
                else:
                    return None
                for x in g:
                    # `enforcing` and the following `initialized` are bool, so reject other globals.
                    if (
                        read_int8_from_memory(x, safe=True) in [0, 1]
                        and read_int8_from_memory(x + 1, safe=True) in [0, 1]
                    ):
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_apparmor_enabled():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("apparmor_enabled")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.12 or later)
        # `apparmor_enabled` is bool before v5.1, so ARM loads it by `ldrb`.
        if kversion and "4.12" <= kversion:
            addr = Ksym.get_addr("param_get_aauint")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_any_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64() and kversion < "5.1":
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldrb(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32() and kversion < "5.1":
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res, mnemonic="ldrb")
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res)
                elif is_riscv():
                    if kversion < "5.1":
                        g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lbu")
                    else:
                        g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw")
                elif is_mips():
                    if kversion < "5.1":
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lbu",))
                    else:
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
                elif is_ppc():
                    if kversion < "5.1":
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lbz",))
                    else:
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl", "lrl", "llgfrl", "lgfrl"))
                elif is_loongarch64():
                    if kversion < "5.1":
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("ld.bu",))
                    else:
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("ld.w", "ld.wu", "ldptr.w"))
                elif is_sparc32():
                    if kversion < "5.1":
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, access=("ldub",))
                    else:
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    return None
                for x in g:
                    return x

        # plan 3 (param_get_aauint has no apparmor_enabled check before v4.12)
        addr = Ksym.get_addr("param_get_mode")
        if addr:
            res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_any_ptr_rip_base(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
            elif is_arm64() and kversion and kversion < "5.1":
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldrb(res)
            elif is_arm64():
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
            elif is_arm32() and kversion and kversion < "5.1":
                g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res, mnemonic="ldrb")
            elif is_arm32():
                g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res)
            elif is_riscv():
                if kversion and kversion < "5.1":
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lbu")
                else:
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw")
            elif is_mips():
                if kversion and kversion < "5.1":
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lbu",))
                else:
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
            elif is_ppc():
                if kversion and kversion < "5.1":
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lbz",))
                else:
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl", "lrl", "llgfrl", "lgfrl"))
            elif is_loongarch64():
                if kversion and kversion < "5.1":
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("ld.bu",))
                else:
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("ld.w", "ld.wu", "ldptr.w"))
            elif is_sparc32():
                if kversion and kversion < "5.1":
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, access=("ldub",))
                else:
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                return None
            for x in g:
                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_apparmor_initialized():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("apparmor_initialized")
            # `apparmor_initialized` is __initdata and freed after boot before v4.12,
            # so a symbol landing in the freed init region is not a usable runtime target.
            if x and not KernelAddressHeuristicFinderUtil.is_in_freed_init_region(x):
                return x

        # plan 2
        # This is not gated on v4.12. A distro kernel backports the apparmor rework, so a v4.4
        # can keep `apparmor_initialized` live and reference it from this parameter handler too.
        # What the older layout actually produces is a candidate in the freed init region,
        # so reject that instead of the version.
        kversion = Kernel.version()
        addr = Ksym.get_addr("param_get_aauint")
        if addr:
            res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
            g = ()
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_any_ptr_rip_base(res, skip=1)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res, skip=1)
            elif is_arm64() and kversion and kversion < "5.1":
                # the preceding `apparmor_enabled` is bool and loaded by `ldrb`
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
            elif is_arm64():
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, skip=1)
            elif is_arm32():
                g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, skip=1)
            elif is_riscv():
                g = KernelAddressHeuristicFinderUtil.riscv_load(res, skip=1)
            elif is_mips() or is_ppc() or is_loongarch64() or is_sparc32():
                # the preceding `apparmor_enabled` is bool before v5.1, and is not an int access
                if kversion and kversion < "5.1":
                    skip = 0
                else:
                    skip = 1
                if is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, skip=skip, access=("lw", "lwu"))
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, skip=skip, access=("lwz",))
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                        res, skip=skip, access=("ld.w", "ld.wu", "ldptr.w"),
                    )
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, skip=skip)
            elif is_s390x():
                # `larl` or `lrl` reads both of them
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, skip=1, access=("larl", "lrl", "llgfrl", "lgfrl"))
            for x in g:
                if KernelAddressHeuristicFinderUtil.is_in_freed_init_region(x):
                    continue
                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_kernel_locked_down():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("kernel_locked_down")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v5.4 or later)
        if kversion and "5.4" <= kversion:
            for addr in Ksym.get_addrs("lock_kernel_down", match="split"):
                res = gdb.execute("x/10i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw", include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
                elif is_s390x():
                    # clang compares it in place (e.g., `clrl %r2,kernel_locked_down`)
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(
                        res, access=("larl", "lrl", "llgfrl", "lgfrl", "clrl", "crl"),
                    )
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                        res, follow_addi=True, access=("ld.w", "ld.wu", "ldptr.w"),
                    )
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    return None
                for x in g:
                    return x

        # plan 3 (lock_kernel_down is fully inlined in some builds, but the LSM hook always remains)
        if kversion and "5.4" <= kversion:
            for addr in Ksym.get_addrs("lockdown_is_locked_down", match="split"):
                # KCOV builds interleave __sanitizer_cov_trace_* calls, pushing the load past 10 insns
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_any_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw", include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
                elif is_s390x():
                    # clang compares it in place (e.g., `clrl %r2,kernel_locked_down`)
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(
                        res, access=("larl", "lrl", "llgfrl", "lgfrl", "clrl", "crl"),
                    )
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                        res, follow_addi=True, access=("ld.w", "ld.wu", "ldptr.w"),
                    )
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    return None
                for x in g:
                    return x

        # plan 4 (before v5.4, distro backports export __kernel_is_locked_down instead)
        for addr in Ksym.get_addrs("__kernel_is_locked_down", match="split"):
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 10)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_any_ptr_rip_base(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
            elif is_arm64():
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldrb(res)
            elif is_arm32():
                g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
            elif is_riscv():
                g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lbu", include_lui=is_riscv32())
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lbu",))
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lbz",))
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl", "lrl", "llgfrl", "lgfrl"))
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True, access=("ld.bu",))
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, access=("ldub",))
            else:
                return None
            for x in g:
                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_tomoyo_enabled():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("tomoyo_enabled")
            if x:
                return x

        def get_from_check_profile():
            """Handle builds that keep `tomoyo_enabled` outside the hook array."""
            if not is_x86_64():
                return None
            for addr in Ksym.get_addrs("tomoyo_check_profile", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)

                # Some v5.3 builds put a 32-byte slot for tomoyo_enabled between the
                # io-buffer list and tomoyo_ss instead of next to tomoyo_hooks[].
                for ss in KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res):
                    x = ss - 0x20
                    try:
                        if (
                            read_int32_from_memory(x) in [0, 1]
                            and read_memory(x + 4, 0x1C) == b"\0" * 0x1C
                            and is_double_link_list(x - 0x20)
                        ):
                            return x
                    except (gdb.MemoryError, MemoryError):
                        pass

                # Before DEFINE_LSM(tomoyo), tomoyo_enabled follows tomoyo_last_pid and
                # precedes the tomoyo_policy_loaded byte written by this function.
                kversion = Kernel.version()
                if kversion and kversion < "5.1":
                    policy_loads = KernelAddressHeuristicFinderUtil.x64_byte_ptr_rip_base(res)
                    for policy_loaded in policy_loads:
                        x = policy_loaded - 8
                        try:
                            if (
                                read_int32_from_memory(x) in [0, 1]
                                and read_memory(x + 4, 4) == b"\0" * 4
                            ):
                                return x
                        except (gdb.MemoryError, MemoryError):
                            pass
            return None

        # plan 2 (search for the memory; available v5.1 or later)
        # `tomoyo_enabled` is held only by DEFINE_LSM(tomoyo) in `.lsm_info.init` and read only
        # by tomoyo_interface_init(), both freed by free_initmem(), so no instruction points at
        # it. It is emitted next to `tomoyo_hooks[]` and `tomoyo_blob_sizes`, so search around
        # `tomoyo_blob_sizes`, which tomoyo_task() still materializes, for the array and take
        # the slot next to it. It holds 0 whenever TOMOYO is not the active LSM, so the value
        # cannot tell the slot apart from the padding.
        anchor = None
        for name in ["tomoyo_task_free", "tomoyo_task_alloc", "tomoyo_cred_prepare"]:
            addr = Ksym.get_addr(name)
            if addr is None:
                continue
            res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
            elif is_arm64():
                # `lbs_task` is an `int` used as an offset, so it can be loaded either way
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldrsw(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res),
                )
            elif is_arm32():
                g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res)
            elif is_riscv64():
                g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lwu")
            elif is_riscv32():
                g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw")
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, access=("lwz", "lwa"))
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl", "lgfrl", "lrl", "llgfrl"))
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("ld.w", "ld.wu", "ldptr.w"))
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                return get_from_check_profile()
            anchor = next(iter(g), None)
            if anchor is not None:
                break
        ret = Ksym.get_kallsyms()
        if anchor is None or ret is None:
            return get_from_check_profile()
        kallsyms, _kallsyms_map = ret
        hooks = {a for a, name, typ in kallsyms if name.startswith("tomoyo_") and typ in "tT"}

        ptrsize = runtime.current_arch.ptrsize
        unpack = GefUtil.get_unpack(ptrsize)
        window = 0x8000 # the whole `.data..ro_after_init` block of tomoyo.c fits in this
        base = (anchor & ~(ptrsize - 1)) - window # keep the window aligned to the pointer slots
        data = GefUtil.read_memory_padded(base, window * 2)
        found = {base + i for i in range(0, len(data) - ptrsize, ptrsize) if unpack(data[i:i + ptrsize]) in hooks}

        # sizeof(security_hook_list) is 3 pointers from v6.12 (`scalls`, `hook`, `lsmid`),
        # otherwise 4 pointers or more (`list`, `head`, `hook`, optional `lsm` and padding),
        # so detect it from the array itself. `tomoyo_operations` also holds tomoyo functions,
        # so adopt the longest run to avoid mistaking a file_operations for the array.
        entries, stride = [], None
        for step in [ptrsize * n for n in [3, 4, 5]]:
            for head in found:
                if head - step in found:
                    continue
                run = [head]
                while run[-1] + step in found:
                    run.append(run[-1] + step)
                if len(run) > len(entries):
                    entries, stride = run, step
        if len(entries) < 8:
            return get_from_check_profile()
        if stride == ptrsize * 3:
            offset_hook = ptrsize
        else:
            offset_hook = ptrsize * 3
        start = entries[0] - offset_hook
        end = entries[-1] - offset_hook + stride

        # How much padding is in front of the array depends on the alignment the compiler gives
        # it, which is 32 in most builds but not all. It is a build-wide property and the other
        # LSMs keep their hook array in the same section, so take the alignment all of them
        # satisfy. Only the `hook` member of an entry points into .text, so drop the neighbors
        # of a text pointer to skip the plain function tables, then the arrays are the runs
        # left at the same stride.
        klayout = Kernel.layout()
        pointers = set()
        for i in range(0, len(data) - ptrsize, ptrsize):
            if klayout.text_base <= unpack(data[i:i + ptrsize]) < klayout.text_end:
                pointers.add(base + i)
        pointers = {x for x in pointers if x - ptrsize not in pointers and x + ptrsize not in pointers}
        align = 0x20
        for head in pointers:
            if head - stride in pointers:
                continue
            count = 1
            while head + count * stride in pointers:
                count += 1
            if count >= 8:
                array_base = head - offset_hook
                align = min(align, array_base & -array_base)

        # The compiler is free to order the 3 objects, and `tomoyo_enabled` is 4 bytes, so it
        # takes whichever slot the other two leave next to the array.
        try:
            if start - 0x20 <= anchor < start:
                # `tomoyo_blob_sizes` is in front of the array. `tomoyo_enabled` only fits there
                # when `lbs_task` is its last member, which ends the struct 4 bytes early.
                # v6.6 added `lbs_xattr_count` after it.
                kversion = Kernel.version()
                if anchor == start - 8 and kversion and kversion < "6.6":
                    x = start - 4
                else:
                    x = end
                if read_int32_from_memory(x) in [0, 1]:
                    return x
            else:
                # `tomoyo_blob_sizes` is behind the array, so `tomoyo_enabled` heads the block
                # and the alignment padding of the array follows it. The value is 0 whenever
                # TOMOYO is not the active LSM, so only the padding tells the slot apart.
                # A few arrays can share a larger alignment by chance (e.g., MIPS aligns them to
                # 8 only), so the smaller ones are tried too.
                while align >= 4:
                    x = start - align
                    if read_int32_from_memory(x) in [0, 1]:
                        if read_memory(x + 4, align - 4) == b"\0" * (align - 4):
                            return x
                    align //= 2
                # s390x puts `tomoyo_enabled` between the array and `tomoyo_blob_sizes`
                if read_int32_from_memory(end) in [0, 1]:
                    return end
        except (gdb.MemoryError, MemoryError):
            pass
        return get_from_check_profile()

    @staticmethod
    @switch_to_intel_syntax
    def get_mmap_min_addr():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("mmap_min_addr")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.6.26 or later)
        # mmap_min_addr_handler() is the only non-init writer of mmap_min_addr, so the
        # store destination tells it apart from the dac_mmap_min_addr it loads first.
        addr = Ksym.get_addr("mmap_min_addr_handler")
        if addr:
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base_store(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds_store(res)
            elif is_arm64():
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_str(res)
            elif is_arm32():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_str(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_str(res),
                )
            elif is_riscv64():
                g = KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
                    res, False, True, 0, False, False, load_mnemonic="sd", include_lui=False,
                )
            elif is_riscv32():
                g = KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
                    res, False, True, 0, False, False, load_mnemonic="sw", include_lui=True,
                )
            elif is_mips32():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("sw",))
            elif is_mips64():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("sd",))
            elif is_ppc32():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, access=("stw",))
            elif is_ppc64():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, access=("std",))
            elif is_s390x():
                # `larl %r3,mmap_min_addr` and `stg %r0,0(%r3)`, after `larl %r1,dac_mmap_min_addr`
                bases = dict(re.findall(r"\blarl\s+(%r\d+),\s*(0x[0-9a-f]+)", res))
                g = [int(bases[r], 16) for r in re.findall(r"\bstg\s+%r\d+,0\((%r\d+)\)", res) if r in bases]
                g.extend(KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("stgrl",)))
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("st.d", "stptr.d"))
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, access=("st",))
            for x in g:
                return x

        # plan 3 (available v4.19.27 or later, but not on the 4.20 branch before v4.20.14)
        # expand_downwards() also loads stack_guard_gap, so a build without the inlined
        # mmap_min_addr check yields that instead. Keep this behind the exact store above.
        if kversion and "4.19.27" <= kversion:
            addr = Ksym.get_addr("expand_downwards")
            if addr:
                # KASAN/KCOV builds interleave instrumentation, pushing &mmap_min_addr past 80 insns
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 200)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv64():
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="ld")
                elif is_riscv32():
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw")
                else:
                    return None
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_dac_mmap_min_addr():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("dac_mmap_min_addr")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("vm.mmap_min_addr")
            if x:
                return x

        # plan 3 (available v2.6.26 or later)
        # A kernel built without CONFIG_SYSCTL has no sysctl tree at all, so plan 2 can never
        # answer. update_mmap_min_addr() is inlined into mmap_min_addr_handler(), where
        # dac_mmap_min_addr is the load source and mmap_min_addr the store destination.
        addr = Ksym.get_addr("mmap_min_addr_handler")
        if addr:
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                stored = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base_store(res)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                stored = KernelAddressHeuristicFinderUtil.x86_noptr_ds_store(res)
            elif is_arm64():
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                stored = KernelAddressHeuristicFinderUtil.aarch64_adrp_str(res)
            elif is_arm32():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                )
                stored = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_str(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_str(res),
                )
            elif is_riscv64():
                g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="ld", include_lui=False)
                stored = KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
                    res, False, True, 0, False, False, load_mnemonic="sd", include_lui=False,
                )
            elif is_riscv32():
                g = KernelAddressHeuristicFinderUtil.riscv_load(res, mnemonic="lw", include_lui=True)
                stored = KernelAddressHeuristicFinderUtil.riscv_auipc_gen(
                    res, False, True, 0, False, False, load_mnemonic="sw", include_lui=True,
                )
            # The addresses built by `addi` are yielded with both of the accesses, and the stores skip them.
            elif is_mips32():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw",))
                stored = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("sw",))
            elif is_mips64():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("ld",))
                stored = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("sd",))
            elif is_ppc32():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, access=("lwz",))
                stored = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, access=("stw",))
            elif is_ppc64():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, access=("ld",))
                stored = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, access=("std",))
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("ld.d", "ldptr.d"))
                stored = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, access=("st.d", "stptr.d"))
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, access=("ld",))
                stored = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, access=("st",))
            elif is_s390x():
                # `larl %r1,dac_mmap_min_addr`, and `larl %r3,mmap_min_addr` with `stg %r0,0(%r3)`
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                bases = dict(re.findall(r"\blarl\s+(%r\d+),\s*(0x[0-9a-f]+)", res))
                stored = [int(bases[r], 16) for r in re.findall(r"\bstg\s+%r\d+,0\((%r\d+)\)", res) if r in bases]
            else:
                return None
            stored = set(stored)
            for x in g:
                if x not in stored:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_sysctl_unprivileged_userfaultfd():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sysctl_unprivileged_userfaultfd")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("vm.unprivileged_userfaultfd")
            if x:
                return x

        kversion = Kernel.version()

        # plan 3 (available v5.2 or later)
        # A kernel built without CONFIG_SYSCTL has no sysctl tree at all, so plan 2 can never
        # answer. The userfaultfd(2) entry is the only non-init reader. Its body lands either in
        # `__se_sys_userfaultfd` or, when that is inlined, in the arch syscall wrapper.
        if kversion and "5.2" <= kversion:
            anchors = [
                "__do_sys_userfaultfd", "__se_sys_userfaultfd", "__x64_sys_userfaultfd",
                "__ia32_sys_userfaultfd", "__arm64_sys_userfaultfd", "sys_userfaultfd"
            ]
            for name in anchors:
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 60)
                    if is_x86_64():
                        g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                    elif is_x86_32():
                        g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                    elif is_arm64():
                        g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, allow_add=True)
                    elif is_arm32():
                        g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res)
                    else:
                        return None
                    for x in g:
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_sysctl_unprivileged_bpf_disabled():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sysctl_unprivileged_bpf_disabled")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.unprivileged_bpf_disabled")
            if x:
                return x

        kversion = Kernel.version()

        # plan 3 (available v4.9.91 ~ v5.18.19)
        if kversion and "4.9.91" <= kversion < "5.19":
            addr = Ksym.get_addr("__do_sys_bpf")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                else:
                    return None
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_kptr_restrict():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("kptr_restrict")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.kptr_restrict")
            if x:
                return x

        kversion = Kernel.version()

        # plan 3 (available v4.15 or later)
        if kversion and "4.15" <= kversion:
            addr = Ksym.get_addr("kallsyms_show_value")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                else:
                    return None
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_sysctl_perf_event_paranoid():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sysctl_perf_event_paranoid")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.perf_event_paranoid")
            if x:
                return x

        kversion = Kernel.version()

        # plan 3 (available v4.15 or later)
        if kversion and "4.15" <= kversion:
            addr = Ksym.get_addr("kallsyms_show_value")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res, skip=1)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res, skip=1)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, skip=1)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, skip=1)
                else:
                    return None
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_dmesg_restrict():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("dmesg_restrict")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.dmesg_restrict")
            if x:
                return x

        kversion = Kernel.version()

        # plan 3 (available v3.11 or later)
        # syslog_action_restricted() reads dmesg_restrict; it is usually inlined into
        # check_syslog_permissions. On some x86 builds that function is split into a
        # `check_syslog_permissions.part.0` (no plain symbol) and the read stays in do_syslog,
        # which needs a wide window because the reference sits well after the fast-path return.
        if kversion and "3.11" <= kversion:
            anchors = [("check_syslog_permissions", 40)]
            if is_x86():
                anchors.append(("do_syslog", 80))
            for name, n in anchors:
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, n)
                    if is_x86_64():
                        g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                    elif is_x86_32():
                        g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                    elif is_arm64():
                        g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                    elif is_arm32():
                        g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res)
                    else:
                        return None
                    for x in g:
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_kexec_load_disabled():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("kexec_load_disabled")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.kexec_load_disabled")
            if x:
                return x

        # plan 3 (available v3.17 or later)
        # A kernel built without CONFIG_SYSCTL has no sysctl tree at all, so plan 2 can never
        # answer. kexec_load_permitted() holds the check since v6.3; before that it is open coded
        # in both syscall entries, and CONFIG_KEXEC=n leaves kexec_load(2) as an -ENOSYS stub
        # while CONFIG_KEXEC_FILE=y keeps kexec_file_load(2). With CONFIG_CFI the arch wrapper
        # only shuffles the arguments, so the body stays in `__se_sys_*`.
        anchors = [
            "kexec_load_permitted", "kexec_load_check",
            "__do_sys_kexec_load", "__se_sys_kexec_load", "__x64_sys_kexec_load",
            "__ia32_sys_kexec_load", "__arm64_sys_kexec_load", "sys_kexec_load",
            "__do_sys_kexec_file_load", "__se_sys_kexec_file_load",
            "__x64_sys_kexec_file_load", "__ia32_sys_kexec_file_load",
            "__arm64_sys_kexec_file_load", "sys_kexec_file_load"
        ]
        for name in anchors:
            for addr in Ksym.get_addrs(name, match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 60)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, allow_add=True)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res)
                else:
                    return None
                for x in g:
                    # `kexec_load_disabled` is 0 or 1. Some builds materialize the syscall accounting
                    # index at the entry of the syscall, which is a plain load of a global too.
                    if read_int32_from_memory(x, safe=True) in [0, 1]:
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_loadpin_enabled():
        # plan 1 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.loadpin.enabled")
            if x:
                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_loadpin_enforce():
        # plan 1 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.loadpin.enforce")
            if x:
                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_ptrace_scope():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("ptrace_scope")
            if x:
                return x

        # plan 2 (from ksysctl)
        if KernelAddressHeuristicFinder.USE_KSYSCTL:
            x = KernelSysctl.get("kernel.yama.ptrace_scope")
            if x:
                return x

        # plan 3 (available v3.4 or later)
        # A kernel built without CONFIG_SYSCTL has no sysctl tree at all, so plan 2 can never
        # answer. Both Yama hooks read `ptrace_scope` before touching any other global, except
        # `__stack_chk_guard` that ARM loads first with CONFIG_STACKPROTECTOR.
        anchors = ["yama_ptrace_access_check", "yama_ptrace_traceme"]
        for name in anchors:
            for addr in Ksym.get_addrs(name, match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 60)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, allow_add=True)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res)
                else:
                    return None
                for x in g:
                    # `ptrace_scope` is 0 to 3 (YAMA_SCOPE_NO_ATTACH)
                    if read_int32_from_memory(x, safe=True) in [0, 1, 2, 3]:
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_vdso_image_64():
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vdso_image_64")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v3.16 or later)
        if kversion and "3.16" <= kversion:
            addr = Ksym.get_addr("arch_setup_additional_pages")
            if addr:
                res = gdb.execute("x/40i {:#x}".format(addr), to_string=True)
                g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "rdi", read_valid=True)
                for x in g:
                    v = read_int_from_memory(x)
                    if read_memory(v, 4) == b"\x7fELF":
                        return x

                # another pattern
                # gef> |x/40i arch_setup_additional_pages | grep mov
                # 0xffffffff82401030 <arch_setup_additional_pages>:    mov eax,DWORD PTR [rip+0x43738a] # 0xffffffff828383c0 <vdso64_enabled>
                # 0xffffffff8240103e <arch_setup_additional_pages+14>: mov edx,DWORD PTR [rip+0x1ffb24] # 0xffffffff82600b68 <vdso_image_64+8>
                g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                for x in g:
                    if not is_valid_addr(x):
                        continue
                    for i in range(10):
                        v = read_int_from_memory(x - runtime.current_arch.ptrsize * i)
                        if not is_valid_addr(v):
                            continue
                        if read_memory(v, 4) == b"\x7fELF":
                            return x - runtime.current_arch.ptrsize * i
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_vdso_image_x32():
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vdso_image_x32")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v3.16 or later)
        if kversion and "3.16" <= kversion:
            addr = Ksym.get_addr("compat_arch_setup_additional_pages")
            if addr:
                # Both vdso_image_32 and vdso_image_x32 are loaded here; their branch
                # order varies, so use a window long enough to reach the later one.
                res = gdb.execute("x/40i {:#x}".format(addr), to_string=True)
                g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "rdi", read_valid=True)
                for x in g:
                    v = read_int_from_memory(x)
                    if read_memory(v, 4) == b"\x7fELF" and read_memory(v + 0x12, 1) == b"\x3e": # Elf.Machine
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_vdso_image_32():
        if not is_x86():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vdso_image_32")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.2 or later)
        if kversion and "4.2" <= kversion:
            if is_x86_64():
                addr = Ksym.get_addr("compat_arch_setup_additional_pages")
                if addr:
                    # Both vdso images are loaded here in version-dependent order,
                    # so use a window long enough to reach the later one.
                    res = gdb.execute("x/40i {:#x}".format(addr), to_string=True)
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "rdi", read_valid=True)
                    for x in g:
                        v = read_int_from_memory(x)
                        if read_memory(v, 4) == b"\x7fELF" and read_memory(v + 0x12, 1) == b"\x03": # Elf.Machine
                            return x
            elif is_x86_32():
                addr = Ksym.get_addr("arch_setup_additional_pages")
                if addr:
                    # pattern 1
                    res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "eax", read_valid=True)
                    for x in g:
                        v = read_int_from_memory(x)
                        if read_memory(v, 4) == b"\x7fELF":
                            return x
                    # pattern 2
                    res = gdb.execute("x/40i {:#x}".format(addr), to_string=True)
                    g2 = KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res)
                    for x in g2:
                        if read_int_from_memory(x) == 0x1000:
                            v = read_int_from_memory(x - 4)
                            if read_memory(v, 4) == b"\x7fELF":
                                return x - 4
        return None

    @staticmethod
    def get_vdso_info():
        if not is_arm64():
            return None

        def looks_like_vdso_info(addr):
            if addr % runtime.current_arch.ptrsize != 0 or not is_valid_addr(addr):
                return False
            try:
                name = read_int_from_memory(addr)
                code_start = read_int_from_memory(addr + runtime.current_arch.ptrsize)
                return (
                    is_valid_addr(name)
                    and read_cstring_from_memory(name) == "vdso"
                    and code_start % get_pagesize() == 0
                    and is_valid_addr(code_start)
                    and read_memory(code_start, 4) == b"\x7fELF"
                )
            except (gdb.MemoryError, MemoryError):
                return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vdso_info")
            if x:
                return x

        kversion = Kernel.version()

        # vdso_info is introduced from v5.8
        if kversion is None or kversion < "5.8":
            return None

        # plan 2 (available v5.8 or later)
        if kversion and "5.8" <= kversion:
            for addr in Ksym.get_addrs("__vdso_init", match="split"):
                try:
                    res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                except gdb.MemoryError:
                    res = None
                if res:
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                    for x in g:
                        if looks_like_vdso_info(x):
                            return x

        # plan 3 (from .rodata)
        """
        static struct vdso_abi_info vdso_info[] __ro_after_init = {
            [VDSO_ABI_AA64] = {
                .name = "vdso",
                .vdso_code_start = vdso_start,
                .vdso_code_end = vdso_end,
            },
        """
        klayout = Kernel.layout()
        if klayout.ro_base and klayout.ro_size:
            ro_data = read_memory(klayout.ro_base, klayout.ro_size)
            pos = -1
            while True:
                # search for aligned ELF header from .rodata
                pos = ro_data.find(b"\x7fELF", pos + 1)
                if pos == -1:
                    break
                if pos % get_pagesize() != 0:
                    continue

                # calc address of ELF header
                if is_32bit():
                    vdso_addr_byteseq = p32(klayout.ro_base + pos)
                else:
                    vdso_addr_byteseq = p64(klayout.ro_base + pos)

                # search for it from .rodata again
                pos2 = -1
                while True:
                    pos2 = ro_data.find(vdso_addr_byteseq, pos2 + 1)
                    if pos2 == -1:
                        break
                    if pos2 % runtime.current_arch.ptrsize != 0:
                        continue
                    maybe_vdso_info = klayout.ro_base + pos2
                    maybe_vdso_info -= runtime.current_arch.ptrsize
                    name = read_int_from_memory(maybe_vdso_info)
                    if not is_valid_addr(name):
                        continue
                    if read_cstring_from_memory(name) == "vdso":
                        return maybe_vdso_info
        return None

    @staticmethod
    def get_vdso_lookup():
        if not is_arm64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vdso_lookup")
            if x:
                return x

        kversion = Kernel.version()

        # vdso_info is introduced until v5.8
        if kversion and (kversion < "5.3" or "5.8" <= kversion):
            return None

        # plan 2 (available v5.3 or later)
        if kversion and "5.3" <= kversion:
            for addr in Ksym.get_addrs("__vdso_init", match="split"):
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                for x in g:
                    return x

        # plan 3 (from .rodata)
        """
        static struct __vdso_abi vdso_lookup[VDSO_TYPES] __ro_after_init = {
            {
                .name = "vdso",
                .vdso_code_start = vdso_start,
                .vdso_code_end = vdso_end,
            },
        """
        klayout = Kernel.layout()
        if klayout.ro_base and klayout.ro_size:
            ro_data = read_memory(klayout.ro_base, klayout.ro_size)
            pos = -1
            while True:
                # search for aligned ELF header from .rodata
                pos = ro_data.find(b"\x7fELF", pos + 1)
                if pos == -1:
                    break
                if pos % get_pagesize() != 0:
                    continue

                # calc address of ELF header
                if is_32bit():
                    vdso_addr_byteseq = p32(klayout.ro_base + pos)
                else:
                    vdso_addr_byteseq = p64(klayout.ro_base + pos)

                # search for it from .rodata again
                pos2 = -1
                while True:
                    pos2 = ro_data.find(vdso_addr_byteseq, pos2 + 1)
                    if pos2 == -1:
                        break
                    if pos2 % runtime.current_arch.ptrsize != 0:
                        continue
                    maybe_vdso_lookup = klayout.ro_base + pos2
                    maybe_vdso_lookup -= runtime.current_arch.ptrsize
                    name = read_int_from_memory(maybe_vdso_lookup)
                    if not is_valid_addr(name):
                        continue
                    if read_cstring_from_memory(name) == "vdso":
                        return maybe_vdso_lookup
        return None

    @staticmethod
    def get_vdso_start():
        if not is_arm32() and not is_arm64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vdso_start")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (from vdso_info or vdso_lookup)
        if kversion and is_arm64():
            if "5.8" <= kversion:
                vdso_info = KernelAddressHeuristicFinder.get_vdso_info()
            else:
                vdso_info = KernelAddressHeuristicFinder.get_vdso_lookup()
            if vdso_info and is_valid_addr(vdso_info):
                vdso_name = read_int_from_memory(vdso_info)
                if is_valid_addr(vdso_name):
                    if "vdso" == read_cstring_from_memory(vdso_name):
                        x = read_int_from_memory(vdso_info + runtime.current_arch.ptrsize)
                        return x

        # plan 3 (from .rodata or .data)
        klayout = Kernel.layout()
        machine = Elf.EM_ARM
        if is_arm64():
            machine = Elf.EM_AARCH64
        elf_type = struct.pack("<HH", Elf.ET_DYN, machine)
        for base, size in ((klayout.ro_base, klayout.ro_size), (klayout.rw_base, klayout.rw_size)):
            if not base or not size:
                continue
            data = read_memory(base, size)
            pos = -1
            while True:
                pos = data.find(b"\x7fELF", pos + 1)
                if pos == -1:
                    break
                if (base + pos) % get_pagesize() == 0 and data[pos + 0x10:pos + 0x14] == elf_type:
                    return base + pos
        return None

    @staticmethod
    def get_vdso32_start():
        if not is_arm64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vdso32_start")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (from vdso_info or vdso_lookup)
        if kversion:
            if "5.8" <= kversion:
                vdso_info = KernelAddressHeuristicFinder.get_vdso_info()
            else:
                vdso_info = KernelAddressHeuristicFinder.get_vdso_lookup()
            if vdso_info:
                vdso_info_2 = vdso_info + runtime.current_arch.ptrsize * 6
                if vdso_info_2 and is_valid_addr(vdso_info_2):
                    vdso_name = read_int_from_memory(vdso_info_2)
                    if is_valid_addr(vdso_name):
                        if "vdso32" == read_cstring_from_memory(vdso_name):
                            x = read_int_from_memory(vdso_info_2 + runtime.current_arch.ptrsize)
                            return x
        return None

    @staticmethod
    def file_system_type_link_offset(kversion):
        # name, padded fs_flags, mount, kill_sb, owner
        if kversion < "5.1":
            return runtime.current_arch.ptrsize * 5
        # v5.1 added init_fs_context and parameters
        if kversion < "6.20":
            return runtime.current_arch.ptrsize * 7
        # v6.20 removed mount
        return runtime.current_arch.ptrsize * 6

    @staticmethod
    @switch_to_intel_syntax
    def get_file_systems():

        def looks_like_file_systems(addr):
            try:
                first_node = read_int_from_memory(addr)
                # the list is never empty, and NULL is also a valid address of s390x
                if first_node == 0 or not is_valid_addr(first_node):
                    return False
                fs_type = first_node
                if "7.2" <= kversion:
                    if read_int_from_memory(first_node + runtime.current_arch.ptrsize) != addr:
                        return False
                    fs_type -= KernelAddressHeuristicFinder.file_system_type_link_offset(kversion)
                name_addr = read_int_from_memory(fs_type)
                if name_addr == 0:
                    return False
                return is_valid_addr(name_addr) and bool(read_cstring_from_memory(name_addr))
            except gdb.MemoryError:
                pass
            return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("file_systems")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.5.7 or later)
        if kversion and "2.5.7" <= kversion:
            # find_filesystem() reads file_systems first, which MIPS needs, as register_filesystem() of v7.2 builds
            # its address before a call on another path
            anchors = (("unregister_filesystem", 20), ("register_filesystem", 60), ("find_filesystem", 20))
            for symbol, instruction_count in anchors:
                addr = Ksym.get_addr(symbol)
                if not addr:
                    continue
                try:
                    res = gdb.execute("x/{:d}i {:#x}".format(instruction_count, addr), to_string=True)
                except gdb.MemoryError:
                    continue
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res, read_valid=True)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res, read_valid=True)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, read_valid=True),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res, read_valid=True),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, read_valid=True),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res, read_valid=True),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, read_valid=True, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, read_valid=True)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, read_valid=True, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, read_valid=True)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, read_valid=True, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, read_valid=True)
                else:
                    continue
                for x in g:
                    if looks_like_file_systems(x):
                        return x
        return None

    @staticmethod
    def get_log_buf_value_from_addr_get(size):
        """Return the value of `log_buf` that log_buf_addr_get() (v3.17~) returns, whose first `size` bytes are readable,
        or None. log_buf is not always next to log_buf_len (e.g., s390x v5.4)."""
        for addr in Ksym.get_addrs("log_buf_addr_get", match="split"):
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
            if is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, read_valid=True)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, read_valid=True, follow_addi=True)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, read_valid=True)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, read_valid=True, follow_addi=True)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, read_valid=True)
            else:
                g = []
            for x in g:
                v = read_int_from_memory(x)
                if v and is_valid_addr(v) and read_memory(v, size, safe=True) is not None:
                    return v
        return None

    @staticmethod
    def get_log_buffer(buf_len, buffer_pointer_address=None):
        """Find the storage currently used by the legacy log_buf ring."""
        kversion = Kernel.version()
        if kversion and "5.10" <= kversion:
            return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            addr = Ksym.get_addr("log_buf")
            if addr:
                x = read_int_from_memory(addr, safe=True)
                if x and is_valid_addr(x):
                    return x

        # plan 2 (from the resolved log_buf pointer)
        if buffer_pointer_address:
            try:
                x = read_int_from_memory(buffer_pointer_address)
                if x and is_valid_addr(x):
                    read_memory(x, min(buf_len, 16))
                    return x
            except gdb.error:
                pass

        # plan 3 (from log_buf_addr_get, available v3.17 or later)
        x = KernelAddressHeuristicFinder.get_log_buf_value_from_addr_get(min(buf_len, 16))
        if x:
            return x

        # plan 4 (from log_buf_len)
        addr = KernelAddressHeuristicFinder.get_log_buf_len()
        if addr:
            pattern = tuple(dict.fromkeys((runtime.current_arch.ptrsize, 4, -runtime.current_arch.ptrsize, -4)))
            for diff in pattern:
                try:
                    x = read_int_from_memory(addr + diff)
                    if x and is_valid_addr(x):
                        read_memory(x, min(buf_len, 16))
                        return x
                except gdb.error:
                    continue

        # plan 5 (from __log_buf)
        x = KernelAddressHeuristicFinder.get___log_buf()
        if x and is_valid_addr(x):
            return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_printk_text_ring_symbols():
        """Find text ring metadata through symbols or emit_log_char."""
        log_end = None
        buf_len = None
        buffer_pointer = None
        source = "symbols"

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            log_end = Ksym.get_addr("log_end")
            buf_len = Ksym.get_addr("log_buf_len")
            buffer_pointer = Ksym.get_addr("log_buf")
            if log_end and buf_len:
                return log_end, buf_len, buffer_pointer, source

        # plan 2 (available before v3.5)
        for addr in Ksym.get_addrs("emit_log_char", match="split"):
            try:
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 80)
            except gdb.error:
                continue
            if is_x86_64():
                pointer_refs = list(KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res))
                data_refs = list(KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res))
                stores = []
                for line in res.splitlines():
                    match = re.search(r"DWORD PTR \[rip\+0x\w+\],[^#]*#\s*(0x\w+)", line)
                    if match:
                        stores.append(AddressUtil.normalize_address(int(match.group(1), 16)))
            elif is_x86_32():
                pointer_refs = list(KernelAddressHeuristicFinderUtil.x86_noptr_ds(res))
                data_refs = pointer_refs
                stores = list(KernelAddressHeuristicFinderUtil.x86_noptr_ds_store(res))
            elif is_arm64():
                pointer_refs = list(itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, allow_add=True),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res),
                ))
                data_refs = pointer_refs
                stores = list(KernelAddressHeuristicFinderUtil.aarch64_adrp_str(res))
            elif is_arm32():
                pointer_refs = list(itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                ))
                data_refs = pointer_refs
                stores = list(itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt_str(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_str(res),
                ))
            else:
                continue

            if not buffer_pointer:
                for x in dict.fromkeys(pointer_refs):
                    try:
                        v = read_int_from_memory(x)
                        if v and is_valid_addr(v):
                            read_memory(v, 16)
                            buffer_pointer = x
                            break
                    except gdb.error:
                        continue

            if not buf_len:
                length_candidates = []
                if buffer_pointer:
                    for offset in (runtime.current_arch.ptrsize, -runtime.current_arch.ptrsize, 4, -4):
                        length_candidates.append(buffer_pointer + offset)
                length_candidates.extend(data_refs)
                for x in dict.fromkeys(length_candidates):
                    try:
                        v = read_int32_from_memory(x)
                        if 0x1000 <= v <= 1 << 30 and v & (v - 1) == 0:
                            buf_len = x
                            break
                    except gdb.error:
                        continue

            if not log_end:
                for x in itertools.chain(stores, data_refs):
                    if x in (buf_len, buffer_pointer):
                        continue
                    if buffer_pointer and abs(x - buffer_pointer) <= runtime.current_arch.ptrsize + 4:
                        continue
                    try:
                        read_int32_from_memory(x)
                        log_end = x
                        break
                    except gdb.error:
                        continue

            if log_end and buf_len:
                source = "emit_log_char heuristic"
                return log_end, buf_len, buffer_pointer, source
        return log_end, buf_len, buffer_pointer, source

    @staticmethod
    @switch_to_intel_syntax
    def get_printk_ring_candidates():
        """Collect candidate addresses for the active descriptor ring."""
        candidates = []

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            addr = Ksym.get_addr("prb")
            if addr:
                try:
                    candidates.append((read_int_from_memory(addr), "prb"))
                except gdb.error:
                    pass

        # plan 2 (available v5.10 or later)
        for name in ("kmsg_dump_rewind", "kmsg_dump_rewind_nolock"):
            addr = Ksym.get_addr(name)
            if not addr:
                continue
            try:
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 80)
            except gdb.error:
                continue
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res, read_valid=True)
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res, read_valid=True)
            elif is_arm64():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, read_valid=True),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res, read_valid=True),
                )
            elif is_arm32():
                g = KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res, read_valid=True)
            elif is_riscv():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, read_valid=True),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, read_valid=True)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, read_valid=True)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, read_valid=True)
            elif is_loongarch64():
                # `prb` is read from the base of the neighboring variables (`addi.d` and `ld.d $a0, $t0, 144`)
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True, read_valid=True)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, read_valid=True)
            else:
                continue
            for x in g:
                try:
                    candidates.append((read_int_from_memory(x), "heuristic"))
                except gdb.error:
                    continue

        result = []
        seen = set()
        for address, source in candidates:
            if address and address not in seen:
                result.append((address, source))
                seen.add(address)
        return result

    @staticmethod
    @switch_to_intel_syntax
    def get_log_first_idx():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("log_first_idx")
            if x:
                return x

        kversion = Kernel.version()

        # this is old dmesg structure
        if kversion and "5.10" <= kversion:
            return False

        # plan 2 (available v3.5 or later)
        if kversion and "3.5" <= kversion:
            for addr in Ksym.get_addrs("devkmsg_open", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 80)
                if is_x86_64():
                    seqs = set(KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res))
                    refs = list(KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res))
                    g = [x for x in refs if x + runtime.current_arch.ptrsize in seqs]
                    if not g and len(refs) == 1:
                        g = refs
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_mov_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res)
                elif is_arm32():
                    g = list(itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                    ))
                    # devkmsg_log (v4.10~) is read first. log_first_idx is read with u64 log_first_seq (`ldrd`)
                    # from the same section anchor, so the nearest to it is tried first.
                    seqs = list(KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res, mnemonic="ldrd"))
                    if seqs:
                        g.sort(key=lambda x: min(abs(x - s) for s in seqs))
                elif is_riscv():
                    stores = KernelAddressHeuristicFinderUtil.riscv_load_store(res)
                    idx_offset = GefUtil.member_offset("struct devkmsg_user", "idx")
                    seq_offset = GefUtil.member_offset("struct devkmsg_user", "seq")
                    if idx_offset is None:
                        idx_offset = 8
                    else:
                        idx_offset = idx_offset
                    if seq_offset is None:
                        seq_offset = 0
                    else:
                        seq_offset = seq_offset
                    width = runtime.current_arch.ptrsize
                    g = set()
                    for (base, offset, size), source in stores.items():
                        if offset != idx_offset or size != 4 or base in ("sp", "gp", "tp"):
                            continue
                        if (base, seq_offset, width) not in stores:
                            continue
                        if width == 4 and (base, seq_offset + 4, 4) not in stores:
                            continue
                        g.add(source)
                    if len(g) != 1:
                        continue
                    x = g.pop()
                    length_addr = KernelAddressHeuristicFinder.get_log_buf_len()
                    if length_addr:
                        length = read_int32_from_memory(length_addr, safe=True)
                    else:
                        length = None
                    value = read_int32_from_memory(x, safe=True)
                    if value is not None and length and value < length:
                        return x
                    continue
                elif is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                    if is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
                    elif is_s390x():
                        # `larl` and `l` (~v4.x) or `lrl`, whose loads follow the addresses for a tie (below)
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl",)),
                            KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("lrl", "llgfrl", "lgfrl")),
                        )
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                            res, follow_addi=True, access=("ld.w", "ld.wu", "ldptr.w"),
                        )
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    # devkmsg_log is also read, and u64 log_first_seq is read by halves on 32-bit.
                    # log_first_idx is the int from which the most records are walked: devkmsg_log is usually 0,
                    # which is the first record (the same value) until the ring wraps, and then the newest one.
                    # It is read first, so the later one wins a tie.
                    data = KernelDmesgLegacyRing.read_log_buf()
                    if data is None:
                        return None
                    g = list(dict.fromkeys(g))
                    best = None
                    for x in g:
                        # the halves of a u64
                        if is_32bit() and x % 8 == 0 and x + 4 in g:
                            continue
                        if is_32bit() and x % 8 == 4 and x - 4 in g:
                            continue
                        value = read_int32_from_memory(x, safe=True)
                        if value is None or value >= len(data):
                            continue
                        count = len(KernelDmesgLegacyRing.walk_indexes(data, value))
                        if best is None or count >= best[0]:
                            best = (count, x)
                    if best is not None:
                        return best[1]
                    continue
                else:
                    return None
                for x in g:
                    v = read_int32_from_memory(x)
                    if is_valid_addr(v):
                        continue
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_log_next_idx():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("log_next_idx")
            if x:
                return x

        kversion = Kernel.version()

        # this is old dmesg structure
        if kversion and "5.10" <= kversion:
            return False

        # plan 2 (available v3.5 or later)
        if kversion and "3.5" <= kversion:
            addr = Ksym.get_addr("kmsg_dump_rewind_nolock")
            if addr:
                if is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                    size = 40
                else:
                    size = 20
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, size)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res, skip=1)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res)
                    g = list(g)[::-1]
                elif is_arm64():
                    # Match the u32 store into next_idx, not the order of index and sequence loads.
                    loads = dict(KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res, reg=r"w\d+", with_pc=True))
                    offset = GefUtil.member_offset("struct kmsg_dumper", "next_idx")
                    if offset is None:
                        offset = align(runtime.current_arch.ptrsize * 3 + 6, 4) + 4
                    values = {}
                    pointers = {"x0": 0}
                    candidates = set()
                    for line in res.splitlines():
                        m = re.search(r"(0x[0-9a-f]+)(?:\s+<[^>]*>)?:\s*(\S+)\s+(.*)", line)
                        if not m:
                            continue
                        pc, mnemonic, operands = int(m.group(1), 16), m.group(2), m.group(3)
                        store = re.match(r"(w\d+)(?:,\s*(w\d+))?,\s*\[(x\d+)(?:,\s*#(-?\w+))?\]", operands)
                        if mnemonic in ("str", "stp") and store and store.group(3) in pointers:
                            target = pointers[store.group(3)] + int(store.group(4) or "0", 0)
                            for i, reg in enumerate(store.group(1, 2)):
                                if reg is None:
                                    continue
                                source = values.get("x" + reg[1:])
                                if target + i * 4 == offset and source is not None:
                                    candidates.add(source)
                        pointer = None
                        move = re.match(r"(x\d+),\s*(x\d+)(?:,\s*#(0x\w+|\d+))?", operands)
                        if mnemonic in ("mov", "add") and move and move.group(2) in pointers:
                            pointer = pointers[move.group(2)] + int(move.group(3) or "0", 0)
                        KernelAddressHeuristicFinderUtil.drop_clobbered_regs(line, values, pointers)
                        if pc in loads:
                            reg = re.match(r"w(\d+)", operands).group(1)
                            values["x" + reg] = loads[pc]
                        elif mnemonic not in ("str", "stp"):
                            dst = re.match(r"[xw](\d+)", operands)
                            if dst:
                                values.pop("x" + dst.group(1), None)
                        if pointer is not None:
                            pointers[move.group(1)] = pointer
                    if len(candidates) == 1:
                        return candidates.pop()
                    return None
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res, skip=1),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res, skip=1),
                    )
                elif is_riscv():
                    stores = KernelAddressHeuristicFinderUtil.riscv_load_store(res, base_register="a0")
                    offset = GefUtil.member_offset("struct kmsg_dumper", "next_idx")
                    if offset is None:
                        offset = align(runtime.current_arch.ptrsize * 3 + 6, 4) + 4
                    x = stores.get(("a0", offset, 4))
                    length_addr = KernelAddressHeuristicFinder.get_log_buf_len()
                    if length_addr:
                        length = read_int32_from_memory(length_addr, safe=True)
                    else:
                        length = None
                    if x:
                        value = read_int32_from_memory(x, safe=True)
                    else:
                        value = None
                    if value is not None and length and value < length:
                        return x
                    else:
                        return None
                elif is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                    if is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
                    elif is_s390x():
                        # cur_idx and next_idx may be stored at once by `rosbg` and `stg`
                        # `larl` and `l` (~v4.x) or `lrl`, whose loads follow the addresses for a tie (below)
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl",)),
                            KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("lrl", "llgfrl", "lgfrl")),
                        )
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                            res, follow_addi=True, access=("ld.w", "ld.wu", "ldptr.w"),
                        )
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    # clear_idx is also read, and u64 clear_seq and log_next_seq are read by halves on 32-bit.
                    # log_next_idx is the int reached the last by the records from log_first_idx, where clear_idx
                    # is kept between them. clear_idx is read first, so the later one wins a tie (`dmesg -c`).
                    first = KernelAddressHeuristicFinder.get_log_first_idx()
                    data = KernelDmesgLegacyRing.read_log_buf()
                    if not first or data is None:
                        return None
                    indexes = KernelDmesgLegacyRing.walk_indexes(data, read_int32_from_memory(first))
                    g = list(dict.fromkeys(g))
                    best = None
                    for x in g:
                        # the halves of a u64
                        if is_32bit() and x % 8 == 0 and x + 4 in g:
                            continue
                        if is_32bit() and x % 8 == 4 and x - 4 in g:
                            continue
                        value = read_int32_from_memory(x, safe=True)
                        if value not in indexes:
                            continue
                        if best is None or indexes.index(value) >= best[0]:
                            best = (indexes.index(value), x)
                    if best is not None:
                        return best[1]
                    return None
                else:
                    return None
                for x in g:
                    v = read_int32_from_memory(x)
                    if v == 0:
                        continue
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get___log_buf():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("__log_buf")
            if x:
                return x

        kversion = Kernel.version()

        # this is old dmesg structure
        if kversion and "5.10" <= kversion:
            return False

        # plan 2 (available v3.5 or later)
        if kversion and "3.5" <= kversion:
            log_buf_len = KernelAddressHeuristicFinder.get_log_buf_len()
            if log_buf_len:
                # static char *log_buf = __log_buf;
                # static u32 log_buf_len = __LOG_BUF_LEN;
                if is_32bit():
                    # pattern1 (x86): log_buf_len -> log_buf
                    # 0xc1ba30b8|+0x0000|+000: 0x00040000
                    # 0xc1ba30bc|+0x0004|+001: 0xc1cf7720  ->  0x00000000
                    # pattern2 (ARM): log_buf -> log_buf_len
                    # 0xc03d26dc|+0x0000|+000: 0xc03ec9f8  ->  0x00000000
                    # 0xc03d26e0|+0x0004|+001: 0x00004000
                    pattern = [4, -4]
                elif is_64bit():
                    # pattern1 (x64): log_buf_len -> log_buf
                    # 0xffffffffaa240720|+0x0000|+000: 0x0000000000020000
                    # 0xffffffffaa240728|+0x0008|+001: 0xffffffffaa2f87dc  ->  0x0000000000000000
                    # pattern1 (ARM64): log_buf_len -> log_buf
                    # 0xffff000011256c68|+0x0000|+000: 0x0000000000020000
                    # 0xffff000011256c70|+0x0008|+001: 0xffff0000113f5350 <__log_buf>  ->  0x0000000000000000
                    # pattern2 (x64): log_buf_len -> log_buf (no-padding)
                    # 0xffffffffa5c476cc|+0x0000|+000: 0xa62e9cf400040000
                    # 0xffffffffa5c476d4|+0x0008|+001: 0x00000000ffffffff (=0xffffffffa62e9cf4)
                    # pattern3 (x64): log_buf -> log_buf_len
                    # 0xffffffff81c1df48|+0x0008|+001: 0xffffffff81d98e20  ->  0x0000000000000000
                    # 0xffffffff81c1df50|+0x0010|+002: 0xffffffff00040000 (=0x00040000)
                    pattern = [8, 4, -8]
                for diff in pattern:
                    log_buf = log_buf_len + diff
                    __log_buf = read_int_from_memory(log_buf)
                    if is_valid_addr(__log_buf):
                        return __log_buf

        # plan 3 (from log_buf_addr_get, available v3.17 or later)
        return KernelAddressHeuristicFinder.get_log_buf_value_from_addr_get(16)

    @staticmethod
    @switch_to_intel_syntax
    def get_log_buf_len():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("log_buf_len")
            if x:
                return x

        kversion = Kernel.version()

        # this is old dmesg structure
        if kversion and "5.10" <= kversion:
            return False

        # plan 2 (available v3.17 or later)
        if kversion and "3.17" <= kversion:
            addr = Ksym.get_addr("log_buf_len_get")
            if addr:
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 10)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res)
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw", "lwu"))
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl", "lrl", "llgfrl", "lgfrl"))
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                        res, follow_addi=True, access=("ld.w", "ld.wu", "ldptr.w"),
                    )
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    return None
                for x in g:
                    v = read_int32_from_memory(x)
                    if v and (v & 0xfff) == 0:
                        return x

        # plan 3 (available v3.5 or later)
        if kversion and "3.5" <= kversion:
            for addr in Ksym.get_addrs("do_syslog", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 1000)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res, allow_add=True)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt_ldr(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative_ldr(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_load(res)
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, access=("lw",))
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True, access=("lwz",))
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, access=("larl", "lrl", "llgfrl", "lgfrl"))
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                        res, follow_addi=True, access=("ld.w", "ld.wu", "ldptr.w"),
                    )
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    return None
                for x in g:
                    v = read_int32_from_memory(x)
                    # log_buf_len is initialized and resized as a power of two.
                    if v and (v & 0xfff) == 0 and (v & (v - 1)) == 0:
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_idt_base():
        if is_x86():
            base, _ = GefUtil.get_x86_descriptor_table_register("idtr")
            return base
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_gdt_base():
        if is_x86():
            base, _ = GefUtil.get_x86_descriptor_table_register("gdtr")
            return base
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_tss_base():
        if is_x86():
            if is_qemu_system():
                res = PageTable.execute_monitor("info registers")
                tr = QemuMonitor.parse_x86_system_segment(res, "TR")
                if tr and not tr["base_truncated"]:
                    return tr["base"]
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_ldt_base():
        if is_x86():
            if is_qemu_system():
                res = PageTable.execute_monitor("info registers")
                ldtr = QemuMonitor.parse_x86_system_segment(res, "LDT")
                if ldtr and not ldtr["base_truncated"]:
                    return ldtr["base"]
            elif is_vmware():
                # `monitor r ldtr` is buggy
                return None
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_node_data():
        # when CONFIG_NUMA=y (maybe)

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("node_data")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.6.17 or later)
        if kversion and "2.6.17" <= kversion:
            addr = Ksym.get_addr("first_online_pgdat")
            if addr:
                # the prologue of ftrace (e.g., `bl mcount` of PPC64) pushes the reference out of 20 instructions
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 40)
                if is_x86_64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_array_base(res),
                        KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res),
                    )
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_array4_base(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    # Upstream ARM32 uses contig_page_data rather than a NUMA node_data array.
                    g = []
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    """
                    node_data[]: 0xffffdfab1c1be0b8

                    gef> telescope 0xffffdfab1c1be0b8
                    0xffffdfab1c1be0b8|+0x0000|+000: 0xffff00007fbf09c0  ->  0x0000000000001600
                    0xffffdfab1c1be0c0|+0x0008|+001: 0x0000000000000000
                    0xffffdfab1c1be0c8|+0x0010|+002: 0x0000000000000000

                    gef> telescope 0xffff00007fbf09c0
                    0xffff00007fbf09c0|+0x0000|+000: 0x0000000000001600
                    0xffff00007fbf09c8|+0x0008|+001: 0x0000000000001b80
                    0xffff00007fbf09d0|+0x0010|+002: 0x0000000000002100
                    0xffff00007fbf09d8|+0x0018|+003: 0x0000000000002680
                    0xffff00007fbf09e0|+0x0020|+004: 0x0000000000000000
                    0xffff00007fbf09e8|+0x0028|+005: 0x0000000000000000
                    0xffff00007fbf09f0|+0x0030|+006: 0x0000000000000000
                    0xffff00007fbf09f8|+0x0038|+007: 0x0000000000000000
                    0xffff00007fbf0a00|+0x0040|+008: 0x0000000000000000
                    0xffff00007fbf0a08|+0x0048|+009: 0x0000000000000000
                    0xffff00007fbf0a10|+0x0050|+010: 0x0000000000000000
                    0xffff00007fbf0a18|+0x0058|+011: 0xffff00007fbf09c0  ->  0x0000000000001600
                    0xffff00007fbf0a20|+0x0060|+012: 0xffffdfab1ba8a540
                    0xffff00007fbf0a28|+0x0068|+013: 0xffffdfab1ba8a4e0
                    0xffff00007fbf0a30|+0x0070|+014: 0x0000003f000006e0
                    0xffff00007fbf0a38|+0x0078|+015: 0x0000000000040000
                    0xffff00007fbf0a40|+0x0080|+016: 0x0000000000077153
                    0xffff00007fbf0a48|+0x0088|+017: 0x0000000000080000
                    0xffff00007fbf0a50|+0x0090|+018: 0x0000000000080000
                    0xffff00007fbf0a58|+0x0098|+019: 0x0000000000080000
                    0xffff00007fbf0a60|+0x00a0|+020: 0x0000000000002000
                    0xffff00007fbf0a68|+0x00a8|+021: 0xffffdfab1b792690  ->  0x0000000000414d44 ('DMA'?)
                    """
                    # A small displacement (e.g. `[rbx+rdx*8-0x28]`) normalizes to
                    # 0xffffffffffffffXX, which passes the MSB check but is not readable.
                    v = next((node for index, node in GefUtil.iter_kernel_node_pointers(x, "node_data")), None)
                    if v is None:
                        continue
                    if not v or not is_valid_addr(v):
                        continue
                    # avoid false positive
                    if is_double_link_list(x):
                        continue
                    # avoid false positive
                    water_mark0 = read_int_from_memory(v)
                    if water_mark0 > 0x0000_1000_0000_0000:
                        continue
                    # node_zones[0].zone_pgdat points back to the pg_data_t (e.g., +0x58 above), unlike a pointer
                    # after the bitmaps of node_states, which first_online_pgdat() also reads. zone_pgdat is behind
                    # free_area[] on v3.13 and ~v3.11 (see resolve_zone_offset_per_cpu_pageset()).
                    if "3.12" <= kversion < "3.13" or "3.14" <= kversion:
                        data = read_memory(v, 0x100, safe=True)
                        if data is None or v not in slice_unpack(data, runtime.current_arch.ptrsize)[1:]:
                            continue
                    # ok
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_node_data0():
        # when CONFIG_NUMA=n
        # This method can only be called when `get_node_data()` fails.

        kversion = Kernel.version()

        # plan 1 (available v2.6.17 or later)
        if kversion and "2.6.17" <= kversion:
            addr = Ksym.get_addr("first_online_pgdat")
            if addr:
                res = gdb.execute("x/10i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "rax")
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "eax")
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    # the candidate itself may be unreadable (e.g. a sign-extended small constant)
                    v = read_int_from_memory(x, safe=True)
                    if v is None:
                        continue
                    # the identity map of s390x starts at 0, where the watermark is also a valid address
                    if is_s390x():
                        return x
                    if v and is_valid_addr(v):
                        continue
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_prog_idr():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("prog_idr")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.13 or later)
        if kversion and "4.13" <= kversion:
            candidates = KernelAddressHeuristicFinderUtil.collect_idr_candidates("bpf_prog_free_id")
            if not candidates:
                # bpf_prog_free_id() is inlined into its only caller in some builds
                candidates = KernelAddressHeuristicFinderUtil.collect_idr_candidates("__bpf_prog_put")
            if candidates:
                return KernelAddressHeuristicFinderUtil.select_idr(candidates)
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_map_idr():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("map_idr")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.13 or later)
        if kversion and "4.13" <= kversion:
            candidates = KernelAddressHeuristicFinderUtil.collect_idr_candidates("bpf_map_free_id")
            if not candidates:
                # bpf_map_free_id() is inlined into its only caller in some builds
                candidates = KernelAddressHeuristicFinderUtil.collect_idr_candidates("__bpf_map_put")
            if candidates:
                return KernelAddressHeuristicFinderUtil.select_idr(candidates)
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_vmap_area_list():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vmap_area_list")
            if x:
                return x

        kversion = Kernel.version()
        if "6.9" <= kversion:
            return None

        fallback = None

        # plan 2 (available v4.7~)
        if kversion and "4.7" <= kversion:
            addr = Ksym.get_addr("register_vmap_purge_notifier")
            if addr:
                res = gdb.execute("x/10i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                    """
                    x86 or x64

                    [~v5.1] mm/vmalloc.c
                    vmap_notify_list     # rarely leads to long lists
                    vmap_area_list       <- here

                    [v5.2~v6.8] mm/vmalloc.c
                    vmap_notify_list     # rarely leads to long lists
                    free_vmap_area_list  <- here (false positive)
                    vmap_area_list       <- here
                    """
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                    """
                    arm32 or arm64

                    [~v6.8] mm/vmalloc.c
                    vmap_notify_list     # rarely leads to long lists
                    vmap_area_list       <- here
                    free_vmap_area_list
                    """
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = ()
                elif is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                    g = ()
                for x in g:
                    if is_x86():
                        if kversion < "5.2":
                            count = 1
                        else:
                            count = 2
                    else:
                        count = 1
                    for i in range(16):
                        a = x + runtime.current_arch.ptrsize * i
                        if is_double_link_list(a, min_len=5):
                            count -= 1
                        if count == 0:
                            fallback = a
                            break

        # plan 3 (available v3.10 ~ v6.3: vread, v6.4~: vread_iter)
        if kversion and "3.17" <= kversion:
            addr = Ksym.get_addr("vread") or Ksym.get_addr("vread_iter")
            if addr:
                res = gdb.execute("x/100i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_cmp_const(res, read_valid=True)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_cmp_const(res, read_valid=True)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use_anchored(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    # the section anchor is free_vmap_area_list, which is a list too
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use_anchored(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    if is_double_link_list(x):
                        return x

        # plan 4 (available v4.10~)
        if kversion and "4.10" <= kversion:
            addrs = Ksym.get_addrs("s_next")
            if addrs:
                for s_next in addrs:
                    res = gdb.execute("x/20i {:#x}".format(s_next), to_string=True)
                    if is_x86_64():
                        g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "rsi")
                    elif is_x86_32():
                        g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, "e.x")
                    elif is_arm64():
                        g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res, read_valid=True)
                    elif is_arm32():
                        g = KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res)
                    elif is_riscv():
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                            KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                        )
                    elif is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                    elif is_s390x():
                        g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    for x in g:
                        if is_double_link_list(x):
                            return x

        # plan 5 (available v2.6.28 ~ v5.1)
        if kversion and "2.6.28" <= kversion < "5.2":
            addr = Ksym.get_addr("__insert_vmap_area")
            if addr:
                res = gdb.execute("x/100i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res, read_valid=True)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res, read_valid=True)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                for x in g:
                    if is_double_link_list(x):
                        return x
        return fallback

    @staticmethod
    @switch_to_intel_syntax
    def get_vmap_nodes_busy_head():
        kversion = Kernel.version()
        if kversion is None or kversion < "6.9":
            return None

        def busy_head(node, min_len):
            # `struct vmap_node` starts with `pool[MAX_VA_SIZE_PAGES]`, then `pool_lock` and
            # `skip_populate`, then `busy.root` and `busy.head`. The gap before `busy` depends
            # on `sizeof(spinlock_t)`, which grows with the lock debug options (0x90 on PREEMPT_RT with LOCK_STAT).
            base = node + runtime.current_arch.ptrsize * 3 * 256
            for i in range(32):
                head = base + runtime.current_arch.ptrsize * i
                if is_double_link_list(head, min_len=min_len):
                    return head
            return None

        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vmap_nodes")
            if x:
                return busy_head(read_int_from_memory(x), 0)

        def indirect_heads(sources):
            # `nr_vmap_nodes` is materialized before `vmap_nodes` in every build seen, so draining
            # a source before trying the next one lets the neighbors of `nr_vmap_nodes` answer
            # first. Sweep slot by slot, which gives an exact candidate the first word.
            sources = list(sources)
            for i in range(128):
                for source in sources:
                    node_addr = source + runtime.current_arch.ptrsize * i
                    if not is_valid_addr(node_addr):
                        continue
                    vmap_nodes = read_int_from_memory(node_addr)
                    if is_valid_addr(vmap_nodes):
                        head = busy_head(vmap_nodes, 5)
                        if head:
                            yield head

        for addr in Ksym.get_addrs("find_vmap_area", match="split"):
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
            direct_heads = ()
            if is_x86_64():
                # Static vmap_nodes[]: find_vmap_area reads busy.root.rb_node directly.
                direct_heads = (
                    root + runtime.current_arch.ptrsize
                    for root in KernelAddressHeuristicFinderUtil.x64_qword_ptr_disp_load(res, read_valid=True)
                )
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res, read_valid=True),
                    KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, read_valid=True),
                )
            elif is_x86_32():
                # Static vmap_nodes[]: find_vmap_area reads busy.root.rb_node directly,
                # or via the node base made by `lea` (e.g., `lea edi,[eax-0x3d88b8c0]` for `single`).
                direct_heads = itertools.chain(
                    (
                        root + runtime.current_arch.ptrsize
                        for root in KernelAddressHeuristicFinderUtil.x64_x86_dword_ptr_src(res, read_valid=True)
                    ),
                    filter(None, (
                        busy_head(node, 5)
                        for node in KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res, read_valid=True)
                    )),
                )
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.x86_dword_ptr_ds(res, read_valid=True),
                    KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, read_valid=True),
                )
            elif is_arm64():
                # some builds never materialize the address of `vmap_nodes`: they `ldr` it off an
                # `adrp` page, or off an `adrp`+`add` base that belongs to a neighboring symbol
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_ldr(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res),
                )
            elif is_arm32():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                )
            elif is_riscv():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            if is_mips32() or is_ppc32() or is_sparc32():
                # vmap_nodes of 32-bit is the static `single`, whose address find_vmap_area() builds. Its pool[] lists
                # tell the node, and `busy.head` is the first list after them, which may have fewer than 5 areas
                # (e.g., 4 on SPARC32, where `lazy.head` had 16)
                g = list(g)
                for node in g:
                    if not is_double_link_list(node) or not is_double_link_list(node + runtime.current_arch.ptrsize * 3):
                        continue
                    head = busy_head(node, 1)
                    if head:
                        return head
            for head in itertools.chain(direct_heads, indirect_heads(g)):
                if is_double_link_list(head, min_len=5):
                    return head
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_free_vmap_area_list():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("free_vmap_area_list")
            if x:
                return x

        kversion = Kernel.version()
        if kversion is None or kversion < "5.2":
            return None

        # the entries are checked, since the list may be accessed from a neighbor (e.g., MIPS)
        if is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            if "5.4" <= kversion:
                list_offset = runtime.current_arch.ptrsize * 5
            else:
                list_offset = runtime.current_arch.ptrsize * 7
            page_size = Kernel.slab_page_size()
            if page_size is None:
                return None
            last = (1 << (runtime.current_arch.ptrsize * 8)) - 1

            def valid_free_list(head):
                # the neighbors of the candidates may lead to an unmapped page (e.g., SPARC32)
                try:
                    if not is_double_link_list(head, min_len=1):
                        return False
                except gdb.MemoryError:
                    return False
                entry = read_int_from_memory(head, safe=True)
                previous_end = None
                for count in range(3):
                    if entry == head:
                        break
                    va_start = read_int_from_memory(entry - list_offset, safe=True)
                    va_end = read_int_from_memory(entry - list_offset + runtime.current_arch.ptrsize, safe=True)
                    if va_start is None or va_end is None or va_start >= va_end:
                        return False
                    if count and va_start < previous_end:
                        return False
                    if (va_start != 1 and va_start % page_size) or (va_end != last and va_end % page_size):
                        return False
                    previous_end = va_end
                    entry = read_int_from_memory(entry, safe=True)
                return True

            purge_list = KernelAddressHeuristicFinder.get_purge_vmap_area_list()
            for name in ("__purge_vmap_area_lazy", "alloc_vmap_area", "free_vmap_area_noflush"):
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 1000)
                    if is_riscv():
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                            KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                        )
                    elif is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                    elif is_ppc():
                        # the section anchor is another list (e.g., vmap_area_list)
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use_anchored(res)
                    elif is_s390x():
                        g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use_anchored(res)
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    for x in g:
                        if x != purge_list and valid_free_list(x):
                            return x
            if "6.9" <= kversion:
                for addr in Ksym.get_addrs("free_vmap_area_noflush", match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 300)
                    if is_riscv():
                        g = KernelAddressHeuristicFinderUtil.riscv_auipc_use(res)
                    elif is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                    elif is_s390x():
                        g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    for base in g:
                        for i in range(1, 32):
                            x = base + runtime.current_arch.ptrsize * i
                            if valid_free_list(x):
                                return x
            return None

        # insert_vmap_area_augment also references the busy list on ARM.
        if is_arm():
            busy_list = KernelAddressHeuristicFinder.get_vmap_area_list()
        else:
            busy_list = None

        # plan 2 (a function that is handed `&free_vmap_area_list` materializes it directly)
        # The scan of plan 3 has two blind spots this plan does not have: `purge_vmap_area_list`
        # also sits between `vmap_area_list` and `free_vmap_area_list` and is counted whenever it
        # is not empty, and v7.1 may place `vmap_notify_list` and `free_vmap_area_list` in
        # different sections, which puts the latter out of reach of a forward scan.
        for name in ("insert_vmap_area_augment", "free_vmap_area"):
            for addr in Ksym.get_addrs(name, match="split"):
                # ARM keeps the constant in a literal pool and reads it ~210 instructions in (~600 with KASAN)
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 1000)
                if is_x86():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                for x in g:
                    if x != busy_list and is_double_link_list(x, min_len=3):
                        return x

        # plan 3 (available v4.7~; here, always True)
        addr = Ksym.get_addr("register_vmap_purge_notifier")
        if addr:
            res = gdb.execute("x/10i {:#x}".format(addr), to_string=True)
            if is_x86_64():
                g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                """
                x86 or x64

                [v5.2~v6.8] mm/vmalloc.c
                vmap_notify_list     # rarely leads to long lists
                free_vmap_area_list  <- here
                vmap_area_list

                [v6.9~] mm/vmalloc.c
                vmap_notify_list     # rarely leads to long lists
                free_vmap_area_list  <- here
                """
            elif is_x86_32():
                g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
            elif is_arm64():
                g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                """
                arm32 or arm64

                [v5.2~v6.8] mm/vmalloc.c
                vmap_notify_list     # rarely leads to long lists
                vmap_area_list       <- here (false positive)
                free_vmap_area_list  <- here

                [v6.9~] mm/vmalloc.c
                vmap_notify_list     # rarely leads to long lists
                free_vmap_area_list  <- here
                """
            elif is_arm32():
                g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
            for x in g:
                if is_arm():
                    if kversion and kversion < "6.9":
                        count = 2
                    else:
                        count = 1
                else:
                    count = 1
                for i in range(128):
                    a = x + runtime.current_arch.ptrsize * i
                    if is_double_link_list(a, min_len=3):
                        count -= 1
                    if count == 0:
                        return a

        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_vmap_purge_list():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("vmap_purge_list")
            if x:
                return x

        kversion = Kernel.version()
        if kversion is None or not "4.7" <= kversion < "5.11":
            return None

        if is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            if "5.4" <= kversion:
                offset_purge_list = runtime.current_arch.ptrsize * 7
            elif "5.2" <= kversion:
                offset_purge_list = runtime.current_arch.ptrsize * 9
            else:
                offset_purge_list = runtime.current_arch.ptrsize * 8
            for name in ("__purge_vmap_area_lazy", "free_vmap_area_noflush"):
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 300)
                    if is_riscv():
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                            KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                        )
                    elif is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                    elif is_s390x():
                        g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    for x in g:
                        node = read_int_from_memory(x, safe=True)
                        if node is None or not is_single_link_list(x):
                            continue
                        if node == 0:
                            if name == "__purge_vmap_area_lazy":
                                return x
                            continue
                        va_start = read_int_from_memory(node - offset_purge_list, safe=True)
                        va_end = read_int_from_memory(node - offset_purge_list + runtime.current_arch.ptrsize, safe=True)
                        if va_start is not None and va_end is not None and va_start < va_end:
                            return x
            return None

        llist_add_batch = Ksym.get_addr("llist_add_batch")
        if llist_add_batch is None:
            return None

        # plan 2 (available v4.7~v5.10)
        # `llist_add(&va->purge_list, &vmap_purge_list)` passes the head to llist_add_batch as the third argument.
        # ARM64 keeps it in the register across the call of an out-of-line LL/SC atomic, so registers are
        # tracked without dropping them at calls.
        if is_x86_64():
            target = "rdx"
        elif is_x86_32():
            target = "ecx"
        elif is_arm64():
            target = "x2"
        elif is_arm32():
            target = "r2"
        else:
            return None

        call = re.compile(r"\b(?:call|bl)\s+{:#x}\b".format(llist_add_batch))
        non_writer = re.compile(r"(?:st|cmp|cmn|tst|teq|test|push|pld|prfm|cb|tb|call|j|b(?!ic|fi))")
        for name in ("free_vmap_area_noflush", "free_unmap_vmap_area", "free_vmap_block", "vm_unmap_ram"):
            for addr in Ksym.get_addrs(name, match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
                regs = {}
                for line in res.splitlines():
                    if call.search(line):
                        x = regs.get(target)
                        if x and is_single_link_list(x):
                            return x
                        continue
                    m = re.search(r":\s*(\w+)\s+(\w+)\s*,\s*(.*)", line)
                    if not m:
                        continue
                    mnemonic, dst, src = m.groups()
                    dst = re.sub(r"^w(\d+)$", r"x\1", dst)
                    if dst in ("edx", "dx", "dl") and target == "rdx":
                        dst = "rdx"
                    v = None
                    if mnemonic == "mov" and src in regs:
                        v = regs[src]
                    elif mnemonic == "mov" and is_x86() and re.fullmatch(r"0x\w+", src):
                        v = int(src, 16)
                    elif mnemonic == "lea" and is_x86() and re.search(r"#\s*0x\w+", src):
                        v = int(re.search(r"#\s*(0x\w+)", src).group(1), 16)
                    elif mnemonic in ("adrp", "movw") and re.search(r"0x\w+", src):
                        v = int(re.search(r"0x\w+", src).group(0), 16)
                    elif mnemonic == "movt" and dst in regs and re.search(r"0x\w+", src):
                        v = (regs[dst] & 0xffff) | (int(re.search(r"0x\w+", src).group(0), 16) << 16)
                    elif mnemonic in ("add", "sub") and re.fullmatch(r"(\w+),\s*#(\w+)", src):
                        # ARM32 may derive the head from a neighbor (e.g., `sub r2, r2, #16` from `vmap_lazy_nr`)
                        base, imm = re.fullmatch(r"(\w+),\s*#(\w+)", src).groups()
                        if base in regs:
                            if mnemonic == "add":
                                imm = int(imm, 0)
                            else:
                                imm = -int(imm, 0)
                            v = AddressUtil.normalize_address(regs[base] + imm)
                    elif mnemonic == "ldr" and re.match(r"\[pc,\s*#(\d+)\]", src):
                        pc = int(re.match(r"\s*(?:=>)?\s*(0x[0-9a-f]+)", line).group(1), 16)
                        v = read_int_from_memory(pc + 8 + int(re.match(r"\[pc,\s*#(\d+)\]", src).group(1)), safe=True)
                    if v is not None:
                        regs[dst] = v
                    elif mnemonic in ("stxr", "stlxr", "strex", "stlex") or not non_writer.match(mnemonic):
                        regs.pop(dst, None)
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_purge_vmap_area_list():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("purge_vmap_area_list")
            if x:
                return x

        kversion = Kernel.version()
        if kversion is None or not "5.11" <= kversion < "6.9":
            return None

        # get_free_vmap_area_list() of these arches calls this, so plan 2 is not used
        if is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            ulong_max = (1 << (runtime.current_arch.ptrsize * 8)) - 1
            for name in ("free_vmap_area_noflush", "__purge_vmap_area_lazy"):
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 300)
                    if is_riscv():
                        g = itertools.chain(
                            KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                            KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                        )
                    elif is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                    elif is_s390x():
                        g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    for x in g:
                        if not is_double_link_list(x):
                            continue
                        # the last area of free_vmap_area_list, which they also touch (e.g., via the section anchor),
                        # ends at ULONG_MAX. vmap_area->list is at +5 words since v5.4.
                        last = read_int_from_memory(x + runtime.current_arch.ptrsize, safe=True)
                        if last != x and read_int_from_memory(last - runtime.current_arch.ptrsize * 4, safe=True) == ulong_max:
                            continue
                        return x
            return None

        # plan 2 (available v5.11~v6.8)
        # free_vmap_area_noflush() adds an area to the list, and __purge_vmap_area_lazy() detaches it.
        # The latter also hands the areas to free_vmap_area_list, the only other list_head they touch.
        free_vmap_area_list = KernelAddressHeuristicFinder.get_free_vmap_area_list()
        for name in ("free_vmap_area_noflush", "__purge_vmap_area_lazy"):
            for addr in Ksym.get_addrs(name, match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 300)
                if is_x86():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                for x in g:
                    if x != free_vmap_area_list and is_double_link_list(x):
                        return x
        return None

    @staticmethod
    def get_workqueues():

        def looks_like_workqueues(address):
            try:
                image_range = KernelAddressHeuristicFinderUtil.get_kernel_image_range()
                if image_range is None:
                    klayout = Kernel.layout()
                    image_start = klayout.text_base
                    image_end = max(klayout.text_end, klayout.ro_end) + max(klayout.text_size * 2, 0x100_0000)
                    if not image_start <= address < image_end:
                        return False
                elif not image_range[0] <= address < image_range[1]:
                    return False
                # the freed init memory is reused for the heap, which is in the image range on s390x (~v6.1)
                if KernelAddressHeuristicFinderUtil.is_in_freed_init_region(address):
                    return False
                if not is_double_link_list(address, min_len=3):
                    return False
                node = read_int_from_memory(address)
                workqueue = node - runtime.current_arch.ptrsize * 2
                if Kernel.version() >= "3.10":
                    return is_double_link_list(workqueue)
                flags = read_int32_from_memory(workqueue)
                cpu_wq = read_int_from_memory(workqueue + runtime.current_arch.ptrsize)
                return flags < 0x10_0000 and cpu_wq != 0 and not cpu_wq & (runtime.current_arch.ptrsize - 1)
            except gdb.MemoryError:
                return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("workqueues")
            if x:
                return x

        # plan 2 (available v2.6.36 or later)
        # `system_wq` is exported while the list head is static. Every workqueue has its
        # `list` member at +2 pointers, so walking from system_wq reaches the only node in
        # the kernel image: the `workqueues` head itself.
        system_wq_ptr = Ksym.get_addr("system_wq")
        if system_wq_ptr:
            try:
                system_wq = read_int_from_memory(system_wq_ptr)
                if is_valid_addr(system_wq):
                    start = system_wq + runtime.current_arch.ptrsize * 2
                    current = read_int_from_memory(start)
                    seen = {start}
                    while current not in seen:
                        if looks_like_workqueues(current):
                            return current
                        if not is_valid_addr(current):
                            break
                        seen.add(current)
                        current = read_int_from_memory(current)
            except gdb.MemoryError:
                pass

        # plan 3: alloc_workqueue() links the new object into the static list.
        for anchor in (
                "alloc_workqueue", "__alloc_workqueue", "__alloc_workqueue_key",
                "show_workqueue_state", "show_all_workqueues", "show_freezable_workqueues",
                "freeze_workqueues_begin", "freeze_workqueues_busy", "thaw_workqueues"):
            for address in Ksym.get_addrs(anchor, match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(address, 500)
                if is_x86():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    # `workqueues.next` may be loaded directly (e.g. `auipc a5, ...` then `lw s0, ...(a5)`)
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in g:
                    if looks_like_workqueues(x):
                        return x
                    if is_arm() and KernelAddressHeuristicFinderUtil.is_in_kernel_image(x):
                        for offset in range(-0x400, 0x404, runtime.current_arch.ptrsize):
                            if looks_like_workqueues(x + offset):
                                return x + offset
        return None

    @staticmethod
    def find_rcu_tasks_cbs(call_func):
        """Return (the address of cbs_head, that of cbs_tail) of the Tasks RCU flavor that `call_func` (e.g.,
        "call_rcu_tasks") queues to before v5.17, or None.
        v3.18~v5.7 has the static rcu_tasks_cbs_head and rcu_tasks_cbs_tail, and v5.8~v5.16 has them at the top of
        `struct rcu_tasks`. The tail points to the head while the list is empty, otherwise to the last callback."""

        def is_cbs(head_addr, tail_addr):
            try:
                head = read_int_from_memory(head_addr)
                tail = read_int_from_memory(tail_addr)
                if head == 0:
                    return tail == head_addr
                # the list ends at the tail, where rcu_head.next is at +0
                seen = set()
                node = head
                while len(seen) < 0x10000:
                    if node in seen:
                        return False
                    seen.add(node)
                    next_node = read_int_from_memory(node)
                    if next_node == 0:
                        return node == tail
                    node = next_node
            except gdb.MemoryError:
                return False
            return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            if call_func == "call_rcu_tasks":
                head = Ksym.get_addr("rcu_tasks_cbs_head")
                tail = Ksym.get_addr("rcu_tasks_cbs_tail")
                if head and tail:
                    return head, tail
            x = Ksym.get_addr(call_func[len("call_"):])
            if x:
                return x, x + runtime.current_arch.ptrsize

        # plan 2 (available v3.18 or later)
        # `call_rcu_tasks()` appends the callback by `*cbs_tail = rhp` and `cbs_tail = &rhp->next`,
        # where the inlined `call_rcu_tasks_generic()` of v5.8~ accesses the members of `struct rcu_tasks`.
        candidates = []
        for address in Ksym.get_addrs(call_func, match="split"):
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(address, 200)
            if is_x86():
                g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
            elif is_arm64():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_use(res),
                )
            elif is_arm32():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    KernelAddressHeuristicFinderUtil.arm32_const_use(res),
                )
            elif is_riscv():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                    KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                )
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                g = []
            for x in g:
                if x not in candidates:
                    candidates.append(x)
        for x in candidates:
            if is_cbs(x, x + runtime.current_arch.ptrsize):
                return x, x + runtime.current_arch.ptrsize
        for head in candidates:
            for tail in candidates:
                if head == tail:
                    continue
                if is_cbs(head, tail):
                    return head, tail
        return None

    @staticmethod
    def find_timer_base_clk(timer_base, cpu):
        """Check the layout invariants of `struct timer_base`, and return the offset of `clk`."""
        layout = KernelAddressHeuristicFinder.find_timer_base_layout(timer_base, cpu)
        if layout is None:
            return None
        return layout[0]

    @staticmethod
    def check_timer_wheel(timer_base, offset_pending, offset_vectors, wheel_size):
        """Return (the number of the mismatches with `pending_map`, the number of the non-empty buckets)
        of the timer wheel, or None if a bucket is broken.
        The bit of `pending_map` is set exactly when the bucket is not empty, except for the bucket
        being moved under the lock."""
        ptrsize = runtime.current_arch.ptrsize
        bits = ptrsize * 8
        try:
            pending = slice_unpack(read_memory(timer_base + offset_pending, wheel_size // 8), ptrsize)
            vectors = slice_unpack(read_memory(timer_base + offset_vectors, wheel_size * ptrsize), ptrsize)
        except gdb.MemoryError:
            return None

        mismatch = nonempty = 0
        for i, first in enumerate(vectors):
            if bool(first) != bool((pending[i // bits] >> (i % bits)) & 1):
                mismatch += 1
            if first == 0:
                continue
            head = timer_base + offset_vectors + i * ptrsize
            if not is_valid_addr(first):
                # QEMU cannot read the vmalloc'ed stack of a sleeping task on PPC32 (only the hash table translates it),
                # so a timer on it does not break the bucket
                if is_ppc32() and first % ptrsize == 0 and KernelAddressHeuristicFinderUtil.is_kernel_space(first):
                    nonempty += 1
                    continue
                return None
            if read_int_from_memory(first + ptrsize, safe=True) != head:
                return None
            nonempty += 1
        return mismatch, nonempty

    @staticmethod
    def find_timer_base_layout(timer_base, cpu):
        """Check the layout invariants of `struct timer_base`.
        Return (offset of `clk`, [(offset of `vectors`, WHEEL_SIZE), ...]), or None.
        Both WHEEL_SIZEs are returned for an empty wheel, since it cannot tell them apart."""
        ptrsize = runtime.current_arch.ptrsize
        unpack = GefUtil.get_unpack(ptrsize)
        kversion = Kernel.version()

        header = read_memory(timer_base, 0x200, safe=True)
        if header is None:
            return None

        # Fields inserted by lockdep and PREEMPT_RT move `clk`, so find the stable tail:
        #   unsigned long clk, next_expiry;
        #   unsigned int cpu;
        #   bool next_expiry_recalc, is_idle, timers_pending;
        #   unsigned long pending_map[];
        #   struct hlist_head vectors[WHEEL_SIZE];
        for offset_clk in range(0, len(header) - ptrsize * 2 - 8, ptrsize):
            clk = unpack(header[offset_clk:offset_clk + ptrsize])
            next_expiry = unpack(header[offset_clk + ptrsize:offset_clk + ptrsize * 2])
            offset_cpu = offset_clk + ptrsize * 2
            if u32(header[offset_cpu:offset_cpu + 4]) != cpu:
                continue
            if any(x > 1 for x in header[offset_cpu + 4:offset_cpu + 7]):
                continue
            if clk == 0:
                continue

            # Since v5.14 an empty base can refresh `next_expiry` from current jiffies while
            # `clk` stays stale. `next_expiry` is invalid while recalculation is pending.
            bits = ptrsize * 8
            if next_expiry and (
                not kversion or kversion < "5.14"
                or (not header[offset_cpu + 4] and header[offset_cpu + 6])
            ):
                diff = u2i(next_expiry - clk, bits)
                if abs(diff) > (1 << 30) - 1:
                    continue

            # Since the v4.8 timer-wheel rewrite WHEEL_SIZE is 512 or 576, depending on HZ.
            # A 576-bucket wheel whose last `pending_map` word is 0 also passes the check of
            # the heads as a 512-bucket one shifted by a word, so `pending_map` decides it.
            found = []
            for wheel_size in (512, 576):
                offset_vectors = offset_cpu + 8 + wheel_size // 8
                result = KernelAddressHeuristicFinder.check_timer_wheel(timer_base, offset_cpu + 8, offset_vectors, wheel_size)
                if result is not None and result[0] <= 1:
                    found.append((result[0], offset_vectors, wheel_size))
            if found:
                best = min(found)[0]
                return offset_clk, [
                    (offset_vectors, wheel_size) for mismatch, offset_vectors, wheel_size in found if mismatch == best
                ]
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_timer_bases():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("timer_bases")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v4.8 or later)
        if kversion and "4.8" <= kversion:
            if is_arm32():
                # KASAN poisons the stack frame first, which pushes `timer_bases` beyond the 20th instruction
                # (also in the callee of v6.19~).
                # 0x802c7e24 <run_timer_softirq+116>: movw r2,#0xc500
                # 0x802c7e34 <run_timer_softirq+132>: movt r2,#0x81e9    <-- timer_bases
                count = 100
            elif is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                count = 40
            else:
                count = 20
            for addr in Ksym.get_addrs("run_timer_softirq", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, count)
                if is_arm32() or is_riscv() or is_mips() or is_ppc() or is_sparc32():
                    # v6.19: `run_timer_softirq()` only passes the index to `__run_timer_base()`,
                    # so `timer_bases` is referenced in the callee.
                    # 0xc04052ec <run_timer_softirq+4>: mov r0,#0
                    # 0xc04052f0 <run_timer_softirq+8>: bl  0xc0405264 <__run_timer_base>
                    # 0xffffffff800bf74e <run_timer_softirq+8>:  li  a0,0
                    # 0xffffffff800bf750 <run_timer_softirq+10>: jal 0xffffffff800bf6de <__run_timer_base>
                    # 0x801da0e0 <run_timer_softirq+8>:  jal 0x801da04c <run_timer_base>
                    m = re.search(r"\b(?:bl|jal|call)\s+(0x\w+)", res)
                    if m:
                        callee = int(m.group(1), 16)
                        res += "\n" + KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(callee, count)
                if is_x86_64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_x86_add_reg_const(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res, skip_msb_check=True),
                    )
                    g2 = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res),
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res),
                    )
                elif is_x86_32():
                    # v7.x: 0xc1193ef6 <run_timer_softirq+38>: lea ebx,[eax-0x3d8a8b20] <-- timer_bases (0xc27574e0)
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res, skip_msb_check=True),
                    )
                    g2 = KernelAddressHeuristicFinderUtil.x64_x86_dword_ptr_src(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, skip_msb_check=True)
                    g2 = []
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                    g2 = []
                elif is_riscv():
                    # the per-cpu symbol is a linked address, which is also `&timer_bases` with CONFIG_SMP=n
                    g = list(itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, skip_msb_check=True, include_lui=True),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    ))
                    g2 = g
                elif is_mips():
                    g = list(KernelAddressHeuristicFinderUtil.mips_lui_use(res, skip_msb_check=True))
                    g2 = g
                elif is_ppc():
                    g = list(KernelAddressHeuristicFinderUtil.ppc_addis_use(res, skip_msb_check=True, follow_addi=True))
                    g2 = g
                elif is_s390x():
                    g = list(KernelAddressHeuristicFinderUtil.s390x_larl_use(res, skip_msb_check=True))
                    g2 = g
                elif is_loongarch64():
                    g = list(KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                        res, skip_msb_check=True, follow_addi=True,
                    ))
                    g2 = g
                elif is_sparc32():
                    g = list(KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, skip_msb_check=True))
                    g2 = g
                else:
                    g, g2 = [], []
                g, g2 = list(g), list(g2)

                # pattern3: 32-bit
                # x86_64 / arm64 link the per-cpu section outside the mapped area, so a per-cpu
                # candidate is detectable by `not is_valid_addr(x)` (pattern1). 32-bit kernels
                # put it in the kernel image, so every candidate is a valid address and cannot
                # be told apart. `timer_bases` and `hrtimer_bases` are both in the per-cpu
                # section and are always close to each other (0x1080-0x3e40 in the test corpus),
                # so use `hrtimer_bases` as a landmark.
                # 0xc03cd3e8 <run_timer_softirq+4>: movw r0,#0x5740
                # 0xc03cd3ec <run_timer_softirq+8>: movt r0,#0xc1a5    <-- timer_bases
                # 0xc116cfa1 <run_timer_softirq+1>: mov eax,0xc2c09a00 <-- timer_bases (not per_cpu)
                if is_32bit():
                    hrtimer_bases = KernelAddressHeuristicFinder.get_hrtimer_bases()
                    # `jiffies` (the lower half of `jiffies_64`) is also close to `hrtimer_bases`, and SPARC32 reads it first
                    # 0xf008dec8 <run_timer_softirq+4>:  sethi %hi(0xf06f7400), %l1
                    # 0xf008ded0 <run_timer_softirq+12>: sethi %hi(0xf06f6800), %i5
                    # 0xf008ded4 <run_timer_softirq+16>: ld [ %l1 + 0x64 ], %g2      <-- jiffies
                    # 0xf008ded8 <run_timer_softirq+20>: or %i5, 0x300, %i2          <-- timer_bases
                    jiffies = KernelAddressHeuristicFinder.get_jiffies()
                    if hrtimer_bases:
                        for x in itertools.chain(g, g2):
                            if jiffies is not None and (jiffies & ~7) <= x < (jiffies & ~7) + 8:
                                continue
                            if abs(x - hrtimer_bases) < 0x10000:
                                return x

                cpu_offset = Kernel.per_cpu().offsets
                if cpu_offset:
                    # pattern1: per_cpu
                    # pattern1-a:
                    # 0xffffffff8cf25b05 <run_timer_softirq+5>:  mov rdi,0x24b40 <-- timer_bases
                    # pattern1-b:
                    # 0xffffffffa440831e <run_timer_softirq+46>: lea rbx,[rax+0x22400]
                    # `run_timer_softirq()` walks `timer_bases[]` from the tail on some versions,
                    # so scan the candidates in ascending order to get the head of the array.
                    # 0xffffffffad545e60 <run_timer_softirq+96>: add rdi,0x1f540 <-- timer_bases[2]
                    # 0xffffffffad545e1a <run_timer_softirq+26>: lea rax,[rdi+0x1d040] <-- timer_bases
                    for x in sorted(g):
                        if x & (runtime.current_arch.ptrsize - 1):
                            continue
                        cpu_addrs = Kernel.per_cpu().possible_addrs_of(x)
                        if cpu_addrs and all(
                            KernelAddressHeuristicFinder.find_timer_base_clk(addr, cpu) is not None
                            for cpu, addr in cpu_addrs
                        ):
                            return x
                else:
                    # pattern2: not per_cpu
                    # 0xffffffff8aa6e450 <run_timer_softirq>:    mov rax,QWORD PTR [rip+0x7cfba9] # 0xffffffff8b23e000 <jiffies_64>
                    # 0xffffffff8aa6e457 <run_timer_softirq+7>:  cmp rax,QWORD PTR [rip+0x7ce92a] # 0xffffffff8b23cd88 <timer_bases+8>
                    # 0xffffffff8aa6e474 <run_timer_softirq+36>: mov rdx,QWORD PTR [rip+0x7cfb85] # 0xffffffff8b23e000 <jiffies_64>
                    # 0xffffffff8aa6e47b <run_timer_softirq+43>: mov rax,QWORD PTR [rip+0x7ce906] # 0xffffffff8b23cd88 <timer_bases+8>
                    # `__run_timers()` is usually inlined, so only the members are referenced and
                    # `&timer_bases[0]` itself may not appear at all. Snap a candidate back to the
                    # head via the offset of `clk`; `raw_spinlock_t` is an empty struct here
                    # because this pattern means CONFIG_SMP=n, so `clk` follows `running_timer`
                    # at the very head of the structure.
                    # When it is not inlined, each `&timer_bases[i]` is passed as an absolute
                    # immediate instead, so the mov candidates are needed as well.
                    # 0xffffffff95ead669 <run_timer_softirq>:    mov rdi,0xffffffff96b39700 <-- timer_bases
                    # 0xffffffff95ead675 <run_timer_softirq+12>: mov rdi,0xffffffff96b3a980 <-- timer_bases[1]
                    bases = []
                    for x in sorted(set(g2)):
                        if x & (runtime.current_arch.ptrsize - 1) or not is_valid_addr(x):
                            continue
                        offset_clk = KernelAddressHeuristicFinder.find_timer_base_clk(x, 0)
                        if offset_clk is not None:
                            bases.append(x + offset_clk - runtime.current_arch.ptrsize)
                    if bases:
                        return min(bases)
        return None

    @staticmethod
    def find_tvec_base_layout(tvec_base, cpu):
        """Check the layout invariants of `struct tvec_base` used before v4.8.
        Return (offset of `tv1`, the number of the buckets, True if they are hlist_head), or None.

        struct tvec_base {
            spinlock_t lock;
            struct timer_list *running_timer;
            unsigned long timer_jiffies;
            unsigned long next_timer;
            unsigned long active_timers; // v3.6~
            unsigned long all_timers;    // v3.16~
            int cpu;                     // v3.17~
            bool migration_enabled;      // v4.2~
            bool nohz_active;            // v4.2~
            struct tvec_root tv1;        // TVR_SIZE (256, or 64 with CONFIG_BASE_SMALL=y) buckets
            struct tvec tv2;             // TVN_SIZE (64, or 16 with CONFIG_BASE_SMALL=y) buckets
            struct tvec tv3;
            struct tvec tv4;
            struct tvec tv5;
        } ____cacheline_aligned;

        The bucket is `struct list_head` (~v4.1) or `struct hlist_head` (v4.2~).
        """
        ptrsize = runtime.current_arch.ptrsize
        header = read_memory(tvec_base, 0x100, safe=True)
        if header is None:
            return None
        words = slice_unpack(header, ptrsize)

        for nr_buckets in (512, 128):
            # ~v4.1: even an empty list_head is linked (to itself)
            for i in range(len(words)):
                offset = i * ptrsize
                heads = read_memory(tvec_base + offset, nr_buckets * ptrsize * 2, safe=True)
                if heads is None:
                    break
                heads = slice_unpack(heads, ptrsize)
                for j in range(nr_buckets):
                    head = tvec_base + offset + j * ptrsize * 2
                    next_entry, prev_entry = heads[j * 2], heads[j * 2 + 1]
                    if next_entry == head and prev_entry == head:
                        continue
                    if not is_valid_addr(next_entry) or not is_valid_addr(prev_entry):
                        break
                    if (
                        read_int_from_memory(next_entry + ptrsize, safe=True) != head or
                        read_int_from_memory(prev_entry, safe=True) != head
                    ):
                        break
                else:
                    return offset, nr_buckets, False

            # v4.2~: an empty hlist_head is NULL, so `cpu` and the flags anchor the position,
            # and `all_timers` is the number of the timers linked from the buckets.
            # `cpu` follows 5 words, and the struct is ____cacheline_aligned (16 bytes or more).
            if tvec_base & 0xf:
                continue
            for offset_cpu in range(ptrsize * 5, len(header) - 8, ptrsize):
                if u32(header[offset_cpu:offset_cpu + 4]) != cpu:
                    continue
                if any(x > 1 for x in header[offset_cpu + 4:offset_cpu + 6]):
                    continue
                if words[offset_cpu // ptrsize - 4] == 0: # timer_jiffies
                    continue
                all_timers = words[offset_cpu // ptrsize - 1]
                offset = align(offset_cpu + 6, ptrsize)
                heads = read_memory(tvec_base + offset, nr_buckets * ptrsize, safe=True)
                if heads is None:
                    continue
                heads = slice_unpack(heads, ptrsize)
                count = 0
                for j, first in enumerate(heads):
                    link = tvec_base + offset + j * ptrsize
                    node = first
                    while node and count <= all_timers + 1:
                        if not is_valid_addr(node) or read_int_from_memory(node + ptrsize, safe=True) != link:
                            break
                        count += 1
                        link = node
                        node = read_int_from_memory(node, safe=True)
                    if node:
                        break
                else:
                    # one may be being moved under the lock
                    if count and abs(count - all_timers) <= 1:
                        return offset, nr_buckets, True
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_tvec_bases():
        """Return the per-cpu `tvec_bases` used before v4.8.
        It is a pointer to `struct tvec_base` (~v4.1), or the struct itself (v4.2~)."""

        def is_tvec_bases(x):
            slot = Kernel.per_cpu().addr_of(x, 0)
            if slot is None or slot & (runtime.current_arch.ptrsize - 1):
                return False
            base = read_int_from_memory(slot, safe=True)
            if base and is_valid_addr(base) and KernelAddressHeuristicFinder.find_tvec_base_layout(base, 0):
                return True
            return KernelAddressHeuristicFinder.find_tvec_base_layout(slot, 0) is not None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("tvec_bases")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.6.x ~ v4.7)
        if kversion and kversion < "4.8":
            for addr in Ksym.get_addrs("run_timer_softirq", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
                if is_x86():
                    # 0xffffffff8106ab4d <run_timer_softirq+13>: mov rbx,QWORD PTR gs:0xd780 <-- tvec_bases (~v4.1)
                    # 0xffffffff810913e1 <run_timer_softirq+17>: mov rbx,QWORD PTR gs:[rip+0x7ef7bf97] # 0xd380
                    # 0xffffffff810b7e13 <run_timer_softirq+3>:  mov rbx,0xe740                <-- tvec_bases (v4.2~)
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_x86_any_const(res, skip_msb_check=True),
                        (int(v, 16) for v in re.findall(r"(?:fs|gs):0x([0-9a-fA-F]+)", res)),
                        (int(v, 16) for v in re.findall(r"(?:fs|gs):\[rip[+-]0x[0-9a-fA-F]+\].*#\s*(0x[0-9a-fA-F]+)", res)),
                    )
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, skip_msb_check=True)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, skip_msb_check=True)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, skip_msb_check=True, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, skip_msb_check=True)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, skip_msb_check=True, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, skip_msb_check=True)
                else:
                    g = []
                for x in g:
                    if is_tvec_bases(x):
                        return x
        return None

    @staticmethod
    def find_clock_base_anchor(hrtimer_cpu_base):
        """Find `clock_base[]` by the back-pointer `clock_base[i].cpu_base`.
        Return (offset of clock_base[0], sizeof(struct hrtimer_clock_base), real
        `&hrtimer_cpu_base`). The offset is measured from the argument, which may point at
        a member instead of the head (see `get_hrtimer_bases()`).
        """
        ptrsize = runtime.current_arch.ptrsize
        hrtimer_cpu_base &= ~(ptrsize - 1)

        # Collect every pointer that points back into `hrtimer_cpu_base` itself. With
        # CONFIG_DEBUG_LOCK_ALLOC these are not only `clock_base[i].cpu_base`: `lock.dep_map.key`
        # is a lockdep self-reference placed before `clock_base[]`, and `clock_base[i].seq.lock`
        # points to `&cpu_base->lock` inside every element. So the first hit is not necessarily
        # `clock_base[0].cpu_base`, and the repeat of a same pointer is not necessarily the stride.
        candidates = []
        for i in range(0x400 // ptrsize):
            v = read_int_from_memory(hrtimer_cpu_base + ptrsize * i, safe=True)
            if v is None:
                return None
            if abs(v - hrtimer_cpu_base) < 0x40:
                candidates.append((ptrsize * i, v))

        # `clock_base[i].index == i` (HRTIMER_BASE_MONOTONIC, _REALTIME, _BOOTTIME, _TAI, ...)
        # tells the real head and stride apart from the lockdep pointers. Every supported
        # version has 3 clock bases or more (HRTIMER_BASE_TAI is added at v3.10).
        for (offset, v), (next_offset, next_v) in itertools.combinations(candidates, 2):
            if v != next_v:
                continue
            size = next_offset - offset
            try:
                index = [u32(read_memory(hrtimer_cpu_base + offset + size * n + ptrsize, 4)) for n in range(3)]
                third = read_int_from_memory(hrtimer_cpu_base + offset + size * 2)
            except gdb.MemoryError:
                continue
            if index == [0, 1, 2] and third == v:
                return offset, size, v
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_hrtimer_bases():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("hrtimer_bases")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v3.0 or later)
        if kversion and "3.0" <= kversion:
            for addr in Ksym.get_addrs("hrtimer_run_queues", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
                if is_x86_64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_x86_add_reg_const(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_x86_byte_ptr(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res, skip_msb_check=True),
                    )
                    g2 = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x86_ds_absolute(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.x64_lea_reg_const(res, skip_msb_check=True),
                    )
                    g2 = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, skip_msb_check=True)
                    g2 = []
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, skip_msb_check=True),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                    g2 = []
                elif is_riscv():
                    g = list(itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, skip_msb_check=True, include_lui=True),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    ))
                    g2 = g
                elif is_mips():
                    g = list(KernelAddressHeuristicFinderUtil.mips_lui_use(res, skip_msb_check=True))
                    g2 = g
                elif is_ppc():
                    g = list(KernelAddressHeuristicFinderUtil.ppc_addis_use(res, skip_msb_check=True, follow_addi=True))
                    g2 = g
                elif is_s390x():
                    g = list(KernelAddressHeuristicFinderUtil.s390x_larl_use(res, skip_msb_check=True))
                    g2 = g
                elif is_loongarch64():
                    g = list(KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(
                        res, skip_msb_check=True, follow_addi=True,
                    ))
                    g2 = g
                elif is_sparc32():
                    g = list(KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, skip_msb_check=True))
                    g2 = g
                else:
                    g, g2 = [], []
                g, g2 = list(g), list(g2)

                # pattern3: 32-bit
                # 32-bit kernels put the per-cpu section in the kernel image, so every candidate
                # is a valid address and pattern1 cannot tell it apart (see `get_timer_bases()`).
                # Verify each candidate by reading it as a `struct hrtimer_cpu_base` instead.
                # 0xc0408740 <hrtimer_run_queues+4>: movw r3,#0xec0
                # 0xc0408744 <hrtimer_run_queues+8>: movt r3,#0xc267           <-- hrtimer_bases
                # 0xc116f770 <hrtimer_run_queues>:   test BYTE PTR ds:0xc2c0cbec,0x1
                #                                              <-- hrtimer_bases+0xc (not per_cpu)
                if is_32bit():
                    percpu = Kernel.per_cpu()
                    for x in itertools.chain(g, g2):
                        addr_cpu0 = percpu.addr_of(x, 0)
                        anchor = KernelAddressHeuristicFinder.find_clock_base_anchor(addr_cpu0)
                        if anchor:
                            return AddressUtil.normalize_address(x - (addr_cpu0 - anchor[2]))

                cpu_offset = Kernel.per_cpu().offsets
                if cpu_offset:
                    cpu_masks = Kernel.per_cpu().get_cpu_masks()
                    ready_cpus = cpu_masks["online"] or cpu_masks["present"]
                    # pattern1: per_cpu
                    # pattern1-a:
                    # 0xffffffff9b127acb: mov rbx,0x27040 <-- hrtimer_bases
                    # pattern1-b:
                    # 0xffffffffa440b87d <hrtimer_run_queues+13>: test BYTE PTR [rax+0x25b90],0x1
                    # The exact value is 0x25b80. Such a candidate points at a member, so it is
                    # snapped back to the head by the `clock_base[i].cpu_base` back-pointer.
                    # pattern1-c:
                    # 0xffffffff818f57b5 <hrtimer_run_queues+21>: lea rbx,[rax+0x1df00]
                    for x in g:
                        # v7.1 accesses via a register, so the displacement of the BYTE PTR is
                        # the offset in the structure. It is too small to be `hrtimer_bases`.
                        # 0xffffffffb5f81a48 <hrtimer_run_queues+24>: lea rbx,[rax-0x471d1540]
                        # 0xffffffffb5f81a4f <hrtimer_run_queues+31>: movzx eax,BYTE PTR [rbx+0x10]
                        if x < 0x1000 or not cpu_offset:
                            continue
                        addr_cpu0 = Kernel.per_cpu().addr_of(x, 0)
                        anchor = KernelAddressHeuristicFinder.find_clock_base_anchor(addr_cpu0)
                        if anchor and all(
                            KernelAddressHeuristicFinder.find_clock_base_anchor(addr)
                            for cpu, addr in Kernel.per_cpu().possible_addrs_of(x)
                            if cpu and (ready_cpus is None or cpu in ready_cpus)
                        ):
                            return AddressUtil.normalize_address(x - (addr_cpu0 - anchor[2]))
                else:
                    # pattern2: not per_cpu
                    # 0xffffffffbb8668bc <hrtimer_run_queues+12>: mov rdx,0xffffffffbc046138
                    # 0xffffffffbb8668c3 <hrtimer_run_queues+19>: mov rcx,0xffffffffbc046178
                    # 0xffffffffbb8668ca <hrtimer_run_queues+26>: mov rsi,0xffffffffbc0460f8
                    # 0xffffffffbb8668d1 <hrtimer_run_queues+33>: mov rdi,0xffffffffbc046048 <-- hrtimer_bases+8
                    # Newer x86_64 compilers keep the structure in memory instead, and then the
                    # only candidates are rip-relative operands.
                    # 0xffffffff9cedbb5c <hrtimer_run_queues+92>: mov rax,QWORD PTR [rip+0xe57795] # 0xffffffff9dd332f8
                    if is_x86_64():
                        g2 = itertools.chain(
                            g2,
                            KernelAddressHeuristicFinderUtil.x64_byte_ptr_rip_base(res),
                            KernelAddressHeuristicFinderUtil.x64_dword_ptr_rip_base(res),
                            KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res),
                        )
                    for x in sorted({x for x in g2 if is_valid_addr(x)}):
                        anchor = KernelAddressHeuristicFinder.find_clock_base_anchor(x)
                        if anchor:
                            return anchor[2]
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_jiffies():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("jiffies")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.6.18 or later)
        if kversion and "2.6.18" <= kversion:
            addr = Ksym.get_addr("jiffies_read")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_ldr(res)
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_use(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_pci_root_buses():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("pci_root_buses")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v2.5.71 or later)
        if kversion and "2.5.71" <= kversion:
            for addr in Ksym.get_addrs("pci_find_next_bus", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 30)
                if is_x86_64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res),
                        KernelAddressHeuristicFinderUtil.x64_x86_any_const(res),
                    )
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x86_noptr_ds(res)
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res, read_valid=True)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res, read_valid=True)
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, read_valid=True, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res, read_valid=True)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, read_valid=True, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res, read_valid=True)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, read_valid=True, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res, read_valid=True)
                else:
                    g = []
                for x in g:
                    if KernelAddressHeuristicFinderUtil.is_in_kernel_image(x) and is_double_link_list(x):
                        return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_ioport_resource():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("ioport_resource")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2
        if kversion:
            for anchor in ("pci_scan_bus", "pci_scan_bus_parented"):
                addr = Ksym.get_addr(anchor)
                if not addr:
                    continue
                res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, r"r\w+")
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res, r"e\w+")
                elif is_arm64():
                    g = KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res)
                elif is_arm32():
                    g = KernelAddressHeuristicFinderUtil.arm32_movw_movt(res)
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                else:
                    g = []
                for x in g:
                    layout = KernelResourceLayout.get_layout(x, "PCI IO", 0x100)
                    if layout:
                        return x

        # plan 3 (from .rodata)
        klayout = Kernel.layout(use_iomem=False)
        if klayout.ro_base and klayout.ro_size and is_valid_addr(klayout.ro_base):
            ro_data = read_memory(klayout.ro_base, klayout.ro_size)
            rw_ranges = [(klayout.ro_base, ro_data)]
            if klayout.rw_base and klayout.rw_size:
                rw_ranges.append((klayout.rw_base, read_memory(klayout.rw_base, min(klayout.rw_size, 0x1000000))))
            if klayout.ro_end and klayout.maps:
                rw_end = klayout.ro_end
                for entry in klayout.maps:
                    if entry.vstart <= rw_end < entry.vend or entry.vstart == rw_end:
                        rw_end = max(rw_end, entry.vend)
                    elif entry.vstart > rw_end:
                        break
                rw_size = min(rw_end - klayout.ro_end, 0x1000000)
                if rw_size:
                    rw_ranges.append((klayout.ro_end, read_memory(klayout.ro_end, rw_size)))
            pos = -1
            while True:
                # search for aligned string from .rodata
                pos = ro_data.find(b"PCI IO\x00", pos + 1)
                if pos == -1:
                    break

                # calc address of ELF header
                if is_32bit():
                    addr_byteseq = p32(klayout.ro_base + pos)
                else:
                    addr_byteseq = p64(klayout.ro_base + pos)

                for rw_base, rw_data in rw_ranges:
                    pos2 = -1
                    while True:
                        pos2 = rw_data.find(addr_byteseq, pos2 + 1)
                        if pos2 == -1:
                            break
                        if pos2 % runtime.current_arch.ptrsize != 0:
                            continue
                        name_addr = rw_base + pos2
                        candidates = []
                        for sizeof_resource_size_t in (8, 4):
                            maybe_ioport_resource = name_addr - sizeof_resource_size_t * 2
                            layout = KernelResourceLayout.get_layout(
                                maybe_ioport_resource, "PCI IO", 0x100, name_addr,
                            )
                            if not layout:
                                continue
                            # Without a child, both widths can pass (e.g., ARM without PCI has {0, 0, "PCI IO"}),
                            # but only the right one reads iomem_resource next to it correctly.
                            if KernelResourceLayout.find_iomem_resource(maybe_ioport_resource, layout):
                                return maybe_ioport_resource
                            candidates.append(maybe_ioport_resource)
                        if candidates:
                            return candidates[0]
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_iomem_resource():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("iomem_resource")
            if x:
                return x

        # plan 2 (from ioport_resource)
        x = KernelAddressHeuristicFinder.get_ioport_resource()
        if x:
            layout = KernelResourceLayout.get_layout(x, "PCI IO", 0x100)
            if layout:
                return KernelResourceLayout.find_iomem_resource(x, layout)
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_db_list():
        # need DMA_SHARED_BUFFER=y

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("db_list")
            if x:
                return x

        kversion = Kernel.version()
        if kversion and "6.10" <= kversion:
            return None

        # plan 2 (available v3.17 or later)
        # v5.7 moved the list_del out of `dma_buf_release()` into `dma_buf_file_release()`,
        # but some v5.4 stable trees carry that split too, so try both anchors in order
        # instead of picking one by version.
        if kversion:
            for anchor in ("dma_buf_file_release", "dma_buf_release"):
                addr = Ksym.get_addr(anchor)
                if addr is None:
                    continue
                # KASAN builds push &db_list.lock past the 30th instruction
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 60)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    continue
                g = list(g)
                # x points &db_list.lock, or &db_list itself (e.g., `larl %r1,db_list` of clang on s390x)
                for v in [x - runtime.current_arch.ptrsize * 2 for x in g] + g:
                    if is_double_link_list(v):
                        return v
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_debugfs_list():
        # need DMA_SHARED_BUFFER=y

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("debugfs_list")
            if x:
                return x

        kversion = Kernel.version()

        # plan 2 (available v6.10 or later, until `dmabuf_list` replaces `debugfs_list`)
        if kversion and "6.10" <= kversion and not Ksym.get_addr("dma_buf_iter_begin"):
            # Some x64 builds place debugfs_list before debugfs_list_mutex, while others place it
            # after the mutex. dma_buf_debug_show() references the list head itself when iterating.
            # MIPS, PPC, s390x, LoongArch and SPARC32 use only it, as the order of the two depends on whether
            # the compiler uses the section anchors.
            if is_x86_64() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                for addr in Ksym.get_addrs("dma_buf_debug_show", match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 100)
                    if is_x86_64():
                        g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                    elif is_mips():
                        g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                    elif is_ppc():
                        g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                    elif is_s390x():
                        g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                    elif is_loongarch64():
                        g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                    elif is_sparc32():
                        g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                    for x in g:
                        if is_double_link_list(x):
                            return x

            for addr in Ksym.get_addrs("dma_buf_file_release", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 30)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                else:
                    continue
                from gef.commands.process.base_address import TlsCommand
                direction = TlsCommand.get_direction()
                # x64/x86:
                #   debugfs_list
                #   debugfs_list_mutex
                # arm64/arm32:
                #   debugfs_list_mutex
                #   debugfs_list
                for x in g:
                    if is_x86():
                        count = 1
                    else:
                        count = 2
                    for i in range(2, 30):
                        v = x + runtime.current_arch.ptrsize * direction * i
                        # here, x points &debugfs_list_mutex
                        if is_double_link_list(v):
                            count -= 1
                            if count == 0:
                                return v
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_dmabuf_list():
        # need DMA_SHARED_BUFFER=y

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("dmabuf_list")
            if x:
                return x

        # `dmabuf_list` replaced `debugfs_list` together with the exported iterator. Mainline did
        # that in v6.16, but a tree based on v6.15 can carry it already, so the iterator itself
        # tells the two layouts apart where the version does not.
        has_iterator = bool(Ksym.get_addr("dma_buf_iter_begin"))

        # plan 2 (available since the dmabuf iterator was added)
        if has_iterator:
            for anchor in ("dma_buf_iter_begin", "dma_buf_iter_next"):
                addr = Ksym.get_addr(anchor)
                if addr is None:
                    continue
                res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res, follow_addi=True)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res, follow_addi=True)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    continue
                # x64/x86 embeds &dmabuf_list itself as an immediate,
                # so it works even if dmabuf_list_mutex is placed far away in .bss.
                # ARM forms the head of the loop in `dma_buf_iter_begin()` with a pre-indexed
                # load, which leaves no constant to pick up; `dma_buf_iter_next()` compares
                # against the same head with a plain add / literal, so try both anchors.
                for x in g:
                    if is_double_link_list(x):
                        return x

        # plan 3 (available since the dmabuf iterator was added)
        if has_iterator:
            for addr in Ksym.get_addrs("dma_buf_file_release", match="split"):
                res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 30)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    )
                elif is_arm32():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32()),
                        KernelAddressHeuristicFinderUtil.riscv_gp_relative(res),
                    )
                else:
                    continue
                from gef.commands.process.base_address import TlsCommand
                direction = TlsCommand.get_direction()
                # x64/x86:
                #   dmabuf_list
                #   dmabuf_list_mutex
                # arm64/arm32:
                #   dmabuf_list_mutex
                #   dmabuf_list
                for x in g:
                    if is_x86():
                        count = 1
                    else:
                        count = 2
                    for i in range(2, 30):
                        v = x + runtime.current_arch.ptrsize * direction * i
                        # here, x points &dmabuf_list_mutex
                        if is_double_link_list(v):
                            count -= 1
                            if count == 0:
                                return v
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_irq_desc_tree():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("irq_desc_tree")
            if x:
                return x

        kversion = Kernel.version()

        if kversion and "6.5" <= kversion:
            return False

        # plan 2 (available v2.6.37 ~ v6.4)
        if kversion and "2.6.37" <= kversion < "6.5":
            addr = Ksym.get_addr("irq_to_desc")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    res = re.split(r"\bret\b", res, maxsplit=1)[0]
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    # cut at the return or the tail call, as get_sparse_irqs() does.
                    # ARMv5/v6 without movw/movt load &irq_desc_tree from the literal pool.
                    res = re.split(r"\bb\s+0x|\bbx\s+lr\b|\b(?:pop|ldm)\w*\b[^\n]*\bpc\b", res, maxsplit=1)[0]
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                for x in g:
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_sparse_irqs():
        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("sparse_irqs")
            if x:
                return x

        kversion = Kernel.version()

        if kversion and kversion < "6.5":
            return False

        # plan 2 (available v6.5 or later)
        if kversion and "6.5" <= kversion:
            addr = Ksym.get_addr("irq_to_desc")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                if is_x86_64():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_x86_32():
                    g = KernelAddressHeuristicFinderUtil.x64_x86_mov_reg_const(res)
                elif is_arm64():
                    # irq_to_desc() is only a few instructions long, so cut the disassembly at
                    # its end. Otherwise the next function (irq_lock_sparse) offers
                    # &sparse_irq_lock as a candidate.
                    res = re.split(r"\bret\b", res, maxsplit=1)[0]
                    # &sparse_irqs may be built as adrp + add + add.
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                        KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                    )
                elif is_arm32():
                    # cut at the return or the tail call, for the same reason as arm64
                    res = re.split(r"\bb\s+0x|\bbx\s+lr\b|\b(?:pop|ldm)\w*\b[^\n]*\bpc\b", res, maxsplit=1)[0]
                    g = itertools.chain(
                        KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                        KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                    )
                elif is_riscv():
                    g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
                elif is_mips():
                    g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
                elif is_ppc():
                    g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
                elif is_s390x():
                    g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
                elif is_loongarch64():
                    g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
                elif is_sparc32():
                    g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
                else:
                    g = []
                # irq_to_desc() of CONFIG_SPARSE_IRQ=n returns `irq_desc + irq`, and kirq walks irq_desc[] instead
                irq_desc = None
                if is_mips() or is_ppc32() or is_s390x() or is_loongarch64() or is_sparc32():
                    irq_desc = KernelAddressHeuristicFinder.get_irq_desc()
                for x in g:
                    if x == irq_desc:
                        return False
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_irq_desc():
        """Return the static `irq_desc[NR_IRQS]` of CONFIG_SPARSE_IRQ=n, or None."""

        def is_irq_desc_array(address):
            # early_irq_init() sets irq_desc[i].irq_data.irq = i for every descriptor.
            words = read_memory(address, 0x2000, safe=True)
            if words is None:
                return False
            words = slice_unpack(words, 4)
            for offset in range(0, 0x100 // 4):
                if words[offset] != 0:
                    continue
                for stride in range(0x20 // 4, 0x800 // 4):
                    if offset + stride * 3 >= len(words):
                        break
                    if all(words[offset + stride * i] == i for i in range(1, 4)):
                        return True
            return False

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("irq_desc")
            if x:
                return x

        # plan 2 (from irq_to_desc)
        # `return (irq < NR_IRQS) ? irq_desc + irq : NULL;` computes the address of the array.
        addr = Ksym.get_addr("irq_to_desc")
        if addr:
            res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 20)
            if is_x86():
                g = KernelAddressHeuristicFinderUtil.x64_x86_any_const(res)
            elif is_arm64():
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add_add(res),
                    KernelAddressHeuristicFinderUtil.aarch64_adrp_add(res),
                )
            elif is_arm32():
                # the range check makes the load conditional (e.g. `ldrls r3, [pc, #12]`)
                res = re.sub(r"\bldr(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)\b", "ldr", res)
                g = itertools.chain(
                    KernelAddressHeuristicFinderUtil.arm32_movw_movt(res),
                    KernelAddressHeuristicFinderUtil.arm32_ldr_pc_relative(res),
                )
            elif is_riscv():
                g = KernelAddressHeuristicFinderUtil.riscv_auipc_addi(res, include_lui=is_riscv32())
            elif is_mips():
                g = KernelAddressHeuristicFinderUtil.mips_lui_use(res)
            elif is_ppc():
                g = KernelAddressHeuristicFinderUtil.ppc_addis_use(res)
            elif is_s390x():
                g = KernelAddressHeuristicFinderUtil.s390x_larl_use(res)
            elif is_loongarch64():
                g = KernelAddressHeuristicFinderUtil.loongarch_pcalau12i_use(res)
            elif is_sparc32():
                g = KernelAddressHeuristicFinderUtil.sparc32_sethi_use(res)
            else:
                g = []
            for x in g:
                if is_irq_desc_array(x):
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_slub_tlbflush_queue():
        # CONFIG_SLAB_VIRTUAL has no implementation outside x86_64.
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("slub_tlbflush_queue")
            if x:
                return x

        # plan 2 (from slub_tlbflush_worker)
        addr = Ksym.get_addr("slub_tlbflush_worker")
        if addr:
            res = gdb.execute("x/30i {:#x}".format(addr), to_string=True)
            for x in KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res):
                return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_slub_addr_base():
        # CONFIG_SLAB_VIRTUAL has no implementation outside x86_64.
        if not is_x86_64():
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            x = Ksym.get_addr("slub_addr_base")
            if x:
                return x

        kversion = Kernel.version()
        if not kversion:
            return None

        if kversion < "6.6":
            # plan 2 (available in 6.1-based from `alloc_slab_pv_page`)
            # bruteforces all accesses into global variables in `alloc_slab_pv_page`
            # In source, `slub_addr_base` is referenced only by `alloc_slab_meta`, but
            # compiler seems to inline this function (because calls once, maybe)
            addr = Ksym.get_addr("alloc_slab_pv_page")
            if addr:
                res = gdb.execute("x/200i {:#x}".format(addr), to_string=True)
                r"""
                gef> |x/200i alloc_slab_pv_page| grep -i 'qword ptr \[rip\+.*\]'
                0xffffffff8901e65a <alloc_slab_pv_page+394>: mov    rsi,QWORD PTR [rip+0x162c627]
                0xffffffff8901e672 <alloc_slab_pv_page+418>: sub    rax,QWORD PTR [rip+0x12ec317]
                0xffffffff8901e6a8 <alloc_slab_pv_page+472>: and    rcx,QWORD PTR [rip+0x162c5e1]
                0xffffffff8901e758 <alloc_slab_pv_page+648>: mov    rax,QWORD PTR [rip+0x15432c1] <- this
                gef>
                """
                for x in KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res):
                    v = read_int_from_memory(x)
                    if v in [0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_feff, 1]:
                        continue
                    # the value of `slub_addr_base` is unmapped address.
                    if not is_valid_addr(v):
                        return x
        else:
            # plan 3 (available in 6.6-based from vaddr_ranges_debug_start)
            addr = Ksym.get_addr("vaddr_ranges_debug_start")
            if addr:
                res = gdb.execute("x/20i {:#x}".format(addr), to_string=True)
                for x in KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res):
                    return x
        return None

    @staticmethod
    @switch_to_intel_syntax
    def get_slub_addr_current():
        # CONFIG_SLAB_VIRTUAL has no implementation outside x86_64.
        if not is_x86_64():
            return None

        if Kernel.version() < "6.6":
            return None

        # plan 1 (directly)
        if KernelAddressHeuristicFinder.USE_DIRECTLY:
            addr = Ksym.get_addr("slub_addr_current")
            if addr:
                return addr

        # plan 2 (from vaddr_ranges_first_valid_slab or vaddr_ranges_debug_start)
        anchors = (
            ("vaddr_ranges_first_valid_slab", 10, 0),
            ("vaddr_ranges_debug_start", 20, 1),
        )
        for symbol, instruction_count, skip in anchors:
            addr = Ksym.get_addr(symbol)
            if not addr:
                continue
            res = gdb.execute("x/{:d}i {:#x}".format(instruction_count, addr), to_string=True)
            for x in KernelAddressHeuristicFinderUtil.x64_qword_ptr_rip_base(res, skip=skip):
                return x
        return None



KF = KernelAddressHeuristicFinder # for convenience using from python-interactive # noqa: F841
KFU = KernelAddressHeuristicFinderUtil # for convenience using from python-interactive # noqa: F841


class PageTable(BufferingOutput):
    """Architecture-specific walker state, separate from the GDB command."""

    class Entry:
        """One page-table mapping."""

        def __init__(
            self, vaddr, paddr, page_size, page_count, flags, vaddr_pattern=None, alias_starts=None,
            merged_entries=None
        ):
            """Initialize one virtual-to-physical mapping."""
            self.vaddr = vaddr
            self.paddr = paddr
            self.page_size = page_size
            self.page_count = page_count
            self.flags = flags
            self.vaddr_pattern = vaddr_pattern
            self.alias_starts = alias_starts
            self.merged_entries = merged_entries
            return

        def __lt__(self, other):
            """Order entries by virtual address and then by mapping details."""
            if not isinstance(other, type(self)):
                return NotImplemented
            this = self.vaddr, self.paddr, self.page_size, self.page_count, self.flags
            that = other.vaddr, other.paddr, other.page_size, other.page_count, other.flags
            return this < that

        @property
        def total_size(self):
            """Return the total byte length represented by this entry."""
            return self.page_size * self.page_count

        @property
        def has_wildcard(self):
            """Return whether the displayed virtual address contains a wildcard."""
            return self.vaddr_pattern is not None and "*" in self.vaddr_pattern

        @property
        def physical_mapping_key(self):
            """Return fields that must match when compressing virtual aliases."""
            return self.paddr, self.page_size, self.page_count, self.flags

        def contains_virtual(self, address):
            """Return whether an address belongs to one of this entry's virtual ranges."""
            if not self.has_wildcard:
                return self.vaddr <= address < self.vaddr + self.total_size
            if not self.vaddr <= address < (1 << 64):
                return False
            index = bisect.bisect_right(self.alias_starts, address) - 1
            return address < self.alias_starts[index] + self.total_size

        @classmethod
        def merge_aliases(cls, entries):
            """[VA 0xffffffff11107000, ..., VA 0xffffffff111f7000] -> [VA 0xffffffff111*7000]."""

            def merge_patterns(patterns, position=0):
                if position == 16:
                    return {"": [int(patterns[0], 16)]}

                groups = {}
                for pattern in patterns:
                    groups.setdefault(pattern[position], []).append(pattern)

                suffixes = {digit: merge_patterns(group, position + 1) for digit, group in groups.items()}
                digits = "0123456789abcdef"
                if set(groups) == set(digits):
                    first = suffixes[digits[0]]
                    if all(suffixes[digit].keys() == first.keys() for digit in digits[1:]):
                        merged = {}
                        for suffix in first:
                            merged["*" + suffix] = [start for digit in digits for start in suffixes[digit][suffix]]
                        return merged

                return {digit + suffix: starts for digit in sorted(suffixes) for suffix, starts in suffixes[digit].items()}

            first = entries[0]
            patterns = ["{:016x}".format(entry.vaddr) for entry in entries]
            merged = []
            for pattern, starts in merge_patterns(patterns).items():
                if "*" in pattern:
                    alias_starts = starts
                else:
                    alias_starts = None
                merged.append(cls(
                    int(pattern.replace("*", "0"), 16),
                    first.paddr,
                    first.page_size,
                    first.page_count,
                    first.flags,
                    vaddr_pattern=pattern,
                    alias_starts=alias_starts,
                ))
            return merged

        def can_merge(self, other, simple=False):
            """VA 0x1000 -> PA 0x3000, VA 0x2000 -> PA 0x4000 -> True."""
            if not isinstance(other, type(self)):
                return False
            if self.has_wildcard or other.has_wildcard:
                return False
            if self.vaddr + self.total_size != other.vaddr:
                return False
            if self.flags != other.flags:
                return False
            if simple:
                return True
            return self.paddr + self.total_size == other.paddr and self.page_size == other.page_size

        def merged_with(self, other, simple=False):
            """Entry(VA=0x1000, count=1) + Entry(VA=0x2000, count=1) -> Entry(VA=0x1000, count=2)."""
            if not self.can_merge(other, simple=simple):
                return None
            if simple:
                merged = type(self)(self.vaddr, self.paddr, self.total_size + other.total_size, 1, self.flags)
                if self.merged_entries or other.merged_entries or self.paddr + self.total_size != other.paddr:
                    merged.merged_entries = (self, other)
                return merged
            return type(self)(self.vaddr, self.paddr, self.page_size, self.page_count + other.page_count, self.flags)

        def contains_physical(self, address):
            pending = [self]
            while pending:
                entry = pending.pop()
                if entry.merged_entries:
                    pending.extend(entry.merged_entries)
                elif entry.paddr <= address < entry.paddr + entry.total_size:
                    return True
            return False

        def __add__(self, other):
            """Entry(VA=0x1000) + Entry(VA=0x2000) -> Entry(VA=0x1000, count=2)."""
            if not isinstance(other, type(self)):
                return NotImplemented
            merged = self.merged_with(other)
            if merged is None:
                raise ValueError("Page-table entries are not mergeable")
            return merged

        def format(self, simple=False):
            """Entry(VA=0x1000, PA=0x2000, size=0x1000) -> "0x...1000-0x...2000  0x...2000-0x...3000 ..."."""
            va = self.vaddr
            vend = va + self.total_size
            if self.has_wildcard:
                va_text = self.vaddr_pattern
                vend_text = "{:016x}".format(vend)
                for match in re.finditer(r"\*", va_text):
                    start, end = match.span()
                    vend_text = vend_text[:start] + "*" + vend_text[end:]
                if simple:
                    return "0x{:16s}-0x{:16s}  {:37s}  {:<#12x} {:<11s} {:<6s} [{:s}]".format(
                        va_text, vend_text, "-", self.page_size, "-", "-", self.flags,
                    )
                return "0x{:16s}-0x{:16s}  {:#018x}-{:#018x}  {:<#12x} {:<#11x} {:<6d} [{:s}]".format(
                    va_text, vend_text, self.paddr, self.paddr + self.total_size,
                    self.total_size, self.page_size, self.page_count, self.flags,
                )

            if simple:
                return "{:#018x}-{:#018x}  {:37s}  {:<#12x} {:<11s} {:<6s} [{:s}]".format(
                    va, vend, "-", self.page_size, "-", "-", self.flags,
                )
            return "{:#018x}-{:#018x}  {:#018x}-{:#018x}  {:<#12x} {:<#11x} {:<6d} [{:s}]".format(
                va, vend, self.paddr, self.paddr + self.total_size,
                self.total_size, self.page_size, self.page_count, self.flags,
            )

        def __str__(self):
            """Return the full page-table mapping representation."""
            return self.format()

        def colorize(self, text):
            """Apply the address theme selected by this entry's permissions."""
            color = None
            if is_x86():
                # EPT and -Q may leave only the permission (e.g., "RWX")
                perm = self.flags[:3]
                if perm == "R--":
                    color = Config.get("theme.address_readonly")
                elif perm.endswith("X"):
                    color = Config.get("theme.address_code")
                elif perm == "RW-":
                    color = Config.get("theme.address_writable")
                if perm == "RWX":
                    color += " " + Config.get("theme.address_rwx")
            elif is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
                match = re.search(r"KERN/([RWX-]{3})", self.flags)
                if match:
                    perm = match.group(1)
                    if perm == "R--":
                        color = Config.get("theme.address_readonly")
                    elif perm[2] == "X":
                        color = Config.get("theme.address_code")
                    elif perm == "RW-":
                        color = Config.get("theme.address_writable")
                    if perm == "RWX":
                        color += " " + Config.get("theme.address_rwx")
            elif is_arm32():
                if re.search(r"PL[012]/R--", self.flags):
                    color = Config.get("theme.address_readonly")
                elif re.search(r"PL[12]/..X", self.flags):
                    color = Config.get("theme.address_code")
                elif re.search(r"PL[12]/RW-", self.flags):
                    color = Config.get("theme.address_writable")
                if re.search(r"PL[12]/RWX", self.flags):
                    color += " " + Config.get("theme.address_rwx")
            elif is_arm64():
                if re.search(r"EL[1-3]/R--", self.flags):
                    color = Config.get("theme.address_readonly")
                elif re.search(r"EL[1-3]/..X", self.flags):
                    color = Config.get("theme.address_code")
                elif re.search(r"EL[1-3]/RW-", self.flags):
                    color = Config.get("theme.address_writable")
                if re.search(r"EL[1-3]/RWX", self.flags):
                    color += " " + Config.get("theme.address_rwx")
            if color is not None:
                return Color.colorify(text, color)
            return text

    # Each architecture declares the mapping-list attributes preserved for `pagewalk --use-cache`. A new PageTable object is
    # made for every command, so the values themselves live in this class-level, per-subclass cache.
    mapping_cache = {}
    mapping_cache_fields = ()

    def __init__(self):
        self.args = None
        self.out = []
        # __enter__ and __exit__ must operate on the same context manager object.
        self.physical_mode_context = None
        self.physical = False
        self.trace_only = False
        self.secure_read_warned = False
        cached = PageTable.mapping_cache.get(type(self), {})
        self.mapping_sources = cached.get("sources", {}).copy()
        for field in self.mapping_cache_fields:
            setattr(self, field, cached.get(field))
        return

    def save_mapping_cache(self):
        if self.trace_only:
            return
        PageTable.mapping_cache[type(self)] = {field: getattr(self, field) for field in self.mapping_cache_fields}
        PageTable.mapping_cache[type(self)]["sources"] = self.mapping_sources.copy()
        return

    def use_cached_mapping(self, field, **registers):
        inferior = gdb.selected_inferior()
        options = {
            name: getattr(self.args, name) for name in (
                "simple", "no_merge", "include_aliased_pages", "user_pt", "ept", "ept_levels", "force_prefix_s",
            ) if hasattr(self.args, name)
        }
        register_parts = []
        for name, value in registers.items():
            if isinstance(value, int):
                register_parts.append("{}={:#x}".format(name, value))
            else:
                register_parts.append("{}={}".format(name, value))
        source = "inferior={:d}, pid={:d}, connection={}, CPU(thread)={}, {}, options={!r}".format(
            inferior.num, inferior.pid, getattr(inferior, "connection_num", None), Cache.cpu_context(),
            ", ".join(register_parts), options,
        )
        if not self.args.use_cache or not getattr(self, field):
            self.mapping_sources[field] = source
            return False
        cached_source = self.mapping_sources.get(field)
        self.info_add_out("Cached {:s}: {:s}".format(field, cached_source or "Unknown source"))
        if source != cached_source:
            self.warn_add_out("Cached mappings differ from the current context: {:s}".format(source))
        return True

    def prepare_pagewalk(self, args):
        self.args = args
        self.trace_only = bool(args.trace and not args.vrange and is_kgdb() and (is_x86() or is_arm64()))
        if args.trace:
            self.vrange = args.vrange + args.trace
            args.print_each_level = True
            args.use_cache = False
        else:
            self.vrange = args.vrange
        return

    def __enter__(self):
        if is_qemu_system() or is_vmware():
            self.physical_mode_context = QemuMonitor.use_mmu_mode("phys")
            self.physical = self.physical_mode_context.__enter__() is True
        return self

    def __exit__(self, exc_type, exc, traceback):
        if self.physical_mode_context is not None:
            self.physical_mode_context.__exit__(exc_type, exc, traceback)
        self.physical_mode_context = None
        self.physical = False
        return False

    def read_memory(self, paddr, size):
        """Read physical memory while the page-table walk keeps physical mode active."""
        from gef.core.kernel import SecureMemory
        if size == 0:
            return b""

        # Secure RAM is not visible through the normal CPU physical address
        # space. Keep the qemu process-memory path for it.
        if is_qemu_system() and (is_arm32() or is_arm64()):
            secure = SecureMemory.get_area()
        else:
            secure = None
        if secure is not None and secure.sm_base <= paddr and paddr + size <= secure.sm_base + secure.sm_size:
            out = SecureMemory.read(paddr - secure.sm_base, size)
            if out is not None and len(out) == size:
                return out
            secure_unreadable = True
        elif is_qemu_system() and (is_arm32() or is_arm64()):
            # get_area() fails when qemu-system is not found (e.g., on another host)
            secure_unreadable = False
            for start, end, _, name in QemuMonitor.get_mtree_regions():
                if ".secure-ram" in name and start <= paddr < end:
                    secure_unreadable = True
                    break
        else:
            secure_unreadable = False
        # the normal physical read answers unrelated bytes (e.g., 0) for the secure memory
        if secure_unreadable and not self.secure_read_warned:
            self.warn_add_out("Could not read the secure memory at {:#x} ({:s})".format(paddr, SecureMemory.PRIVILEGE_HINT))
            self.secure_read_warned = True

        # In SMM, QEMU can expose SMRAM through the current CPU address space.
        in_smm = is_x86() and is_in_smm()
        if in_smm:
            smram = SystemManagementMemory.get_smram_map()
        else:
            smram = None
        if smram is not None and smram[0] <= paddr and paddr + size <= smram[0] + smram[1]:
            out = SystemManagementMemory.read_smram(paddr, size, in_smm=True)
            if out is not None and len(out) == size:
                return out

        if in_smm:
            namespace = "pagewalk-smm"
        else:
            namespace = "physical"
        return MemoryCache.read(paddr, size, reader=self.read_memory_uncached, namespace=namespace)

    def read_memory_uncached(self, paddr, size):
        """Fetch physical bytes for `MemoryCache.read`; callers normally use `read_memory`."""
        if self.physical:
            try:
                return MemoryCache.read_raw(paddr, size)
            except gdb.MemoryError:
                pass

        # Retain the /proc/qemu-PID/mem and monitor-xp fallbacks for addresses
        # that the gdbstub cannot expose directly.
        out = read_physmem(paddr, size, already_physmode=self.physical)
        if out is None or len(out) != size:
            raise gdb.MemoryError("Cannot access physical memory at address {:#x}".format(paddr))
        return out

    def merge_virtual_aliases(self, mappings):
        """[VA 0xffffffff11107000, ..., VA 0xffffffff111f7000] -> [VA 0xffffffff111*7000]."""
        groups = {}
        for entry in mappings:
            # Only virtual addresses may differ within one alias group.
            groups.setdefault(entry.physical_mapping_key, []).append(entry)

        merged_mappings = []
        for entries in groups.values():
            merged_mappings.extend(PageTable.Entry.merge_aliases(entries))
        return sorted(merged_mappings)

    def merge_consecutive_mappings(self, mappings):
        """[VA 0x1000 -> PA 0x3000, VA 0x2000 -> PA 0x4000] -> [VA 0x1000, page_count=2]."""
        merged_mappings = []
        previous = None
        for current in mappings:
            if previous is None:
                previous = current
                continue

            merged = previous.merged_with(current, simple=self.args.simple)
            if merged is not None:
                # Normal mode preserves page size and increments page count.
                # Simple mode treats page size as the total virtual span and
                # intentionally ignores discontinuities in physical memory.
                previous = merged
                continue

            merged_mappings.append(previous)
            previous = current

        if previous is not None:
            merged_mappings.append(previous)

        return merged_mappings

    def merge_mappings(self):
        """self.mappings = [page 0, page 1] -> self.mappings = [2-page range]."""
        self.mappings = sorted(self.mappings)

        if not self.args.no_merge:
            if is_x86_64() and self.LMA:
                self.mappings = self.merge_virtual_aliases(self.mappings)
                # EPT maps many guest-physical addresses to the same page as they are, so keep them
                if not self.args.include_aliased_pages and not self.args.ept:
                    mappings = []
                    for entry in self.mappings:
                        # keep the aliases of an address of -t or -v
                        if not entry.has_wildcard or any(entry.contains_virtual(address) for address in self.vrange):
                            mappings.append(entry)
                    self.quiet_info_add_out("Aliased pages (skipped): {:d}".format(len(self.mappings) - len(mappings)))
                    self.mappings = mappings
                self.quiet_info_add_out("PT Entry (merged similar pages that refer the same physpage): {:d}".format(
                    len(self.mappings),
                ))
            self.mappings = self.merge_consecutive_mappings(self.mappings)
            self.quiet_info_add_out("PT Entry (merged consecutive pages): {:d}".format(
                len(self.mappings),
            ))
        return

    def vrange_filter(self, mappings):
        filtered_mappings = []
        for mapping in mappings:
            for addr in self.vrange:
                if mapping.contains_virtual(addr):
                    filtered_mappings.append(mapping)
                    break
        return sorted(filtered_mappings)

    def prange_filter(self, mappings):
        filtered_mappings = []
        for mapping in mappings:
            for addr in self.args.prange:
                if mapping.contains_physical(addr):
                    filtered_mappings.append(mapping)
                    break
        return sorted(filtered_mappings)

    def make_out(self, mappings, walk_disabled=False):
        if walk_disabled:
            self.warn_add_out("EPD=1: new translation table walks are disabled; raw tables shown, TLB state unknown")
        if mappings is None or len(mappings) == 0:
            self.warn_add_out("No virtual mappings found")
            return

        filtered_mappings = mappings.copy()
        if walk_disabled:
            disabled_mappings = []
            for entry in filtered_mappings:
                disabled_mappings.append(PageTable.Entry(
                    entry.vaddr, entry.paddr, entry.page_size, entry.page_count, entry.flags + " WALK-DISABLED",
                    vaddr_pattern=entry.vaddr_pattern, alias_starts=entry.alias_starts, merged_entries=entry.merged_entries,
                ))
            filtered_mappings = disabled_mappings

        # filter by virtual address range
        if self.vrange != []:
            filtered_mappings = self.vrange_filter(filtered_mappings)
            self.quiet_info_add_out("PT Entry (filtered by virtual address range): {:d}".format(
                len(filtered_mappings),
            ))

        # filter by physical address range
        if self.args.prange != []:
            filtered_mappings = self.prange_filter(filtered_mappings)
            self.quiet_info_add_out("PT Entry (filtered by physical address range): {:d}".format(
                len(filtered_mappings),
            ))

        formatted = []
        for entry in filtered_mappings:
            if self.args.simple:
                formatted.append((entry, entry.format(simple=True)))
            else:
                formatted.append((entry, str(entry)))

        # filter by keyword
        if self.args.filter != []:
            filtered = []
            for entry, line in formatted:
                for re_pattern in self.args.filter:
                    if re_pattern.search(line):
                        filtered.append((entry, line))
                        break
            formatted = filtered
            self.quiet_info_add_out("PT Entry (filtered by keyword): {:d}".format(len(formatted)))

        # sort by phys
        if self.args.sort_by_phys:
            formatted.sort(key=lambda item: item[0].paddr)

        # check how many result
        if formatted == []:
            self.warn_add_out("Nothing to display")
            return

        # add legend
        self.out.append(titlify("Memory map"))
        fmt = "{:37s}  {:37s}  {:12s} {:11s} {:6s} {:s}"
        legend = ["Virtual address start-end", "Physical address start-end", "Total size", "Page size", "Count", "Flags"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        lines = [line for _, line in formatted]
        if not self.args.disable_color:
            lines = [entry.colorize(line) for entry, line in formatted]
        self.out.extend(lines)
        return

    def read_table_entries(self, address, count, size, va_base, shift, reader):
        if self.trace_only:
            # The upper x86 address bits are sign-extended before testing the resulting range.
            indices = sorted({((target - va_base) >> shift) & (count - 1) for target in self.args.trace})
            unpack = GefUtil.get_unpack(size)
            return indices, [unpack(reader(address + index * size, size)) for index in indices]
        return range(count), slice_unpack(reader(address, count * size), size)

    def is_not_trace_target(self, va_start, va_end):
        if self.args.trace == []:
            return False
        for tr in self.args.trace:
            if va_start <= tr < va_end:
                return False
        return True

    def is_not_filter_target(self, line):
        if self.args.filter == []:
            return False
        for re_pattern in self.args.filter:
            if re_pattern.search(line):
                return False
        return True

    @staticmethod
    def execute_monitor(command):
        """Execute a monitor command for the CPU selected by GDB."""
        return QemuMonitor.execute_monitor(command)

    def add_level_line(self, level, addr, entry, va, va_end, entry_type, flags=""):
        self.level_counts[level] = self.level_counts.get(level, 0) + 1
        if self.args.print_each_level:
            self.level_lines.setdefault(level, []).append((addr, entry, va, va_end, entry_type, flags))
        return

    def add_leaf(self, level, addr, entry, va, paddr, size, flags):
        if size >= 0x4000_0000:
            entry_type = "{:d}GB-PAGE".format(size >> 30)
        elif size >= 0x10_0000:
            entry_type = "{:d}MB-PAGE".format(size >> 20)
        else:
            entry_type = "{:d}KB-PAGE".format(size >> 10)
        self.PTE.append(PageTable.Entry(va, paddr, size, 1, flags))
        self.add_level_line(level, addr, entry, va, va + size, entry_type, flags)
        return

    def make_level_out(self):
        for level in sorted(self.level_counts, reverse=True):
            self.quiet_add_out(titlify("Level {:d} Entry".format(level)))
            for addr, entry, va, va_end, entry_type, flags in self.level_lines.get(level, []):
                if self.is_not_trace_target(va, va_end):
                    continue
                fmt = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}"
                line = fmt.format(addr, entry, va, va_end, entry_type, flags).rstrip()
                if self.is_not_filter_target(line):
                    continue
                self.out.append(line)
            if self.args.print_each_level:
                self.out.append(titlify(""))
            self.quiet_info_add_out("Valid entries: {:d}".format(self.level_counts[level]))
        return

    def finish_pagewalk(self):
        self.make_level_out()
        self.quiet_add_out(titlify("Total"))
        self.quiet_info_add_out("PT Entry (Total): {:d}".format(len(self.PTE)))
        self.mappings = self.PTE
        self.merge_mappings()
        return



class PageTableX64(PageTable):
    """Dump pagetable for x64/x86."""

    mapping_cache_fields = ("mappings",)

    def format_flags(self, flag_info):
        flag_info_key = tuple(flag_info)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        flags = []
        if self.args.ept:
            perm = ""
            perm += ["R", "-"]["NO_R" in flag_info]
            perm += ["W", "-"]["NO_W" in flag_info]
            perm += ["X", "-"]["NO_X" in flag_info]
            flags.append(perm)
        else:
            if "NO_RW" in flag_info:
                if "XD" in flag_info:
                    flags.append("R--")
                else:
                    flags.append("R-X")
            else:
                if "XD" in flag_info:
                    flags.append("RW-")
                else:
                    flags.append("RWX")
            if "NO_US" in flag_info:
                flags.append("KERN")
            else:
                flags.append("USER")

        if not self.args.simple:
            if "A" in flag_info:
                flags.append("ACCESSED")
            if "D" in flag_info:
                flags.append("DIRTY")
            if "G" in flag_info:
                flags.append("GLOBAL")

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def is_present_entry(self, entry):
        if self.args.ept:
            return (entry & 0b111) != 0 and (entry & 0b11) != 0b10
        return (entry & 1) != 0

    def is_aliased_table(self, va_base, entries, bit_shift):
        if self.args.include_aliased_pages or self.args.ept or not self.LMA:
            return False
        if len({entry & 0x000f_ffff_ffff_f001 for entry in entries}) != 1 or not entries[0] & 1:
            return False
        va_end = va_base + (len(entries) << bit_shift)
        # keep the table of an address of -t or -v
        return not any(va_base <= address < va_end for address in self.vrange)

    def is_user_pgd(self, pgd):
        user_pgd = pgd + get_pagesize()
        if pgd & get_pagesize():
            return False
        kernel = slice_unpack(self.read_memory(pgd, get_pagesize()), 8)
        user = slice_unpack(self.read_memory(user_pgd, get_pagesize()), 8)
        if any(entry & 1 and entry & 0x000f_ffff_ffff_f000 == user_pgd for entry in kernel):
            return False
        if any((k ^ u) & ~0x8000_0000_0000_0020 for k, u in zip(kernel[:256], user[:256])):
            return False
        return any(entry & 1 for entry in user[256:])

    def pagewalk_PML5T(self):
        self.quiet_add_out(titlify("PML5E: Page Map Level 5 Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        PML5E = []
        COUNT = 0
        bit_shift = sum([
            self.bits["PML4T_BITS"],
            self.bits["PDPT_BITS"],
            self.bits["PDT_BITS"],
            self.bits["PT_BITS"],
            self.bits["OFFSET"],
        ])
        for va_base, table_base, parent_flags in ProgressBar(self.TABLES, desc="PML5E", disable=self.args.quiet):
            indices, entries = self.read_table_entries(
                table_base, 2 ** self.bits["PML5T_BITS"], self.bits["ENTRY_SIZE"], va_base, bit_shift, self.read_memory,
            )
            COUNT += len(entries)
            for i, entry in zip(indices, entries):
                # present flag
                if not self.is_present_entry(entry):
                    continue

                # calc virtual address
                if not self.args.ept and (i >> 8) & 1:
                    sign_ext = 0xfe00_0000_0000_0000
                else:
                    sign_ext = 0
                new_va = va_base + (sign_ext | (i << bit_shift))
                new_va_end = new_va + (1 << bit_shift)

                if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                    continue

                # calc flags
                flags = parent_flags.copy()
                if self.args.ept:
                    if not is_bit_set(entry, 0):
                        flags.append("NO_R")
                    if not is_bit_set(entry, 1):
                        flags.append("NO_W")
                    if not is_bit_set(entry, 2):
                        flags.append("NO_X")
                    if is_bit_set(entry, 8):
                        flags.append("A")
                else:
                    if not is_bit_set(entry, 1):
                        flags.append("NO_RW")
                    if not is_bit_set(entry, 2):
                        flags.append("NO_US")
                    if is_bit_set(entry, 5):
                        flags.append("A")
                    if self.NXE and is_bit_set(entry, 63):
                        flags.append("XD")

                # calc next table (drop the flag bits)
                next_level_table = entry & 0x000f_ffff_ffff_f000

                # make entry
                # A of a table is not that of the pages under it
                PML5E.append([new_va, next_level_table, [x for x in flags if x != "A"]])
                entry_type = "TABLE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * self.bits["ENTRY_SIZE"]
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, new_va, new_va_end, entry_type, " ".join(flags[len(parent_flags):]),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("PML5 Entry: {:d}".format(len(PML5E)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(PML5E)))
        self.TABLES = PML5E
        return

    def pagewalk_PML4T(self):
        self.quiet_add_out(titlify("PML4E: Page Map Level 4 Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        PML4E = []
        COUNT = 0
        SKIPPED = 0
        bit_shift = sum([
            self.bits["PDPT_BITS"],
            self.bits["PDT_BITS"],
            self.bits["PT_BITS"],
            self.bits["OFFSET"],
        ])
        for va_base, table_base, parent_flags in ProgressBar(self.TABLES, desc="PML4E", disable=self.args.quiet):
            indices, entries = self.read_table_entries(
                table_base, 2 ** self.bits["PML4T_BITS"], self.bits["ENTRY_SIZE"], va_base, bit_shift, self.read_memory,
            )
            if not self.trace_only and self.is_aliased_table(va_base, entries, bit_shift):
                SKIPPED += 1
                continue
            COUNT += len(entries)
            for i, entry in zip(indices, entries):
                # present flag
                if not self.is_present_entry(entry):
                    continue

                # calc virtual address
                if "PML5T_BITS" in self.bits:
                    new_va = va_base + (i << bit_shift)
                    new_va_end = new_va + (1 << bit_shift)
                else:
                    if not self.args.ept and (i >> 8) & 1:
                        sign_ext = 0xffff_0000_0000_0000
                    else:
                        sign_ext = 0
                    new_va = va_base + (sign_ext | (i << bit_shift))
                    new_va_end = new_va + (1 << bit_shift)

                if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                    continue

                # calc flags
                flags = parent_flags.copy()
                if self.args.ept:
                    if not is_bit_set(entry, 0):
                        flags.append("NO_R")
                    if not is_bit_set(entry, 1):
                        flags.append("NO_W")
                    if not is_bit_set(entry, 2):
                        flags.append("NO_X")
                    if is_bit_set(entry, 8):
                        flags.append("A")
                else:
                    if not is_bit_set(entry, 1):
                        flags.append("NO_RW")
                    if not is_bit_set(entry, 2):
                        flags.append("NO_US")
                    if is_bit_set(entry, 5):
                        flags.append("A")
                    if self.NXE and is_bit_set(entry, 63):
                        flags.append("XD")

                # calc next table (drop the flag bits)
                next_level_table = entry & 0x000f_ffff_ffff_f000

                # make entry
                # A of a table is not that of the pages under it
                PML4E.append([new_va, next_level_table, [x for x in flags if x != "A"]])
                entry_type = "TABLE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * self.bits["ENTRY_SIZE"]
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, new_va, new_va_end, entry_type, " ".join(flags[len(parent_flags):]),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("PML4 Entry: {:d}".format(len(PML4E)))
        self.quiet_info_add_out("Aliased tables (skipped): {:d}".format(SKIPPED))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(PML4E)))
        self.TABLES = PML4E
        return

    def pagewalk_PDPT(self):
        self.quiet_add_out(titlify("PDPE: Page Directory Pointer Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        PDPTE = []
        PTE = []
        COUNT = 0
        SKIPPED = 0
        bit_shift = sum([
            self.bits["PDT_BITS"],
            self.bits["PT_BITS"],
            self.bits["OFFSET"],
        ])
        is_64bit = self.args.ept or self.LMA # not 32bit PAE
        for va_base, table_base, parent_flags in ProgressBar(self.TABLES, desc="PDPE", disable=self.args.quiet):
            indices, entries = self.read_table_entries(
                table_base, 2 ** self.bits["PDPT_BITS"], self.bits["ENTRY_SIZE"], va_base, bit_shift, self.read_memory,
            )
            if not self.trace_only and self.is_aliased_table(va_base, entries, bit_shift):
                SKIPPED += 1
                continue
            COUNT += len(entries)
            for i, entry in zip(indices, entries):
                # present flag
                if not self.is_present_entry(entry):
                    continue

                # calc virtual address
                new_va = va_base + (i << bit_shift)
                new_va_end = new_va + (1 << bit_shift)

                if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                    continue

                # PS flag (the entry maps a page)
                PS = is_bit_set(entry, 7)

                # calc flags
                flags = parent_flags.copy()
                if is_64bit:
                    if self.args.ept:
                        if not is_bit_set(entry, 0):
                            flags.append("NO_R")
                        if not is_bit_set(entry, 1):
                            flags.append("NO_W")
                        if not is_bit_set(entry, 2):
                            flags.append("NO_X")
                        if is_bit_set(entry, 8):
                            flags.append("A")
                        if PS and is_bit_set(entry, 9):
                            flags.append("D")
                    else:
                        if not is_bit_set(entry, 1):
                            flags.append("NO_RW")
                        if not is_bit_set(entry, 2):
                            flags.append("NO_US")
                        if is_bit_set(entry, 5):
                            flags.append("A")
                        if PS and is_bit_set(entry, 6):
                            flags.append("D")
                        if PS and is_bit_set(entry, 8):
                            flags.append("G")
                        if self.NXE and is_bit_set(entry, 63):
                            flags.append("XD")
                else: # x86_32 and PAE
                    pass

                # calc next table (drop the flag bits)
                if is_64bit and PS:
                    next_level_table = entry & 0x000f_ffff_ffff_e000
                else:
                    next_level_table = entry & 0x000f_ffff_ffff_f000

                # make entry
                if PS:
                    virt_addr = new_va
                    phys_addr = next_level_table
                    page_size = 1 * 1024 * 1024 * 1024
                    page_count = 1
                    PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                    entry_type = "1GB-PAGE"
                else:
                    # A of a table is not that of the pages under it
                    PDPTE.append([new_va, next_level_table, [x for x in flags if x != "A"]])
                    entry_type = "TABLE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * self.bits["ENTRY_SIZE"]
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, new_va, new_va_end, entry_type, " ".join(flags[len(parent_flags):]),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("PDPT Entry: {:d}".format(len(PDPTE)))
        self.quiet_info_add_out("PT Entry (1GB): {:d}".format(len(PTE)))
        self.quiet_info_add_out("Aliased tables (skipped): {:d}".format(SKIPPED))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(PDPTE) - len(PTE)))
        self.TABLES = PDPTE
        self.PTE += PTE
        return

    def pagewalk_PDT(self):
        self.quiet_add_out(titlify("PDE: Page Directory Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        PDE = []
        PTE = []
        COUNT = 0
        SKIPPED = 0
        bit_shift = sum([
            self.bits["PT_BITS"],
            self.bits["OFFSET"],
        ])
        for va_base, table_base, parent_flags in ProgressBar(self.TABLES, desc="PDE", disable=self.args.quiet):
            indices, entries = self.read_table_entries(
                table_base, 2 ** self.bits["PDT_BITS"], self.bits["ENTRY_SIZE"], va_base, bit_shift, self.read_memory,
            )
            if not self.trace_only and self.is_aliased_table(va_base, entries, bit_shift):
                SKIPPED += 1
                continue
            COUNT += len(entries)

            for i, entry in zip(indices, entries):
                # present flag
                if not self.is_present_entry(entry):
                    continue

                # calc virtual address
                new_va = va_base + (i << bit_shift)
                new_va_end = new_va + (1 << bit_shift)

                if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                    continue

                # PS flag (the entry maps a page), which non-PAE paging ignores without CR4.PSE
                PS = is_bit_set(entry, 7) and (self.PAE or self.PSE)

                # calc flags
                flags = parent_flags.copy()
                if self.args.ept:
                    if not is_bit_set(entry, 0):
                        flags.append("NO_R")
                    if not is_bit_set(entry, 1):
                        flags.append("NO_W")
                    if not is_bit_set(entry, 2):
                        flags.append("NO_X")
                    if is_bit_set(entry, 8):
                        flags.append("A")
                    if PS and is_bit_set(entry, 9):
                        flags.append("D")
                else:
                    if not is_bit_set(entry, 1):
                        flags.append("NO_RW")
                    if not is_bit_set(entry, 2):
                        flags.append("NO_US")
                    if is_bit_set(entry, 5):
                        flags.append("A")
                    if PS and is_bit_set(entry, 6):
                        flags.append("D")
                    if PS and is_bit_set(entry, 8):
                        flags.append("G")
                    if self.PAE and self.NXE and is_bit_set(entry, 63):
                        flags.append("XD")

                # calc next table (drop the flag bits)
                if self.PAE and PS:
                    next_level_table = entry & 0x000f_ffff_ffff_e000
                elif PS:
                    # PSE-36 (and PSE-40 of MAXPHYADDR 40) puts PA[39:32] in bits 20:13, as QEMU uses `pde & 0x1fe000`
                    high = (entry >> 13) & 0xff
                    low = (entry >> 22) & 0x3ff
                    next_level_table = ((high << 10) | low) << 22
                else:
                    next_level_table = entry & 0x000f_ffff_ffff_f000

                # make entry
                if PS:
                    virt_addr = new_va
                    phys_addr = next_level_table
                    if self.PAE:
                        page_size = 2 * 1024 * 1024
                        entry_type = "2MB-PAGE"
                    else:
                        page_size = 4 * 1024 * 1024
                        entry_type = "4MB-PAGE"
                    page_count = 1
                    PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                else:
                    # A of a table is not that of the pages under it
                    PDE.append([new_va, next_level_table, [x for x in flags if x != "A"]])
                    entry_type = "TABLE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * self.bits["ENTRY_SIZE"]
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, new_va, new_va_end, entry_type, " ".join(flags[len(parent_flags):]),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("PD Entry: {:d}".format(len(PDE)))
        if self.PAE:
            self.quiet_info_add_out("PT Entry ({:d}MB): {:d}".format(2, len(PTE)))
        else:
            self.quiet_info_add_out("PT Entry ({:d}MB): {:d}".format(4, len(PTE)))
        self.quiet_info_add_out("Aliased tables (skipped): {:d}".format(SKIPPED))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(PDE) - len(PTE)))
        self.TABLES = PDE
        self.PTE += PTE
        return

    def pagewalk_PT(self):
        self.quiet_add_out(titlify("PTE: Page Table Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        PTE = []
        COUNT = 0
        SKIPPED = 0
        bit_shift = self.bits["OFFSET"]
        flag_cache = {}

        for va_base, table_base, parent_flags in ProgressBar(self.TABLES, desc="PTE", disable=self.args.quiet):
            indices, entries = self.read_table_entries(
                table_base, 2 ** self.bits["PT_BITS"], self.bits["ENTRY_SIZE"], va_base, bit_shift, self.read_memory,
            )
            if not self.trace_only and self.is_aliased_table(va_base, entries, bit_shift):
                SKIPPED += 1
                continue
            COUNT += len(entries)

            for i, entry in zip(indices, entries):
                # present flag
                if not self.is_present_entry(entry):
                    continue

                # calc virtual address
                virt_addr = va_base + (i << bit_shift)
                virt_addr_end = virt_addr + (1 << bit_shift)

                if self.trace_only and self.is_not_trace_target(virt_addr, virt_addr_end):
                    continue

                # calc flags
                flags = parent_flags.copy()
                if self.args.ept:
                    if not is_bit_set(entry, 0):
                        flags.append("NO_R")
                    if not is_bit_set(entry, 1):
                        flags.append("NO_W")
                    if not is_bit_set(entry, 2):
                        flags.append("NO_X")
                    if is_bit_set(entry, 8):
                        flags.append("A")
                    if is_bit_set(entry, 9):
                        flags.append("D")
                else:
                    # This route passes many times, so make a memo
                    entry_flags_key = entry & 0x8000_0000_0000_0166
                    x = flag_cache.get(entry_flags_key, None)
                    if x is not None:
                        flags.extend(x)
                    else:
                        flags_tmp = []
                        if not is_bit_set(entry, 1):
                            flags_tmp.append("NO_RW")
                        if not is_bit_set(entry, 2):
                            flags_tmp.append("NO_US")
                        if is_bit_set(entry, 5):
                            flags_tmp.append("A")
                        if is_bit_set(entry, 6):
                            flags_tmp.append("D")
                        if is_bit_set(entry, 8):
                            flags_tmp.append("G")
                        if self.PAE and self.NXE and is_bit_set(entry, 63):
                            flags_tmp.append("XD")
                        flag_cache[entry_flags_key] = flags_tmp
                        flags.extend(flags_tmp)

                # calc physical addr (drop the flag bits)
                phys_addr = entry & 0x000f_ffff_ffff_f000

                # make entry
                page_size = 4 * 1024
                page_count = 1
                PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                entry_type = "4KB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(virt_addr, virt_addr_end):
                        continue
                    addr = table_base + i * self.bits["ENTRY_SIZE"]
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, virt_addr, virt_addr_end, entry_type, " ".join(flags[len(parent_flags):]),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("PT Entry (4KB): {:d}".format(len(PTE)))
        self.quiet_info_add_out("Aliased tables (skipped): {:d}".format(SKIPPED))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(PTE)))
        self.PTE += PTE

        self.quiet_add_out(titlify("Total"))
        self.quiet_info_add_out("PT Entry (Total): {:d}".format(len(self.PTE)))
        self.mappings = self.PTE
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        # `info tlb` on qemu-monitor returns pagetable without intermediate pagetable information.
        # for printing it, we will pagewalk manually.
        if self.args.user_specified_cr3 is not None:
            cr3 = self.args.user_specified_cr3
        else:
            cr3 = get_register("cr3", use_monitor=True, use_mbed_exec=True)
        if cr3 is None:
            if not self.args.quiet:
                self.err_add_out("Failed to resolve cr3")
            return

        if self.args.ept:
            cr4 = 0
        elif self.args.user_specified_cr4 is not None:
            cr4 = self.args.user_specified_cr4
        else:
            cr4 = get_register("cr4", use_monitor=True, use_mbed_exec=True)
        if cr4 is None:
            if not self.args.quiet:
                self.err_add_out("Failed to resolve cr4")
            return

        # The gdbstub of qemu-system-x86_64 sends the registers of x86-64 even for a 32-bit guest,
        # so the walk follows EFER.LMA unless --cr4 is given (e.g., a walk of a handmade table).
        efer = None
        if not self.args.ept and self.args.user_specified_cr4 is None:
            efer = get_register("efer", use_monitor=True)
        if efer is not None:
            self.LMA = bool(efer & (1 << 10))
            self.NXE = bool(efer & (1 << 11)) # bit 63 is reserved without EFER.NXE
        else:
            self.LMA = is_x86_64()
            self.NXE = True
        self.PSE = bool(cr4 & (1 << 4))

        if self.args.user_specified_cr3 is None and not self.args.ept:
            cr0 = get_register("cr0", use_monitor=True, use_mbed_exec=True)
            if cr0 is not None and not cr0 & (1 << 31):
                self.quiet_info_add_out("Paging is disabled (CR0.PG=0)")
                return

        if self.LMA and self.args.user_pt and not self.args.ept:
            if self.is_user_pgd(cr3 & 0x000f_ffff_ffff_f000):
                cr3 += get_pagesize()
            elif cr3 & get_pagesize() and self.is_user_pgd((cr3 & 0x000f_ffff_ffff_f000) - get_pagesize()):
                # e.g., stopped at the head of entry_SYSCALL_64
                self.quiet_info_add_out("cr3 already points to the KPTI user page table")
            else:
                if not self.args.quiet:
                    self.err_add_out("Could not find the KPTI user page table next to cr3")
                return
        self.quiet_info_add_out("cr3: {:#018x}".format(cr3))
        if self.args.ept:
            self.quiet_info_add_out("EPT walk length: {:d}".format(self.args.ept_levels))
        else:
            self.quiet_info_add_out("cr4: {:#018x}".format(cr4))

        # virtual address base
        va_base = 0

        # pagewalk base is from CR3 register
        if self.args.ept or self.LMA: # 64bit
            pagewalk_base = cr3 & 0x000f_ffff_ffff_f000
        elif ((cr4 >> 5) & 1) == 1: # 32bit PAE
            pagewalk_base = cr3 & ~0x1f
        else: # 32bit non-PAE
            pagewalk_base = cr3 & ~0xfff

        # we ignore PWT and PCD flags.
        flags = []

        # do pagewalk
        self.PTE = []
        self.TABLES = [(va_base, pagewalk_base, flags)]
        self.flags_strings_cache = {}
        if self.args.ept or self.LMA:
            if (self.args.ept and self.args.ept_levels == 5) or (not self.args.ept and (cr4 >> 12) & 1): # PML5T check
                # 64bit 5-level(4KB): 9,9,9,9,9,12
                # 64bit 5-level(2MB): 9,9,9,9,0,21
                # 64bit 5-level(1GB): 9,9,9,0,0,30
                self.quiet_info_add_out("64-bit 5 level page table")
                self.bits = {
                    "ENTRY_SIZE": 8,
                    "PML5T_BITS": 9, "PML4T_BITS": 9, "PDPT_BITS": 9, "PDT_BITS": 9, "PT_BITS": 9, "OFFSET": 12,
                }
                self.PAE = True
                if not self.use_cached_mapping("mappings", cr3=cr3, cr4=cr4):
                    self.mappings = None
                    self.pagewalk_PML5T()
                    self.pagewalk_PML4T()
                    self.pagewalk_PDPT()
                    self.pagewalk_PDT()
                    self.pagewalk_PT()
                    self.merge_mappings()
            else:
                # 64bit 4-level(4KB): 9,9,9,9,12
                # 64bit 4-level(2MB): 9,9,9,0,21
                # 64bit 4-level(1GB): 9,9,0,0,30
                self.quiet_info_add_out("64-bit 4 level page table")
                self.bits = {
                    "ENTRY_SIZE": 8,
                    "PML4T_BITS": 9, "PDPT_BITS": 9, "PDT_BITS": 9, "PT_BITS": 9, "OFFSET": 12,
                }
                self.PAE = True
                if not self.use_cached_mapping("mappings", cr3=cr3, cr4=cr4):
                    self.mappings = None
                    self.pagewalk_PML4T()
                    self.pagewalk_PDPT()
                    self.pagewalk_PDT()
                    self.pagewalk_PT()
                    self.merge_mappings()
        elif is_x86_64() or is_x86_32() or is_x86_16():
            if (cr4 >> 5) & 1: # PAE check
                # 32bit PAE(4KB): 2,9,9,12 (PTE Size: 64bit)
                # 32bit PAE(2MB): 2,9,0,21 (PTE Size: 64bit)
                self.quiet_info_add_out("32-bit {:s} page table".format(Color.boldify("PAE")))
                self.bits = {
                    "ENTRY_SIZE": 8,
                    "PDPT_BITS": 2, "PDT_BITS": 9, "PT_BITS": 9, "OFFSET": 12,
                }
                self.PAE = True
                if not self.use_cached_mapping("mappings", cr3=cr3, cr4=cr4):
                    self.mappings = None
                    self.pagewalk_PDPT()
                    self.pagewalk_PDT()
                    self.pagewalk_PT()
                    self.merge_mappings()
            else:
                # 32bit(4KB): 10,10,12
                # 32bit(4MB): 10,0,22
                self.quiet_info_add_out("32-bit Non-PAE page table")
                self.bits = {
                    "ENTRY_SIZE": 4,
                    "PDT_BITS": 10, "PT_BITS": 10, "OFFSET": 12,
                }
                self.PAE = False
                if not self.use_cached_mapping("mappings", cr3=cr3, cr4=cr4):
                    self.mappings = None
                    self.pagewalk_PDT()
                    self.pagewalk_PT()
                    self.merge_mappings()
        else:
            self.err_add_out("Unsupported CPU")
            return

        self.flags_strings_cache = None
        self.save_mapping_cache()
        self.make_out(self.mappings)
        return


class PageTableRiscv(PageTable):
    """Dump pagetable for riscv64/32."""

    mapping_cache_fields = ("mappings",)

    def is_invalid_entry(self, entry, level, addr, va, bit_shift):
        if (entry & 1) == 0:
            return True
        leaf = (entry & 0b1010) != 0
        if (entry & 0b110) == 0b100:
            reason = "W=1 with R=0"
        elif not leaf and (entry & 0xd0):
            reason = "Reserved U/A/D bits in a non-leaf entry"
        elif not leaf and level == 1:
            reason = "Non-leaf entry at the last level"
        elif leaf and ((entry >> 10) & ((1 << (bit_shift - 12)) - 1)):
            reason = "Misaligned superpage"
        else:
            return False
        if self.args.print_each_level and not self.is_not_trace_target(va, va + (1 << bit_shift)):
            line = "{:#018x}: {:#018x} (virt:{:#018x},type:INVALID) {:s}".format(addr, entry, va, reason)
            if not self.is_not_filter_target(line):
                self.out.append(line)
        return True

    def format_flags(self, flag_info):
        flag_info_key = tuple(flag_info)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        flags = []

        perm = ""
        perm += ["-", "R"]["R" in flag_info or ("X" in flag_info and getattr(self, "sstatus_mxr", 0))]
        perm += ["-", "W"]["W" in flag_info]
        perm += ["-", "X"]["X" in flag_info]
        if perm not in ["R--", "RW-", "--X", "R-X", "RWX"]:
            perm = "???"

        if "U" in flag_info:
            flags.append("USER/" + perm)
            if self.sstatus_sum:
                flags.append("KERN/" + (perm[:2] + "-"))
            else:
                flags.append("KERN/" + "---")
        else:
            flags.append("KERN/" + perm)

        if not self.args.simple:
            if "A" in flag_info:
                flags.append("ACCESSED")
            if "D" in flag_info:
                flags.append("DIRTY")
            if "G" in flag_info:
                flags.append("GLOBAL")

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def pagewalk_L5(self):
        self.quiet_add_out(titlify("Level 5 Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        L5E = []
        PTE = []
        COUNT = 0
        bit_shift = sum([
            self.bits["L4_BITS"],
            self.bits["L3_BITS"],
            self.bits["L2_BITS"],
            self.bits["L1_BITS"],
            self.bits["OFFSET"],
        ])
        entry_size = self.bits["ENTRY_SIZE"]
        ppn_unit = get_pagesize()
        for va_base, table_base, parent_flags in self.TABLES:
            entries = self.read_memory(table_base, 2 ** self.bits["L5_BITS"] * entry_size)
            entries = slice_unpack(entries, entry_size)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # valid flag
                if (entry & 1) == 0:
                    continue

                # calc virtual address
                if (i >> (self.bits["L5_BITS"] - 1)) & 1:
                    sign_ext = 0xfe00_0000_0000_0000
                else:
                    sign_ext = 0
                new_va = va_base + (sign_ext | (i << bit_shift))
                new_va_end = new_va + (1 << bit_shift)

                if self.is_invalid_entry(entry, 5, table_base + i * entry_size, new_va, bit_shift):
                    continue

                # calc ppn
                ppn = (entry >> 10) & 0xfff_ffff_ffff # 44 bit

                # calc flags
                flags = parent_flags.copy()
                if is_bit_set(entry, 1):
                    flags.append("R")
                if is_bit_set(entry, 2):
                    flags.append("W")
                if is_bit_set(entry, 3):
                    flags.append("X")
                if is_bit_set(entry, 4):
                    flags.append("U")
                if is_bit_set(entry, 5):
                    flags.append("G")
                if is_bit_set(entry, 6):
                    flags.append("A")
                if is_bit_set(entry, 7):
                    flags.append("D")

                if ((entry >> 1) & 0b111) == 0:
                    # calc next table
                    next_level_entry = ppn * ppn_unit
                    L5E.append([new_va, next_level_entry, flags])
                    entry_type = "TABLE"
                else:
                    # make entry
                    virt_addr = new_va
                    phys_addr = ppn * ppn_unit
                    page_size = 256 * 1024 * 1024 * 1024 * 1024
                    page_count = 1
                    PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                    entry_type = "256TB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * entry_size
                    fmt = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}"
                    line = fmt.format(addr, entry, new_va, new_va_end, entry_type, " ".join(flags))
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("L5 Entry (256TB): {:d}".format(len(L5E)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(L5E) - len(PTE)))
        self.TABLES = L5E
        self.PTE += PTE
        return

    def pagewalk_L4(self):
        self.quiet_add_out(titlify("Level 4 Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        L4E = []
        PTE = []
        COUNT = 0
        bit_shift = sum([
            self.bits["L3_BITS"],
            self.bits["L2_BITS"],
            self.bits["L1_BITS"],
            self.bits["OFFSET"],
        ])
        entry_size = self.bits["ENTRY_SIZE"]
        ppn_unit = get_pagesize()
        for va_base, table_base, parent_flags in self.TABLES:
            entries = self.read_memory(table_base, 2 ** self.bits["L4_BITS"] * entry_size)
            entries = slice_unpack(entries, entry_size)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # valid flag
                if (entry & 1) == 0:
                    continue

                # calc virtual address
                if "L5_BITS" in self.bits:
                    new_va = va_base + (i << bit_shift)
                    new_va_end = new_va + (1 << bit_shift)
                else:
                    if (i >> (self.bits["L4_BITS"] - 1)) & 1:
                        sign_ext = 0xffff_0000_0000_0000
                    else:
                        sign_ext = 0
                    new_va = va_base + (sign_ext | (i << bit_shift))
                    new_va_end = new_va + (1 << bit_shift)

                if self.is_invalid_entry(entry, 4, table_base + i * entry_size, new_va, bit_shift):
                    continue

                # calc ppn
                ppn = (entry >> 10) & 0xfff_ffff_ffff # 44 bit

                # calc flags
                flags = parent_flags.copy()
                if is_bit_set(entry, 1):
                    flags.append("R")
                if is_bit_set(entry, 2):
                    flags.append("W")
                if is_bit_set(entry, 3):
                    flags.append("X")
                if is_bit_set(entry, 4):
                    flags.append("U")
                if is_bit_set(entry, 5):
                    flags.append("G")
                if is_bit_set(entry, 6):
                    flags.append("A")
                if is_bit_set(entry, 7):
                    flags.append("D")

                if ((entry >> 1) & 0b111) == 0:
                    # calc next table
                    next_level_entry = ppn * ppn_unit
                    L4E.append([new_va, next_level_entry, flags])
                    entry_type = "TABLE"
                else:
                    # make entry
                    virt_addr = new_va
                    phys_addr = ppn * ppn_unit
                    page_size = 512 * 1024 * 1024 * 1024
                    page_count = 1
                    PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                    entry_type = "512GB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * entry_size
                    fmt = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}"
                    line = fmt.format(addr, entry, new_va, new_va_end, entry_type, " ".join(flags))
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("L4 Entry (512GB): {:d}".format(len(L4E)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(L4E) - len(PTE)))
        self.TABLES = L4E
        self.PTE += PTE
        return

    def pagewalk_L3(self):
        self.quiet_add_out(titlify("Level 3 Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        L3E = []
        PTE = []
        COUNT = 0
        bit_shift = sum([
            self.bits["L2_BITS"],
            self.bits["L1_BITS"],
            self.bits["OFFSET"],
        ])
        entry_size = self.bits["ENTRY_SIZE"]
        ppn_unit = get_pagesize()
        for va_base, table_base, parent_flags in self.TABLES:
            entries = self.read_memory(table_base, 2 ** self.bits["L3_BITS"] * entry_size)
            entries = slice_unpack(entries, entry_size)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # valid flag
                if (entry & 1) == 0:
                    continue

                # calc virtual address
                if "L4_BITS" in self.bits:
                    new_va = va_base + (i << bit_shift)
                    new_va_end = new_va + (1 << bit_shift)
                else:
                    if (i >> (self.bits["L3_BITS"] - 1)) & 1:
                        sign_ext = 0xffff_ff80_0000_0000
                    else:
                        sign_ext = 0
                    new_va = va_base + (sign_ext | (i << bit_shift))
                    new_va_end = new_va + (1 << bit_shift)

                if self.is_invalid_entry(entry, 3, table_base + i * entry_size, new_va, bit_shift):
                    continue

                # calc ppn
                ppn = (entry >> 10) & 0xfff_ffff_ffff # 44 bit

                # calc flags
                flags = parent_flags.copy()
                if is_bit_set(entry, 1):
                    flags.append("R")
                if is_bit_set(entry, 2):
                    flags.append("W")
                if is_bit_set(entry, 3):
                    flags.append("X")
                if is_bit_set(entry, 4):
                    flags.append("U")
                if is_bit_set(entry, 5):
                    flags.append("G")
                if is_bit_set(entry, 6):
                    flags.append("A")
                if is_bit_set(entry, 7):
                    flags.append("D")

                if ((entry >> 1) & 0b111) == 0:
                    # calc next table
                    next_level_entry = ppn * ppn_unit
                    L3E.append([new_va, next_level_entry, flags])
                    entry_type = "TABLE"
                else:
                    # make entry
                    virt_addr = new_va
                    phys_addr = ppn * ppn_unit
                    page_size = 1 * 1024 * 1024 * 1024
                    page_count = 1
                    PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                    entry_type = "1GB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * entry_size
                    fmt = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}"
                    line = fmt.format(addr, entry, new_va, new_va_end, entry_type, " ".join(flags))
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("L3 Entry (1GB): {:d}".format(len(L3E)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(L3E) - len(PTE)))
        self.TABLES = L3E
        self.PTE += PTE
        return

    def pagewalk_L2(self):
        self.quiet_add_out(titlify("Level 2 Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        L2E = []
        PTE = []
        COUNT = 0
        bit_shift = sum([
            self.bits["L1_BITS"],
            self.bits["OFFSET"],
        ])
        entry_size = self.bits["ENTRY_SIZE"]
        ppn_unit = get_pagesize()
        if is_riscv64():
            ppn_mask = 0xfff_ffff_ffff # 44 bit
        else:
            ppn_mask = 0x3f_ffff # 22 bit
        for va_base, table_base, parent_flags in self.TABLES:
            entries = self.read_memory(table_base, 2 ** self.bits["L2_BITS"] * entry_size)
            entries = slice_unpack(entries, entry_size)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # valid flag
                if (entry & 1) == 0:
                    continue

                # calc virtual address
                new_va = va_base + (i << bit_shift)
                new_va_end = new_va + (1 << bit_shift)

                if self.is_invalid_entry(entry, 2, table_base + i * entry_size, new_va, bit_shift):
                    continue

                # calc ppn
                ppn = (entry >> 10) & ppn_mask

                # calc flags
                flags = parent_flags.copy()
                if is_bit_set(entry, 1):
                    flags.append("R")
                if is_bit_set(entry, 2):
                    flags.append("W")
                if is_bit_set(entry, 3):
                    flags.append("X")
                if is_bit_set(entry, 4):
                    flags.append("U")
                if is_bit_set(entry, 5):
                    flags.append("G")
                if is_bit_set(entry, 6):
                    flags.append("A")
                if is_bit_set(entry, 7):
                    flags.append("D")

                if ((entry >> 1) & 0b111) == 0:
                    # calc next table
                    next_level_entry = ppn * ppn_unit
                    L2E.append([new_va, next_level_entry, flags])
                    entry_type = "TABLE"
                else:
                    # make entry
                    virt_addr = new_va
                    phys_addr = ppn * ppn_unit
                    page_size = 1 << bit_shift # 2MB (Sv39/48/57) or 4MB (Sv32)
                    page_count = 1
                    PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                    entry_type = "{:d}MB-PAGE".format(page_size >> 20)

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * entry_size
                    fmt = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}"
                    line = fmt.format(addr, entry, new_va, new_va_end, entry_type, " ".join(flags))
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("L2 Entry ({:d}MB): {:d}".format(1 << (bit_shift - 20), len(L2E)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(L2E) - len(PTE)))
        self.TABLES = L2E
        self.PTE += PTE
        return

    def pagewalk_L1(self):
        self.quiet_add_out(titlify("Level 1 Entry"))

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        PTE = []
        COUNT = 0
        bit_shift = self.bits["OFFSET"]
        entry_size = self.bits["ENTRY_SIZE"]
        ppn_unit = get_pagesize()
        if is_riscv64():
            ppn_mask = 0xfff_ffff_ffff # 44 bit
        else:
            ppn_mask = 0x3f_ffff # 22 bit
        for va_base, table_base, parent_flags in self.TABLES:
            entries = self.read_memory(table_base, 2 ** self.bits["L1_BITS"] * entry_size)
            entries = slice_unpack(entries, entry_size)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # valid flag
                if (entry & 1) == 0:
                    continue

                # calc virtual address
                new_va = va_base + (i << bit_shift)
                new_va_end = new_va + (1 << bit_shift)

                if self.is_invalid_entry(entry, 1, table_base + i * entry_size, new_va, bit_shift):
                    continue

                # calc ppn
                ppn = (entry >> 10) & ppn_mask
                # Svnapot: a NAPOT PTE (N=1) replaces the low bits of PPN up to its lowest set bit (e.g., 0b1000 for 64KB),
                # which are taken from VA (see pte_mknapot and pte_pfn of Linux)
                if is_riscv64() and is_bit_set(entry, 63) and ppn:
                    napot_mask = ((ppn & -ppn) << 1) - 1
                    ppn = (ppn & ~napot_mask) | ((new_va >> 12) & napot_mask)

                # calc flags
                flags = parent_flags.copy()
                if is_bit_set(entry, 1):
                    flags.append("R")
                if is_bit_set(entry, 2):
                    flags.append("W")
                if is_bit_set(entry, 3):
                    flags.append("X")
                if is_bit_set(entry, 4):
                    flags.append("U")
                if is_bit_set(entry, 5):
                    flags.append("G")
                if is_bit_set(entry, 6):
                    flags.append("A")
                if is_bit_set(entry, 7):
                    flags.append("D")

                # make entry
                virt_addr = new_va
                phys_addr = ppn * ppn_unit
                page_size = 4 * 1024
                page_count = 1
                PTE.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags(flags)))
                entry_type = "4KB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * entry_size
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("L1 Entry (4KB): {:d}".format(len(PTE)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(PTE)))
        self.PTE += PTE

        self.quiet_add_out(titlify("Total"))
        self.quiet_info_add_out("PT Entry (Total): {:d}".format(len(self.PTE)))
        self.mappings = self.PTE
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        if self.args.user_specified_satp is not None:
            satp = self.args.user_specified_satp
        else:
            satp = get_register("satp")
        if satp is None:
            self.err_add_out("Failed to read $satp")
            return
        self.quiet_info_add_out("satp: {:#018x}".format(satp))

        sstatus = get_register("sstatus")
        if sstatus is None:
            self.err_add_out("Failed to read $sstatus")
            return
        self.quiet_info_add_out("sstatus: {:#018x}".format(sstatus))

        if is_riscv64():
            mode = (satp >> 60) & 0b1111 # upper 4 bit
            pagewalk_base = (satp & 0xfff_ffff_ffff) * get_pagesize() # lower 44 bit
        else:
            mode = (satp >> 31) & 0b1 # upper 1 bit
            pagewalk_base = (satp & 0x3f_ffff) * get_pagesize() # lower 22 bit
        self.sstatus_sum = (sstatus >> 18) & 1
        self.sstatus_mxr = (sstatus >> 19) & 1

        # virtual address base
        va_base = 0
        flags = []

        # do pagewalk
        self.PTE = []
        self.TABLES = [(va_base, pagewalk_base, flags)]
        self.flags_strings_cache = {}

        if is_riscv64():
            if mode == 0:
                self.err_add_out("RV64 bare page table is unsupported")
                return
            elif mode == 11: # Sv64 is unsuppported
                self.err_add_out("RV64 Sv64 page table is unsupported")
                return
            elif mode == 10: # Sv57
                self.quiet_info_add_out("RV64 Sv57 page table")
                self.bits = {
                    "ENTRY_SIZE": 8,
                    "L5_BITS": 9, "L4_BITS": 9, "L3_BITS": 9, "L2_BITS": 9, "L1_BITS": 9, "OFFSET": 12,
                }
                if not self.use_cached_mapping("mappings", satp=satp, sstatus=sstatus):
                    self.mappings = None
                    self.pagewalk_L5()
                    self.pagewalk_L4()
                    self.pagewalk_L3()
                    self.pagewalk_L2()
                    self.pagewalk_L1()
                    self.merge_mappings()
            elif mode == 9: # Sv48
                self.quiet_info_add_out("RV64 Sv48 page table")
                self.bits = {
                    "ENTRY_SIZE": 8,
                    "L4_BITS": 9, "L3_BITS": 9, "L2_BITS": 9, "L1_BITS": 9, "OFFSET": 12,
                }
                if not self.use_cached_mapping("mappings", satp=satp, sstatus=sstatus):
                    self.mappings = None
                    self.pagewalk_L4()
                    self.pagewalk_L3()
                    self.pagewalk_L2()
                    self.pagewalk_L1()
                    self.merge_mappings()
            elif mode == 8: # Sv39
                self.quiet_info_add_out("RV64 Sv39 page table")
                self.bits = {
                    "ENTRY_SIZE": 8,
                    "L3_BITS": 9, "L2_BITS": 9, "L1_BITS": 9, "OFFSET": 12,
                }
                if not self.use_cached_mapping("mappings", satp=satp, sstatus=sstatus):
                    self.mappings = None
                    self.pagewalk_L3()
                    self.pagewalk_L2()
                    self.pagewalk_L1()
                    self.merge_mappings()
            else:
                self.err_add_out("RV64 unknown mode")
                return
        else:
            if mode == 0:
                self.err_add_out("RV32 bare page table is unsupported")
                return
            elif mode == 1: # Sv32
                self.quiet_info_add_out("RV32 Sv32 page table")
                self.bits = {
                    "ENTRY_SIZE": 4,
                    "L2_BITS": 10, "L1_BITS": 10, "OFFSET": 12,
                }
                if not self.use_cached_mapping("mappings", satp=satp, sstatus=sstatus):
                    self.mappings = None
                    self.pagewalk_L2()
                    self.pagewalk_L1()
                    self.merge_mappings()

        self.flags_strings_cache = {}
        self.save_mapping_cache()
        self.make_out(self.mappings)
        return

class PageTableMips(PageTable):
    """Dump Linux page tables for mips32/64.
    MIPS has no architected page table, and the only definition of the layout is the TLB refill handler generated at boot.
    Other OSes are not recognized, so only the unmapped segments are shown for them."""

    mapping_cache_fields = ("mappings",)
    levels = None

    def kseg0_base(self):
        return 0xffff_ffff_8000_0000 & ((1 << (runtime.current_arch.ptrsize * 8)) - 1)

    def read_cp0(self, insn):
        ret = ExecAsm([insn.to_bytes(4, "little")]).exec_code(check_complete=True)
        if ret is None:
            return None
        return ret["reg"][runtime.current_arch.all_registers[(insn >> 16) & 0x1f]]

    def run_refill_handler(self, code, ebase, start, find_swapper=False):
        """Follow the handler from start. k1 holds the table pointer, k0 holds the table index and then the PTE.
        If find_swapper, return k1 after the first taken branch. Otherwise, set the layout and return True.
        Return None for an instruction that the handlers generated by Linux do not use on this path."""

        def sign_extend32(value):
            value &= 0xffff_ffff
            if value & 0x8000_0000:
                value |= 0xffff_ffff_0000_0000
            return value & reg_mask

        k0, k1 = 26, 27
        reg_mask = (1 << (runtime.current_arch.ptrsize * 8)) - 1
        regs = dict.fromkeys(range(32))
        regs[0] = 0
        levels = []
        index_shift = index_mask = None
        pte_shift = huge_mask = 0
        has_rixi = False
        pc = start
        delayed = None
        for _ in range(len(code)):
            position = (pc - ebase) // 4
            if not 0 <= position < len(code):
                return None
            insn = code[position]
            op = insn >> 26
            rs = (insn >> 21) & 0x1f
            rt = (insn >> 16) & 0x1f
            rd = (insn >> 11) & 0x1f
            sa = (insn >> 6) & 0x1f
            funct = insn & 0x3f
            imm = insn & 0xffff
            simm = u2i(imm, 16)
            branch = None

            if op == 0x10 and rs in (0, 1): # (d)mfc0
                if rt == k0 and rd == 8: # BadVAddr
                    regs[k0], index_shift, index_mask = "va", 0, None
                elif rt == k0 and rd in (4, 20): # Context, XContext
                    regs[k0], index_shift, index_mask = "ctx", 0, None
                else:
                    regs[rt] = self.read_cp0(insn)
                    if regs[rt] is None:
                        return None

            elif op == 0x10 and rs in (4, 5) and rt == k0 and rd == 2: # (d)mtc0 k0, EntryLo0
                upper = [level for level in levels if level[0] == "va"]
                if regs[k0] != "pte" or len(upper) != len(levels) - 1 or not upper or levels[-1][0] != "ctx":
                    return None
                if self.pgd is None or pte_shift < 5:
                    return None
                entry_log2 = {4: 2, 8: 3}[runtime.current_arch.ptrsize]
                self.levels = []
                for _, shift, mask in upper:
                    if mask is None:
                        self.levels.append((shift + entry_log2, 1 << (32 - shift - entry_log2)))
                    else:
                        self.levels.append((shift + entry_log2, (mask >> entry_log2) + 1))
                # build_adjust_context(): the shift of Context depends on PAGE_SHIFT and the size of pte_t
                self.page_shift = levels[-1][1] + entry_log2 + 9
                self.levels.append((self.page_shift, 1 << (self.levels[-1][0] - self.page_shift)))
                self.global_shift = pte_shift
                self.huge_mask = huge_mask
                self.has_rixi = has_rixi
                return True

            elif op == 0 and funct in (0x00, 0x02, 0x38, 0x3a, 0x3c, 0x3e): # sll, srl/rotr, dsll, dsrl/drotr, dsll32, dsrl32
                if rd != 0: # otherwise nop, ehb
                    if rd not in (k0, k1):
                        return None
                    amount = sa
                    if funct in (0x3c, 0x3e):
                        amount += 32
                    left = funct in (0x00, 0x38, 0x3c)
                    rotate = not left and rs == 1
                    src = regs[rt]
                    if src in ("va", "ctx") and rd == k0:
                        if left:
                            index_shift -= amount
                        else:
                            index_shift += amount
                    elif src in ("va", "ctx"):
                        regs[rd] = None # the check of the high bits of the address
                    elif src == "pte":
                        pte_shift += amount
                        has_rixi = has_rixi or rotate
                    elif isinstance(src, int):
                        width = 64
                        if funct in (0x00, 0x02):
                            width = 32
                        value = src & ((1 << width) - 1)
                        if left:
                            value <<= amount
                        elif rotate:
                            value = (value >> amount) | (value << (width - amount))
                        else:
                            value >>= amount
                        regs[rd] = value & ((1 << width) - 1)
                        if width == 32:
                            regs[rd] = sign_extend32(regs[rd])
                    else:
                        return None

            elif op == 0 and funct in (0x21, 0x2d) and rd in (k0, k1): # addu, daddu
                if isinstance(regs[rs], int) and isinstance(regs[rt], int):
                    regs[rd] = (regs[rs] + regs[rt]) & reg_mask
                    if funct == 0x21:
                        regs[rd] = sign_extend32(regs[rd])
                elif rd == k1 and regs[k0] in ("va", "ctx"):
                    if isinstance(regs[k1], int):
                        self.pgd = regs[k1]
                    elif regs[k1] != "next":
                        return None
                    levels.append((regs[k0], index_shift, index_mask))
                    regs[k1] = "slot"
                else:
                    return None

            elif op == 0x0c and rt in (k0, k1): # andi
                src = regs[rs]
                if src in ("va", "ctx"):
                    index_mask = imm
                elif src == "pte": # build_is_huge_pte()
                    huge_mask = imm
                    regs[rt] = None
                elif isinstance(src, int):
                    regs[rt] = src & imm
                else:
                    return None

            elif op == 0x0d and rt in (k0, k1) and isinstance(regs[rs], int): # ori
                regs[rt] = regs[rs] | imm

            elif op == 0x0f and rt in (k0, k1): # lui
                regs[rt] = sign_extend32(imm << 16)

            elif op in (0x09, 0x19) and rt in (k0, k1) and isinstance(regs[rs], int): # addiu, daddiu
                regs[rt] = (regs[rs] + simm) & reg_mask
                if op == 0x09:
                    regs[rt] = sign_extend32(regs[rt])

            elif op == 0x1f and funct == 0x07 and rt in (k0, k1) and isinstance(regs[rt], int): # dins
                field = ((1 << (rd - sa + 1)) - 1) << sa
                regs[rt] = (regs[rt] & ~field) | ((regs[rs] << sa) & field)

            elif op in (0x23, 0x37) and rt in (k0, k1): # lw, ld
                if isinstance(regs[rs], int): # pgd_current[]
                    regs[rt] = read_int_from_memory((regs[rs] + simm) & reg_mask)
                elif regs[rs] != "slot":
                    return None
                elif rt == k0 and simm == 0:
                    regs[k0] = "pte"
                    pte_shift = 0
                elif rt == k1 and simm == 0:
                    regs[k1] = "next"
                elif rt == k1 and simm == runtime.current_arch.ptrsize and regs[k0] == "pte":
                    regs[k1] = None
                else:
                    return None # pte_t of mips32 with 64-bit physical address

            elif op in (0x04, 0x05) or (op == 0x01 and rt in (0, 1)): # beq, bne, bltz, bgez
                target = (pc + 4 + (simm << 2)) & reg_mask
                if op == 0x04 and rs == 0 and rt == 0: # b
                    branch = target
                elif op == 0x01 and rt == 0 and rs == k0: # bltz k0: a kernel address
                    if find_swapper:
                        branch = target
                    else:
                        self.vmalloc_path = target
                elif op == 0x05 and rs == k1 and regs[k1] is None and not find_swapper: # bnez k1: out of xuseg
                    self.vmalloc_path = target

            else:
                return None

            if delayed is not None:
                if find_swapper:
                    return regs[k1]
                pc = delayed
            else:
                pc = (pc + 4) & reg_mask
            delayed = branch
        return None

    def parse_refill_handler(self):
        """Must be called in virtual memory mode, unlike pagewalk()."""
        self.pgd = self.swapper_pgd = self.vmalloc_path = None
        self.kseg0_cca = None
        # $pc and $sr are restored to the innermost frame, so do not read them from an outer frame selected by `up`
        gdb.newest_frame().select()
        pc = runtime.current_arch.pc
        sr = get_register("$sr")
        try:
            is_after_wait = u32(read_memory(pc - 4, 4)) == 0x4200_0020
        except gdb.MemoryError:
            is_after_wait = False

        # gdb cannot access kseg0 in user mode, and cannot write to $pc if its page is not in the TLB at the moment.
        # So work at the unused cache error vector with Status.EXL, which means kernel mode, no interrupts, and EPC left as is.
        # Setting only Status.CU0 hangs qemu-system at (d)mfc0.
        gdb.execute("set $pc = {:#x}".format(self.kseg0_base() + 0x100), to_string=True)
        try:
            # A CPU halted by `wait` needs an enabled interrupt to wake up.
            if is_after_wait:
                ExecAsm([runtime.current_arch.nop_insn]).exec_code()
            gdb.execute("set $sr = {:#x}".format(sr | 0b10), to_string=True)
            return self.parse_refill_handler_in_kernel_mode()
        finally:
            gdb.newest_frame().select()
            gdb.execute("set $pc = {:#x}".format(pc), to_string=True)
            gdb.execute("set $sr = {:#x}".format(sr), to_string=True)

    def parse_refill_handler_in_kernel_mode(self):
        config0 = self.read_cp0(0x401a_8000) # mfc0 k0, $16, 0
        if config0 is None:
            return False
        self.kseg0_cca = config0 & 0b111

        # qemu-system-mips64 can run a MIPS32 CPU, which raises an exception at dmfc0.
        if is_mips64() and ((config0 >> 13) & 0b11) == 0:
            return False

        # EBase exists since Release 2
        ebase = self.kseg0_base()
        if (config0 >> 10) & 0b111:
            if is_mips64():
                ebase = self.read_cp0(0x403a_7801) # dmfc0 k0, $15, 1
            else:
                ebase = self.read_cp0(0x401a_7801) # mfc0 k0, $15, 1
            if ebase is None:
                return False
            ebase &= ~0xfff
        self.ebase = ebase

        try:
            code = slice_unpack(read_memory(ebase, 0x200), 4)
        except gdb.MemoryError:
            return False

        vector = ebase
        if is_mips64():
            vector += 0x80
        if not self.run_refill_handler(code, ebase, vector):
            return False
        if self.vmalloc_path is not None:
            self.swapper_pgd = self.run_refill_handler(code, ebase, self.vmalloc_path, find_swapper=True)
            if self.swapper_pgd is None:
                self.levels = None
                return False
        return True

    def to_phys(self, vaddr):
        """Page-table pointers are unmapped kernel addresses."""
        kseg0 = self.kseg0_base()
        if kseg0 <= vaddr < kseg0 + 0x4000_0000:
            return vaddr & 0x1fff_ffff
        if is_mips64() and vaddr >> 62 == 0b10: # xkphys
            self.xkphys.add(vaddr >> 59)
            return vaddr & ((1 << 59) - 1)
        return None

    def offset_to_va(self, offset, in_swapper):
        if not in_swapper:
            return offset
        # On mips64, kernel addresses use only their low bits as the index: xkseg for vmalloc,
        # and the last 4GB of the table for modules and fixmap in the compatibility segments.
        shift, count = self.levels[0]
        if offset >= (count << shift) - (1 << 32):
            return 0xffff_ffff_0000_0000 | (offset & 0xffff_ffff)
        return 0xc000_0000_0000_0000 | offset

    def walk_table(self, level, table, offset, in_swapper):
        """Return the number of mappings under the table.
        Unused entries link to the same invalid_*_table, so an empty table is read only once."""
        if table in self.empty_tables:
            return 0
        shift, count = self.levels[level]
        is_last = level == len(self.levels) - 1
        is_huge_level = level == len(self.levels) - 2
        size = 1 << shift
        found = 0
        entries = slice_unpack(self.read_memory(table, count * runtime.current_arch.ptrsize), runtime.current_arch.ptrsize)
        for i, entry in enumerate(entries):
            if entry == 0:
                continue
            # pgd_alloc() copies the kernel part of swapper_pg_dir beyond TASK_SIZE64. They are shown as kernel addresses.
            if level == 0 and not in_swapper and i < len(self.swapper_entries) and entry == self.swapper_entries[i]:
                continue
            new_offset = offset + (i << shift)
            # kseg0 and kseg1 never reach the refill handler
            if is_mips32() and 0x8000_0000 <= new_offset < 0xc000_0000:
                continue
            new_va = self.offset_to_va(new_offset, in_swapper)
            addr = table + i * runtime.current_arch.ptrsize

            if is_last or (is_huge_level and entry & self.huge_mask):
                if (entry & 1) == 0: # _PAGE_PRESENT
                    continue
                self.leaves.append((new_va, entry, size, in_swapper))
                found += 1
                if size >= 0x10_0000:
                    entry_type = "{:d}MB-PAGE".format(size >> 20)
                else:
                    entry_type = "{:d}KB-PAGE".format(size >> 10)
                is_leaf = True
            else:
                next_table = self.to_phys(entry)
                if next_table is None:
                    continue
                below = self.walk_table(level + 1, next_table, new_offset, in_swapper)
                if below == 0:
                    continue
                found += below
                entry_type = "TABLE"
                is_leaf = False

            self.level_counts[level] += 1
            if self.args.print_each_level:
                self.level_lines[level].append((addr, entry, new_va, new_va + size, entry_type, is_leaf, in_swapper))
        if found == 0:
            self.empty_tables.add(table)
        return found

    def detect_pte_layout(self):
        """The software bits are not in the refill handler, and their positions depend on the kernel config:
            CCC D V G RI XI [S H] M A W P     CONFIG_CPU_HAS_RIXI (RI and XI are unused if the CPU does not have them)
            CCC D V G [S H] M A W R P         otherwise
        """
        g = self.global_shift
        self.write_shift = 1
        self.read_shift = g - 1
        self.read_inverted = True
        if self.has_rixi:
            return

        # D is set only with M
        dirty = [pte for _, pte, _, _ in self.leaves if (pte >> (g + 2)) & 1]
        if dirty and all((pte >> 4) & 1 for pte in dirty):
            self.write_shift = 2
            self.read_shift = 1
            # Bit 1 was _PAGE_READ on old kernels and is _PAGE_NO_READ now. V is set only on readable pages.
            self.read_inverted = not any((pte >> (g + 1)) & 1 and (pte >> 1) & 1 for _, pte, _, _ in self.leaves)
        return

    def format_flags(self, pte, in_swapper, va):
        g = self.global_shift
        low_bits = pte & ((1 << (g + 6)) - 1)
        is_user = not in_swapper and (is_mips64() or va < 0x8000_0000)
        is_huge = (pte & self.huge_mask) != 0
        flag_info_key = (low_bits, is_user, is_huge)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        readable = ((pte >> self.read_shift) & 1) != self.read_inverted
        executable = readable
        if self.has_rixi:
            executable = ((pte >> (g - 2)) & 1) == 0
        perm = ""
        perm += ["-", "R"][readable]
        perm += ["-", "W"][(pte >> self.write_shift) & 1]
        perm += ["-", "X"][executable]

        flags = []
        if is_user:
            flags.append("USER/" + perm)
        flags.append("KERN/" + perm)
        if not self.args.simple:
            if (pte >> (self.write_shift + 1)) & 1:
                flags.append("ACCESSED")
            if (pte >> (self.write_shift + 2)) & 1:
                flags.append("MODIFIED")
            if (pte >> (g + 1)) & 1:
                flags.append("VALID")
            if (pte >> (g + 2)) & 1:
                flags.append("DIRTY")
            if (pte >> g) & 1:
                flags.append("GLOBAL")
            if is_huge:
                flags.append("HUGE")
            flags.append("CCA={:d}".format((pte >> (g + 3)) & 0b111))

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def add_unmapped_segments(self):
        def make_entry(vaddr, size, cca):
            flags = "KERN/RWX UNMAPPED"
            if not self.args.simple and cca is not None:
                flags += " CCA={:d}".format(cca)
            return PageTable.Entry(vaddr, 0, size, 1, flags)

        kseg0 = self.kseg0_base()
        self.PTE.append(make_entry(kseg0, 0x2000_0000, self.kseg0_cca))
        self.PTE.append(make_entry(kseg0 + 0x2000_0000, 0x2000_0000, 2))
        # All CCAs are aliases, so only those used by the kernel are shown.
        for top in sorted(self.xkphys):
            self.PTE.append(make_entry(top << 59, 1 << 59, top & 0b111))
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        self.PTE = []
        self.xkphys = set()
        self.flags_strings_cache = {}

        if self.levels is None:
            self.warn_add_out("Unsupported TLB refill handler (not Linux, or not initialized yet)")
            self.add_unmapped_segments()
            self.mappings = self.PTE
            self.merge_mappings()
            self.make_out(self.mappings)
            return

        self.quiet_info_add_out("TLB refill handler base: {:#x}".format(self.ebase))
        if self.args.user_specified_pgd is not None:
            pgd_phys = self.args.user_specified_pgd
            self.quiet_info_add_out("PGD (phys): {:#x}".format(pgd_phys))
        else:
            pgd_phys = self.to_phys(self.pgd)
            self.quiet_info_add_out("PGD: {:#x}".format(self.pgd))
        if self.swapper_pgd is not None:
            self.quiet_info_add_out("swapper_pg_dir: {:#x}".format(self.swapper_pgd))
        self.quiet_info_add_out("Page size: {:#x}, Levels: {:d}".format(1 << self.page_shift, len(self.levels)))
        if pgd_phys is None:
            self.err_add_out("Unexpected PGD address")
            return

        if not self.use_cached_mapping("mappings", pgd=pgd_phys):
            self.mappings = None
            self.leaves = []
            self.empty_tables = set()
            self.level_counts = [0] * len(self.levels)
            self.level_lines = [[] for _ in self.levels]

            swapper_phys = None
            if self.swapper_pgd is not None:
                swapper_phys = self.to_phys(self.swapper_pgd)
            # On mips64, user addresses use the current PGD and kernel addresses use swapper_pg_dir.
            self.swapper_entries = []
            if swapper_phys is not None:
                size = self.levels[0][1] * runtime.current_arch.ptrsize
                self.swapper_entries = slice_unpack(self.read_memory(swapper_phys, size), runtime.current_arch.ptrsize)
            if pgd_phys != swapper_phys:
                self.walk_table(0, pgd_phys, 0, False)
            if swapper_phys is not None:
                self.walk_table(0, swapper_phys, 0, True)

            self.detect_pte_layout()
            for level, lines in enumerate(self.level_lines):
                self.quiet_add_out(titlify("Level {:d} Entry".format(len(self.levels) - level)))
                for addr, entry, va, va_end, entry_type, is_leaf, in_swapper in lines:
                    if self.is_not_trace_target(va, va_end):
                        continue
                    flags = ""
                    if is_leaf:
                        flags = self.format_flags(entry, in_swapper, va)
                    fmt = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}"
                    line = fmt.format(addr, entry, va, va_end, entry_type, flags).rstrip()
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)
                if self.args.print_each_level:
                    self.out.append(titlify(""))
                self.quiet_info_add_out("L{:d} Entry ({:#x}): {:d}".format(
                    len(self.levels) - level, 1 << self.levels[level][0], self.level_counts[level],
                ))

            for va, pte, size, in_swapper in self.leaves:
                paddr = (pte >> (self.global_shift + 6)) << 12
                self.PTE.append(PageTable.Entry(va, paddr, size, 1, self.format_flags(pte, in_swapper, va)))
            self.add_unmapped_segments()

            self.quiet_add_out(titlify("Total"))
            self.quiet_info_add_out("PT Entry (Total): {:d}".format(len(self.PTE)))
            self.mappings = self.PTE
            self.merge_mappings()

        self.flags_strings_cache = {}
        self.save_mapping_cache()
        self.make_out(self.mappings)
        return

class PageTablePpc(PageTable):
    """Dump pagetable for ppc32/64.
    The MMU differs by CPU family, and registers tell which one it is rather than the architecture of gdb,
    because qemu-system-ppc64 can also run 32-bit CPUs.
    - Book3S 64-bit (POWER): radix tree with process table, or hash table with SLB.
      The hash table of pseries is outside the guest, so Linux page tables are used instead.
    - Book3S 32-bit (G3, G4): BAT and hash table.
    - Book E (e500, 44x): TLB. It has no architected page table, so Linux page tables are also used if they are found,
      whose layout is read from the data TLB error handler.
    """

    mapping_cache_fields = ("mappings",)

    LINEAR_BASE = 0xc000_0000_0000_0000
    RPN_MASK = 0x001f_ffff_ffff_f000 # _PAGE_PA_MAX is 53
    NLB_MASK = 0x001f_ffff_ffff_ff00

    def read_be64(self, paddr, count=1):
        """Page tables and process tables are always big-endian."""
        return struct.unpack(">{:d}Q".format(count), self.read_memory(paddr, count * 8))

    def in_ram(self, paddr):
        return any(start <= paddr < end for start, end in self.ram_ranges)

    def read_tlb_dump(self):
        return self.execute_monitor("info tlb")

    def format_flags_book3s64(self, pte):
        flag_info_key = pte & 0x1bf
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        perm = ""
        perm += ["-", "R"][(pte >> 2) & 1]
        perm += ["-", "W"][(pte >> 1) & 1]
        perm += ["-", "X"][pte & 1]

        flags = []
        if (pte >> 3) & 1: # privileged
            flags.append("KERN/" + perm)
        else:
            kern_perm = ""
            kern_perm += ["-", "R"][perm[0] == "R" and not self.kern_deny_read]
            kern_perm += ["-", "W"][perm[1] == "W" and not self.kern_deny_write]
            kern_perm += ["-", "X"][perm[2] == "X" and not self.kern_deny_exec]
            flags.append("USER/" + perm)
            flags.append("KERN/" + kern_perm)

        if not self.args.simple:
            if (pte >> 8) & 1:
                flags.append("ACCESSED")
            if (pte >> 7) & 1:
                flags.append("DIRTY")
            attr = ["", "SAO", "NON-IDEMPOTENT", "TOLERANT"][(pte >> 4) & 0b11]
            if attr:
                flags.append(attr)

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def walk_book3s64(self, table, bits, shift, va, level, layout=None):
        """Each of 1 << bits entries of the table maps 1 << shift bytes.
        layout is the size of the following tables, which radix has in NLS of each entry instead."""
        try:
            entries = self.read_be64(table, 1 << bits)
        except gdb.MemoryError:
            return
        for i, entry in enumerate(entries):
            new_va = va | (i << shift)
            size = 1 << shift
            addr = table + i * 8
            if (entry >> 62) & 1: # leaf
                if entry >> 63: # hash uses V only at the leaves, radix uses it at all levels
                    paddr = entry & self.RPN_MASK & ~(size - 1)
                    self.add_leaf(level, addr, entry, new_va, paddr, size, self.format_flags_book3s64(entry))
                continue
            if layout is None:
                if entry >> 63 == 0:
                    continue
                next_bits = entry & 0x1f
                next_layout = None
            else:
                if entry == 0 or not layout:
                    continue
                next_bits = layout[0]
                next_layout = layout[1:]
            next_shift = shift - next_bits
            if next_bits < 5 or next_shift < 12:
                continue
            self.add_level_line(level, addr, entry, new_va, new_va + size, "TABLE")
            self.walk_book3s64(entry & self.NLB_MASK, next_bits, next_shift, new_va, level - 1, next_layout)
        return

    def parse_process_table_entry(self, entry):
        """Return (root table, log2 entries of the root table, the shift of the root table) or None."""
        rts = (((entry >> 61) & 0b11) << 3) | ((entry >> 5) & 0b111)
        rpds = entry & 0x1f
        root = entry & self.NLB_MASK
        if rts != 52 - 31 or rpds < 5 or root & ((8 << rpds) - 1) or not self.in_ram(root):
            return None
        return root, rpds, 52 - rpds

    def translate_radix(self, entry, va):
        parsed = self.parse_process_table_entry(entry)
        if parsed is None:
            return None
        table, bits, shift = parsed
        while True:
            try:
                pde, = self.read_be64(table + ((va >> shift) & ((1 << bits) - 1)) * 8)
            except gdb.MemoryError:
                return None
            if pde >> 63 == 0:
                return None
            if (pde >> 62) & 1:
                size = 1 << shift
                return (pde & self.RPN_MASK & ~(size - 1)) | (va & (size - 1))
            table = pde & self.NLB_MASK
            bits = pde & 0x1f
            shift -= bits
            if bits < 5 or shift < 12:
                return None

    def find_process_table(self):
        """The partition table has it, but on pseries it is held by the hypervisor and the guest cannot read it.
        Linux aligns the process table to its size of 1MB or more, and the entry of PID 0 maps the PACA.
        Linux allocates it from the top of the memory, so look from there."""
        ptcr = get_register("$ptcr")
        if ptcr:
            lpid = 0
            if ((get_register("$msr") >> 60) & 1) == 0: # HV
                lpid = get_register("$lpidr")
            _, prtb = self.read_be64((ptcr & self.RPN_MASK) + lpid * 16, 2)
            return prtb & self.RPN_MASK

        paca = get_register("$sprg1")
        for start, end in reversed(self.ram_ranges):
            for base in reversed(range(start, end, 0x10_0000)):
                entry0, entry1 = self.read_be64(base, 2)
                if entry1 != 0 or self.parse_process_table_entry(entry0) is None:
                    continue
                if paca >> 60 != 0xc or self.translate_radix(entry0, paca) == paca & 0x0fff_ffff_ffff_ffff:
                    return base
        return None

    def pagewalk_radix(self):
        pid = get_register("$pidr")
        # key 0 of AMR and IAMR for the access of the kernel to the pages of the user
        self.kern_deny_write = get_register("$amr") >> 63
        self.kern_deny_read = (get_register("$amr") >> 62) & 1
        self.kern_deny_exec = (get_register("$iamr") >> 62) & 1

        prtb = self.find_process_table()
        if prtb is None:
            self.err_add_out("Could not find the process table")
            self.mappings = None
            return
        self.quiet_info_add_out("MMU: Radix, Process table: {:#x}, PID: {:d}".format(prtb, pid))

        pgd = self.args.user_specified_pgd
        if self.use_cached_mapping("mappings", prtb=prtb, pid=pid, pgd=pgd or 0):
            return

        # If PID is 0, quadrant 0 is an alias of the kernel.
        targets = [(0, self.LINEAR_BASE)]
        if pid != 0 and pgd is None:
            targets.append((pid, 0))
        for target_pid, base in targets:
            entry, = self.read_be64(prtb + target_pid * 16)
            parsed = self.parse_process_table_entry(entry)
            if parsed is None:
                self.warn_add_out("Invalid process table entry for PID {:d}: {:#x}".format(target_pid, entry))
                continue
            root, bits, shift = parsed
            self.quiet_info_add_out("PID {:d}: root table {:#x}".format(target_pid, root))
            self.walk_book3s64(root, bits, shift, base, 4)
            # Linux gives the same size of the root table to all the entries, and the one of PID 0 is always valid
            # (a kernel thread keeps PIDR of the previous mm, whose entry is cleared once it exits)
            if target_pid == 0 and pgd is not None:
                self.quiet_info_add_out("PGD: {:#x}".format(pgd))
                self.walk_book3s64(pgd, bits, shift, 0, 4)
        self.finish_pagewalk()
        return

    def linear_to_phys(self, vaddr):
        if vaddr >> 60 != 0xc:
            return None
        paddr = vaddr & 0x0fff_ffff_ffff_ffff
        if not self.in_ram(paddr):
            return None
        return paddr

    def find_hash_leaf(self, table, bits, layout, level=0):
        """Follow the first entry of each level down to a PTE and return it, or None if it is not a page table.
        Other data can look like a single table, so all levels are needed."""
        leaf = None
        try:
            entries = self.read_be64(table, 1 << bits)
        except gdb.MemoryError:
            return None
        for entry in entries:
            if entry == 0:
                continue
            if (entry >> 62) & 1:
                if level == 0:
                    return None
                if leaf is None and entry >> 63:
                    leaf = entry
                continue
            if not layout or entry & 0xff or not self.in_ram(entry & self.NLB_MASK):
                return None
            if leaf is None:
                leaf = self.find_hash_leaf(entry & self.NLB_MASK, layout[0], layout[1:], level + 1)
                if leaf is None:
                    return None
        return leaf

    def read_members(self, paddr, size):
        """Read the members of a kernel structure, which may be at the end of the memory."""
        for start, end in self.ram_ranges:
            if start <= paddr < end:
                size = min(size, end - paddr)
        return slice_unpack(self.read_memory(paddr, size), 8)

    def find_current_task(self, paca):
        """paca->__current is followed by paca->kstack, which is in the stack of the task."""
        members = self.read_members(paca, 0x1000)
        for current, kstack in zip(members, members[1:]):
            task = self.linear_to_phys(current)
            if task is None or self.linear_to_phys(kstack) is None:
                continue
            for stack in self.read_members(task, 0x200):
                if self.linear_to_phys(stack) is not None and stack & 0x3fff == 0 and stack <= kstack < stack + 0x1_0000:
                    return task
        return None

    def find_active_mm_pgd(self, task, bits, layout):
        """task->mm is followed by task->active_mm, and mm is NULL if the task is a kernel thread."""
        members = self.read_members(task, 0x2000)
        for mm, active_mm in zip(members, members[1:]):
            mm_phys = self.linear_to_phys(active_mm)
            if mm_phys is None or mm not in (0, active_mm) or task <= mm_phys < task + 0x2000:
                continue
            for pgd in self.read_members(mm_phys, 0x100):
                pgd_phys = self.linear_to_phys(pgd)
                if pgd_phys is not None and pgd_phys & 0x7ff == 0 and self.find_hash_leaf(pgd_phys, bits, layout) is not None:
                    return pgd_phys
        return None

    def find_swapper_pg_dir(self, paca, page_shift, bits, layout):
        """swapper_pg_dir is in the bss of the kernel image, which is just below the PACA, and maps privileged pages."""
        for table in reversed(range(0, min(paca, 0x1000_0000), 1 << page_shift)):
            leaf = self.find_hash_leaf(table, bits, layout)
            if leaf is not None and (leaf >> 3) & 1:
                return table
        return None

    def pagewalk_hash(self):
        self.kern_deny_write = self.kern_deny_read = self.kern_deny_exec = 0

        slb = []
        for esid, vsid in re.findall(r"(?m)^\d+\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)", self.read_tlb_dump()):
            if int(esid, 16) & 0x800_0000: # V
                slb.append((int(esid, 16) & ~0xfff_ffff, int(vsid, 16)))
        self.quiet_info_add_out("MMU: Hash")

        # vmalloc is at 0xd000000000000000 until v5.0
        kernel_base = self.LINEAR_BASE
        if any(esid >> 60 == 0xd for esid, _ in slb):
            kernel_base = 0xd000_0000_0000_0000

        page_shift = 12
        for esid, vsid in slb:
            # The linear map and vmemmap have their own page sizes.
            if esid >> 60 in (0xc, 0xf) and esid >> 48 not in (0xc008, 0xc009, 0xc00a, 0xc00b):
                continue
            if (vsid & 0x110) == 0x110: # L=1, LP=01
                page_shift = 16
        layout = (9, 7, 9) # the sizes of the tables below PGD
        bits = 9
        if page_shift == 16:
            layout = (10, 10, 8)
            bits = 8
        shift = page_shift + sum(layout)

        self.quiet_info_add_out("Page size: {:#x}".format(1 << page_shift))
        paca = self.linear_to_phys(get_register("$sprg1"))
        if paca is None:
            self.warn_add_out("Could not find the PACA (not Linux, or not initialized yet)")
            self.mappings = None
            return

        pgd = self.args.user_specified_pgd
        if pgd is None:
            task = self.find_current_task(paca)
            if task is not None:
                pgd = self.find_active_mm_pgd(task, bits, layout)
        swapper = self.find_swapper_pg_dir(paca, page_shift, bits, layout)
        if pgd is None:
            self.warn_add_out("Could not find the PGD of the current task")
        if swapper is None:
            self.warn_add_out("Could not find swapper_pg_dir")

        if self.use_cached_mapping("mappings", pgd=pgd or 0, swapper=swapper or 0):
            return

        if pgd is not None and pgd != swapper:
            self.quiet_info_add_out("PGD: {:#x}".format(pgd))
            self.walk_book3s64(pgd, bits, shift, 0, 4, layout)
        if swapper is not None:
            self.quiet_info_add_out("swapper_pg_dir: {:#x}".format(swapper))
            self.walk_book3s64(swapper, bits, shift, kernel_base, 4, layout)

        # The linear map is bolted to the hash table without page tables.
        for start, end in self.ram_ranges:
            self.PTE.append(PageTable.Entry(self.LINEAR_BASE + start, start, end - start, 1, "KERN/??? LINEAR"))
        self.finish_pagewalk()

        pc = runtime.current_arch.pc
        if pc >> 60 == 0 and not any(entry.vaddr <= pc < entry.vaddr + entry.total_size for entry in self.PTE):
            self.warn_add_out("$pc is not found in the page tables (unsupported layout?)")
        return

    def run_move_from(self, insns):
        """Run the instructions like `mfspr r0, X`, each with its own target register, and return the values."""
        codes = []
        for i, insn in enumerate(insns):
            codes.append((insn | ((i + 3) << 21)).to_bytes(4, "little"))
        ret = ExecAsm(codes, step=len(codes)).exec_code(check_complete=True)
        if ret is None:
            return None
        return [ret["reg"]["$r{:d}".format(i + 3)] for i in range(len(insns))]

    def read_book3s32_registers(self):
        """Segment registers are not in the registers of gdb, and BAT registers are always 0 in them.
        Must be called in virtual memory mode, unlike pagewalk().
        These instructions are privileged, so MSR.PR is cleared while running them."""
        self.segment_registers = None
        self.bat_registers = {}
        if get_register("$ibat0u") is None:
            return
        msr = get_register("$msr")
        is_user = (msr >> 14) & 1
        if is_user:
            gdb.execute("set $msr = {:#x}".format(msr & ~(1 << 14)), to_string=True)
        try:
            self.segment_registers = self.run_move_from([0x7c00_04a6 | (i << 16) for i in range(16)]) # mfsr
            # IBATn at 528, DBATn at 536, and IBATn at 560, DBATn at 568 if n >= 4
            for kind, low, high in (("i", 528, 560), ("d", 536, 568)):
                sprs = {}
                for i in range(8):
                    if get_register("${:s}bat{:d}u".format(kind, i)) is None:
                        break
                    if i < 4:
                        sprs[i] = low + i * 2
                    else:
                        sprs[i] = high + (i - 4) * 2
                insns = []
                for spr in sprs.values():
                    for n in (spr, spr + 1):
                        insns.append(0x7c00_02a6 | ((n & 0x1f) << 16) | ((n >> 5) << 11)) # mfspr
                values = self.run_move_from(insns)
                if values is not None:
                    for position, i in enumerate(sprs):
                        self.bat_registers[(kind, i)] = values[position * 2:position * 2 + 2]
        finally:
            if is_user:
                gdb.execute("set $msr = {:#x}".format(msr), to_string=True)
        return

    def format_flags_book3s32(self, user_perm, kern_perm, extra):
        flags = []
        if user_perm != "---":
            flags.append("USER/" + user_perm)
        flags.append("KERN/" + kern_perm)
        if not self.args.simple:
            flags += extra
        return " ".join(flags)

    def add_bat_entries(self):
        bats = {}
        for (kind, _), (upper, lower) in self.bat_registers.items():
            vs, vp = (upper >> 1) & 1, upper & 1
            if not vs and not vp:
                continue
            block = (upper >> 2) & 0x7ff
            va = upper & 0xfffe_0000 & ~(block << 17)
            pa = lower & 0xfffe_0000 & ~(block << 17)
            size = (block + 1) << 17
            pp = lower & 0b11
            perm = set()
            if pp:
                perm.add("R")
                if kind == "d" and pp == 2:
                    perm.add("W")
                if kind == "i":
                    perm.add("X")
            bat = bats.setdefault((va, pa, size), {"user": set(), "kern": set(), "wimg": 0})
            if vs:
                bat["kern"] |= perm
            if vp:
                bat["user"] |= perm
            bat["wimg"] |= (lower >> 3) & 0xf

        def to_str(perm):
            return "".join(c if c in perm else "-" for c in "RWX")

        for (va, pa, size), bat in sorted(bats.items()):
            extra = ["BAT", "WIMG={:04b}".format(bat["wimg"])]
            flags = self.format_flags_book3s32(to_str(bat["user"]), to_str(bat["kern"]), extra)
            self.PTE.append(PageTable.Entry(va, pa, size, 1, flags))
        return

    def walk_book3s32_htab(self, htab, groups):
        def perm_of(key, pp, can_execute):
            if key == 0:
                perm = ["RW", "RW", "RW", "R-"][pp]
            else:
                perm = ["--", "R-", "RW", "R-"][pp]
            if can_execute and perm[0] == "R":
                return perm + "X"
            return perm + "-"

        segments = {}
        for i, sr in enumerate(self.segment_registers):
            if sr >> 31 == 0: # T
                segments.setdefault(sr & 0xff_ffff, []).append((i, sr))

        words = struct.unpack(">{:d}I".format(groups * 16), self.read_memory(htab, groups * 64))
        for i in range(0, len(words), 2):
            word0, word1 = words[i], words[i + 1]
            if word0 >> 31 == 0: # V
                continue
            vsid = (word0 >> 7) & 0xff_ffff
            if vsid not in segments: # another process
                continue
            group = i // 16
            if (word0 >> 6) & 1: # H
                group = ~group & (groups - 1)
            page_index = ((word0 & 0x3f) << 10) | ((group ^ vsid) & 0x3ff)
            pp = word1 & 0b11
            wimg = (word1 >> 3) & 0xf
            extra = []
            if (word1 >> 8) & 1:
                extra.append("ACCESSED")
            if (word1 >> 7) & 1:
                extra.append("DIRTY")
            extra.append("WIMG={:04b}".format(wimg))
            for segment, sr in segments[vsid]:
                can_execute = ((sr >> 28) & 1) == 0 and (wimg & 1) == 0 # N, G
                kern_perm = perm_of((sr >> 30) & 1, pp, can_execute)
                user_perm = perm_of((sr >> 29) & 1, pp, can_execute)
                flags = self.format_flags_book3s32(user_perm, kern_perm, extra)
                va = (segment << 28) | (page_index << 12)
                self.add_leaf(1, htab + i * 4, (word0 << 32) | word1, va, word1 & 0xffff_f000, 0x1000, flags)
        return

    def walk_book3s32_pgd(self, pgd):
        """Walk the 2-level page tables of Linux, which the hash table caches (the 64-bit PTE is unsupported).
        Linux clears Kp of the segments of the user since v5.2. Before it, Kp is set on all of them,
        and _PAGE_USER tells the user instead, whose bit is _PAGE_READ since v6.9."""
        user_segments = [i for i, sr in enumerate(self.segment_registers) if (sr >> 29) & 1 == 0] # Kp
        no_exec_segments = [i for i, sr in enumerate(self.segment_registers) if (sr >> 28) & 1] # N
        try:
            pgd_entries = struct.unpack(">1024I", self.read_memory(pgd, 0x1000))
        except gdb.MemoryError:
            return
        leaves = []
        for i, pde in enumerate(pgd_entries):
            # a PGD entry is the physical address of the PTE table
            if pde == 0 or pde & 0xfff or not self.in_ram(pde):
                continue
            va = i << 22
            self.add_level_line(2, pgd + i * 4, pde, va, va + 0x40_0000, "TABLE")
            try:
                ptes = struct.unpack(">1024I", self.read_memory(pde, 0x1000))
            except gdb.MemoryError:
                continue
            for j, pte in enumerate(ptes):
                if pte & 1 == 0: # _PAGE_PRESENT
                    continue
                leaves.append((pde + j * 4, pte, va | (j << 12)))

        # _PAGE_EXEC (0x200) is unused before v5.4, where the segment (SR.N) and the guarded page (WIMG.G) decide it
        has_exec_bit = any(pte & 0x200 for _, pte, _ in leaves)
        for addr, pte, page_va in leaves:
            if user_segments:
                is_user = page_va >> 28 in user_segments
            else:
                is_user = (pte >> 2) & 1 # _PAGE_USER
            if has_exec_bit:
                executable = (pte >> 9) & 1 # _PAGE_EXEC
            else:
                executable = page_va >> 28 not in no_exec_segments and not pte & 0x8
            kern_perm = "R" + ["-", "W"][(pte >> 10) & 1] + ["-", "X"][executable] # _PAGE_RW
            # hash_page requires _PAGE_USER (_PAGE_READ since v6.9) for an address of the user, which PROT_NONE does not have
            if user_segments and is_user and not (pte >> 2) & 1:
                kern_perm = "---"
            user_perm = "---"
            if is_user:
                user_perm = kern_perm
            extra = []
            if pte & 0x100:
                extra.append("ACCESSED")
            if pte & 0x80:
                extra.append("DIRTY")
            extra.append("WIMG={:04b}".format((pte >> 3) & 0xf))
            flags = self.format_flags_book3s32(user_perm, kern_perm, extra)
            self.add_leaf(1, addr, pte, page_va, pte & 0xffff_f000, 0x1000, flags)
        return

    def pagewalk_book3s32(self):
        if self.segment_registers is None:
            self.err_add_out("Could not read segment registers")
            self.mappings = None
            return
        sdr1 = get_register("$sdr1")
        htab = sdr1 & 0xffff_0000
        groups = ((sdr1 & 0x1ff) + 1) << 10
        self.quiet_info_add_out("MMU: Book3S 32-bit, SDR1: {:#x} (HTAB: {:#x}, Size: {:#x})".format(sdr1, htab, groups * 64))
        for i, sr in enumerate(self.segment_registers):
            self.quiet_info_add_out("SR{:<2d}: {:#010x}".format(i, sr))

        pgd = self.args.user_specified_pgd
        srs = " ".join("{:x}".format(sr) for sr in self.segment_registers)
        if self.use_cached_mapping("mappings", sdr1=sdr1, sr=srs, pgd=pgd or 0):
            return

        self.add_bat_entries()
        if pgd is not None:
            self.quiet_info_add_out("PGD: {:#x}".format(pgd))
            self.walk_book3s32_pgd(pgd)
        elif htab:
            self.walk_book3s32_htab(htab, groups)
        self.finish_pagewalk()
        return

    def parse_booke_tlb(self):
        """Return valid TLB entries of the current address space as a list of dict."""
        units = {"K": 10, "M": 20, "G": 30, "T": 40}
        pids = [0]
        for name in ("$pid", "$pid1", "$pid2"):
            value = get_register(name)
            if value is not None:
                pids.append(value)
        address_space = (get_register("$msr") >> 4) & 1 # DS

        def make_entry(va, pa, size, tid):
            size = int(size[:-1]) << units[size[-1].upper()]
            return {"va": int(va, 16), "pa": int(pa, 16), "size": size, "tid": int(tid)}

        tlb = []
        output = self.read_tlb_dump()
        # e500: 0x00000000c0000000 0x0000000000000000  64M 0     0  SRWX U--- --M-- U----
        for va, pa, size, tid, ts, sv, us, attr in re.findall(
            r"(?m)^(0x\w+) (0x\w+) +(\d+[KMGT]) (\d+) +(\d) +S(...) U(...) (.....) ", output,
        ):
            if int(tid) in pids and int(ts) == address_space:
                entry = make_entry(va, pa, size, tid)
                entry.update(kern=sv, user=us, attr=attr)
                tlb.append(entry)
        # 44x: 0x00000000c0000000 0x0000000000000000 256M 0     0000007e 00000000
        for va, pa, size, tid, prot, _ in re.findall(
            r"(?m)^(0x\w+) (0x\w+) +(\d+[kMG]) (\d+) +([0-9a-f]{8}) ([0-9a-f]{8})\r?$", output,
        ):
            if int(tid) in pids:
                entry = make_entry(va, pa, size, tid)
                # PAGE_READ, PAGE_WRITE, PAGE_EXEC: the high nibble is for the kernel, the low nibble is for the user
                prot = int(prot, 16)
                entry.update(
                    kern="".join(c if (prot >> (4 + i)) & 1 else "-" for i, c in enumerate("RWX")),
                    user="".join(c if (prot >> i) & 1 else "-" for i, c in enumerate("RWX")),
                    attr="",
                )
                tlb.append(entry)
        return tlb

    def booke_to_phys(self, vaddr):
        """Page tables hold virtual addresses, and the kernel maps them with bolted TLB entries."""
        for entry in self.tlb:
            if entry["va"] <= vaddr < entry["va"] + entry["size"]:
                return entry["pa"] + vaddr - entry["va"]
        return None

    def parse_booke_tlb_handler(self):
        """Read the layout of Linux page tables from the code of the data TLB error handler, like:
            lis     r11, PAGE_OFFSET@h
            cmplw   cr5, r13, r11
            blt     cr5, 3f
            lis     r11, swapper_pg_dir@h
            ori     r11, r11, swapper_pg_dir@l
            ...
        3:  mfspr   r11, SPRN_SPRG_THREAD
            lwz     r11, PGDIR(r11)
        4:  rlwinm  r12, r13, 14, 18, 28    # the offset in PGD
            ...
            rlwimi  r12, r13, 23, 20, 28    # the offset in PTE table
        Return a dict, or None if the code is not like this."""
        vector = (get_register("$ivpr") & 0xffff_0000) | (get_register("$ivor13") & 0xfff0)
        paddr = self.booke_to_phys(vector)
        if paddr is None:
            return None
        try:
            words = struct.unpack(">64I", self.read_memory(paddr, 0x100))
        except gdb.MemoryError:
            return None

        lis = {}
        info_dict = {}
        thread_reg = None
        for insn in words:
            op = insn >> 26
            rt = (insn >> 21) & 0x1f
            ra = (insn >> 16) & 0x1f
            imm = insn & 0xffff
            if op == 15 and ra == 0: # lis
                lis[rt] = imm << 16
            elif op == 31 and ((insn >> 1) & 0x3ff) == 32 and (insn >> 11) & 0x1f in lis: # cmplw
                info_dict.setdefault("page_offset", lis[(insn >> 11) & 0x1f])
            elif op == 24 and rt == ra and rt in lis and "page_offset" in info_dict: # ori
                info_dict.setdefault("swapper", lis[rt] | imm)
            elif op == 14 and ra == 0: # li
                info_dict.setdefault("required_bits", imm)
            elif op == 31 and ((insn >> 1) & 0x3ff) == 339: # mfspr
                if ((insn >> 16) & 0x1f) | (((insn >> 11) & 0x1f) << 5) in (259, 275): # SPRG3
                    thread_reg = rt
            elif op == 32 and rt == ra and rt == thread_reg: # lwz
                info_dict.setdefault("pgdir_offset", imm)
            elif op in (20, 21): # rlwimi, rlwinm
                shift = (insn >> 11) & 0x1f
                mask_begin = (insn >> 6) & 0x1f
                mask_end = (insn >> 1) & 0x1f
                # A single bit is the permission to check. Only an index has a width.
                if shift and mask_end in (28, 29) and mask_begin < mask_end:
                    entry_size = 1 << (31 - mask_end)
                    target = 32 - shift + {4: 2, 8: 3}[entry_size]
                    if "pgdir_shift" not in info_dict:
                        info_dict["pgdir_shift"] = target
                        info_dict["pgd_entry_size"] = entry_size
                    elif "page_shift" not in info_dict:
                        info_dict["page_shift"] = target
                        info_dict["pte_entry_size"] = entry_size
                        break
        for key in ("page_offset", "swapper", "pgdir_offset", "page_shift"):
            if key not in info_dict:
                return None
        if info_dict["swapper"] < info_dict["page_offset"]:
            return None
        return info_dict

    def format_flags_booke(self, pte, va):
        """The format of PTE depends on the CPU and the version of the kernel."""
        is_user_range = va < self.handler["page_offset"]
        flag_info_key = (pte & 0xff_ffff, is_user_range)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        def to_perm(r, w, e):
            return ["-", "R"][bool(r)] + ["-", "W"][bool(w)] + ["-", "X"][bool(e)]

        if not self.is_e500:
            if self.handler.get("required_bits", 0) & 0x40: # the position of _PAGE_ACCESSED since _PAGE_READ was added
                kern = to_perm(pte & 8, pte & 2, pte & 4)
                user = "---"
                if is_user_range:
                    user = kern
                accessed = pte & 0x40
            else:
                kern = to_perm(1, pte & 2, pte & 4)
                user = "---"
                if pte & 0x40:
                    user = kern
                accessed = pte & 8
            dirty = pte & 0x10
            attr = (pte >> 7) & 0x1f
        elif self.handler["pte_entry_size"] == 8:
            kern = to_perm(pte & 4, pte & 0x10, pte & 0x40)
            user = to_perm(pte & 8, pte & 0x20, pte & 0x80)
            accessed = pte & 0x4_0000
            dirty = pte & 0x1000
            attr = (pte >> 19) & 0x1f
        else:
            kern = to_perm(1, pte & 4, pte & 0x10)
            user = "---"
            if pte & 2:
                user = kern
            accessed = pte & 0x20
            dirty = pte & 8
            attr = (pte >> 6) & 0x1f

        flags = []
        if user != "---":
            flags.append("USER/" + user)
        flags.append("KERN/" + kern)
        if not self.args.simple:
            if accessed:
                flags.append("ACCESSED")
            if dirty:
                flags.append("DIRTY")
            flags.append("WIMGE={:05b}".format(attr))

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def walk_booke(self, pgd_paddr, start, end):
        handler = self.handler
        shift = handler["pgdir_shift"]
        pgd_size = handler["pgd_entry_size"]
        pte_size = handler["pte_entry_size"]
        page_size = 1 << handler["page_shift"]
        pte_count = 1 << (shift - handler["page_shift"])
        is_bap = self.is_e500 and pte_size == 8
        for i in range(start, end):
            addr = pgd_paddr + i * pgd_size
            entry = int.from_bytes(self.read_memory(addr, pgd_size), "big")
            if entry & 0xffff_ffff == 0:
                continue
            va = i << shift
            if is_bap and entry & 0xf00: # huge page
                self.add_booke_leaf(2, addr, entry, va)
                continue
            table = self.booke_to_phys(entry & 0xffff_f800)
            if table is None:
                continue
            self.add_level_line(2, addr, entry, va, va + (1 << shift), "TABLE")
            data = self.read_memory(table, pte_count * pte_size)
            for j in range(pte_count):
                pte = int.from_bytes(data[j * pte_size:(j + 1) * pte_size], "big")
                if pte & 1:
                    self.add_booke_leaf(1, table + j * pte_size, pte, va + j * page_size)
        return

    def add_booke_leaf(self, level, addr, pte, va):
        handler = self.handler
        page_shift = handler["page_shift"]
        size = 1 << page_shift
        rpn_shift = page_shift
        if self.is_e500 and handler["pte_entry_size"] == 8:
            rpn_shift = 24
            tsize = (pte >> 8) & 0xf
            # 6.6 and before have 2^n KB (_PAGE_PSIZE_4K is 0x200) and later 4^n KB (_PAGE_TSIZE_4K is 0x100).
            # Almost all PTEs are 4KB, so the first one tells the encoding.
            if self.e500_tsize_4k is None:
                self.e500_tsize_4k = tsize
            if self.e500_tsize_4k == 2:
                size = 1 << (tsize + 10)
            else:
                size = 1 << (tsize * 2 + 10)
        # All PTEs of a huge page are the same
        if va & (size - 1):
            return
        paddr = (pte >> rpn_shift) << page_shift
        self.add_leaf(level, addr, pte, va, paddr, size, self.format_flags_booke(pte, va))
        return

    def pagewalk_booke(self):
        self.is_e500 = get_register("$mas0") is not None
        self.e500_tsize_4k = None
        pgd = self.args.user_specified_pgd
        self.tlb = self.parse_booke_tlb()
        self.handler = self.parse_booke_tlb_handler()
        self.quiet_info_add_out("MMU: Book E, PID: {:#x}, TLB entries: {:d}".format(get_register("$pid"), len(self.tlb)))
        if self.handler is None:
            self.warn_add_out("The data TLB error handler is unsupported, so only the TLB is shown (not Linux?)")
        elif self.use_cached_mapping("mappings", pid=get_register("$pid"), sprg3=get_register("$sprg3"), pgd=pgd or 0):
            return

        if self.handler is not None:
            shift = self.handler["pgdir_shift"]
            split = self.handler["page_offset"] >> shift
            swapper = self.booke_to_phys(self.handler["swapper"])
            pgdir = pgd
            thread = self.booke_to_phys(get_register("$sprg3"))
            if pgd is None and thread is not None:
                pgdir, = struct.unpack(">I", self.read_memory(thread + self.handler["pgdir_offset"], 4))
                pgd = self.booke_to_phys(pgdir)
            self.quiet_info_add_out("swapper_pg_dir: {:#x}, Page size: {:#x}".format(
                self.handler["swapper"], 1 << self.handler["page_shift"],
            ))
            if pgd is not None and pgd != swapper:
                self.quiet_info_add_out("PGD: {:#x}".format(pgdir))
                self.walk_booke(pgd, 0, split)
            if swapper is not None:
                self.walk_booke(swapper, split, 1 << (32 - shift))

        # The kernel maps the lowmem with bolted TLB entries without page tables
        for entry in self.tlb:
            if any(leaf.contains_virtual(entry["va"]) for leaf in self.PTE):
                continue
            flags = []
            if entry["user"] != "---":
                flags.append("USER/" + entry["user"])
            flags.append("KERN/" + entry["kern"])
            flags.append("TLB")
            if not self.args.simple and entry["attr"]:
                flags.append("WIMGE={:s}".format(entry["attr"]))
            self.PTE.append(PageTable.Entry(entry["va"], entry["pa"], entry["size"], 1, " ".join(flags)))
        self.finish_pagewalk()
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        self.PTE = []
        self.level_lines = {}
        self.level_counts = {}
        self.flags_strings_cache = {}
        regions = QemuMonitor.get_mtree_regions("memory")
        self.ram_ranges = [(start, end) for start, end, attr, _ in regions if attr.endswith("ram")]

        if get_register("$ibat0u") is not None:
            self.pagewalk_book3s32()
        elif get_register("$mas0") is not None or get_register("$mmucr") is not None:
            self.pagewalk_booke()
        elif get_register("$ptcr") is not None and (get_register("$lpcr") >> 20) & 1: # HR
            self.pagewalk_radix()
        elif get_register("$sprg1") is not None and runtime.current_arch.ptrsize == 8:
            self.pagewalk_hash()
        else:
            self.err_add_out("Unsupported MMU")
            return

        self.flags_strings_cache = {}
        self.save_mapping_cache()
        self.make_out(self.mappings)
        return

class PageTableS390x(PageTable):
    """Dump pagetable for s390x.
    An entry does not tell whether it is for the user or for the kernel, but each address space has its own tables.
    Linux runs in the home space (CR13), and the user runs in the primary space (CR1).
    While running in the kernel, the tables of the user may be only in the lowcore, so all of them are walked.
    """

    mapping_cache_fields = ("mappings",)

    # Level 5-3 are region tables, level 2 is a segment table, and level 1 is a page table.
    SHIFTS = {5: 53, 4: 42, 3: 31, 2: 20, 1: 12}

    def read_be64(self, paddr, count):
        return struct.unpack(">{:d}Q".format(count), self.read_memory(paddr, count * 8))

    def real_to_absolute(self, real):
        """A PTE has a real address, whose first two pages are swapped with those at the prefix."""
        if real < 0x2000:
            return real + self.prefix
        if self.prefix <= real < self.prefix + 0x2000:
            return real - self.prefix
        return real

    def find_user_asce(self, home):
        """In the lowcore of Linux, user_asce follows kernel_asce, whose offset depends on the version."""
        members = self.read_be64(self.prefix + 0x300, 32)
        for kernel_asce, user_asce in zip(members, members[1:]):
            if kernel_asce == home:
                return user_asce
        return None

    def format_flags(self, protect, noexec):
        perm = "R"
        perm += ["W", "-"][protect]
        perm += ["X", "-"][noexec]
        if self.is_secondary:
            return "USER/{:s} KERN/--- SECONDARY".format(perm)
        if self.is_user:
            return "USER/{:s} KERN/---".format(perm)
        return "KERN/{:s}".format(perm)

    def walk(self, table, level, first, last, va, protect):
        """Walk the entries from `first` to `last` of the table."""
        try:
            entries = self.read_be64(table + first * 8, last - first + 1)
        except gdb.MemoryError:
            return
        shift = self.SHIFTS[level]
        size = 1 << shift
        for i, entry in enumerate(entries, first):
            addr = table + i * 8
            new_va = va | (i << shift)
            new_protect = (entry >> 9) & 1
            noexec = self.iep & (entry >> 8) & 1

            if level == 1:
                if entry & 0xc00: # invalid, or bit 52 which must be 0
                    continue
                flags = self.format_flags(protect | new_protect, noexec)
                self.add_leaf(level, addr, entry, new_va, self.real_to_absolute(entry & ~0xfff), size, flags)
                continue

            if entry & 0x20 or (entry >> 2) & 0b11 != level - 2: # I, TT
                continue
            if level > 2 and not self.edat1: # P of region tables needs EDAT-1
                new_protect = 0
            new_protect |= protect
            if self.edat1 and level <= 3 and entry & 0x400: # FC
                flags = self.format_flags(new_protect, noexec)
                self.add_leaf(level, addr, entry, new_va, entry & ~(size - 1), size, flags)
                continue

            self.add_level_line(level, addr, entry, new_va, new_va + size, "TABLE")
            if level == 2:
                self.walk(entry & ~0x7ff, 1, 0, 255, new_va, new_protect)
            else:
                # TF and TL tell the part of the table that exists, in units of 4KB
                next_first = ((entry >> 6) & 0b11) << 9
                next_last = ((entry & 0b11) << 9) | 0x1ff
                self.walk(entry & ~0xfff, level - 1, next_first, next_last, new_va, new_protect)
        return

    def pagewalk_space(self, asce):
        self.PTE = []
        self.level_lines = {}
        self.level_counts = {}
        self.mappings = []
        if asce & 0x20: # R
            self.quiet_info_add_out("Real space designation (the virtual address is used as the real address)")
            return
        # DT is 0 for a segment table, and 1-3 for a region table.
        self.walk(asce & ~0xfff, ((asce >> 2) & 0b11) + 2, 0, ((asce & 0b11) << 9) | 0x1ff, 0, 0)
        self.finish_pagewalk()
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        pswm = get_register("$pswm")
        cr0 = get_register("$cr0")
        cr1 = get_register("$cr1")
        cr7 = get_register("$cr7")
        cr13 = get_register("$cr13")
        self.prefix = get_register("$prefix")
        if None in (pswm, cr0, cr1, cr7, cr13, self.prefix):
            self.err_add_out("Failed to read the control registers")
            return
        self.edat1 = (cr0 >> 23) & 1
        self.iep = (cr0 >> 20) & 1
        self.quiet_info_add_out("pswm: {:#018x}, cr0: {:#018x}, prefix: {:#x}".format(pswm, cr0, self.prefix))

        if self.args.user_specified_asce is not None:
            # only the specified space is walked, since the home space maps all the memory by 4KB without EDAT (TCG)
            user_asce = self.args.user_specified_asce
            candidates = (("Specified", user_asce),)
        else:
            user_asce = self.find_user_asce(cr13)
            candidates = (("Home", cr13), ("Primary", cr1), ("Secondary", cr7), ("user_asce", user_asce))
        spaces = {}
        for name, asce in candidates:
            if asce:
                spaces.setdefault(asce, []).append(name)

        if not self.use_cached_mapping("mappings", cr1=cr1, cr7=cr7, cr13=cr13, user_asce=user_asce or 0):
            mappings = []
            for asce, names in spaces.items():
                self.quiet_add_out(titlify("{:s}: {:#x}".format(", ".join(names), asce)))
                self.is_user = asce != cr13
                # It is not visible from the primary space. Old Linux keeps a page for vdso at VA 0 here.
                self.is_secondary = names == ["Secondary"]
                self.pagewalk_space(asce)
                # The address spaces overlap, so the pages of each are merged separately.
                mappings += self.mappings
            self.mappings = sorted(mappings)

        self.save_mapping_cache()
        self.make_out(self.mappings)
        return

class PageTableLoongarch(PageTable):
    """Dump pagetable for loongarch64.
    The gdbstub does not have CSRs, so they are read from the monitor.
    PWCL and PWCH tell the layout of the tables. PGDL is for the lower half of the addresses, and PGDH is for the upper half.
    The entries of the directories have no valid bit. Linux links the unused ones to the same invalid_*_table.
    Only the bits that the CPU uses are looked at, so what depends on the OS is not shown.
    """

    mapping_cache_fields = ("mappings",)

    PA_MASK = 0xffff_ffff_ffff
    VA_SIGN_BIT = 47 # VALEN - 1
    MAT_NAMES = {0: "SUC", 1: "CC", 2: "WUC"}

    def parse_csrs(self, output):
        names = "CRMD|ASID|PGDL|PGDH|PWCL|PWCH|DMW[0-3]"
        return {name: int(value, 16) for name, value in re.findall(r"\b({:s})\s+([0-9a-f]+)\b".format(names), output)}

    def parse_layout(self, pwcl, pwch):
        """Return (shift, width) of the levels in use, from the top to the page table."""
        levels = [
            ((pwch >> 12) & 0x3f, (pwch >> 18) & 0x3f), # Dir4
            (pwch & 0x3f, (pwch >> 6) & 0x3f), # Dir3
            ((pwcl >> 20) & 0x1f, (pwcl >> 25) & 0x1f), # Dir2
            ((pwcl >> 10) & 0x1f, (pwcl >> 15) & 0x1f), # Dir1
            (pwcl & 0x1f, (pwcl >> 5) & 0x1f), # PT
        ]
        return [(shift, width) for shift, width in levels if width]

    def format_access(self, perm, plv_mask):
        """USER is PLV3 and KERN is PLV0. Linux uses only them."""
        flags = []
        if plv_mask & 0b1000:
            flags.append("USER/" + perm)
        elif plv_mask & 0b0100:
            flags.append("PLV2/" + perm)
        elif plv_mask & 0b0010:
            flags.append("PLV1/" + perm)
        if plv_mask & 0b0001:
            flags.append("KERN/" + perm)
        else:
            flags.append("KERN/---")
        return flags

    def format_mat(self, mat):
        return "MAT={:s}".format(self.MAT_NAMES.get(mat, str(mat)))

    def format_flags(self, entry, is_huge):
        perm = ""
        perm += ["R", "-"][(entry >> 61) & 1] # NR
        perm += ["-", "W"][(entry >> self.write_shift) & 1]
        perm += ["X", "-"][(entry >> 62) & 1] # NX
        plv = (entry >> 2) & 0b11
        if entry >> 63: # RPLV
            plv_mask = 1 << plv
        else:
            plv_mask = (2 << plv) - 1
        flags = self.format_access(perm, plv_mask)
        if not self.args.simple:
            # Without the hardware page table walker, V and D are what P and W are with it.
            if self.hptw and entry & 0b01:
                flags.append("ACCESSED")
            if self.hptw and entry & 0b10:
                flags.append("DIRTY")
            if (is_huge and (entry >> 12) & 1) or (not is_huge and (entry >> 6) & 1):
                flags.append("GLOBAL")
            if is_huge:
                flags.append("HUGE")
            flags.append(self.format_mat((entry >> 4) & 0b11))
        return " ".join(flags)

    def is_aliased_table(self, entries, level):
        """The KASAN shadow maps the same page with all the entries of the tables, which makes millions of pages.
        Only the pages are compared, because the unused entries of the directories also link to the same table."""
        if len(set(entries)) != 1 or not (level == 1 or entries[0] & 0x40):
            return False
        return (entries[0] >> self.present_shift) & 1 == 1

    def walk(self, table, depth, first, last, va):
        """Return the number of the pages under the entries from `first` to `last` of the table.
        An empty table is read only once, because the unused entries link to the same table."""
        if (table, depth) in self.empty_tables:
            return 0
        shift, _ = self.levels[depth]
        size = 1 << shift
        level = len(self.levels) - depth
        va_start = va | (first << shift)
        va_end = (va | (last << shift)) + size
        is_traced = any(va_start <= address < va_end for address in self.args.trace)
        if table in self.aliased_tables and not is_traced:
            self.aliased_count += 1
            return 0
        try:
            data = self.read_memory(table + first * 8, (last - first + 1) * 8)
        except gdb.MemoryError:
            return 0
        entries = struct.unpack("<{:d}Q".format(last - first + 1), data)
        if not self.args.include_aliased_pages and not is_traced and self.is_aliased_table(entries, level):
            self.aliased_tables.add(table)
            self.aliased_count += 1
            return 0
        aliased_count = self.aliased_count
        found = 0
        for i, entry in enumerate(entries, first):
            new_va = va | (i << shift)
            addr = table + i * 8
            if level == 1 or entry & 0x40: # HUGE, which is G at the last level
                if (entry >> self.present_shift) & 1:
                    flags = self.format_flags(entry, level > 1)
                    self.add_leaf(level, addr, entry, new_va, entry & self.PA_MASK & ~(size - 1), size, flags)
                    found += 1
            elif entry:
                # The CPU does not clear the low bits, and a small table is not always page-aligned.
                _, width = self.levels[depth + 1]
                below = self.walk(entry & self.PA_MASK, depth + 1, 0, (1 << width) - 1, new_va)
                if below:
                    self.add_level_line(level, addr, entry, new_va, new_va + size, "TABLE")
                    found += below
        # the range of the top level is partial, and the aliased tables below may be traced
        if depth and found == 0 and aliased_count == self.aliased_count:
            self.empty_tables.add((table, depth))
        return found

    def pagewalk_tables(self, pgdl, pgdh):
        if not self.levels:
            return
        shift, width = self.levels[0]
        count = 1 << width
        half = 1 << self.VA_SIGN_BIT
        if pgdl & self.PA_MASK:
            self.walk(pgdl & self.PA_MASK & ~0xfff, 0, 0, min(count, half >> shift) - 1, 0)
        if pgdh & self.PA_MASK:
            # A table wider than the addresses is indexed with the sign-extended bits. A narrower one ignores the bits above it.
            top = max(shift + width, self.VA_SIGN_BIT)
            va = ((1 << 64) - 1) & (-1 << top)
            self.walk(pgdh & self.PA_MASK & ~0xfff, 0, ((1 << top) - half) >> shift, count - 1, va)
        return

    def add_direct_mapping_windows(self, csrs):
        for i in range(4):
            dmw = csrs["DMW{:d}".format(i)]
            if dmw & 0b1111 == 0:
                continue
            flags = self.format_access("RWX", dmw & 0b1111)
            flags.append("DMW{:d}".format(i))
            if not self.args.simple:
                flags.append(self.format_mat((dmw >> 4) & 0b11))
            self.PTE.append(PageTable.Entry(dmw & (0xf << 60), 0, self.PA_MASK + 1, 1, " ".join(flags)))
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        csrs = self.parse_csrs(self.execute_monitor("info registers"))
        if len(csrs) != 10:
            self.err_add_out("Failed to read the CSRs")
            return
        crmd, pgdl, pgdh, pwcl, pwch = (csrs[name] for name in ("CRMD", "PGDL", "PGDH", "PWCL", "PWCH"))
        if self.args.user_specified_pgdl is not None:
            pgdl = self.args.user_specified_pgdl
        self.quiet_info_add_out("CRMD: {:#x}, ASID: {:#x}, PWCL: {:#x}, PWCH: {:#x}".format(crmd, csrs["ASID"], pwcl, pwch))
        self.quiet_info_add_out("PGDL: {:#x}, PGDH: {:#x}".format(pgdl, pgdh))
        if crmd & 0b1_1000 == 0b0_1000: # DA and not PG
            self.quiet_info_add_out("Direct address translation mode (the virtual address is used as the physical address)")
            self.make_out([])
            return

        self.levels = self.parse_layout(pwcl, pwch)
        self.quiet_info_add_out("Page size: {:#x}, Levels: {:d}".format(1 << (pwcl & 0x1f), len(self.levels)))
        self.hptw = (pwch >> 24) & 1
        self.present_shift = 0 # V
        self.write_shift = 1 # D
        if self.hptw:
            self.present_shift = 7 # P
            self.write_shift = 8 # W

        if not self.use_cached_mapping("mappings", pgdl=pgdl, pgdh=pgdh, pwcl=pwcl, pwch=pwch):
            self.PTE = []
            self.level_lines = {}
            self.level_counts = {}
            self.empty_tables = set()
            self.aliased_tables = set()
            self.aliased_count = 0
            self.pagewalk_tables(pgdl, pgdh)
            self.add_direct_mapping_windows(csrs)
            self.quiet_info_add_out("Aliased tables (skipped): {:d}".format(len(self.aliased_tables)))
            self.finish_pagewalk()

        self.save_mapping_cache()
        self.make_out(self.mappings)
        return

class PageTableSparc32(PageTable):
    """Dump pagetable for sparc32 (SPARC Reference MMU).
    The gdbstub does not have the MMU registers, so they are read with `lda` on the guest.
    `monitor info tlb` also shows them, but it sets R of all the PTEs of the context while it shows the mappings.
    Only the tables of the current context are walked.
    """

    mapping_cache_fields = ("mappings",)

    # Level 4 is the entry of the context table, and level 3-1 are the tables of 256, 64 and 64 entries.
    SHIFTS = {4: 32, 3: 24, 2: 18, 1: 12}
    COUNTS = {3: 256, 2: 64, 1: 64}
    # (user, supervisor) for each ACC
    PERMS = [
        ("R--", "R--"), ("RW-", "RW-"), ("R-X", "R-X"), ("RWX", "RWX"),
        ("--X", "--X"), ("R--", "RW-"), ("---", "R-X"), ("---", "RWX"),
    ]

    def read_mmu_registers(self):
        """Read the control, the context table pointer and the context registers at 0x000, 0x100 and 0x200 of ASI 4.
        Must be called in virtual memory mode, unlike pagewalk().
        `lda` is privileged, so PSR.S is set while running it. PSR.ET is cleared not to take an interrupt,
        whose handler would take the user mode for the kernel mode."""
        self.mmu_registers = None
        psr = get_register("$psr")
        gdb.execute("set $psr = {:#x}".format((psr | 0x80) & ~0x20), to_string=True)
        try:
            insns = [
                0xc480_0080, # lda [%g0] 4, %g2
                0x8210_2100, # mov 0x100, %g1
                0xc680_4080, # lda [%g1] 4, %g3
                0x8210_2200, # mov 0x200, %g1
                0xc880_4080, # lda [%g1] 4, %g4
            ]
            ret = ExecAsm([insn.to_bytes(4, "little") for insn in insns], step=len(insns)).exec_code(check_complete=True)
        finally:
            gdb.execute("set $psr = {:#x}".format(psr), to_string=True)
        if ret is not None:
            self.mmu_registers = [ret["reg"][name] for name in ("$g2", "$g3", "$g4")]
        return

    def format_flags(self, pte):
        user, kern = self.PERMS[(pte >> 2) & 0b111]
        flags = []
        if user != "---":
            flags.append("USER/" + user)
        flags.append("KERN/" + kern)
        if not self.args.simple:
            if pte & 0x20:
                flags.append("ACCESSED")
            if pte & 0x40:
                flags.append("DIRTY")
            if pte & 0x80:
                flags.append("CACHEABLE")
        return " ".join(flags)

    def walk_entry(self, level, addr, entry, va):
        size = 1 << self.SHIFTS[level]
        if entry & 0b11 == 2: # PTE
            paddr = ((entry >> 8) << 12) & ~(size - 1)
            self.add_leaf(level, addr, entry, va, paddr, size, self.format_flags(entry))
        elif entry & 0b11 == 1 and level > 1: # PTD # codespell:ignore
            self.add_level_line(level, addr, entry, va, va + size, "TABLE")
            table = (entry & ~0b11) << 4
            count = self.COUNTS[level - 1]
            try:
                entries = struct.unpack(">{:d}I".format(count), self.read_memory(table, count * 4))
            except gdb.MemoryError:
                return
            for i, sub_entry in enumerate(entries):
                self.walk_entry(level - 1, table + i * 4, sub_entry, va | (i << self.SHIFTS[level - 1]))
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        if self.mmu_registers is None:
            self.err_add_out("Failed to read the MMU registers")
            return
        control, pointer, context = self.mmu_registers
        root = (pointer & ~0b11) << 4
        self.quiet_info_add_out("Control: {:#x}, Context table: {:#x}, Context: {:d}".format(control, root, context))
        if control & 1 == 0: # E
            self.quiet_info_add_out("MMU is disabled (the virtual address is used as the physical address)")
            self.make_out([])
            return

        pgd = self.args.user_specified_pgd
        if pgd is not None:
            self.quiet_info_add_out("PGD: {:#x}".format(pgd))

        if not self.use_cached_mapping("mappings", root=root, context=context, pgd=pgd or 0):
            self.PTE = []
            self.level_lines = {}
            self.level_counts = {}
            addr = root + context * 4
            try:
                if pgd is not None:
                    # the PTD that a context table entry would have
                    entry = (pgd >> 4) | 1
                else:
                    entry, = struct.unpack(">I", self.read_memory(addr, 4))
                self.walk_entry(4, addr, entry, 0)
            except gdb.MemoryError:
                self.err_add_out("Failed to read the context table")
            self.finish_pagewalk()

        self.save_mapping_cache()
        self.make_out(self.mappings)
        return



class PageTableArm32(PageTable):
    """Dump pagetables for ARM Cortex-A PL1 and PL2."""

    mapping_cache_fields = ("ttbr0_mappings", "ttbr1_mappings", "httbr_mappings")

    def get_system_register(self, name):
        if name == "TTBCR" and self.args.user_specified_ttbcr is not None:
            return self.args.user_specified_ttbcr
        aliases = {"SCTLR": "SCTLR_EL1", "TTBCR": "TCR_EL1", "ID_MMFR0": "ID_MMFR0_EL1"}
        value = get_register("${}{}".format(name, self.suffix))
        if value is None and name in aliases:
            value = get_register("${}{}".format(aliases[name], self.suffix))
        # old qemu-system-arm has no system registers in gdbstub, so read them by MRC, which needs PL1 or higher.
        # MRC reads the bank of the current security state, so it is not for `_S`.
        if value is None and self.suffix == "":
            cpsr = get_register("$cpsr")
            if cpsr is not None and (cpsr & 0x1f) != 0x10:
                value = get_register("${}".format(name), use_mbed_exec=True)
        return value

    def format_flags_short(self, flag_info):
        return self.__format_flags_short(flag_info, self.PXN)

    def __format_flags_short(self, flag_info, gPXN):
        flag_info_key = (tuple(flag_info), gPXN)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        flags = []

        XN = "XN" in flag_info
        PXN = ("PXN" in flag_info) & gPXN

        # AP[2:0] access permissions model
        if "AP=000" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/---", "PL1/---"] #
            elif XN is False and PXN is True:
                flags += ["PL0/---", "PL1/---"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/---", "PL1/---"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/---", "PL1/---"] # XN, PXN
        elif "AP=001" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/---", "PL1/RWX"] #
            elif XN is False and PXN is True:
                flags += ["PL0/---", "PL1/RW-"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/---", "PL1/RW-"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/---", "PL1/RW-"] # XN, PXN
        elif "AP=010" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/R-X", "PL1/RWX"] #
            elif XN is False and PXN is True:
                flags += ["PL0/R-X", "PL1/RW-"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/R--", "PL1/RW-"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/R--", "PL1/RW-"] # XN, PXN
        elif "AP=011" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/RWX", "PL1/RWX"] #
            elif XN is False and PXN is True:
                flags += ["PL0/RWX", "PL1/RW-"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/RW-", "PL1/RW-"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/RW-", "PL1/RW-"] # XN, PXN
        elif "AP=100" in flag_info:
            flags += ["PL0/???", "PL1/???"] # undefined (reserved)
        elif "AP=101" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/---", "PL1/R-X"] #
            elif XN is False and PXN is True:
                flags += ["PL0/---", "PL1/R--"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/---", "PL1/R--"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/---", "PL1/R--"] # XN, PXN
        elif "AP=110" in flag_info: # deprecated
            if XN is False and PXN is False:
                flags += ["PL0/R-X", "PL1/R-X"] #
            elif XN is False and PXN is True:
                flags += ["PL0/R-X", "PL1/R--"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/R--", "PL1/R--"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/R--", "PL1/R--"] # XN, PXN
        elif "AP=111" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/R-X", "PL1/R-X"] #
            elif XN is False and PXN is True:
                flags += ["PL0/R-X", "PL1/R--"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/R--", "PL1/R--"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/R--", "PL1/R--"] # XN, PXN
        # AP[2:1] access permissions model
        elif "AP=00" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/---", "PL1/RWX"] #
            elif XN is False and PXN is True:
                flags += ["PL0/---", "PL1/RW-"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/---", "PL1/RW-"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/---", "PL1/RW-"] # XN, PXN
        elif "AP=01" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/RWX", "PL1/RWX"] #
            elif XN is False and PXN is True:
                flags += ["PL0/RWX", "PL1/RW-"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/RW-", "PL1/RW-"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/RW-", "PL1/RW-"] # XN, PXN
        elif "AP=10" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/---", "PL1/R-X"] #
            elif XN is False and PXN is True:
                flags += ["PL0/---", "PL1/R--"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/---", "PL1/R--"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/---", "PL1/R--"] # XN, PXN
        elif "AP=11" in flag_info:
            if XN is False and PXN is False:
                flags += ["PL0/R-X", "PL1/R-X"] #
            elif XN is False and PXN is True:
                flags += ["PL0/R-X", "PL1/R--"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/R--", "PL1/R--"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/R--", "PL1/R--"] # XN, PXN

        if "NS" in flag_info:
            flags += ["NS"]

        if not self.args.simple:
            # short description has no `AF` bit

            if "nG" not in flag_info:
                flags += ["GLOBAL"]

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def format_flags_long(self, flag_info):
        return self.__format_flags_long(flag_info, self.PXN)

    def __format_flags_long(self, flag_info, gPXN):
        flag_info_key = (tuple(flag_info), gPXN)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        flags = []

        # AP/APTable parsing
        if "AP=00" in flag_info:
            disable_write_access = 0
            enable_unpriv_access = 0
        elif "AP=01" in flag_info:
            disable_write_access = 0
            enable_unpriv_access = 1
        elif "AP=10" in flag_info:
            disable_write_access = 1
            enable_unpriv_access = 0
        elif "AP=11" in flag_info:
            disable_write_access = 1
            enable_unpriv_access = 1
        if "APTable2=00" in flag_info:
            pass
        elif "APTable2=01" in flag_info:
            enable_unpriv_access &= 0
        elif "APTable2=10" in flag_info:
            disable_write_access |= 1
        elif "APTable2=11" in flag_info:
            disable_write_access |= 1
            enable_unpriv_access &= 0
        if "APTable1=00" in flag_info:
            pass
        elif "APTable1=01" in flag_info:
            enable_unpriv_access &= 0
        elif "APTable1=10" in flag_info:
            disable_write_access |= 1
        elif "APTable1=11" in flag_info:
            disable_write_access |= 1
            enable_unpriv_access &= 0
        AP = (disable_write_access << 1) | enable_unpriv_access

        # XN/XNTable, PXN/PXNTable, NS/NSTable parsing
        XN = "XN" in flag_info
        XN |= "XNTable2" in flag_info
        XN |= "XNTable1" in flag_info
        PXN = "PXN" in flag_info
        PXN |= "PXNTable2" in flag_info
        PXN |= "PXNTable1" in flag_info
        PXN &= gPXN
        NS = "NS" in flag_info
        NS |= "NSTable2" in flag_info
        NS |= "NSTable1" in flag_info

        if getattr(self, "PL2", False):
            writable = not (AP & 0b10)
            executable = not (XN or (writable and self.WXN))
            if writable:
                write_flag = "W"
            else:
                write_flag = "-"
            if executable:
                execute_flag = "X"
            else:
                execute_flag = "-"
            flags.append("PL2/R{}{}".format(write_flag, execute_flag))
            if not self.args.simple and "AF" in flag_info:
                flags.append("ACCESSED")
            flag_string = " ".join(flags)
            self.flags_strings_cache[flag_info_key] = flag_string
            return flag_string

        # AP[2:1] access permissions model
        if AP == 0b00:
            if XN is False and PXN is False:
                flags += ["PL0/---", "PL1/RWX"] #
            elif XN is False and PXN is True:
                flags += ["PL0/---", "PL1/RW-"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/---", "PL1/RW-"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/---", "PL1/RW-"] # XN, PXN
        elif AP == 0b01:
            if XN is False and PXN is False:
                flags += ["PL0/RWX", "PL1/RWX"] #
            elif XN is False and PXN is True:
                flags += ["PL0/RWX", "PL1/RW-"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/RW-", "PL1/RW-"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/RW-", "PL1/RW-"] # XN, PXN
        elif AP == 0b10:
            if XN is False and PXN is False:
                flags += ["PL0/---", "PL1/R-X"] #
            elif XN is False and PXN is True:
                flags += ["PL0/---", "PL1/R--"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/---", "PL1/R--"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/---", "PL1/R--"] # XN, PXN
        elif AP == 0b11:
            if XN is False and PXN is False:
                flags += ["PL0/R-X", "PL1/R-X"] #
            elif XN is False and PXN is True:
                flags += ["PL0/R-X", "PL1/R--"] # PXN
            elif XN is True and PXN is False:
                flags += ["PL0/R--", "PL1/R--"] # XN
            elif XN is True and PXN is True:
                flags += ["PL0/R--", "PL1/R--"] # XN, PXN

        if NS:
            flags += ["NS"]

        if not self.args.simple:
            if "AF" in flag_info:
                flags += ["ACCESSED"]
            if "nG" not in flag_info:
                flags += ["GLOBAL"]

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def do_pagewalk_short(self, table_base, range_start=0):
        self.mappings = []

        def has_next_level(entry):
            return (entry & 0b11) == 0b01

        def is_section(entry):
            return (entry & 0b11) in [0b10, 0b11] and ((entry >> 18) & 1) == 0

        def is_super_section(entry):
            # XP=0 also has it on ARMv6 and XScale3
            return (entry & 0b11) in [0b10, 0b11] and ((entry >> 18) & 1) == 1

        def subpage_ap_flag(ap):
            # XP=0 (ARMv5, ARMv6 subpages) has no APX, and AP=00 follows SCTLR.S and SCTLR.R.
            # So express each AP by the code of the AP[2:0] model of the same permission.
            if ap == 0b00:
                return {(0, 0): "AP=000", (1, 0): "AP=101", (0, 1): "AP=111", (1, 1): "AP=100"}[(self.SCTLR_S, self.SCTLR_R)]
            return "AP={:03b}".format(ap)

        def is_large_page(entry):
            return (entry & 0b11) == 0b01

        def is_small_page(entry):
            return (entry & 0b11) in [0b10, 0b11]

        def add_subpages(subpages, virt_addr, phys_addr, page_size, flags, aps):
            size = page_size // 4
            for j, ap in enumerate(aps):
                subpage_flags = self.format_flags_short(flags + [subpage_ap_flag(ap)])
                subpages.append(PageTable.Entry(virt_addr + size * j, phys_addr + size * j, size, 1, subpage_flags))
            return

        # 1st level parse
        self.quiet_add_out(titlify("LEVEL 1"))
        LEVEL1 = []
        SECTION = []
        SUPER_SECTION = []
        COUNT = 0
        entries = self.read_memory(table_base, 4 * (2 ** (12 - self.N)))
        entries = slice_unpack(entries, 4)
        COUNT += len(entries)
        for i, entry in enumerate(entries):
            # present flag
            if (entry & 0b11) == 0b00:
                continue

            # calc virtual address
            new_va = i << 20
            new_va_end = new_va + (1 << 20)

            if new_va_end <= range_start:
                continue

            # calc flags
            flags = []
            if has_next_level(entry):
                if self.XP and ((entry >> 2) & 1) == 1:
                    flags.append("PXN")
                if self.XP and ((entry >> 3) & 1) == 1:
                    flags.append("NS")
                flags.append("domain={:#x}".format((entry >> 5) & 0b1111))
            elif is_section(entry):
                if ((entry >> 0) & 1) == 1:
                    flags.append("PXN")
                if ((entry >> 2) & 1) == 1:
                    flags.append("B")
                if ((entry >> 3) & 1) == 1:
                    flags.append("C")
                if self.XP and ((entry >> 4) & 1) == 1:
                    flags.append("XN")
                flags.append("domain={:#x}".format((entry >> 5) & 0b1111))
                ap = (((entry >> 15) & 1) << 2) + ((entry >> 10) & 0b11)
                if not self.XP:
                    flags.append(subpage_ap_flag(ap & 0b11))
                elif self.AFE: # AP[2:1] access permissions model # codespell:ignore
                    flags.append("AP={:02b}".format(ap >> 1))
                else: # AP[2:0] access permissions model
                    flags.append("AP={:03b}".format(ap))
                flags.append("TEX={:#x}".format((entry >> 12) & 0b111))
                if self.XP and ((entry >> 16) & 1) == 1:
                    flags.append("S")
                if self.XP and ((entry >> 17) & 1) == 1:
                    flags.append("nG")
                if self.XP and ((entry >> 19) & 1) == 1:
                    flags.append("NS")
            elif is_super_section(entry):
                if ((entry >> 0) & 1) == 1:
                    flags.append("PXN")
                if ((entry >> 2) & 1) == 1:
                    flags.append("B")
                if ((entry >> 3) & 1) == 1:
                    flags.append("C")
                if self.XP and ((entry >> 4) & 1) == 1:
                    flags.append("XN")
                ap = (((entry >> 15) & 1) << 2) + ((entry >> 10) & 0b11)
                if not self.XP:
                    flags.append(subpage_ap_flag(ap & 0b11))
                elif self.AFE: # AP[2:1] access permissions model # codespell:ignore
                    flags.append("AP={:02b}".format(ap >> 1))
                else: # AP[2:0] access permissions model
                    flags.append("AP={:03b}".format(ap))
                flags.append("TEX={:#x}".format((entry >> 12) & 0b111))
                if self.XP and ((entry >> 16) & 1) == 1:
                    flags.append("S")
                if self.XP and ((entry >> 17) & 1) == 1:
                    flags.append("nG")
                if self.XP and ((entry >> 19) & 1) == 1:
                    flags.append("NS")
            else:
                raise ValueError("Unsupported descriptor: {:#x}".format(entry))

            # calc next table (drop the flag bits)
            if has_next_level(entry):
                next_level_table = entry & 0xffff_fc00
            elif is_section(entry):
                next_level_table = entry & 0xfff0_0000
            elif is_super_section(entry):
                next_level_table = entry & 0xff00_0000             # PA[31:24]
                next_level_table += ((entry >> 20) & 0b1111) << 32 # PA[35:32]
                next_level_table += ((entry >> 5) & 0b1111) << 36  # PA[39:36]

            # make entry
            if has_next_level(entry):
                LEVEL1.append([new_va, next_level_table, flags])
                entry_type = "TABLE"
            elif is_section(entry):
                virt_addr = new_va
                phys_addr = next_level_table
                page_size = 1 * 1024 * 1024
                page_count = 1
                SECTION.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags_short(flags)))
                entry_type = "SECTION"
            elif is_super_section(entry):
                virt_addr = new_va
                phys_addr = next_level_table
                group_start = i & ~15
                repeated = all(value == entry for value in entries[group_start:group_start + 16])
                if repeated:
                    page_size = 16 * 1024 * 1024
                else:
                    page_size = 1 * 1024 * 1024
                page_count = 1
                if repeated:
                    virt_addr &= ~0xff_ffff
                else:
                    phys_addr += virt_addr & 0xff_ffff
                if not repeated or i == group_start:
                    SUPER_SECTION.append(PageTable.Entry(
                        virt_addr, phys_addr, page_size, page_count, self.format_flags_short(flags),
                    ))
                entry_type = "SUPER_SECTION"

            if is_super_section(entry):
                new_va, new_va_end = virt_addr, virt_addr + page_size

            # dump
            if self.args.print_each_level:
                if self.is_not_trace_target(new_va, new_va_end):
                    continue
                addr = table_base + i * 4
                line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                    addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                )
                if self.is_not_filter_target(line):
                    continue
                self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("Level 1 Entry: {:d}".format(len(LEVEL1)))
        self.quiet_info_add_out("PT Entry (supersection; 16MB): {:d}".format(len(SUPER_SECTION)))
        self.quiet_info_add_out("PT Entry (section; 1MB): {:d}".format(len(SECTION)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(
            COUNT - len(LEVEL1) - sum(entry.total_size >> 20 for entry in SUPER_SECTION) - len(SECTION),
        ))
        self.mappings += SECTION + SUPER_SECTION

        # 2nd level parse
        self.quiet_add_out(titlify("LEVEL 2"))
        LARGE = []
        SMALL = []
        SUBPAGE = []
        COUNT = 0

        for va_base, table_base, parent_flags in ProgressBar(LEVEL1, desc="LEVEL 2", disable=self.args.quiet):
            entries = self.read_memory(table_base, 4 * (2 ** 8))
            entries = slice_unpack(entries, 4)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # present flag
                if (entry & 0b11) == 0b00:
                    continue

                # calc virtual address
                virt_addr = va_base + (i << 12)
                virt_addr_end = virt_addr + (1 << 12)

                # calc flags
                flags = parent_flags.copy()
                subpage_aps = None
                if not self.XP:
                    # XP=0 has AP3-AP0 in bits[11:4] (one per 1/4 page) without APX, S, nG and XN,
                    # and the extended small page (0b11) has one AP in bits[5:4] and TEX in bits[8:6]
                    if ((entry >> 2) & 1) == 1:
                        flags.append("B")
                    if ((entry >> 3) & 1) == 1:
                        flags.append("C")
                    if (entry & 0b11) == 0b11:
                        flags.append("TEX={:#x}".format((entry >> 6) & 0b111))
                        subpage_aps = [(entry >> 4) & 0b11] * 4
                    else:
                        if is_large_page(entry):
                            flags.append("TEX={:#x}".format((entry >> 12) & 0b111))
                        subpage_aps = [(entry >> (4 + 2 * j)) & 0b11 for j in range(4)]
                elif is_large_page(entry):
                    if ((entry >> 2) & 1) == 1:
                        flags.append("B")
                    if ((entry >> 3) & 1) == 1:
                        flags.append("C")
                    ap = (((entry >> 9) & 1) << 2) + ((entry >> 4) & 0b11)
                    if self.AFE: # AP[2:1] access permissions model # codespell:ignore
                        flags.append("AP={:02b}".format(ap >> 1))
                    else: # AP[2:0] access permissions model
                        flags.append("AP={:03b}".format(ap))
                    if ((entry >> 10) & 1) == 1:
                        flags.append("S")
                    if ((entry >> 11) & 1) == 1:
                        flags.append("nG")
                    flags.append("TEX={:#x}".format((entry >> 12) & 0b111))
                    if ((entry >> 15) & 1) == 1:
                        flags.append("XN")
                elif is_small_page(entry):
                    if ((entry >> 0) & 1) == 1:
                        flags.append("XN")
                    if ((entry >> 2) & 1) == 1:
                        flags.append("B")
                    if ((entry >> 3) & 1) == 1:
                        flags.append("C")
                    ap = (((entry >> 9) & 1) << 2) + ((entry >> 4) & 0b11)
                    if self.AFE: # AP[2:1] access permissions model # codespell:ignore
                        flags.append("AP={:02b}".format(ap >> 1))
                    else: # AP[2:0] access permissions model
                        flags.append("AP={:03b}".format(ap))
                    flags.append("TEX={:#x}".format((entry >> 6) & 0b111))
                    if ((entry >> 10) & 1) == 1:
                        flags.append("S")
                    if ((entry >> 11) & 1) == 1:
                        flags.append("nG")

                # calc physical addr (drop the flag bits)
                if is_large_page(entry):
                    phys_addr = entry & 0xffff_0000
                elif is_small_page(entry):
                    phys_addr = entry & 0xffff_f000

                # make entry
                # XP=0 lets each 1/4 of the page have its own AP
                split_subpages = subpage_aps is not None and len(set(subpage_aps)) > 1
                if subpage_aps is not None and not split_subpages:
                    flags.append(subpage_ap_flag(subpage_aps[0]))
                if is_large_page(entry):
                    group_start = i & ~15
                    repeated = all(value == entry for value in entries[group_start:group_start + 16])
                    if repeated:
                        page_size = 64 * 1024
                    else:
                        page_size = 4 * 1024
                    page_count = 1
                    if repeated:
                        virt_addr &= ~0xffff
                    else:
                        phys_addr += virt_addr & 0xffff
                    if split_subpages and not repeated:
                        # this 4KB of a broken large page is in one subpage
                        flags.append(subpage_ap_flag(subpage_aps[(i & 15) >> 2]))
                    if split_subpages and repeated and i == group_start:
                        add_subpages(SUBPAGE, virt_addr, phys_addr, page_size, flags, subpage_aps)
                    elif not repeated or i == group_start:
                        LARGE.append(PageTable.Entry(
                            virt_addr, phys_addr, page_size, page_count, self.format_flags_short(flags),
                        ))
                    entry_type = "LARGE"
                elif is_small_page(entry):
                    page_size = 4 * 1024
                    page_count = 1
                    if split_subpages:
                        add_subpages(SUBPAGE, virt_addr, phys_addr, page_size, flags, subpage_aps)
                    else:
                        SMALL.append(PageTable.Entry(
                            virt_addr, phys_addr, page_size, page_count, self.format_flags_short(flags),
                        ))
                    entry_type = "SMALL"

                virt_addr_end = virt_addr + page_size

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(virt_addr, virt_addr_end):
                        continue
                    addr = table_base + i * 4
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, virt_addr, virt_addr_end, entry_type, " ".join(flags),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("PT Entry (large; 64KB): {:d}".format(len(LARGE)))
        self.quiet_info_add_out("PT Entry (small; 4KB): {:d}".format(len(SMALL)))
        if SUBPAGE:
            self.quiet_info_add_out("PT Entry (subpage; 16KB/1KB): {:d}".format(len(SUBPAGE)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(
            COUNT - sum(entry.total_size >> 12 for entry in LARGE) - len(SMALL) - (sum(e.total_size for e in SUBPAGE) >> 12),
        ))
        self.mappings += LARGE + SMALL + SUBPAGE

        self.quiet_add_out(titlify("Total"))
        self.quiet_info_add_out("PT Entry (Total): {:d}".format(len(self.mappings)))
        self.mappings = sorted(self.mappings)
        return

    def do_pagewalk_long(self, table_base, va_base=0, range_end=None):
        self.mappings = []

        def has_next_level(entry):
            return (entry & 0b11) == 0b11

        def is_1GB_page(entry):
            return (entry & 0b11) == 0b01

        def is_2MB_page(entry):
            return (entry & 0b11) == 0b01

        self.quiet_add_out(titlify("LEVEL 1"))
        if self.N < 2:
            # 1st level parse
            LEVEL1 = []
            GB = []
            COUNT = 0
            l1_count = 1 << max(0, 2 - self.N)
            entries = self.read_memory(table_base, 8 * l1_count)
            entries = slice_unpack(entries, 8)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # present flag
                if (entry & 1) == 0:
                    continue

                # calc virtual address
                new_va = va_base | (i << 30)
                new_va_end = new_va + (1 << 30)

                if range_end is not None and new_va >= range_end:
                    continue

                # calc flags
                flags = []
                if has_next_level(entry) and not (getattr(self, "PL2", False) and getattr(self, "HPD", False)):
                    if ((entry >> 59) & 1) == 1:
                        flags.append("PXNTable1")
                    if ((entry >> 60) & 1) == 1:
                        flags.append("XNTable1")
                    flags.append("APTable1={:02b}".format((entry >> 61) & 0b11))
                    if ((entry >> 63) & 1) == 1:
                        flags.append("NSTable1")
                elif is_1GB_page(entry):
                    flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                    if ((entry >> 5) & 1) == 1:
                        flags.append("NS")
                    flags.append("AP={:02b}".format((entry >> 6) & 0b11))
                    flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                    if ((entry >> 10) & 1) == 1:
                        flags.append("AF")
                    if ((entry >> 11) & 1) == 1:
                        flags.append("nG")
                    if ((entry >> 52) & 1) == 1:
                        flags.append("Contiguous")
                    if ((entry >> 53) & 1) == 1:
                        flags.append("PXN")
                    if ((entry >> 54) & 1) == 1:
                        flags.append("XN")

                # calc next table (drop the flag bits)
                if has_next_level(entry):
                    next_level_table = entry & 0x0000_00ff_ffff_f000
                elif is_1GB_page(entry):
                    next_level_table = entry & 0x0000_00ff_c000_0000

                # make entry
                if has_next_level(entry):
                    LEVEL1.append([new_va, next_level_table, flags])
                    entry_type = "TABLE"
                elif is_1GB_page(entry):
                    virt_addr = new_va
                    phys_addr = next_level_table
                    page_size = 1 * 1024 * 1024 * 1024
                    page_count = 1
                    GB.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags_long(flags)))
                    entry_type = "1GB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * 8
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

            if self.args.print_each_level:
                self.out.append(titlify(""))

            self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
            self.quiet_info_add_out("Level 1 Entry: {:d}".format(len(LEVEL1)))
            self.quiet_info_add_out("PT Entry (1GB): {:d}".format(len(GB)))
            self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(LEVEL1) - len(GB)))
            self.mappings += GB
        else:
            self.quiet_info_add_out("LEVEL 1 is skipped")
            flags = []
            LEVEL1 = [[va_base, table_base, flags]]

        # 2nd level parse
        self.quiet_add_out(titlify("LEVEL 2"))
        LEVEL2 = []
        MB = []
        COUNT = 0
        for va_base, table_base, parent_flags in ProgressBar(LEVEL1, desc="LEVEL 2", disable=self.args.quiet):
            if self.N >= 2:
                l2_count = 1 << (11 - self.N)
            else:
                l2_count = 512
            entries = self.read_memory(table_base, 8 * l2_count)
            entries = slice_unpack(entries, 8)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # present flag
                if (entry & 1) == 0:
                    continue

                # calc virtual address
                new_va = va_base | (i << 21)
                new_va_end = new_va + (1 << 21)

                if range_end is not None and new_va >= range_end:
                    continue

                # calc flags
                flags = parent_flags.copy()
                if has_next_level(entry) and not (getattr(self, "PL2", False) and getattr(self, "HPD", False)):
                    if ((entry >> 59) & 1) == 1:
                        flags.append("PXNTable2")
                    if ((entry >> 60) & 1) == 1:
                        flags.append("XNTable2")
                    flags.append("APTable2={:02b}".format((entry >> 61) & 0b11))
                    if ((entry >> 63) & 1) == 1:
                        flags.append("NSTable2")
                elif is_2MB_page(entry):
                    flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                    if ((entry >> 5) & 1) == 1:
                        flags.append("NS")
                    flags.append("AP={:02b}".format((entry >> 6) & 0b11))
                    flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                    if ((entry >> 10) & 1) == 1:
                        flags.append("AF")
                    if ((entry >> 11) & 1) == 1:
                        flags.append("nG")
                    if ((entry >> 52) & 1) == 1:
                        flags.append("Contiguous")
                    if ((entry >> 53) & 1) == 1:
                        flags.append("PXN")
                    if ((entry >> 54) & 1) == 1:
                        flags.append("XN")

                # calc next table (drop the flag bits)
                if has_next_level(entry):
                    next_level_table = entry & 0x0000_00ff_ffff_f000
                elif is_2MB_page(entry):
                    next_level_table = entry & 0x0000_00ff_ffe0_0000

                # make entry
                if has_next_level(entry):
                    LEVEL2.append([new_va, next_level_table, flags])
                    entry_type = "TABLE"
                elif is_2MB_page(entry):
                    virt_addr = new_va
                    phys_addr = next_level_table
                    page_size = 2 * 1024 * 1024
                    page_count = 1
                    MB.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags_long(flags)))
                    entry_type = "2MB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(new_va, new_va_end):
                        continue
                    addr = table_base + i * 8
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("Level 2 Entry: {:d}".format(len(LEVEL2)))
        self.quiet_info_add_out("PT Entry (2MB): {:d}".format(len(MB)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(LEVEL2) - len(MB)))
        self.mappings += MB

        # 3rd level parse
        self.quiet_add_out(titlify("LEVEL 3"))
        KB = []
        COUNT = 0

        for va_base, table_base, parent_flags in ProgressBar(LEVEL2, desc="LEVEL 3", disable=self.args.quiet):
            entries = self.read_memory(table_base, 8 * (2 ** 9))
            entries = slice_unpack(entries, 8)
            COUNT += len(entries)
            for i, entry in enumerate(entries):
                # present flag
                if (entry & 0b11) != 0b11:
                    continue

                # calc virtual address
                virt_addr = va_base | (i << 12)
                virt_addr_end = virt_addr + (1 << 12)

                # calc flags
                flags = parent_flags.copy()
                flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                if ((entry >> 5) & 1) == 1:
                    flags.append("NS")
                flags.append("AP={:02b}".format((entry >> 6) & 0b11))
                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                if ((entry >> 10) & 1) == 1:
                    flags.append("AF")
                if ((entry >> 11) & 1) == 1:
                    flags.append("nG")
                if ((entry >> 52) & 1) == 1:
                    flags.append("Contiguous")
                if ((entry >> 53) & 1) == 1:
                    flags.append("PXN")
                if ((entry >> 54) & 1) == 1:
                    flags.append("XN")

                # calc physical addr (drop the flag bits)
                phys_addr = entry & 0x0000_00ff_ffff_f000

                # make entry
                page_size = 4 * 1024
                page_count = 1
                KB.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, self.format_flags_long(flags)))
                entry_type = "4KB-PAGE"

                # dump
                if self.args.print_each_level:
                    if self.is_not_trace_target(virt_addr, virt_addr_end):
                        continue
                    addr = table_base + i * 8
                    line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                        addr, entry, virt_addr, virt_addr_end, entry_type, " ".join(flags),
                    )
                    if self.is_not_filter_target(line):
                        continue
                    self.out.append(line)

        if self.args.print_each_level:
            self.out.append(titlify(""))

        self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
        self.quiet_info_add_out("PT Entry (4KB): {:d}".format(len(KB)))
        self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(KB)))
        self.mappings += KB

        self.quiet_add_out(titlify("Total"))
        self.quiet_info_add_out("PT Entry (Total): {:d}".format(len(self.mappings)))
        self.mappings = sorted(self.mappings)
        return

    def pagewalk_short(self):
        self.out.append(titlify("$TTBR0_EL1{}".format(self.suffix), color="bold", msg_color="bold"))

        if self.args.user_specified_ttbr0 is not None:
            TTBR0_EL1 = self.args.user_specified_ttbr0
        else:
            TTBR0_EL1 = get_register("$TTBR0_EL1{}".format(self.suffix))
        if TTBR0_EL1 is None and self.suffix == "":
            TTBR0_EL1 = get_register("$TTBR0", use_mbed_exec=True)
        if TTBR0_EL1 is None:
            self.err_add_out("Could not find $TTBR0_EL1{}".format(self.suffix))
            return

        TTBCR = self.get_system_register("TTBCR")
        if TTBCR is None:
            self.err_add_out("Could not find $TTBCR{}".format(self.suffix))
            return

        # pagewalk TTBR0_EL1
        self.N = TTBCR & 0b111
        x = 14 - self.N
        pl0_base = ((TTBR0_EL1 & 0xffff_ffff) >> x) << x
        self.quiet_info_add_out("$TTBR0_EL1{}: {:#x}".format(self.suffix, TTBR0_EL1))
        self.quiet_info_add_out("$TTBCR{}: {:#x}".format(self.suffix, TTBCR))
        self.quiet_info_add_out("PL0 base: {:#x}".format(pl0_base))
        if TTBCR & (1 << 4):
            self.quiet_info_add_out("PD0: 1 (TTBR0 is not used)")
            self.ttbr0_mappings = []
        elif not self.use_cached_mapping(
            "ttbr0_mappings", TTBR0_EL1=TTBR0_EL1, TTBCR=TTBCR, suffix=self.suffix,
            SCTLR=self.get_system_register("SCTLR"),
        ):
            self.flags_strings_cache = {}
            self.do_pagewalk_short(pl0_base)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.ttbr0_mappings = self.mappings.copy()
        self.make_out(self.ttbr0_mappings)

        # pagewalk TTBR1_EL1
        self.out.append(titlify("$TTBR1_EL1{}".format(self.suffix), color="bold", msg_color="bold"))

        TTBR1_EL1 = get_register("$TTBR1_EL1{}".format(self.suffix))
        if TTBR1_EL1 is None and self.suffix == "":
            TTBR1_EL1 = get_register("$TTBR1", use_mbed_exec=True)
        if TTBR1_EL1 is None:
            self.err_add_out("Could not find $TTBR1_EL1{}".format(self.suffix))
            return

        if self.N:
            pl1_vabase = 1 << (32 - self.N)
        else:
            pl1_vabase = None
        # Whenever TTBCR.N is nonzero, the size of the translation table addressed by TTBR1 is 16KB (N=0).
        x1 = 14
        pl1_base = ((TTBR1_EL1 & 0xffff_ffff) >> x1) << x1
        self.N = 0
        if pl1_vabase is not None and TTBCR & (1 << 5):
            self.quiet_info_add_out("PD1: 1 (TTBR1 is not used)")
            self.ttbr1_mappings = []
        elif pl1_vabase is not None:
            self.quiet_info_add_out("$TTBR1_EL1{}: {:#x}".format(self.suffix, TTBR1_EL1))
            self.quiet_info_add_out("$TTBCR{}: {:#x}".format(self.suffix, TTBCR))
            self.quiet_info_add_out("PL1 base: {:#x}".format(pl1_base))
            self.quiet_info_add_out("PL1 va_base: {:#x}".format(pl1_vabase))
            if not self.use_cached_mapping(
                "ttbr1_mappings", TTBR1_EL1=TTBR1_EL1, TTBCR=TTBCR, suffix=self.suffix,
                SCTLR=self.get_system_register("SCTLR"),
            ):
                self.flags_strings_cache = {}
                self.do_pagewalk_short(pl1_base, pl1_vabase)
                self.flags_strings_cache = None
                self.merge_mappings()
                self.ttbr1_mappings = self.mappings.copy()
            self.make_out(self.ttbr1_mappings)
        else:
            self.quiet_info_add_out("$TTBR1_EL1{} is unused".format(self.suffix))
        return

    def pagewalk_long(self):
        self.out.append(titlify("$TTBR0_EL1{}".format(self.suffix), color="bold", msg_color="bold"))

        # TTBR of LPAE is 64-bit (BADDR[39:x] and ASID[55:48]), and `$TTBR0_EL1` is its low 32 bits read by MRC
        if self.args.user_specified_ttbr0 is not None:
            TTBR0_EL1 = self.args.user_specified_ttbr0
        else:
            TTBR0_EL1 = get_register("$TTBR0{}".format(self.suffix), full_width=True)
            if TTBR0_EL1 is None:
                TTBR0_EL1 = get_register("$TTBR0_EL1{}".format(self.suffix))
        if TTBR0_EL1 is None and self.suffix == "":
            TTBR0_EL1 = get_register("$TTBR0", use_mbed_exec=True, full_width=True)
        if TTBR0_EL1 is None:
            self.err_add_out("Could not find $TTBR0_EL1{}".format(self.suffix))
            return

        TTBCR = self.get_system_register("TTBCR")
        if TTBCR is None:
            self.err_add_out("Could not find $TTBCR{}".format(self.suffix))
            return

        def get_x(TxSZ):
            if TxSZ > 1:
                return 14 - TxSZ
            else:
                return 5 - TxSZ

        # pagewalk TTBR0_EL1
        T0SZ = TTBCR & 0b111
        T1SZ = (TTBCR >> 16) & 0b111
        self.N = T0SZ
        x0 = get_x(T0SZ)
        pl0_base = ((TTBR0_EL1 & 0xff_ffff_ffff) >> x0) << x0
        self.quiet_info_add_out("$TTBR0_EL1{}: {:#x}".format(self.suffix, TTBR0_EL1))
        self.quiet_info_add_out("$TTBCR{}: {:#x}".format(self.suffix, TTBCR))
        self.quiet_info_add_out("T0SZ: {:#x}".format(T0SZ))
        self.quiet_info_add_out("PL0 base: {:#x}".format(pl0_base))
        EPD0 = (TTBCR >> 7) & 1
        self.quiet_info_add_out("EPD0: {:d}".format(EPD0))
        if EPD0:
            self.warn_add_out("EPD0=1: TTBR0 table walk skipped; TLB state unknown")
            self.ttbr0_mappings = []
        elif not self.use_cached_mapping(
            "ttbr0_mappings", TTBR0_EL1=TTBR0_EL1, TTBCR=TTBCR, suffix=self.suffix,
            SCTLR=self.get_system_register("SCTLR"),
        ):
            # With T0SZ=0 and T1SZ>0, TTBR1 translates the top 2^(32-T1SZ) bytes (e.g., the kernel of Linux)
            if T0SZ == 0 and T1SZ != 0:
                pl0_range_end = (2 ** 32) - (2 ** (32 - T1SZ))
            else:
                pl0_range_end = None
            self.flags_strings_cache = {}
            self.do_pagewalk_long(pl0_base, range_end=pl0_range_end)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.ttbr0_mappings = self.mappings.copy()
        self.make_out(self.ttbr0_mappings)

        # pagewalk TTBR1_EL1
        self.out.append(titlify("$TTBR1_EL1{}".format(self.suffix), color="bold", msg_color="bold"))

        TTBR1_EL1 = get_register("$TTBR1{}".format(self.suffix), full_width=True)
        if TTBR1_EL1 is None:
            TTBR1_EL1 = get_register("$TTBR1_EL1{}".format(self.suffix))
        if TTBR1_EL1 is None and self.suffix == "":
            TTBR1_EL1 = get_register("$TTBR1", use_mbed_exec=True, full_width=True)
        if TTBR1_EL1 is None:
            self.err_add_out("Could not find $TTBR1_EL1{}".format(self.suffix))
            return

        if T0SZ != 0 or T1SZ != 0:
            self.N = T1SZ
            x1 = get_x(T1SZ)
            pl1_base = ((TTBR1_EL1 & 0xff_ffff_ffff) >> x1) << x1
            if T1SZ == 0:
                # T0SZ selects the TTBR0/TTBR1 boundary, but the TTBR1 first
                # level table is still indexed by VA[31:30].
                pl1_table_vabase = 0
                pl1_range_start = 2 ** (32 - T0SZ)
            else:
                pl1_table_vabase = (2 ** 32) - (2 ** (32 - T1SZ))
                pl1_range_start = pl1_table_vabase
            self.quiet_info_add_out("$TTBR1_EL1{}: {:#x}".format(self.suffix, TTBR1_EL1))
            self.quiet_info_add_out("$TTBCR{}: {:#x}".format(self.suffix, TTBCR))
            self.quiet_info_add_out("T1SZ: {:#x}".format(T1SZ))
            self.quiet_info_add_out("PL1 base: {:#x}".format(pl1_base))
            self.quiet_info_add_out("PL1 table va_base: {:#x}".format(pl1_table_vabase))
            self.quiet_info_add_out("PL1 range start: {:#x}".format(pl1_range_start))
            EPD1 = (TTBCR >> 23) & 1
            self.quiet_info_add_out("EPD1: {:d}".format(EPD1))
            if EPD1:
                self.warn_add_out("EPD1=1: TTBR1 table walk skipped; TLB state unknown")
                self.ttbr1_mappings = []
            elif not self.use_cached_mapping(
                "ttbr1_mappings", TTBR1_EL1=TTBR1_EL1, TTBCR=TTBCR, suffix=self.suffix,
                SCTLR=self.get_system_register("SCTLR"),
            ):
                self.flags_strings_cache = {}
                self.do_pagewalk_long(pl1_base, pl1_table_vabase)
                self.flags_strings_cache = None
                self.mappings = [
                    mapping for mapping in self.mappings
                    if mapping.vaddr + mapping.page_size * mapping.page_count > pl1_range_start
                ]
                self.merge_mappings()
                self.ttbr1_mappings = self.mappings.copy()
            self.make_out(self.ttbr1_mappings)
        else:
            self.quiet_info_add_out("$TTBR1_EL1{} is unused".format(self.suffix))
        return

    def pagewalk_pl2(self):
        self.out.append(titlify("$HTTBR", color="bold", msg_color="bold"))

        HTTBR = get_register("$HTTBR", full_width=True)
        if HTTBR is None:
            HTTBR = get_register("$TTBR0_EL2", full_width=True)
        HTCR = get_register("$HTCR")
        if HTCR is None:
            HTCR = get_register("$TCR_EL2")
        HSCTLR = get_register("$HSCTLR")
        if HSCTLR is None:
            HSCTLR = get_register("$SCTLR_EL2")
        if HTTBR is None or HTCR is None or HSCTLR is None:
            self.err_add_out("Could not find PL2 system registers (HTTBR, HTCR, HSCTLR)")
            return

        if not (HSCTLR & 1):
            self.quiet_info_add_out("PL2 translation is unused")
            self.httbr_mappings = []
            return

        self.N = HTCR & 0b111
        self.HPD = bool(HTCR & (1 << 24))
        self.WXN = bool(HSCTLR & (1 << 19))
        if self.N > 1:
            x = 14 - self.N
        else:
            x = 5 - self.N
        base = HTTBR & 0xff_ffff_ffff & ~((1 << x) - 1)
        self.quiet_info_add_out("$HTTBR: {:#x}".format(HTTBR))
        self.quiet_info_add_out("$HTCR: {:#x}".format(HTCR))
        self.quiet_info_add_out("PL2 base: {:#x}".format(base))
        if not self.use_cached_mapping("httbr_mappings", HTTBR=HTTBR, HTCR=HTCR, HSCTLR=HSCTLR):
            self.flags_strings_cache = {}
            self.do_pagewalk_long(base)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.httbr_mappings = self.mappings.copy()
        self.make_out(self.httbr_mappings)
        return

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        target_pl = getattr(args, "target_pl", None)
        if target_pl is None:
            cpsr = get_register("$cpsr")
            # -S and -s are for PL1 (e.g., the internal walks of --optee and AddrMap.get_maps(force_secure=...))
            if cpsr is not None and cpsr & 31 == 0x1a and self.args.force_prefix_s is None:
                target_pl = 2
            else:
                target_pl = 1
        self.PL2 = target_pl == 2
        if self.PL2:
            self.SECURE = False
            self.suffix = ""
            self.PXN = False
            self.pagewalk_pl2()
            self.save_mapping_cache()
            return

        # check use the register with`_S` suffix or not, and Seucre mode or not
        if self.args.force_prefix_s is None:
            # auto detect
            SCR_S = get_register("$SCR_S")
            SCR = get_register("$SCR")

            if (SCR, SCR_S) == (None, None):
                self.SECURE = False
                self.suffix = ""

            elif SCR is not None and SCR_S is None:
                # do not use "_S"
                self.SECURE = (SCR & 0x1) == 0 # NS bit
                self.suffix = ""

            elif SCR is None and SCR_S is not None:
                # use "_S"
                self.SECURE = (SCR_S & 0x1) == 0 # NS bit
                self.suffix = "_S"

            elif SCR is not None and SCR_S is not None:
                if is_support_secure_world():
                    # do not use "_S"
                    self.SECURE = (SCR & 0x1) == 0 # NS bit
                    self.suffix = ""
                else:
                    # use "_S"
                    self.SECURE = (SCR_S & 0x1) == 0 # NS bit
                    self.suffix = "_S"

        elif self.args.force_prefix_s is True:
            # use "_S"
            SCR_S = get_register("$SCR_S")
            if SCR_S is not None:
                self.SECURE = (SCR_S & 0x1) == 0 # NS bit
            else:
                self.SECURE = False
            self.suffix = "_S"

        elif self.args.force_prefix_s is False:
            # do not use "_S"
            SCR = get_register("$SCR")
            if SCR is not None:
                self.SECURE = (SCR & 0x1) == 0 # NS bit
            else:
                self.SECURE = False
            self.suffix = ""

        # check XP, AFE # codespell:ignore
        SCTLR = self.get_system_register("SCTLR")
        if SCTLR is None:
            # guessing the format walks the long descriptors as the short ones
            self.err_add_out("Could not find $SCTLR{}".format(self.suffix))
            return
        self.XP = ((SCTLR >> 23) & 0x1) == 1
        self.AFE = ((SCTLR >> 29) & 0x1) == 1 # codespell:ignore
        self.SCTLR_S = (SCTLR >> 8) & 0x1
        self.SCTLR_R = (SCTLR >> 9) & 0x1

        # the MMU is disabled, so the tables (e.g., the reset value 0 of TTBR0) are not used
        HCR = get_register("$HCR")
        if (SCTLR & 1) == 0 and self.args.user_specified_ttbr0 is None:
            if HCR is None or (HCR & ((1 << 12) | 1)) == 0: # HCR.DC, HCR.VM
                self.quiet_info_add_out("PL1 translation is unused")
                self.ttbr0_mappings = []
                self.ttbr1_mappings = []
                self.save_mapping_cache()
                return

        if not self.XP:
            self.quiet_info_add_out("VMSAv6 subpages is enabled")
            self.SECURE = False
        else:
            self.quiet_info_add_out("Secure world: {}".format(self.SECURE))

        # check enabled LPAE
        TTBCR = self.get_system_register("TTBCR")
        if TTBCR is not None:
            self.LPAE = ((TTBCR >> 31) & 0x1) == 1
        else:
            self.LPAE = False

        # check PXN supported
        ID_MMFR0 = self.get_system_register("ID_MMFR0")
        if ID_MMFR0 is not None:
            self.PXN = ((ID_MMFR0 >> 2) & 0x1) == 1
        else:
            self.PXN = False

        if self.PXN:
            self.quiet_info_add_out("{:s} is supported".format(Color.boldify("PXN")))
        else:
            self.quiet_info_add_out("PXN is unsupported")
        self.quiet_info_add_out("PAN is unimplemented on all ARMv7")

        # pagewalk
        if self.LPAE:
            self.quiet_info_add_out("{:s} is enabled (using long description)".format(Color.boldify("LPAE")))
            self.pagewalk_long()
        else:
            self.quiet_info_add_out("LPAE is disabled (using short description)")
            self.pagewalk_short()
        self.save_mapping_cache()
        return

    def arm32_optee_exact_pagewalk(self, args):
        self.prepare_pagewalk(args)
        if not is_support_secure_world():
            err("Could not find the secure memory (OP-TEE is not used)")
            return
        entries = AddrMap.get_maps(command="pagewalk arm 1 -S --quiet --no-pager --disable-color")
        if not entries:
            err("Could not find secure memory maps ({:s})".format(SecureMemory.PRIVILEGE_HINT))
            return

        flags_width = max(20, *[len(e.flags) for e in entries])
        fmt = "{:37s}  {:37s}  {:10s}  {:%ds}  {:s}" % flags_width
        legend = ["Virtual address start-end", "Physical address start-end", "Total size", "Flags", "Hint (Maybe)"]
        gef_print(GefUtil.make_legend(fmt.format(*legend)))

        """
        gef> pagewalk --optee -n -q
        Virtual address start-end              Physical address start-end             Total size  Flags                 Hint (Maybe)
        0x000000000e100000-0x000000000e101000  0x000000000e100000-0x000000000e101000  0x1000      [PL0/--- PL1/R-X]     TEE-OS bootstrap region
        0x00000000be700000-0x00000000be900000  0x000000007fe00000-0x0000000080000000  0x200000    [PL0/--- PL1/RW- NS]  NS<->S shared memory
        0x00000000be9ab000-0x00000000bea00000  0x000000000e1ab000-0x000000000e200000  0x55000     [PL0/--- PL1/RW-]
        0x00000000bea00000-0x00000000bf800000  0x000000000e200000-0x000000000f000000  0xe00000    [PL0/--- PL1/RW-]
        0x00000000bf900000-0x00000000bfa00000  0x000000000e000000-0x000000000e100000  0x100000    [PL0/--- PL1/RW-]
        0x00000000bfa00000-0x00000000bfb00000  0x0000000009000000-0x0000000009100000  0x100000    [PL0/--- PL1/RW-]     UART0_BASE
        0x00000000bfb00000-0x00000000bfc00000  0x0000000008000000-0x0000000008100000  0x100000    [PL0/--- PL1/RW-]     GIC_BASE
        0x00000000c2879000-0x00000000c2924000  0x000000000e100000-0x000000000e1ab000  0xab000     [PL0/--- PL1/R-X]     TEE-OS .text
        0x00000000c2924000-0x00000000c295f000  0x000000000e1ab000-0x000000000e1e6000  0x3b000     [PL0/--- PL1/RW-]     TEE-OS .data / stack
        gef>
        """
        text_end = None
        pl0_count = 0
        after_ldelf = False
        after_ta = False

        for e in entries:
            if "PL0/---" in e.flags:
                after_ta = False

            # https://github.com/OP-TEE/optee_os/blob/master/core/arch/arm/plat-vexpress/conf.mk
            if e.pstart == 0x0e10_0000:
                if e.vstart == 0x0e10_0000 and e.vsize == 0x1000:
                    hint = "TEE-OS bootstrap region"
                else:
                    hint = "TEE-OS .text"
                    text_end = e.vend
            elif text_end and e.vstart == text_end:
                hint = "TEE-OS .data / stack"
            elif e.pstart == 0x7fe0_0000:
                hint = "NS<->S shared memory"
            # https://github.com/OP-TEE/optee_os/blob/master/core/arch/arm/plat-vexpress/platform_config.h
            elif e.pstart == 0x0800_0000:
                hint = "GIC_BASE"
            elif e.pstart == 0x0900_0000:
                hint = "UART0_BASE"
            elif e.pstart == 0x0904_0000:
                hint = "UART1_BASE"
            elif e.pstart == 0x0910_0000:
                hint = "PCSC_BASE"
            # others
            elif "[PL0/RW-" in e.flags and pl0_count == 0:
                hint = "ldelf"
            elif "[PL0/R-X" in e.flags:
                if pl0_count == 0:
                    hint = "ldelf"
                    after_ldelf = True
                else:
                    hint = "TA"
                    after_ta = True
                pl0_count += 1
            elif after_ldelf:
                hint = "ldelf"
                after_ldelf = False
            elif after_ta:
                if "NS" in e.flags and e.vsize == 0x1000:
                    hint = "TA (param)"
                else:
                    hint = "TA .data / stack"
            else:
                hint = ""
            gef_print("{:#018x}-{:#018x}  {:#018x}-{:#018x}  {:<#10x}  {:{:d}s}  {:s}".format(
                e.vstart, e.vend, e.pstart, e.pend, e.vsize, e.flags, flags_width, hint,
            ).rstrip())
        return



class PageTableArm64(PageTable):
    """Dump pagetable for ARM64 Cortex-A (ARM v8.7 base)."""

    mapping_cache_fields = (
        "ttbr0el1_mappings", "ttbr1el1_mappings",
        "ttbr0el2_mappings", "ttbr1el2_mappings",
        "vttbrel2_mappings", "vsttbrel2_mappings", "ttbr0el3_mappings",
    )

    @staticmethod
    def is_vhe_host():
        """Return whether EL0 is in the EL2&0 regime of a VHE host (HCR_EL2.{E2H,TGE}={1,1})."""
        HCR_EL2 = get_register("$HCR_EL2")
        if HCR_EL2 is None:
            return False
        # the secure state has EL2 only with SCR_EL3.EEL2
        SCR_EL3 = get_register("$SCR_EL3")
        if is_in_secure() and SCR_EL3 is not None and ((SCR_EL3 >> 18) & 1) == 0:
            return False
        E2H = (HCR_EL2 >> 34) & 1
        TGE = (HCR_EL2 >> 27) & 1
        return (E2H, TGE) == (1, 1)

    # If you want to dump the secure world memory map, you need to break in the secure world.
    # This is because unlike ARMv7, TTBR0_EL1_S and TTBR1_EL1_S do not exist.
    # It is difficult to know the correct value of the secure world's system registers while in the normal world,
    # as the secure monitor saves all system registers to memory when the world changes.

    def read_mem_wrapper(self, addr, size=8, non_secure=False):
        """
        When pagewalking EL0/EL1 of the guest OS, gdb pagewalks the physical memory according to $TTBR0_ELx.
        However, even if you try to read the physical memory, access to the address will fail
        because it is actually an intermediate physical memory.
        Therefore, in order to perform a pagewalk of EL0/EL1, EL2 mapping information is required.
        This function is for reading from physical memory with that in mind.
        """

        if self.EL3_M and self.args.target_el == 3:
            with QemuMonitor.use_mmu_mode("virt"):
                return read_memory(addr, size)

        # translate via EL2 mappings
        if getattr(self, "EL2_SECURE", False) and not non_secure:
            stage2_mappings = self.el2_secure_mappings
        else:
            stage2_mappings = self.el2_mappings
        if self.EL2_VM and self.args.target_el == 1 and stage2_mappings is not None:

            def search_pa(addr):
                for entry_info in stage2_mappings:
                    va = entry_info.vaddr
                    entry = entry_info.paddr
                    sz = entry_info.total_size
                    pa = entry
                    if va <= addr < va + sz:
                        offset = addr - va
                        return pa + offset, sz - offset
                else: # not found
                    raise gdb.MemoryError("Could not translate {:#x} via the EL2 mappings".format(addr))
                return

            out = b""
            while size > 0:
                paddr, available_sz = search_pa(addr)
                chunk_size = min(size, available_sz)
                out += self.read_memory(paddr, chunk_size)
                addr += chunk_size
                size -= chunk_size
            return out

        # direct physmem read
        return self.read_memory(addr, size)

    def translate_stage2_mappings(self, mappings):
        stage2 = sorted(self.el2_mappings or [])
        starts = [entry.vaddr for entry in stage2]
        if getattr(self, "EL2_SECURE", False):
            secure_stage2 = sorted(self.el2_secure_mappings or [])
            secure_starts = [entry.vaddr for entry in secure_stage2]
        translated = []
        for entry in mappings:
            if getattr(self, "EL2_SECURE", False) and "NS" not in entry.flags.split():
                selected_stage2 = secure_stage2
                selected_starts = secure_starts
            else:
                selected_stage2 = stage2
                selected_starts = starts
            if not selected_stage2 and getattr(self, "EL2_SECURE", False) and "NS" in entry.flags.split():
                if not getattr(self, "missing_ns_stage2_warned", False):
                    self.warn_add_out("Could not resolve the non-secure stage2 mappings; NS mappings are omitted")
                    self.missing_ns_stage2_warned = True
                continue
            end = entry.paddr + entry.total_size
            index = max(0, bisect.bisect_right(selected_starts, entry.paddr) - 1)
            while index < len(selected_stage2) and selected_stage2[index].vaddr < end:
                next_entry = selected_stage2[index]
                index += 1
                start = max(entry.paddr, next_entry.vaddr)
                size = min(end, next_entry.vaddr + next_entry.total_size) - start
                if size <= 0:
                    continue
                flags = entry.flags.split()
                for el in ("EL0", "EL1"):
                    prefix = el + "/"
                    permissions = "---"
                    for flag in next_entry.flags.split():
                        if flag.startswith(prefix):
                            permissions = flag[len(prefix):]
                            break
                    updated_flags = []
                    for flag in flags:
                        if flag.startswith(prefix):
                            matched = []
                            for current, next_perm in zip(flag[len(prefix):], permissions):
                                if current == next_perm:
                                    matched.append(current)
                                else:
                                    matched.append("-")
                            updated_flags.append(prefix + "".join(matched))
                        else:
                            updated_flags.append(flag)
                    flags = updated_flags
                page_size = min(entry.page_size, next_entry.page_size)
                translated.append(PageTable.Entry(
                    entry.vaddr + start - entry.paddr, next_entry.paddr + start - next_entry.vaddr,
                    page_size, size // page_size, " ".join(flags),
                ))
        return translated

    def format_flags_stage2(self, flag_info):
        flag_info_key = (tuple(flag_info), self.TCR_ELx_HD)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        flags = []

        # DBM marks a writable entry, which is dirty once S2AP[1] (write) is set
        dirty = "DBM" in flag_info and ("S2AP=10" in flag_info or "S2AP=11" in flag_info)
        if "DBM" in flag_info and self.TCR_ELx_HD:
            # VTCR_EL2.HD makes the hardware set S2AP[1] at the first write
            flag_info = [info.replace("S2AP=0", "S2AP=1") for info in flag_info]

        if "S2AP=00" in flag_info:
            if "XN=00" in flag_info:
                flags.extend(["EL0/---", "EL1/---"])
            elif "XN=01" in flag_info:
                flags.extend(["EL0/---", "EL1/---"])
            elif "XN=10" in flag_info:
                flags.extend(["EL0/---", "EL1/---"])
            elif "XN=11" in flag_info:
                flags.extend(["EL0/---", "EL1/---"])
        elif "S2AP=01" in flag_info:
            if "XN=00" in flag_info:
                flags.extend(["EL0/R-X", "EL1/R-X"])
            elif "XN=01" in flag_info:
                flags.extend(["EL0/R-X", "EL1/R--"])
            elif "XN=10" in flag_info:
                flags.extend(["EL0/R--", "EL1/R--"])
            elif "XN=11" in flag_info:
                flags.extend(["EL0/R--", "EL1/R-X"])
        elif "S2AP=10" in flag_info:
            if "XN=00" in flag_info:
                flags.extend(["EL0/-W-", "EL1/-W-"])
            elif "XN=01" in flag_info:
                flags.extend(["EL0/-W-", "EL1/-W-"])
            elif "XN=10" in flag_info:
                flags.extend(["EL0/-W-", "EL1/-W-"])
            elif "XN=11" in flag_info:
                flags.extend(["EL0/-W-", "EL1/-W-"])
        elif "S2AP=11" in flag_info:
            if "XN=00" in flag_info:
                flags.extend(["EL0/RWX", "EL1/RWX"])
            elif "XN=01" in flag_info:
                flags.extend(["EL0/RWX", "EL1/RW-"])
            elif "XN=10" in flag_info:
                flags.extend(["EL0/RW-", "EL1/RW-"])
            elif "XN=11" in flag_info:
                flags.extend(["EL0/RW-", "EL1/RWX"])

        if not self.args.simple:
            if "AF" in flag_info:
                flags.append("ACCESSED")
            if "DBM" in flag_info:
                flags.append("DBM")
            if dirty:
                flags.append("DIRTY")
            # stage2 has no `nG` bit

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    def format_flags(self, flag_info):
        return self.__format_flags(
            flag_info, self.args.target_el, self.EL1_WXN, self.EL2_WXN, self.EL2_E2H, self.EL2_M20, self.EL3_WXN,
            self.TCR_ELx_HD,
        )

    def __format_flags(self, flag_info, TargetEL, EL1_WXN, EL2_WXN, EL2_E2H, EL2_M20, EL3_WXN, HD):
        flag_info_key = (tuple(flag_info), TargetEL, EL1_WXN, EL2_WXN, EL2_E2H, EL2_M20, EL3_WXN, HD)
        x = self.flags_strings_cache.get(flag_info_key, None)
        if x is not None:
            return x

        flags = []

        # AP/APTable parsing
        if "AP=00" in flag_info:
            disable_write_access = 0
            enable_unpriv_access = 0
        elif "AP=01" in flag_info:
            disable_write_access = 0
            enable_unpriv_access = 1
        elif "AP=10" in flag_info:
            disable_write_access = 1
            enable_unpriv_access = 0
        elif "AP=11" in flag_info:
            disable_write_access = 1
            enable_unpriv_access = 1
        # DBM marks a writable entry, which is dirty once AP[2] (read-only) is cleared
        dirty = "DBM" in flag_info and disable_write_access == 0
        if "DBM" in flag_info and HD:
            # TCR_ELx.HD makes the hardware clear AP[2] at the first write
            disable_write_access = 0
        if "APTable2=00" in flag_info:
            pass
        elif "APTable2=01" in flag_info:
            enable_unpriv_access &= 0
        elif "APTable2=10" in flag_info:
            disable_write_access |= 1
        elif "APTable2=11" in flag_info:
            disable_write_access |= 1
            enable_unpriv_access &= 0
        if "APTable1=00" in flag_info:
            pass
        elif "APTable1=01" in flag_info:
            enable_unpriv_access &= 0
        elif "APTable1=10" in flag_info:
            disable_write_access |= 1
        elif "APTable1=11" in flag_info:
            disable_write_access |= 1
            enable_unpriv_access &= 0
        if "APTable0=00" in flag_info:
            pass
        elif "APTable0=01" in flag_info:
            enable_unpriv_access &= 0
        elif "APTable0=10" in flag_info:
            disable_write_access |= 1
        elif "APTable0=11" in flag_info:
            disable_write_access |= 1
            enable_unpriv_access &= 0
        if "APTable-1=00" in flag_info:
            pass
        elif "APTable-1=01" in flag_info:
            enable_unpriv_access &= 0
        elif "APTable-1=10" in flag_info:
            disable_write_access |= 1
        elif "APTable-1=11" in flag_info:
            disable_write_access |= 1
            enable_unpriv_access &= 0

        # UXN/UXNTable, XN/XNTable, PXN/PXNTable, NS/NSTable parsing
        UXN = "UXN" in flag_info
        UXN |= "UXNTable2" in flag_info
        UXN |= "UXNTable1" in flag_info
        UXN |= "UXNTable0" in flag_info
        UXN |= "UXNTable-1" in flag_info
        XN = "XN" in flag_info
        XN |= "XNTable2" in flag_info
        XN |= "XNTable1" in flag_info
        XN |= "XNTable0" in flag_info
        XN |= "XNTable-1" in flag_info
        PXN = "PXN" in flag_info
        PXN |= "PXNTable2" in flag_info
        PXN |= "PXNTable1" in flag_info
        PXN |= "PXNTable0" in flag_info
        PXN |= "PXNTable-1" in flag_info
        NS = "NS" in flag_info
        NS |= "NSTable2" in flag_info
        NS |= "NSTable1" in flag_info
        NS |= "NSTable0" in flag_info
        NS |= "NSTable-1" in flag_info

        if TargetEL == 1:
            # always support 2VA ranges
            if UXN is False and PXN is False:
                if disable_write_access == 0 and enable_unpriv_access == 0:
                    if not EL1_WXN:
                        flags.extend(["EL0/--X", "EL1/RWX"])
                    else:
                        flags.extend(["EL0/--X", "EL1/RW-"])
                elif disable_write_access == 0 and enable_unpriv_access == 1:
                    if not EL1_WXN:
                        flags.extend(["EL0/RWX", "EL1/RW-"])
                    else:
                        flags.extend(["EL0/RW-", "EL1/RW-"])
                elif disable_write_access == 1 and enable_unpriv_access == 0:
                    flags.extend(["EL0/--X", "EL1/R-X"])
                elif disable_write_access == 1 and enable_unpriv_access == 1:
                    flags.extend(["EL0/R-X", "EL1/R-X"])
            elif UXN is False and PXN is True:
                if disable_write_access == 0 and enable_unpriv_access == 0:
                    flags.extend(["EL0/--X", "EL1/RW-"])
                elif disable_write_access == 0 and enable_unpriv_access == 1:
                    if not EL1_WXN:
                        flags.extend(["EL0/RWX", "EL1/RW-"])
                    else:
                        flags.extend(["EL0/RW-", "EL1/RW-"])
                elif disable_write_access == 1 and enable_unpriv_access == 0:
                    flags.extend(["EL0/--X", "EL1/R--"])
                elif disable_write_access == 1 and enable_unpriv_access == 1:
                    flags.extend(["EL0/R-X", "EL1/R--"])
            elif UXN is True and PXN is False:
                if disable_write_access == 0 and enable_unpriv_access == 0:
                    if not EL1_WXN:
                        flags.extend(["EL0/---", "EL1/RWX"])
                    else:
                        flags.extend(["EL0/---", "EL1/RW-"])
                elif disable_write_access == 0 and enable_unpriv_access == 1:
                    flags.extend(["EL0/RW-", "EL1/RW-"])
                elif disable_write_access == 1 and enable_unpriv_access == 0:
                    flags.extend(["EL0/---", "EL1/R-X"])
                elif disable_write_access == 1 and enable_unpriv_access == 1:
                    flags.extend(["EL0/R--", "EL1/R-X"])
            elif UXN is True and PXN is True:
                if disable_write_access == 0 and enable_unpriv_access == 0:
                    flags.extend(["EL0/---", "EL1/RW-"])
                elif disable_write_access == 0 and enable_unpriv_access == 1:
                    flags.extend(["EL0/RW-", "EL1/RW-"])
                elif disable_write_access == 1 and enable_unpriv_access == 0:
                    flags.extend(["EL0/---", "EL1/R--"])
                elif disable_write_access == 1 and enable_unpriv_access == 1:
                    flags.extend(["EL0/R--", "EL1/R--"])
        elif TargetEL == 2:
            if EL2_E2H:
                # support 2VA ranges if HCR_EL2.E2H == 1 (EL2&0 translation regime)
                if UXN is False and PXN is False:
                    if disable_write_access == 0 and enable_unpriv_access == 0:
                        if not EL2_WXN:
                            flags.extend(["EL0/--X", "EL2/RWX"])
                        else:
                            flags.extend(["EL0/--X", "EL2/RW-"])
                    elif disable_write_access == 0 and enable_unpriv_access == 1:
                        if not EL2_WXN:
                            flags.extend(["EL0/RWX", "EL2/RW-"])
                        else:
                            flags.extend(["EL0/RW-", "EL2/RW-"])
                    elif disable_write_access == 1 and enable_unpriv_access == 0:
                        flags.extend(["EL0/--X", "EL2/R-X"])
                    elif disable_write_access == 1 and enable_unpriv_access == 1:
                        flags.extend(["EL0/R-X", "EL2/R-X"])
                elif UXN is False and PXN is True:
                    if disable_write_access == 0 and enable_unpriv_access == 0:
                        flags.extend(["EL0/--X", "EL2/RW-"])
                    elif disable_write_access == 0 and enable_unpriv_access == 1:
                        if not EL2_WXN:
                            flags.extend(["EL0/RWX", "EL2/RW-"])
                        else:
                            flags.extend(["EL0/RW-", "EL2/RW-"])
                    elif disable_write_access == 1 and enable_unpriv_access == 0:
                        flags.extend(["EL0/--X", "EL2/R--"])
                    elif disable_write_access == 1 and enable_unpriv_access == 1:
                        flags.extend(["EL0/R-X", "EL2/R--"])
                elif UXN is True and PXN is False:
                    if disable_write_access == 0 and enable_unpriv_access == 0:
                        if not EL2_WXN:
                            flags.extend(["EL0/---", "EL2/RWX"])
                        else:
                            flags.extend(["EL0/---", "EL2/RW-"])
                    elif disable_write_access == 0 and enable_unpriv_access == 1:
                        flags.extend(["EL0/RW-", "EL2/RW-"])
                    elif disable_write_access == 1 and enable_unpriv_access == 0:
                        flags.extend(["EL0/---", "EL2/R-X"])
                    elif disable_write_access == 1 and enable_unpriv_access == 1:
                        flags.extend(["EL0/R--", "EL2/R-X"])
                elif UXN is True and PXN is True:
                    if disable_write_access == 0 and enable_unpriv_access == 0:
                        flags.extend(["EL0/---", "EL2/RW-"])
                    elif disable_write_access == 0 and enable_unpriv_access == 1:
                        flags.extend(["EL0/RW-", "EL2/RW-"])
                    elif disable_write_access == 1 and enable_unpriv_access == 0:
                        flags.extend(["EL0/---", "EL2/R--"])
                    elif disable_write_access == 1 and enable_unpriv_access == 1:
                        flags.extend(["EL0/R--", "EL2/R--"])
                # EL0 uses this regime only if HCR_EL2.{TGE,E2H} == {1,1} # codespell:ignore
                if not EL2_M20:
                    flags = [flag for flag in flags if not flag.startswith("EL0/")]
            else:
                # not support 2VA ranges if HCR_EL2.E2H == 0
                if XN is False:
                    if disable_write_access == 0:
                        if not EL2_WXN:
                            flags.append("EL2/RWX")
                        else:
                            flags.append("EL2/RW-")
                    elif disable_write_access == 1:
                        flags.append("EL2/R-X")
                elif XN is True:
                    if disable_write_access == 0:
                        flags.append("EL2/RW-")
                    elif disable_write_access == 1:
                        flags.append("EL2/R--")
        elif TargetEL == 3:
            if XN is False:
                if disable_write_access == 0:
                    if not EL3_WXN:
                        flags.append("EL3/RWX")
                    else:
                        flags.append("EL3/RW-")
                elif disable_write_access == 1:
                    flags.append("EL3/R-X")
            elif XN is True:
                if disable_write_access == 0:
                    flags.append("EL3/RW-")
                elif disable_write_access == 1:
                    flags.append("EL3/R--")
        if NS:
            flags.append("NS")

        if not self.args.simple:
            if "AF" in flag_info:
                flags.append("ACCESSED")
            if "DBM" in flag_info:
                flags.append("DBM")
            if dirty:
                flags.append("DIRTY")
            if "nG" not in flag_info:
                flags.append("GLOBAL")

        flag_string = " ".join(flags)
        self.flags_strings_cache[flag_info_key] = flag_string
        return flag_string

    """
    Relation diagram when CPU uses

      Stage1                  |     Stage2
    -------------------------------------------------------
    +----------------------+  |   +----------------------+
    | Guest OS table       | -|-> | Virtualization table |
    +----------------------+  |   +----------------------+
      TTBR0_EL1, TTBR1_EL1    |     VTTBR0_EL2
                              |
    +----------------------+  |
    | Hypervisor table     |  |
    +----------------------+  |
      TTBR0_EL2, TTBR1_EL2    |
                              |
    +----------------------+  |
    | Secure monitor table |  |
    +----------------------+  |
      TTBR0_EL3               |
                              |

    Since it is an implementation that dumps for each EL, consider as follows.

      TargetEL=1              |    TargetEL=2              |    TargetEL=3
    ---------------------------------------------------------------------------------
    +----------------------+  |  +----------------------+  |  +----------------------+
    | Guest OS table       |  |  | Virtualization table |  |  | Secure monitor table |
    +----------------------+  |  +----------------------+  |  +----------------------+
      TTBR0_EL1, TTBR1_EL1    |    VTTBR0_EL2              |    TTBR0_EL3
                              |                            |
                              |  +----------------------+  |
                              |  | Hypervisor table     |  |
                              |  +----------------------+  |
                              |    TTBR0_EL2, TTBR1_EL2    |
                              |                            |
    """

    def parse_bit_range(self, granule_bits, region_bits, is_stage2=False):
        if self.FEAT_LVA or (is_stage2 and self.FEAT_LPA2 and self.TCR_ELx_DS):
            IA_LVA_MAX = 52
        else:
            IA_LVA_MAX = 48
        if granule_bits == 12: # 4KB granule
            if region_bits > 48: # no block descriptor
                self.LEVELM1_BIT_RANGE = [48, min(IA_LVA_MAX, region_bits)]
            else:
                self.LEVELM1_BIT_RANGE = None
            if region_bits > 39:          # 512GB
                self.LEVEL0_BIT_RANGE = [39, min(48, region_bits)]
            else:
                self.LEVEL0_BIT_RANGE = None
            if region_bits > 30:          # 1GB
                self.LEVEL1_BIT_RANGE = [30, min(39, region_bits)]
            else:
                self.LEVEL1_BIT_RANGE = None
            if region_bits > 21:          # 2MB
                self.LEVEL2_BIT_RANGE = [21, min(30, region_bits)]
            else:
                self.LEVEL2_BIT_RANGE = None
            if region_bits > 12:          # 4KB
                self.LEVEL3_BIT_RANGE = [12, min(21, region_bits)]
            else:
                self.LEVEL3_BIT_RANGE = None
            self.OFFSET_BIT_RANGE = [0, 12]
        elif granule_bits == 14: # 16KB granule
            self.LEVELM1_BIT_RANGE = None
            if region_bits > 47:  # no block descriptor
                self.LEVEL0_BIT_RANGE = [47, min(IA_LVA_MAX, region_bits)]
            else:
                self.LEVEL0_BIT_RANGE = None
            if region_bits > 36:          # 64GB
                self.LEVEL1_BIT_RANGE = [36, min(47, region_bits)]
            else:
                self.LEVEL1_BIT_RANGE = None
            if region_bits > 25:          # 32MB
                self.LEVEL2_BIT_RANGE = [25, min(36, region_bits)]
            else:
                self.LEVEL2_BIT_RANGE = None
            if region_bits > 14:          # 16KB
                self.LEVEL3_BIT_RANGE = [14, min(25, region_bits)]
            else:
                self.LEVEL3_BIT_RANGE = None
            self.OFFSET_BIT_RANGE = [0, 14]
        elif granule_bits == 16: # 64KB granule
            self.LEVELM1_BIT_RANGE = None
            self.LEVEL0_BIT_RANGE = None
            if region_bits > 42:  # 4TB
                self.LEVEL1_BIT_RANGE = [42, min(IA_LVA_MAX, region_bits)]
            else:
                self.LEVEL1_BIT_RANGE = None
            if region_bits > 29:          # 512MB
                self.LEVEL2_BIT_RANGE = [29, min(42, region_bits)]
            else:
                self.LEVEL2_BIT_RANGE = None
            if region_bits > 16:          # 64KB
                self.LEVEL3_BIT_RANGE = [16, min(29, region_bits)]
            else:
                self.LEVEL3_BIT_RANGE = None
            self.OFFSET_BIT_RANGE = [0, 16]
        else:
            if not self.silent:
                self.err_add_out("Unsupported granule_bits")
            return

        if not self.silent:
            self.quiet_info_add_out("granule_bits: {:d}".format(granule_bits))
            self.quiet_info_add_out("LEVELM1_BIT_RANGE: " + str(self.LEVELM1_BIT_RANGE))
            self.quiet_info_add_out("LEVEL0_BIT_RANGE: " + str(self.LEVEL0_BIT_RANGE))
            self.quiet_info_add_out("LEVEL1_BIT_RANGE: " + str(self.LEVEL1_BIT_RANGE))
            self.quiet_info_add_out("LEVEL2_BIT_RANGE: " + str(self.LEVEL2_BIT_RANGE))
            self.quiet_info_add_out("LEVEL3_BIT_RANGE: " + str(self.LEVEL3_BIT_RANGE))
            self.quiet_info_add_out("OFFSET_BIT_RANGE: " + str(self.OFFSET_BIT_RANGE))
        return

    def get_entries_per_table(self, BIT_RANGE, granule_bits, region_bits, is_first_level):
        if is_first_level and region_bits > BIT_RANGE[1]:
            idx_bits = {12: 9, 14: 11, 16: 13}[granule_bits]
            offset_bits = granule_bits
            remainder = (region_bits - offset_bits) % idx_bits
            entries_per_table = 1 << (idx_bits + remainder)
        else:
            used_from_ia = BIT_RANGE[1] - BIT_RANGE[0]
            entries_per_table = 1 << used_from_ia

        if not self.silent:
            self.quiet_info_add_out("Entries per table: {:d}".format(entries_per_table))
        return entries_per_table

    def do_pagewalk(self, table_base, granule_bits, va_start, region_bits, start_level, is_stage2=False, is_2VAranges=False):
        # table_base: The start address of pagewalk.
        # granule_bits: One of [12, 14, 16]; It specifies how to separate the bits used for address translation.
        # va_start: The base address of translated address.
        # start_level: The start level of the pagewalking.
        # is_stage2: Whether VTTBR0_EL2 or not. Affects entry bitfield interpretation.
        # is_2VAranges: TTBR0/TTBR1 presence at target EL. Affects entry bitfield interpretation.
        self.mappings = []

        is_4k_granule = granule_bits == 12
        is_16k_granule = granule_bits == 14
        is_64k_granule = granule_bits == 16

        def read_table(addr, size, parent_flags):
            if is_stage2:
                return self.read_memory(addr, size)
            if getattr(self, "EL2_SECURE", False) and any(flag.startswith("NSTable") for flag in parent_flags):
                return self.read_mem_wrapper(addr, size, non_secure=True)
            return self.read_mem_wrapper(addr, size)

        def has_next_level(entry): # for Level0, 1, 2 but not Level3
            return (entry & 0b11) == 0b11

        def is_bit_set(entry, bit):
            return ((entry >> bit) & 1) == 1

        flags = []
        TABLE_BASE = [[va_start, table_base, flags]]


        # level -1 parse for 4KB granule
        if not self.silent:
            self.quiet_add_out(titlify("LEVEL -1"))
        if self.LEVELM1_BIT_RANGE is not None and start_level == -1:
            entries_per_table = self.get_entries_per_table(
                self.LEVELM1_BIT_RANGE, granule_bits, region_bits, is_first_level=(start_level == -1),
            )
            LEVELM1 = []
            COUNT = 0
            bit_shift = self.LEVELM1_BIT_RANGE[0]
            for va_base, table_base, parent_flags in ProgressBar(TABLE_BASE, desc="LEVEL -1", disable=self.args.quiet):
                try:
                    indices, entries = self.read_table_entries(
                        table_base, entries_per_table, 8, va_base, bit_shift,
                        functools.partial(read_table, parent_flags=parent_flags),
                    )
                except gdb.MemoryError:
                    # e.g., an IPA out of the stage2, or a virtual address given to --ttbr0
                    if not self.silent:
                        self.warn_add_out("Could not read the table at {:#x}; skipped".format(table_base))
                    continue
                COUNT += len(entries)
                for i, entry in zip(indices, entries):
                    # present flag
                    if entry & 1 == 0:
                        continue

                    # calc virtual address
                    new_va = va_base + (i << bit_shift)
                    new_va_end = new_va + (1 << bit_shift)

                    if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                        continue

                    is_table = has_next_level(entry)
                    # level -1 has no block descriptors, so it is an invalid entry
                    if not is_table:
                        continue

                    # calc flags
                    flags = parent_flags.copy()
                    if is_table:
                        if is_stage2:
                            pass
                        elif is_2VAranges:
                            if is_bit_set(entry, 59):
                                flags.append("PXNTable-1")
                            if is_bit_set(entry, 60):
                                flags.append("UXNTable-1")
                            flags.append("APTable-1={:02b}".format((entry >> 61) & 0b11))
                            if is_bit_set(entry, 63):
                                flags.append("NSTable-1")
                        else:
                            if is_bit_set(entry, 60):
                                flags.append("XNTable-1") # Use XNTable, not UXNTable # PXNTable is undefined
                            flags.append("APTable-1={:02b}".format((entry >> 61) & 0b11 & 0b10)) # APTable[0] must be 0
                            if is_bit_set(entry, 63):
                                flags.append("NSTable-1")
                    else:
                        # In ARMv8.7, level -1 has no block descriptors
                        raise ValueError("level -1 has no block descriptors")

                    # calc next table / output phys addr (drop the flag bits)
                    if is_table:
                        # In aRMv8.7, level -1 must be 4k_granule
                        if self.TCR_ELx_DS:
                            next_level_table = (entry & 0x0003_ffff_ffff_f000) | (((entry >> 8) & 0b11) << 50)
                        else:
                            next_level_table = entry & 0x0003_ffff_ffff_f000
                    else:
                        # In ARMv8.7, level -1 has no block descriptors
                        raise ValueError("level -1 has no block descriptors")

                    # make entry
                    if is_table:
                        LEVELM1.append([new_va, next_level_table, flags])
                        entry_type = "TABLE"
                    else:
                        # In ARMv8.7, level -1 has no block descriptors
                        raise ValueError("level -1 has no block descriptors")

                    # dump
                    if self.args.print_each_level:
                        if self.is_not_trace_target(new_va, new_va_end):
                            continue
                        addr = table_base + i * 8
                        line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                            addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                        )
                        if self.is_not_filter_target(line):
                            continue
                        self.out.append(line)

            if not self.silent:
                if self.args.print_each_level:
                    self.out.append(titlify(""))
                self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
                self.quiet_info_add_out("Level -1 Entry: {:d}".format(len(LEVELM1)))
                self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(LEVELM1)))
            self.mappings += []
        else:
            if not self.silent:
                self.quiet_info_add_out("LEVEL -1 is skipped")
            LEVELM1 = TABLE_BASE

        # level 0 parse for 4KB/16KB granule
        if not self.silent:
            self.quiet_add_out(titlify("LEVEL 0"))
        if self.LEVEL0_BIT_RANGE is not None and start_level <= 0:
            entries_per_table = self.get_entries_per_table(
                self.LEVEL0_BIT_RANGE, granule_bits, region_bits, is_first_level=(start_level == 0),
            )
            LEVEL0 = []
            GB512 = []
            COUNT = 0
            bit_shift = self.LEVEL0_BIT_RANGE[0]
            for va_base, table_base, parent_flags in ProgressBar(LEVELM1, desc="LEVEL 0", disable=self.args.quiet):
                try:
                    indices, entries = self.read_table_entries(
                        table_base, entries_per_table, 8, va_base, bit_shift,
                        functools.partial(read_table, parent_flags=parent_flags),
                    )
                except gdb.MemoryError:
                    # e.g., an IPA out of the stage2, or a virtual address given to --ttbr0
                    if not self.silent:
                        self.warn_add_out("Could not read the table at {:#x}; skipped".format(table_base))
                    continue
                COUNT += len(entries)
                for i, entry in zip(indices, entries):
                    # present flag
                    if entry & 1 == 0:
                        continue

                    # calc virtual address
                    new_va = va_base + (i << bit_shift)
                    new_va_end = new_va + (1 << bit_shift)

                    if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                        continue

                    is_table = has_next_level(entry)
                    # level 0 has a block descriptor only with the 4KB granule and FEAT_LPA, otherwise it is an invalid entry
                    if not is_table and not (is_4k_granule and self.FEAT_LPA):
                        continue

                    # calc flags
                    flags = parent_flags.copy()
                    if is_table:
                        if is_stage2:
                            # There are no flags in the table for VTTBR0_EL2.
                            pass
                        elif is_2VAranges:
                            if is_bit_set(entry, 59):
                                flags.append("PXNTable0")
                            if is_bit_set(entry, 60):
                                flags.append("UXNTable0")
                            flags.append("APTable0={:02b}".format((entry >> 61) & 0b11))
                            if is_bit_set(entry, 63):
                                flags.append("NSTable0")
                        else:
                            if is_bit_set(entry, 60):
                                flags.append("XNTable0") # Use XNTable, not UXNTable # PXNTable is undefined
                            flags.append("APTable0={:02b}".format((entry >> 61) & 0b11 & 0b10)) # APTable[0] must be 0
                            if is_bit_set(entry, 63):
                                flags.append("NSTable0")
                    else:
                        if is_stage2:
                            flags.append("MemAttr={:#x}".format((entry >> 2) & 0b1111))
                            flags.append("S2AP={:02b}".format((entry >> 6) & 0b11))
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            flags.append("XN={:02b}".format((entry >> 53) & 0b11)) # Use XN, not UXN
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                        elif is_2VAranges:
                            flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                            if is_bit_set(entry, 5):
                                flags.append("NS")
                            flags.append("AP={:02b}".format((entry >> 6) & 0b11))
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 11):
                                flags.append("nG")
                            if is_bit_set(entry, 16):
                                flags.append("nT")
                            if is_bit_set(entry, 50):
                                flags.append("GP")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            if is_bit_set(entry, 53):
                                flags.append("PXN")
                            if is_bit_set(entry, 54):
                                flags.append("UXN")
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                        else:
                            flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                            if is_bit_set(entry, 5):
                                flags.append("NS")
                            flags.append("AP={:02b}".format((entry >> 6) & 0b11 & 0b10)) # AP[0] must be 0
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 11):
                                flags.append("nG")
                            if is_bit_set(entry, 16):
                                flags.append("nT")
                            if is_bit_set(entry, 50):
                                flags.append("GP")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            if is_bit_set(entry, 54):
                                flags.append("XN") # Use XN, not UXN # PXN is undefined
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))

                    # calc next table / output phys addr (drop the flag bits)
                    if is_table:
                        if self.FEAT_LPA:
                            # In aRMv8.7, level 0 must be 4k_granule or 16k_granule
                            if self.TCR_ELx_DS:
                                next_level_table = (entry & 0x0003_ffff_ffff_f000) | (((entry >> 8) & 0b11) << 50)
                            else:
                                next_level_table = entry & 0x0003_ffff_ffff_f000
                        else:
                            next_level_table = entry & 0x0000_ffff_ffff_f000
                    else:
                        if self.FEAT_LPA:
                            # In aRMv8.7, level 0 must be 4k_granule or 16k_granule
                            if self.TCR_ELx_DS:
                                phys_addr = (entry & 0x0003_ffff_fffe_0000) | (((entry >> 8) & 0b11) << 50)
                            else:
                                phys_addr = entry & 0x0003_ffff_fffe_0000
                        else:
                            # In ARMv8.7, level 0 + no-FEAT_LPA has no block descriptors
                            raise ValueError("level 0 has no block descriptors without FEAT_LPA")

                    # make entry
                    if is_table:
                        LEVEL0.append([new_va, next_level_table, flags])
                        entry_type = "TABLE"
                    else:
                        virt_addr = new_va
                        page_count = 1
                        if is_stage2:
                            flag_string = self.format_flags_stage2(flags)
                        else:
                            flag_string = self.format_flags(flags)
                        if is_4k_granule:
                            page_size = 512 * 1024 * 1024 * 1024
                            GB512.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                            entry_type = "512GB-PAGE"
                        else:
                            raise ValueError("a 512GB page is available only with the 4KB granule")

                    # dump
                    if self.args.print_each_level:
                        if self.is_not_trace_target(new_va, new_va_end):
                            continue
                        addr = table_base + i * 8
                        line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                            addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                        )
                        if self.is_not_filter_target(line):
                            continue
                        self.out.append(line)

            if not self.silent:
                if self.args.print_each_level:
                    self.out.append(titlify(""))
                self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
                self.quiet_info_add_out("Level 0 Entry: {:d}".format(len(LEVEL0)))
                self.quiet_info_add_out("PT Entry (512GB): {:d}".format(len(GB512)))
                self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(LEVEL0) - len(GB512)))
            self.mappings += GB512
        else:
            if not self.silent:
                self.quiet_info_add_out("LEVEL 0 is skipped")
            LEVEL0 = TABLE_BASE

        # level 1 parse for 4KB/16KB/64KB granule
        if not self.silent:
            self.quiet_add_out(titlify("LEVEL 1"))
        if self.LEVEL1_BIT_RANGE is not None and start_level <= 1:
            entries_per_table = self.get_entries_per_table(
                self.LEVEL1_BIT_RANGE, granule_bits, region_bits, is_first_level=(start_level == 1),
            )
            LEVEL1 = []
            GB1 = []
            TB4 = []
            GB64 = []
            COUNT = 0
            bit_shift = self.LEVEL1_BIT_RANGE[0]
            for va_base, table_base, parent_flags in ProgressBar(LEVEL0, desc="LEVEL 1", disable=self.args.quiet):
                try:
                    indices, entries = self.read_table_entries(
                        table_base, entries_per_table, 8, va_base, bit_shift,
                        functools.partial(read_table, parent_flags=parent_flags),
                    )
                except gdb.MemoryError:
                    # e.g., an IPA out of the stage2, or a virtual address given to --ttbr0
                    if not self.silent:
                        self.warn_add_out("Could not read the table at {:#x}; skipped".format(table_base))
                    continue
                COUNT += len(entries)
                for i, entry in zip(indices, entries):
                    # present flag
                    if entry & 1 == 0:
                        continue

                    # calc virtual address
                    new_va = va_base + (i << bit_shift)
                    new_va_end = new_va + (1 << bit_shift)

                    if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                        continue

                    is_table = has_next_level(entry)

                    # calc flags
                    flags = parent_flags.copy()
                    if is_table:
                        if is_stage2:
                            # There are no flags in the table for VTTBR0_EL2.
                            pass
                        elif is_2VAranges:
                            if is_bit_set(entry, 59):
                                flags.append("PXNTable1")
                            if is_bit_set(entry, 60):
                                flags.append("UXNTable1")
                            flags.append("APTable1={:02b}".format((entry >> 61) & 0b11))
                            if is_bit_set(entry, 63):
                                flags.append("NSTable1")
                        else:
                            if is_bit_set(entry, 60):
                                flags.append("XNTable1") # Use XNTable, not UXNTable # PXNTable is undefined
                            flags.append("APTable1={:02b}".format((entry >> 61) & 0b11 & 0b10)) # APTable[0] must be 0
                            if is_bit_set(entry, 63):
                                flags.append("NSTable1")
                    else:
                        if is_stage2:
                            flags.append("MemAttr={:#x}".format((entry >> 2) & 0b1111))
                            flags.append("S2AP={:02b}".format((entry >> 6) & 0b11))
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            flags.append("XN={:02b}".format((entry >> 53) & 0b11)) # Use XN, not UXN
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                        elif is_2VAranges:
                            flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                            if is_bit_set(entry, 5):
                                flags.append("NS")
                            flags.append("AP={:02b}".format((entry >> 6) & 0b11))
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 11):
                                flags.append("nG")
                            if is_bit_set(entry, 16):
                                flags.append("nT")
                            if is_bit_set(entry, 50):
                                flags.append("GP")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            if is_bit_set(entry, 53):
                                flags.append("PXN")
                            if is_bit_set(entry, 54):
                                flags.append("UXN")
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                        else:
                            flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                            if is_bit_set(entry, 5):
                                flags.append("NS")
                            flags.append("AP={:02b}".format((entry >> 6) & 0b11 & 0b10)) # AP[0] must be 0
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 11):
                                flags.append("nG")
                            if is_bit_set(entry, 16):
                                flags.append("nT")
                            if is_bit_set(entry, 50):
                                flags.append("GP")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            if is_bit_set(entry, 54):
                                flags.append("XN") # Use XN, not UXN # PXN is undefined
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))

                    # calc next table / output phys addr (drop the flag bits)
                    if is_table:
                        if self.FEAT_LPA:
                            if is_64k_granule:
                                next_level_table = (entry & 0x0000_ffff_ffff_0000) | (((entry >> 12) & 0b1111) << 48)
                            else: # 4k or 16k
                                if self.TCR_ELx_DS:
                                    next_level_table = (entry & 0x0003_ffff_ffff_f000) | (((entry >> 8) & 0b11) << 50)
                                else:
                                    next_level_table = entry & 0x0003_ffff_ffff_f000
                        else:
                            next_level_table = entry & 0x0000_ffff_ffff_f000
                    else:
                        if self.FEAT_LPA:
                            if is_64k_granule:
                                phys_addr = (entry & 0x0000_ffff_fffe_0000) | (((entry >> 12) & 0b1111) << 48)
                            else: # 4k or 16k
                                if self.TCR_ELx_DS:
                                    phys_addr = (entry & 0x0003_ffff_fffe_0000) | (((entry >> 8) & 0b11) << 50)
                                else:
                                    phys_addr = entry & 0x0003_ffff_fffe_0000
                        else:
                            phys_addr = entry & 0x0000_ffff_fffe_0000

                    # make entry
                    if is_table:
                        LEVEL1.append([new_va, next_level_table, flags])
                        entry_type = "TABLE"
                    else:
                        virt_addr = new_va
                        page_count = 1
                        if is_stage2:
                            flag_string = self.format_flags_stage2(flags)
                        else:
                            flag_string = self.format_flags(flags)
                        if is_4k_granule:
                            page_size = 1 * 1024 * 1024 * 1024
                            GB1.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                            entry_type = "1GB-PAGE"
                        elif is_16k_granule:
                            page_size = 64 * 1024 * 1024 * 1024
                            GB64.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                            entry_type = "64GB-PAGE"
                        elif is_64k_granule:
                            page_size = 4 * 1024 * 1024 * 1024 * 1024
                            TB4.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                            entry_type = "4TB-PAGE"

                    # dump
                    if self.args.print_each_level:
                        if self.is_not_trace_target(new_va, new_va_end):
                            continue
                        addr = table_base + i * 8
                        line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                            addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                        )
                        if self.is_not_filter_target(line):
                            continue
                        self.out.append(line)

            if not self.silent:
                if self.args.print_each_level:
                    self.out.append(titlify(""))
                self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
                self.quiet_info_add_out("Level 1 Entry: {:d}".format(len(LEVEL1)))
                self.quiet_info_add_out("PT Entry (1GB): {:d}".format(len(GB1)))
                self.quiet_info_add_out("PT Entry (64GB): {:d}".format(len(GB64)))
                self.quiet_info_add_out("PT Entry (4TB): {:d}".format(len(TB4)))
                self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(LEVEL1) - len(GB1) - len(GB64) - len(TB4)))
            self.mappings += GB1 + GB64 + TB4
        else:
            if not self.silent:
                self.quiet_info_add_out("LEVEL 1 is skipped")
            LEVEL1 = LEVEL0

        # level 2 parse for 4KB/16KB/64KB granule
        if not self.silent:
            self.quiet_add_out(titlify("LEVEL 2"))
        if self.LEVEL2_BIT_RANGE is not None and start_level <= 2:
            entries_per_table = self.get_entries_per_table(
                self.LEVEL2_BIT_RANGE, granule_bits, region_bits, is_first_level=(start_level == 2),
            )
            LEVEL2 = []
            MB2 = []
            MB32 = []
            MB512 = []
            COUNT = 0
            bit_shift = self.LEVEL2_BIT_RANGE[0]
            for va_base, table_base, parent_flags in ProgressBar(LEVEL1, desc="LEVEL 2", disable=self.args.quiet):
                try:
                    indices, entries = self.read_table_entries(
                        table_base, entries_per_table, 8, va_base, bit_shift,
                        functools.partial(read_table, parent_flags=parent_flags),
                    )
                except gdb.MemoryError:
                    # e.g., an IPA out of the stage2, or a virtual address given to --ttbr0
                    if not self.silent:
                        self.warn_add_out("Could not read the table at {:#x}; skipped".format(table_base))
                    continue
                COUNT += len(entries)
                for i, entry in zip(indices, entries):
                    # present flag
                    if entry & 1 == 0:
                        continue

                    # calc virtual address
                    new_va = va_base + (i << bit_shift)
                    new_va_end = new_va + (1 << bit_shift)

                    if self.trace_only and self.is_not_trace_target(new_va, new_va_end):
                        continue

                    is_table = has_next_level(entry)

                    # calc flags
                    flags = parent_flags.copy()
                    if is_table:
                        if is_stage2:
                            # There are no flags in the table for VTTBR0_EL2.
                            pass
                        elif is_2VAranges:
                            if is_bit_set(entry, 59):
                                flags.append("PXNTable2")
                            if is_bit_set(entry, 60):
                                flags.append("UXNTable2")
                            flags.append("APTable2={:02b}".format((entry >> 61) & 0b11))
                            if is_bit_set(entry, 63):
                                flags.append("NSTable2")
                        else:
                            if is_bit_set(entry, 60):
                                flags.append("XNTable2") # Use XNTable, not UXNTable # PXNTable is undefined
                            flags.append("APTable2={:02b}".format((entry >> 61) & 0b11 & 0b10)) # APTable[0] must be 0
                            if is_bit_set(entry, 63):
                                flags.append("NSTable2")
                    else:
                        if is_stage2:
                            flags.append("MemAttr={:#x}".format((entry >> 2) & 0b1111))
                            flags.append("S2AP={:02b}".format((entry >> 6) & 0b11))
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            flags.append("XN={:02b}".format((entry >> 53) & 0b11)) # Use XN, not UXN
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                        elif is_2VAranges:
                            flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                            if is_bit_set(entry, 5):
                                flags.append("NS")
                            flags.append("AP={:02b}".format((entry >> 6) & 0b11))
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 11):
                                flags.append("nG")
                            if is_bit_set(entry, 16):
                                flags.append("nT")
                            if is_bit_set(entry, 50):
                                flags.append("GP")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            if is_bit_set(entry, 53):
                                flags.append("PXN")
                            if is_bit_set(entry, 54):
                                flags.append("UXN")
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                        else:
                            flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                            if is_bit_set(entry, 5):
                                flags.append("NS")
                            flags.append("AP={:02b}".format((entry >> 6) & 0b11 & 0b10)) # AP[0] must be 0
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 11):
                                flags.append("nG")
                            if is_bit_set(entry, 16):
                                flags.append("nT")
                            if is_bit_set(entry, 50):
                                flags.append("GP")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            if is_bit_set(entry, 54):
                                flags.append("XN") # Use XN, not UXN # PXN is undefined
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))

                    # calc next table / output phys addr (drop the flag bits)
                    if is_table:
                        if self.FEAT_LPA:
                            if is_64k_granule:
                                next_level_table = (entry & 0x0000_ffff_ffff_0000) | (((entry >> 12) & 0b1111) << 48)
                            else: # 4k or 16k
                                if self.TCR_ELx_DS:
                                    next_level_table = (entry & 0x0003_ffff_ffff_f000) | (((entry >> 8) & 0b11) << 50)
                                else:
                                    next_level_table = entry & 0x0003_ffff_ffff_f000
                        else:
                            next_level_table = entry & 0x0000_ffff_ffff_f000
                    else:
                        if self.FEAT_LPA:
                            if is_64k_granule:
                                phys_addr = (entry & 0x0000_ffff_fffe_0000) | (((entry >> 12) & 0b1111) << 48)
                            else: # 4k or 16k
                                if self.TCR_ELx_DS:
                                    phys_addr = (entry & 0x0003_ffff_fffe_0000) | (((entry >> 8) & 0b11) << 50)
                                else:
                                    phys_addr = entry & 0x0003_ffff_fffe_0000
                        else:
                            phys_addr = entry & 0x0000_ffff_fffe_0000

                    # make entry
                    if is_table:
                        LEVEL2.append([new_va, next_level_table, flags])
                        entry_type = "TABLE"
                    else:
                        virt_addr = new_va
                        page_count = 1
                        if is_stage2:
                            flag_string = self.format_flags_stage2(flags)
                        else:
                            flag_string = self.format_flags(flags)
                        if is_4k_granule:
                            page_size = 2 * 1024 * 1024
                            MB2.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                            entry_type = "2MB-PAGE"
                        elif is_16k_granule:
                            page_size = 32 * 1024 * 1024
                            MB32.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                            entry_type = "32MB-PAGE"
                        elif is_64k_granule:
                            page_size = 512 * 1024 * 1024
                            MB512.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                            entry_type = "512MB-PAGE"

                    # dump
                    if self.args.print_each_level:
                        if self.is_not_trace_target(new_va, new_va_end):
                            continue
                        addr = table_base + i * 8
                        line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                            addr, entry, new_va, new_va_end, entry_type, " ".join(flags),
                        )
                        if self.is_not_filter_target(line):
                            continue
                        self.out.append(line)

            if not self.silent:
                if self.args.print_each_level:
                    self.out.append(titlify(""))
                self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
                self.quiet_info_add_out("Level 2 Entry: {:d}".format(len(LEVEL2)))
                self.quiet_info_add_out("PT Entry (2MB): {:d}".format(len(MB2)))
                self.quiet_info_add_out("PT Entry (32MB): {:d}".format(len(MB32)))
                self.quiet_info_add_out("PT Entry (512MB): {:d}".format(len(MB512)))
                self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(LEVEL2) - len(MB2) - len(MB32) - len(MB512)))
            self.mappings += MB2 + MB32 + MB512
        else:
            if not self.silent:
                self.quiet_info_add_out("LEVEL 2 is skipped")
            LEVEL2 = LEVEL1

        # level 3 parse for 4KB/16KB/64KB granule
        if not self.silent:
            self.quiet_add_out(titlify("LEVEL 3"))
        if self.LEVEL3_BIT_RANGE is not None and start_level <= 3:
            entries_per_table = self.get_entries_per_table(
                self.LEVEL3_BIT_RANGE, granule_bits, region_bits, is_first_level=False,
            )
            KB4 = []
            KB16 = []
            KB64 = []
            COUNT = 0
            flag_cache = {}

            bit_shift = self.LEVEL3_BIT_RANGE[0]
            for va_base, table_base, parent_flags in ProgressBar(LEVEL2, desc="LEVEL 3", disable=self.args.quiet):
                try:
                    indices, entries = self.read_table_entries(
                        table_base, entries_per_table, 8, va_base, bit_shift,
                        functools.partial(read_table, parent_flags=parent_flags),
                    )
                except gdb.MemoryError:
                    # e.g., an IPA out of the stage2, or a virtual address given to --ttbr0
                    if not self.silent:
                        self.warn_add_out("Could not read the table at {:#x}; skipped".format(table_base))
                    continue
                COUNT += len(entries)
                for i, entry in zip(indices, entries):
                    # present flag
                    if entry & 1 == 0:
                        continue

                    # calc virtual address
                    virt_addr = va_base + (i << bit_shift)
                    virt_addr_end = virt_addr + (1 << bit_shift)

                    if self.trace_only and self.is_not_trace_target(virt_addr, virt_addr_end):
                        continue

                    # level 3 has no table descriptors, and 0b01 is reserved, so it is an invalid entry
                    if (entry & 0b11) != 0b11:
                        continue

                    # calc flags
                    flags = parent_flags.copy()
                    if (entry & 0b11) == 0b11:
                        if is_stage2:
                            flags.append("MemAttr={:#x}".format((entry >> 2) & 0b1111))
                            flags.append("S2AP={:02b}".format((entry >> 6) & 0b11))
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            flags.append("XN={:02b}".format((entry >> 53) & 0b11)) # Use XN, not UXN
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                        elif is_2VAranges:
                            # This route passes many times, so make a memo
                            entry_flags_key = entry & 0x787c_0000_0000_0ffc
                            x = flag_cache.get(entry_flags_key, None)
                            if x is not None:
                                flags.extend(x)
                            else:
                                flags_tmp = []
                                flags_tmp.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                                if is_bit_set(entry, 5):
                                    flags_tmp.append("NS")
                                flags_tmp.append("AP={:02b}".format((entry >> 6) & 0b11))
                                if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                    flags_tmp.append("SH={:02b}".format((entry >> 8) & 0b11))
                                if is_bit_set(entry, 10):
                                    flags_tmp.append("AF")
                                if is_bit_set(entry, 11):
                                    flags_tmp.append("nG")
                                # nT (bit 16) is only for a block, and a part of OA in a page
                                if is_bit_set(entry, 50):
                                    flags_tmp.append("GP")
                                if is_bit_set(entry, 51):
                                    flags_tmp.append("DBM")
                                if is_bit_set(entry, 52):
                                    flags_tmp.append("Contiguous")
                                if is_bit_set(entry, 53):
                                    flags_tmp.append("PXN")
                                if is_bit_set(entry, 54):
                                    flags_tmp.append("UXN")
                                flags_tmp.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                                flag_cache[entry_flags_key] = flags_tmp
                                flags.extend(flags_tmp)
                        else:
                            flags.append("AttrIndx={:03b}".format((entry >> 2) & 0b111))
                            if is_bit_set(entry, 5):
                                flags.append("NS")
                            flags.append("AP={:02b}".format((entry >> 6) & 0b11 & 0b10)) # AP[0] must be 0
                            if not self.TCR_ELx_DS: # bits[9:8] are OA[51:50] with DS=1
                                flags.append("SH={:02b}".format((entry >> 8) & 0b11))
                            if is_bit_set(entry, 10):
                                flags.append("AF")
                            if is_bit_set(entry, 11):
                                flags.append("nG")
                            # nT (bit 16) is only for a block, and a part of OA in a page
                            if is_bit_set(entry, 50):
                                flags.append("GP")
                            if is_bit_set(entry, 51):
                                flags.append("DBM")
                            if is_bit_set(entry, 52):
                                flags.append("Contiguous")
                            if is_bit_set(entry, 54):
                                flags.append("XN") # Use XN, not UXN # PXN is undefined
                            flags.append("PBHA={:#x}".format((entry >> 59) & 0b1111))
                    else:
                        # In ARMv8.7, level 3 has no table descriptors
                        raise ValueError("level 3 has no table descriptors")

                    # calc next table / output phys addr (drop the flag bits)
                    if is_4k_granule:
                        if self.FEAT_LPA:
                            if self.TCR_ELx_DS:
                                phys_addr = (entry & 0x0003_ffff_ffff_f000) | (((entry >> 8) & 0b11) << 50)
                            else:
                                phys_addr = entry & 0x0003_ffff_ffff_f000
                        else:
                            phys_addr = entry & 0x0000_ffff_ffff_f000
                    elif is_16k_granule:
                        if self.FEAT_LPA:
                            if self.TCR_ELx_DS:
                                phys_addr = (entry & 0x0003_ffff_ffff_c000) | (((entry >> 8) & 0b11) << 50)
                            else:
                                phys_addr = entry & 0x0003_ffff_ffff_c000
                        else:
                            phys_addr = entry & 0x0000_ffff_ffff_c000
                    elif is_64k_granule:
                        if self.FEAT_LPA:
                            phys_addr = (entry & 0x0000_ffff_ffff_0000) | (((entry >> 12) & 0b1111) << 48)
                        else:
                            phys_addr = entry & 0x0000_ffff_ffff_0000

                    # make entry
                    page_count = 1
                    if is_stage2:
                        flag_string = self.format_flags_stage2(flags)
                    else:
                        flag_string = self.format_flags(flags)
                    if is_4k_granule:
                        page_size = 4 * 1024
                        KB4.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                        entry_type = "4KB-PAGE"
                    elif is_16k_granule:
                        page_size = 16 * 1024
                        KB16.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                        entry_type = "16KB-PAGE"
                    elif is_64k_granule:
                        page_size = 64 * 1024
                        KB64.append(PageTable.Entry(virt_addr, phys_addr, page_size, page_count, flag_string))
                        entry_type = "64KB-PAGE"

                    # dump
                    if self.args.print_each_level:
                        if self.is_not_trace_target(virt_addr, virt_addr_end):
                            continue
                        addr = table_base + i * 8
                        line = "{:#018x}: {:#018x} (virt:{:#018x}-{:#018x},type:{:s}) {:s}".format(
                            addr, entry, virt_addr, virt_addr_end, entry_type, " ".join(flags),
                        )
                        if self.is_not_filter_target(line):
                            continue
                        self.out.append(line)

            if not self.silent:
                if self.args.print_each_level:
                    self.out.append(titlify(""))
                self.quiet_info_add_out("Number of entries: {:d}".format(COUNT))
                self.quiet_info_add_out("PT Entry (4KB): {:d}".format(len(KB4)))
                self.quiet_info_add_out("PT Entry (16KB): {:d}".format(len(KB16)))
                self.quiet_info_add_out("PT Entry (64KB): {:d}".format(len(KB64)))
                self.quiet_info_add_out("Invalid entries: {:d}".format(COUNT - len(KB4) - len(KB16) - len(KB64)))
            self.mappings += KB4 + KB16 + KB64
        else:
            if not self.silent:
                self.quiet_info_add_out("LEVEL 3 is skipped")

        if not is_stage2 and self.EL2_VM and self.args.target_el == 1:
            self.mappings = self.translate_stage2_mappings(self.mappings)

        # finalize
        if not self.silent:
            self.quiet_add_out(titlify("Total"))
            self.quiet_info_add_out("PT Entry (Total): {:d}".format(len(self.mappings)))
        self.mappings = sorted(self.mappings)
        return

    def get_granule_bits(self, TG, reg_name):
        if reg_name == "TG0":
            if TG == 0b00:
                return 12 # 4KB
            elif TG == 0b01:
                return 16 # 64KB
            elif TG == 0b10:
                return 14 # 16KB
        elif reg_name == "TG1":
            if TG == 0b01:
                return 14 # 16KB
            elif TG == 0b10:
                return 12 # 4KB
            elif TG == 0b11:
                return 16 # 64KB
        self.err_add_out("Unsupported {:s}".format(reg_name))
        return None

    def get_pa_size_for_ps(self, ps, granule):
        if ps == 0b110:
            if granule == 16:
                return 52
            if (granule == 14 or granule == 12) and self.TCR_ELx_DS:
                return 52
            return 48

        return {
            0b000: 32,
            0b001: 36,
            0b010: 40,
            0b011: 42,
            0b100: 44,
            0b101: 48,
            0b110: 52,
            0b111: 56, # unsupported for TCR_EL2
        }[ps]

    def get_start_level(self, TnSZ, granule_bits):
        if self.FEAT_LPA2:
            if self.TCR_ELx_DS:
                if granule_bits == 12:
                    if TnSZ < 0x10:
                        return -1
        return 0

    def get_translation_base_addr(self, PS, TTBR, granule_bits):
        if PS == 0b110 and self.get_pa_size_for_ps(PS, granule_bits) > 48:
            if (granule_bits == 16 and self.FEAT_LPA) or (granule_bits in (12, 14) and self.FEAT_LPA2):
                high = TTBR & 0xffff_ffff_ffc0
                low = (TTBR >> 2) & 0b1111
                return high | (low << 48)
            else:
                self.err_add_out("Unsupported FEAT_LPA and IPS pair")
                return None
        return TTBR & 0xffff_ffff_fffe

    def pagewalk_TTBR0_EL1(self):
        self.out.append(titlify("$TTBR0_EL1", color="bold", msg_color="bold"))

        if self.args.user_specified_ttbr0 is not None:
            TTBR0_EL1 = self.args.user_specified_ttbr0
        else:
            TTBR0_EL1 = get_register("$TTBR0_EL1", use_mbed_exec=True)
        TCR_EL1 = get_register("$TCR_EL1", use_mbed_exec=True)
        if TTBR0_EL1 == 0:
            self.warn_add_out("Maybe unused TTBR0_EL1")
            return

        self.TCR_ELx_DS = ((TCR_EL1 >> 59) & 1) == 1
        self.TCR_ELx_HD = ((TCR_EL1 >> 40) & 1) == 1
        IPS = (TCR_EL1 >> 32) & 0b111
        TG0 = (TCR_EL1 >> 14) & 0b11
        T0SZ = TCR_EL1 & 0b111111

        granule_bits = self.get_granule_bits(TG0, "TG0")
        if granule_bits is None:
            return

        va_start = 0
        va_end = va_start + (2 ** (64 - T0SZ))
        va_bits = int(math.log2(va_end - va_start))
        page_size = 2 ** (granule_bits - 10)
        intermediate_pa_size = self.get_pa_size_for_ps(IPS, granule_bits)
        start_level = self.get_start_level(T0SZ, granule_bits)

        translation_base_addr = self.get_translation_base_addr(IPS, TTBR0_EL1, granule_bits)
        if translation_base_addr is None:
            return

        self.quiet_info_add_out("$TTBR0_EL1: {:#x}".format(TTBR0_EL1))
        self.quiet_info_add_out("$TCR_EL1: {:#x}".format(TCR_EL1))
        self.quiet_info_add_out("Intermediate Physical Address Size: {:d} bits".format(intermediate_pa_size))
        self.quiet_info_add_out("EL1 User Region: {:#018x} - {:#018x} ({:d} bits)".format(va_start, va_end - 1, va_bits))
        self.quiet_info_add_out("EL1 User Page Size: {:d}KB (per page)".format(page_size))
        EPD0 = (TCR_EL1 >> 7) & 1
        self.quiet_info_add_out("EPD0: {:d}".format(EPD0))

        self.parse_bit_range(granule_bits, va_bits)
        if not self.use_cached_mapping(
            "ttbr0el1_mappings", TTBR0_EL1=TTBR0_EL1, TCR_EL1=TCR_EL1,
            SCTLR=get_register("$SCTLR_EL1"), HCR_EL2=get_register("$HCR_EL2"),
            VTTBR_EL2=get_register("$VTTBR_EL2"), VTCR_EL2=get_register("$VTCR_EL2"),
            VSTTBR_EL2=get_register("$VSTTBR_EL2"), VSTCR_EL2=get_register("$VSTCR_EL2"),
            SECURE=getattr(self, "EL2_SECURE", False),
        ):
            self.flags_strings_cache = {}
            self.do_pagewalk(translation_base_addr, granule_bits, va_start, va_bits, start_level, is_2VAranges=True)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.ttbr0el1_mappings = self.mappings.copy()
        self.make_out(self.ttbr0el1_mappings, walk_disabled=bool(EPD0))
        return

    def pagewalk_TTBR1_EL1(self):
        self.out.append(titlify("$TTBR1_EL1", color="bold", msg_color="bold"))

        TTBR1_EL1 = get_register("$TTBR1_EL1", use_mbed_exec=True)
        TCR_EL1 = get_register("$TCR_EL1", use_mbed_exec=True)
        if TTBR1_EL1 == 0:
            self.warn_add_out("Maybe unused TTBR1_EL1")
            return

        self.TCR_ELx_DS = ((TCR_EL1 >> 59) & 1) == 1
        self.TCR_ELx_HD = ((TCR_EL1 >> 40) & 1) == 1
        IPS = (TCR_EL1 >> 32) & 0b111
        TG1 = (TCR_EL1 >> 30) & 0b11
        T1SZ = (TCR_EL1 >> 16) & 0b111111

        granule_bits = self.get_granule_bits(TG1, "TG1")
        if granule_bits is None:
            return

        va_end = 2 ** 64
        va_start = va_end - (2 ** (64 - T1SZ))
        va_bits = int(math.log2(va_end - va_start))
        page_size = 2 ** (granule_bits - 10)
        intermediate_pa_size = self.get_pa_size_for_ps(IPS, granule_bits)
        start_level = self.get_start_level(T1SZ, granule_bits)

        translation_base_addr = self.get_translation_base_addr(IPS, TTBR1_EL1, granule_bits)
        if translation_base_addr is None:
            return

        self.quiet_info_add_out("$TTBR1_EL1: {:#x}".format(TTBR1_EL1))
        self.quiet_info_add_out("$TCR_EL1: {:#x}".format(TCR_EL1))
        self.quiet_info_add_out("Intermediate Physical Address Size: {:d} bits".format(intermediate_pa_size))
        self.quiet_info_add_out("EL1 Kernel Region: {:#018x} - {:#018x} ({:d} bits)".format(va_start, va_end - 1, va_bits))
        self.quiet_info_add_out("EL1 Kernel Page Size: {:d}KB (per page)".format(page_size))
        EPD1 = (TCR_EL1 >> 23) & 1
        self.quiet_info_add_out("EPD1: {:d}".format(EPD1))

        self.parse_bit_range(granule_bits, va_bits)
        if not self.use_cached_mapping(
            "ttbr1el1_mappings", TTBR1_EL1=TTBR1_EL1, TCR_EL1=TCR_EL1,
            SCTLR=get_register("$SCTLR_EL1"), HCR_EL2=get_register("$HCR_EL2"),
            VTTBR_EL2=get_register("$VTTBR_EL2"), VTCR_EL2=get_register("$VTCR_EL2"),
            VSTTBR_EL2=get_register("$VSTTBR_EL2"), VSTCR_EL2=get_register("$VSTCR_EL2"),
            SECURE=getattr(self, "EL2_SECURE", False),
        ):
            self.flags_strings_cache = {}
            self.do_pagewalk(translation_base_addr, granule_bits, va_start, va_bits, start_level, is_2VAranges=True)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.ttbr1el1_mappings = self.mappings.copy()
        self.make_out(self.ttbr1el1_mappings, walk_disabled=bool(EPD1))
        return

    def pagewalk_VTTBR_EL2(self, secure=False):
        if secure:
            base_name = "VSTTBR_EL2"
            control_name = "VSTCR_EL2"
            cache_field = "vsttbrel2_mappings"
        else:
            base_name = "VTTBR_EL2"
            control_name = "VTCR_EL2"
            cache_field = "vttbrel2_mappings"
        if not self.silent:
            self.out.append(titlify("${:s}".format(base_name), color="bold", msg_color="bold"))

        table_base = get_register("${:s}".format(base_name))
        control = get_register("${:s}".format(control_name))
        VTCR_EL2 = get_register("$VTCR_EL2")
        if not table_base or control is None or VTCR_EL2 is None:
            if not self.silent:
                self.warn_add_out("Maybe unused {:s}".format(base_name))
            return

        self.TCR_ELx_DS = ((VTCR_EL2 >> 32) & 1) == 1
        self.TCR_ELx_HD = ((VTCR_EL2 >> 22) & 1) == 1
        SL2 = (control >> 33) & 0b1
        PS = (VTCR_EL2 >> 16) & 0b111
        TG0 = (control >> 14) & 0b11
        SL0 = (control >> 6) & 0b11
        T0SZ = control & 0b111111

        granule_bits = self.get_granule_bits(TG0, "TG0")
        if granule_bits is None:
            return

        va_start = 0
        va_end = va_start + (2 ** (64 - T0SZ))
        va_bits = int(math.log2(va_end - va_start))
        page_size = 2 ** (granule_bits - 10)
        pa_size = self.get_pa_size_for_ps(PS, granule_bits)

        if self.FEAT_TTST:
            if SL0 == 0b00:
                if TG0 == 0b00:
                    if self.FEAT_LPA2 and SL2 == 1:
                        stage2_start_level = -1
                    else:
                        stage2_start_level = 2
                else:
                    stage2_start_level = 3
            elif SL0 == 0b01:
                if TG0 == 0b00:
                    if self.FEAT_LPA2 and SL2 == 1:
                        if not self.silent:
                            self.err_add_out("Unsupported stage2 start level")
                        return
                    else:
                        stage2_start_level = 1
                else:
                    stage2_start_level = 2
            elif SL0 == 0b10:
                if TG0 == 0b00:
                    if self.FEAT_LPA2 and SL2 == 1:
                        if not self.silent:
                            self.err_add_out("Unsupported stage2 start level")
                        return
                    else:
                        stage2_start_level = 0
                else:
                    stage2_start_level = 1
            elif SL0 == 0b11:
                if TG0 == 0b00:
                    if self.FEAT_LPA2 and SL2 == 1:
                        if not self.silent:
                            self.err_add_out("Unsupported stage2 start level")
                        return
                    else:
                        stage2_start_level = 3
                else:
                    stage2_start_level = 0
        else:
            if SL0 == 0b00:
                if TG0 == 0b00:
                    stage2_start_level = 2
                else:
                    stage2_start_level = 3
            elif SL0 == 0b01:
                if TG0 == 0b00:
                    stage2_start_level = 1
                else:
                    stage2_start_level = 2
            elif SL0 == 0b10:
                if TG0 == 0b00:
                    stage2_start_level = 0
                else:
                    stage2_start_level = 1
            else:
                if not self.silent:
                    self.err_add_out("Unsupported stage2 start level")
                return

        translation_base_addr = self.get_translation_base_addr(PS, table_base, granule_bits)
        if translation_base_addr is None:
            return

        if not self.silent:
            self.quiet_info_add_out("${:s}: {:#x}".format(base_name, table_base))
            self.quiet_info_add_out("${:s}: {:#x}".format(control_name, control))
            if secure:
                self.quiet_info_add_out("$VTCR_EL2: {:#x}".format(VTCR_EL2))
            self.quiet_info_add_out("Physical Address Size: {:d} bits".format(pa_size))
            self.quiet_info_add_out("EL2 Starting Level: {:d}".format(stage2_start_level))
            self.quiet_info_add_out("EL2 Region: {:#018x} - {:#018x} ({:d} bits)".format(va_start, va_end - 1, va_bits))
            self.quiet_info_add_out("EL2 Page Size: {:d}KB (per page)".format(page_size))

        self.parse_bit_range(granule_bits, va_bits, is_stage2=True)
        cache_registers = {
            base_name: table_base, control_name: control, "VTCR_EL2": VTCR_EL2,
            "SCTLR": get_register("$SCTLR_EL2"), "HCR_EL2": get_register("$HCR_EL2"),
            "SECURE": getattr(self, "EL2_SECURE", False),
        }
        if self.silent or not self.use_cached_mapping(cache_field, **cache_registers):
            self.flags_strings_cache = {}
            self.do_pagewalk(translation_base_addr, granule_bits, va_start, va_bits, stage2_start_level, is_stage2=True)
            self.flags_strings_cache = None
            if not self.silent:
                self.merge_mappings()
                setattr(self, cache_field, self.mappings.copy())
        else:
            # the caller reads self.mappings to build el2_mappings, so restore it from the cache
            self.mappings = getattr(self, cache_field).copy()

        if not self.silent:
            self.make_out(getattr(self, cache_field))
        return

    def pagewalk_TTBR0_EL2(self):
        self.out.append(titlify("$TTBR0_EL2", color="bold", msg_color="bold"))

        TTBR0_EL2 = get_register("$TTBR0_EL2")
        TCR_EL2 = get_register("$TCR_EL2")
        if TTBR0_EL2 == 0:
            self.warn_add_out("Maybe unused TTBR0_EL2")
            return

        if self.EL2_E2H:
            ds_shift = 59
            hd_shift = 40
        else:
            ds_shift = 32
            hd_shift = 24
        self.TCR_ELx_DS = ((TCR_EL2 >> ds_shift) & 1) == 1
        self.TCR_ELx_HD = ((TCR_EL2 >> hd_shift) & 1) == 1
        if self.EL2_E2H:
            PS = (TCR_EL2 >> 32) & 0b111
        else:
            PS = (TCR_EL2 >> 16) & 0b111
        TG0 = (TCR_EL2 >> 14) & 0b11
        T0SZ = TCR_EL2 & 0b111111

        granule_bits = self.get_granule_bits(TG0, "TG0")
        if granule_bits is None:
            return

        va_start = 0
        va_end = va_start + (2 ** (64 - T0SZ))
        va_bits = int(math.log2(va_end - va_start))
        page_size = 2 ** (granule_bits - 10)
        pa_size = self.get_pa_size_for_ps(PS, granule_bits)
        start_level = self.get_start_level(T0SZ, granule_bits)

        translation_base_addr = self.get_translation_base_addr(PS, TTBR0_EL2, granule_bits)
        if translation_base_addr is None:
            return

        self.quiet_info_add_out("$TTBR0_EL2: {:#x}".format(TTBR0_EL2))
        self.quiet_info_add_out("$TCR_EL2: {:#x}".format(TCR_EL2))
        if self.EL2_E2H:
            self.quiet_info_add_out("Intermediate Physical Address Size: {:d} bits".format(pa_size))
        else:
            self.quiet_info_add_out("Physical Address Size: {:d} bits".format(pa_size))
        if self.EL2_E2H:
            self.quiet_info_add_out("EL2 User Region: {:#018x} - {:#018x} ({:d} bits)".format(va_start, va_end - 1, va_bits))
            self.quiet_info_add_out("EL2 USer Page Size: {:d}KB (per page)".format(page_size))
        else:
            self.quiet_info_add_out("EL2 Region: {:#018x} - {:#018x} ({:d} bits)".format(va_start, va_end - 1, va_bits))
            self.quiet_info_add_out("EL2 Page Size: {:d}KB (per page)".format(page_size))

        self.parse_bit_range(granule_bits, va_bits)
        if not self.use_cached_mapping(
            "ttbr0el2_mappings",
            TTBR0_EL2=TTBR0_EL2,
            TCR_EL2=TCR_EL2,
            SCTLR=get_register("$SCTLR_EL2"),
            HCR_EL2=get_register("$HCR_EL2"),
            VTTBR_EL2=get_register("$VTTBR_EL2"),
            VTCR_EL2=get_register("$VTCR_EL2"),
        ):
            self.flags_strings_cache = {}
            self.do_pagewalk(translation_base_addr, granule_bits, va_start, va_bits, start_level, is_2VAranges=self.EL2_E2H)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.ttbr0el2_mappings = self.mappings.copy()
        self.make_out(self.ttbr0el2_mappings)
        return

    def pagewalk_TTBR1_EL2(self):
        self.out.append(titlify("$TTBR1_EL2", color="bold", msg_color="bold"))

        TTBR1_EL2 = get_register("$TTBR1_EL2")
        TCR_EL2 = get_register("$TCR_EL2")
        if TTBR1_EL2 == 0:
            self.warn_add_out("Maybe unused TTBR1_EL2")
            return

        if self.EL2_E2H:
            ds_shift = 59
            hd_shift = 40
        else:
            ds_shift = 32
            hd_shift = 24
        self.TCR_ELx_DS = ((TCR_EL2 >> ds_shift) & 1) == 1
        self.TCR_ELx_HD = ((TCR_EL2 >> hd_shift) & 1) == 1
        IPS = (TCR_EL2 >> 32) & 0b111
        TG1 = (TCR_EL2 >> 30) & 0b11
        T1SZ = (TCR_EL2 >> 16) & 0b111111

        granule_bits = self.get_granule_bits(TG1, "TG1")
        if granule_bits is None:
            return

        va_end = 2 ** 64
        va_start = va_end - (2 ** (64 - T1SZ))
        va_bits = int(math.log2(va_end - va_start))
        page_size = 2 ** (granule_bits - 10)
        intermediate_pa_size = self.get_pa_size_for_ps(IPS, granule_bits)
        start_level = self.get_start_level(T1SZ, granule_bits)

        translation_base_addr = self.get_translation_base_addr(IPS, TTBR1_EL2, granule_bits)
        if translation_base_addr is None:
            return

        self.quiet_info_add_out("$TTBR1_EL2: {:#x}".format(TTBR1_EL2))
        self.quiet_info_add_out("$TCR_EL2: {:#x}".format(TCR_EL2))
        self.quiet_info_add_out("Intermediate Physical Address Size: {:d} bits".format(intermediate_pa_size))
        self.quiet_info_add_out("EL2 Kernel Region: {:#018x} - {:#018x} ({:d} bits)".format(va_start, va_end - 1, va_bits))
        self.quiet_info_add_out("EL2 Kernel Page Size: {:d}KB (per page)".format(page_size))

        self.parse_bit_range(granule_bits, va_bits)
        if not self.use_cached_mapping(
            "ttbr1el2_mappings",
            TTBR1_EL2=TTBR1_EL2,
            TCR_EL2=TCR_EL2,
            SCTLR=get_register("$SCTLR_EL2"),
            HCR_EL2=get_register("$HCR_EL2"),
            VTTBR_EL2=get_register("$VTTBR_EL2"),
            VTCR_EL2=get_register("$VTCR_EL2"),
        ):
            self.flags_strings_cache = {}
            self.do_pagewalk(translation_base_addr, granule_bits, va_start, va_bits, start_level, is_2VAranges=self.EL2_E2H)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.ttbr1el2_mappings = self.mappings.copy()
        self.make_out(self.ttbr1el2_mappings)
        return

    def pagewalk_TTBR0_EL3(self):
        self.out.append(titlify("$TTBR0_EL3", color="bold", msg_color="bold"))

        TTBR0_EL3 = get_register("$TTBR0_EL3")
        TCR_EL3 = get_register("$TCR_EL3")
        if TTBR0_EL3 == 0:
            self.warn_add_out("Maybe unused TTBR0_EL3")
            return

        self.TCR_ELx_DS = ((TCR_EL3 >> 32) & 1) == 1
        self.TCR_ELx_HD = ((TCR_EL3 >> 24) & 1) == 1
        PS = (TCR_EL3 >> 16) & 0b111
        TG0 = (TCR_EL3 >> 14) & 0b11
        T0SZ = TCR_EL3 & 0b111111

        granule_bits = self.get_granule_bits(TG0, "TG0")
        if granule_bits is None:
            return

        region_start = 0
        region_end = region_start + (2 ** (64 - T0SZ))
        region_bits = int(math.log2(region_end - region_start))
        page_size = 2 ** (granule_bits - 10)
        pa_size = self.get_pa_size_for_ps(PS, granule_bits)
        start_level = self.get_start_level(T0SZ, granule_bits)

        translation_base_addr = self.get_translation_base_addr(PS, TTBR0_EL3, granule_bits)
        if translation_base_addr is None:
            return

        self.quiet_info_add_out("$TTBR0_EL3: {:#x}".format(TTBR0_EL3))
        self.quiet_info_add_out("$TCR_EL3: {:#x}".format(TCR_EL3))
        self.quiet_info_add_out("Physical Address Size: {:d} bits".format(pa_size))
        self.quiet_info_add_out("EL3 Region: {:#018x} - {:#018x} ({:d} bits)".format(region_start, region_end - 1, region_bits))
        self.quiet_info_add_out("EL3 Page Size: {:d}KB (per page)".format(page_size))

        self.parse_bit_range(granule_bits, region_bits)
        if not self.use_cached_mapping(
            "ttbr0el3_mappings", TTBR0_EL3=TTBR0_EL3, TCR_EL3=TCR_EL3,
            SCTLR=get_register("$SCTLR_EL3"), HCR_EL2=get_register("$HCR_EL2"),
            VTTBR_EL2=get_register("$VTTBR_EL2"), VTCR_EL2=get_register("$VTCR_EL2"),
        ):
            self.flags_strings_cache = {}
            self.do_pagewalk(translation_base_addr, granule_bits, region_start, region_bits, start_level)
            self.flags_strings_cache = None
            self.merge_mappings()
            self.ttbr0el3_mappings = self.mappings.copy()
        self.make_out(self.ttbr0el3_mappings)
        return

    def pagewalk_init(self):
        res = get_register("$TTBR0_EL1", use_mbed_exec=True)
        if res is None:
            self.err_add_out("Could not find system registers")
            return False

        SCTLR_EL1 = get_register("$SCTLR_EL1", use_mbed_exec=True)
        if SCTLR_EL1 is None:
            SCTLR_EL1 = get_register("$SCTLR")
        if SCTLR_EL1 is not None:
            self.EL1_M = (SCTLR_EL1 & 1) == 1
            self.EL1_WXN = ((SCTLR_EL1 >> 19) & 1) == 1
        else:
            self.EL1_M = False
            self.EL1_WXN = False

        HCR_EL2 = get_register("$HCR_EL2")
        if HCR_EL2 is not None:
            self.EL2_TGE = ((HCR_EL2 >> 27) & 1) == 1
            self.EL2_E2H = ((HCR_EL2 >> 34) & 1) == 1
            self.EL2_M20 = self.EL2_TGE and self.EL2_E2H
            self.EL2_VM = (HCR_EL2 & 1) == 1
        else:
            self.EL2_TGE = False
            self.EL2_E2H = False
            self.EL2_M20 = False
            self.EL2_VM = False

        SCTLR_EL2 = get_register("$SCTLR_EL2")
        if SCTLR_EL2 is not None:
            self.EL2_M = (SCTLR_EL2 & 1) == 1
            self.EL2_WXN = ((SCTLR_EL2 >> 19) & 1) == 1
        else:
            self.EL2_M = False
            self.EL2_WXN = False

        SCTLR_EL3 = get_register("$SCTLR_EL3")
        if SCTLR_EL3 is not None:
            self.EL3_M = (SCTLR_EL3 & 1) == 1
            self.EL3_WXN = ((SCTLR_EL3 >> 19) & 1) == 1
        else:
            self.EL3_M = False
            self.EL3_WXN = False

        ID_AA64MMFR0_EL1 = get_register("$ID_AA64MMFR0_EL1", use_mbed_exec=True)
        if ID_AA64MMFR0_EL1 is not None:
            TGran4_2 = (ID_AA64MMFR0_EL1 >> 40) & 0b1111
            TGran16_2 = (ID_AA64MMFR0_EL1 >> 32) & 0b1111
            TGran4 = (ID_AA64MMFR0_EL1 >> 28) & 0b1111
            TGran16 = (ID_AA64MMFR0_EL1 >> 20) & 0b1111
            self.FEAT_LPA2 = (TGran4_2 == 0b0011) or (TGran16_2 == 0b0011) or (TGran4 == 0b0001) or (TGran16 == 0b0010)
            self.FEAT_LPA = (ID_AA64MMFR0_EL1 & 0b1111) == 0b0110
        else:
            self.FEAT_LPA2 = False
            self.FEAT_LPA = False

        ID_AA64MMFR1_EL1 = get_register("$ID_AA64MMFR1_EL1", use_mbed_exec=True)
        if ID_AA64MMFR1_EL1 is not None:
            self.FEAT_PAN = ((ID_AA64MMFR1_EL1 >> 20) & 0b1111) != 0b0000
        else:
            self.FEAT_PAN = False
        self.quiet_info_add_out("{:s} is supported on all ARMv8".format(Color.boldify("PXN")))
        if self.FEAT_PAN:
            self.quiet_info_add_out("{:s} is supported".format(Color.boldify("PAN")))
        else:
            self.quiet_info_add_out("PAN is unsupported")

        ID_AA64MMFR2_EL1 = get_register("$ID_AA64MMFR2_EL1", use_mbed_exec=True)
        if ID_AA64MMFR2_EL1 is not None:
            self.FEAT_TTST = ((ID_AA64MMFR2_EL1 >> 28) & 0b1111) == 0b0001
            self.FEAT_LVA = ((ID_AA64MMFR2_EL1 >> 16) & 0b1111) == 0b0001
        else:
            self.FEAT_TTST = False
            self.FEAT_LVA = False
        return True

    def pagewalk(self, args):
        self.prepare_pagewalk(args)
        if self.args.target_el is None:
            cpsr = get_register("$cpsr")
            self.args.target_el = (cpsr >> 2) & 0b11
            if self.args.target_el == 0:
                # EL0 cannot inspect its translation tables directly. Use EL1, which owns TTBR0_EL1 and TTBR1_EL1,
                # or EL2 of a VHE host, which owns TTBR0_EL2 and TTBR1_EL2.
                if self.is_vhe_host():
                    self.args.target_el = 2
                else:
                    self.args.target_el = 1
            elif self.args.target_el == 2 and is_kgdb():
                # A VHE kernel runs at EL2, where `mrs` of the registers of EL1 accesses those of EL2 (HCR_EL2.E2H=1).
                self.args.target_el = 1

        if is_kgdb() and self.args.target_el != 1:
            self.err_add_out("Unsupported target EL")
            return

        # parse system registers
        if not self.pagewalk_init():
            return

        self.silent = False
        self.mappings = None
        self.el2_mappings = None
        self.el2_secure_mappings = None
        self.EL2_SECURE = bool(is_in_secure())
        SCR_EL3 = get_register("$SCR_EL3")
        if self.args.target_el == 1 and SCR_EL3 is not None:
            # EL3 has the EL1&0 regime of the security state selected by SCR_EL3.NS
            if ((get_register("$cpsr") >> 2) & 0b11) == 3 and SCR_EL3 & 1:
                self.EL2_SECURE = False
            # the secure state has EL2 (and its stage2) only with SCR_EL3.EEL2, so HCR_EL2.VM does not apply
            if self.EL2_SECURE and ((SCR_EL3 >> 18) & 1) == 0:
                self.EL2_VM = False

        # do pagewalk
        if self.args.target_el < 1 or 3 < self.args.target_el:
            self.warn_add_out("No paging in EL{:d}".format(self.args.target_el))
            return
        if self.args.target_el == 1 and self.EL1_M:
            if self.EL2_VM:
                # el2_mapping is needed because read_mem() uses PA, but not IPA
                self.silent = True
                if self.EL2_SECURE:
                    self.pagewalk_VTTBR_EL2(secure=True)
                    if not self.mappings:
                        self.silent = False
                        self.err_add_out("Could not resolve the secure stage2 mappings")
                        return
                    self.el2_secure_mappings = self.mappings.copy()
                    self.mappings = None
                self.pagewalk_VTTBR_EL2()
                self.silent = False
                if not self.mappings and not self.EL2_SECURE:
                    self.err_add_out("Could not resolve the stage2 mappings")
                    return
                if self.mappings:
                    self.el2_mappings = self.mappings.copy()
                else:
                    self.el2_mappings = []
                self.mappings = None
            if self.args.only_TTBR0_EL1:
                self.pagewalk_TTBR0_EL1()
            elif self.args.only_TTBR1_EL1:
                self.pagewalk_TTBR1_EL1()
            else:
                self.pagewalk_TTBR0_EL1()
                self.pagewalk_TTBR1_EL1()
        if self.args.target_el == 1 and not self.EL1_M:
            self.quiet_info_add_out("EL1/0 translation is unused")
        if self.args.target_el == 2 and self.EL2_VM:
            if self.EL2_SECURE:
                self.pagewalk_VTTBR_EL2(secure=True)
            self.pagewalk_VTTBR_EL2()
        if self.args.target_el == 2 and not self.EL2_VM:
            self.quiet_info_add_out("EL2(as stage2) translation is unused")
        if self.args.target_el == 2 and self.EL2_M:
            self.pagewalk_TTBR0_EL2()
            # the EL2&0 regime has TTBR1_EL2 with HCR_EL2.E2H, regardless of TGE
            if self.EL2_E2H:
                self.pagewalk_TTBR1_EL2()
        if self.args.target_el == 2 and not self.EL2_M:
            self.quiet_info_add_out("EL2(as stage1) translation is unused")
        if self.args.target_el == 3 and self.EL3_M:
            with ContextManager.exception_level(3, info=self.quiet_info_add_out, error=self.err_add_out) as switched:
                if not switched:
                    return
                self.pagewalk_TTBR0_EL3()
        if self.args.target_el == 3 and not self.EL3_M:
            self.quiet_info_add_out("EL3 translation is unused")
        self.save_mapping_cache()
        return

    def aarch64_optee_pseudo_pagewalk(self, args):
        self.prepare_pagewalk(args)
        Cache.reset_gef_caches()
        maps = AddrMap.get_maps(force_secure=True, verbose=not self.args.quiet)
        if not maps:
            return
        fmt = "{:37s}  {:37s}  {:10s}  {:s}"
        legend = ["Virtual address start-end", "Physical address start-end", "Total size", "Hint (Maybe)"]
        gef_print(GefUtil.make_legend(fmt.format(*legend)))

        """
        [Newer version]
        gef> pagewalk --optee -n -q
        Virtual address start-end              Physical address start-end             Total size  Hint (Maybe)
        0x000000000e100000-0x000000000e102000  0x000000000e100000-0x000000000e102000  0x2000      TEE-OS bootstrap region
        0x000000009e400000-0x000000009e600000  0x0000000042000000-0x0000000042200000  0x200000    NS<->S shared memory
        0x000000009e600000-0x000000009e800000  0x0000000009000000-0x0000000009200000  0x200000    UART0_BASE
        0x000000009e800000-0x000000009f800000  0x0000000008000000-0x0000000009000000  0x1000000   GIC_BASE
        0x000000009fa00000-0x00000000a0400000  0x0000000000000000-0x0000000000a00000  0xa00000
        0x00000000a0600000-0x00000000a2600000  0x0000000000000000-0x0000000002000000  0x2000000
        0x00000000a2900000-0x00000000a3600000  0x000000000e300000-0x000000000f000000  0xd00000
        0x00000000a362a000-0x00000000a36ae000  0x000000000e100000-0x000000000e184000  0x84000     TEE-OS .text
        0x00000000a36ae000-0x00000000a382a000  0x000000000e184000-0x000000000e300000  0x17c000    TEE-OS .data / stack
        gef>

        [Older version]
        gef> pagewalk --optee -n -q
        Virtual address start-end              Physical address start-end             Total size  Hint (Maybe)
        0x000000000e100000-0x000000000e15d000  0x000000000e100000-0x000000000e15d000  0x5d000     TEE-OS .text
        0x000000000e15d000-0x000000000e300000  0x000000000e15d000-0x000000000e300000  0x1a3000    TEE-OS .data / stack
        0x000000000e300000-0x000000000f000000  0x000000000e300000-0x000000000f000000  0xd00000
        0x000000000f200000-0x000000000fa00000  0x0000000000000000-0x0000000000800000  0x800000
        0x000000000fa00000-0x0000000011a00000  0x0000000000000000-0x0000000002000000  0x2000000
        0x0000000011a00000-0x0000000011c00000  0x0000000009000000-0x0000000009200000  0x200000    UART0_BASE
        0x0000000011c00000-0x0000000011e00000  0x0000000042000000-0x0000000042200000  0x200000    NS<->S shared memory
        0x000000000f000000-0x000000000f200000  0x0000000040000000-0x0000000040200000  0x200000
        gef>
        """
        text_end = None
        for entry in maps:
            # https://github.com/OP-TEE/optee_os/blob/master/core/arch/arm/plat-vexpress/conf.mk
            if entry.pstart == 0x0e10_0000:
                if entry.vstart == 0x0e10_0000 and entry.vsize == 0x2000:
                    hint = "TEE-OS bootstrap region"
                else:
                    hint = "TEE-OS .text"
                    text_end = entry.vend
            elif text_end and entry.vstart == text_end:
                hint = "TEE-OS .data / stack"
            elif entry.pstart == 0x4200_0000:
                hint = "NS<->S shared memory"
            # https://github.com/OP-TEE/optee_os/blob/master/core/arch/arm/plat-vexpress/platform_config.h
            elif entry.pstart == 0x0800_0000:
                hint = "GIC_BASE"
            elif entry.pstart == 0x0900_0000:
                hint = "UART0_BASE"
            elif entry.pstart == 0x0904_0000:
                hint = "UART1_BASE"
            else:
                hint = ""
            gef_print("{:#018x}-{:#018x}  {:#018x}-{:#018x}  {:<#10x}  {:s}".format(
                entry.vstart, entry.vend, entry.pstart, entry.pend, entry.vsize, hint,
            ).rstrip())
        return
