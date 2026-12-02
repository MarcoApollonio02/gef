"""uClibc-ng heap commands (category 05-b)."""

import argparse
import datetime
import itertools
import json
import math
import os
import re

import gdb

from gef.commands.base import (
    BufferingOutput, GenericCommand, exclude_specific_arch,
    exclude_specific_gdb_mode, only_if_gdb_running, parse_args,
    register_command, switch_to_intel_syntax,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.display import ProgressBar
from gef.core.elf import Elf
from gef.core.heap import uClibcNgHeap
from gef.core.memory import hexdump, is_valid_addr, read_int32_from_memory, read_int_from_memory, read_memory
from gef.core.process import (
    Path, ProcessMap, get_pagesize, get_pagesize_mask_high, is_32bit, is_64bit,
    is_alive, is_kgdb, is_qemu_system, is_vmware, is_wine, is_x86, is_x86_32,
    is_x86_64,
)
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil, align, slicer, slice_unpack

@register_command
class UclibcNgHeapDumpCommand(GenericCommand, BufferingOutput):
    """uclibc-ng (libc/stdlib/malloc-standard) heap reusable chunks viewer."""

    _cmdline_ = "uclibc-ng-heap-dump"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="also dump empty bins and malloc_state fields.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "The main structural differences between uclibc-ng (malloc-standard) and glibc are:",
        "- No tcache. There are fastbins, an unsorted bin, small bins, and large bins.",
        "- No thread arena. Therefore, chunks do not have the NON_MAIN_ARENA flag.",
        "The structure of malloc-standard has remained largely unchanged from version 1.0 to the latest.",
        "Only libc/stdlib/malloc-standard is supported, not malloc or malloc-simple.",
        "Without __malloc_state symbols, non-x86 targets require --malloc_state.",
        "Static x86 ET_EXEC builds can also be detected without symbols.",
        "Links are plain by default. Use -s for builds with Safe-Linking, including uClibc-ng 1.0.54 and 1.0.58.",
        "Safe-Linking shifts by PAGE_SHIFT: 13 on alpha/cris/or1k/sparc64, the page size on aarch64/arc, 12 otherwise.",
        "Since the final version of uclibc (not uclibc-ng) uses the same structure,",
        "this command should also be usable with uclibc.",
    ])

    UNSORTED_BIN = 1

    # fastbin_index(sz) is (sz >> 3) - 2, and mallopt(M_MXFAST) allows up to MAX_FAST_SIZE (80) on both.
    # 64bit has no chunk of an odd index or smaller than MINSIZE (0x20).
    fast_size_table = [
        # 64bit  32bit
        ["none", 0x10],
        ["none", 0x18],
        [0x20,   0x20],
        ["none", 0x28],
        [0x30,   0x30],
        ["none", 0x38],
        [0x40,   0x40],
        ["none", 0x48],
        [0x50,   0x50],
        ["none", 0x58],
        [0x60,   None],
    ]

    size_table = [
        # 64bit                32bit
        ["none",               "none"],
        ["any",                "any"],
        ["none",               (0x10, 0x18)],
        ["none",               (0x18, 0x20)],
        [(0x20, 0x30),         (0x20, 0x28)],
        ["none",               (0x28, 0x30)],
        [(0x30, 0x40),         (0x30, 0x38)],
        ["none",               (0x38, 0x40)],
        [(0x40, 0x50),         (0x40, 0x48)],
        ["none",               (0x48, 0x50)],
        [(0x50, 0x60),         (0x50, 0x58)],
        ["none",               (0x58, 0x60)],
        [(0x60, 0x70),         (0x60, 0x68)],
        ["none",               (0x68, 0x70)],
        [(0x70, 0x80),         (0x70, 0x78)],
        ["none",               (0x78, 0x80)],
        [(0x80, 0x90),         (0x80, 0x88)],
        ["none",               (0x88, 0x90)],
        [(0x90, 0xa0),         (0x90, 0x98)],
        ["none",               (0x98, 0xa0)],
        [(0xa0, 0xb0),         (0xa0, 0xa8)],
        ["none",               (0xa8, 0xb0)],
        [(0xb0, 0xc0),         (0xb0, 0xb8)],
        ["none",               (0xb8, 0xc0)],
        [(0xc0, 0xd0),         (0xc0, 0xc8)],
        ["none",               (0xc8, 0xd0)],
        [(0xd0, 0xe0),         (0xd0, 0xd8)],
        ["none",               (0xd8, 0xe0)],
        [(0xe0, 0xf0),         (0xe0, 0xe8)],
        ["none",               (0xe8, 0xf0)],
        [(0xf0, 0x100),        (0xf0, 0xf8)],
        ["none",               (0xf8, 0x100)],
        [(0x100, 0x140),       (0x100, 0x140)],
        [(0x140, 0x180),       (0x140, 0x180)],
        [(0x180, 0x1c0),       (0x180, 0x1c0)],
        [(0x1c0, 0x200),       (0x1c0, 0x200)],
        [(0x200, 0x280),       (0x200, 0x280)],
        [(0x280, 0x300),       (0x280, 0x300)],
        [(0x300, 0x380),       (0x300, 0x380)],
        [(0x380, 0x400),       (0x380, 0x400)],
        [(0x400, 0x500),       (0x400, 0x500)],
        [(0x500, 0x600),       (0x500, 0x600)],
        [(0x600, 0x700),       (0x600, 0x700)],
        [(0x700, 0x800),       (0x700, 0x800)],
        [(0x800, 0xa00),       (0x800, 0xa00)],
        [(0xa00, 0xc00),       (0xa00, 0xc00)],
        [(0xc00, 0xe00),       (0xc00, 0xe00)],
        [(0xe00, 0x1000),      (0xe00, 0x1000)],
        [(0x1000, 0x1400),     (0x1000, 0x1400)],
        [(0x1400, 0x1800),     (0x1400, 0x1800)],
        [(0x1800, 0x1c00),     (0x1800, 0x1c00)],
        [(0x1c00, 0x2000),     (0x1c00, 0x2000)],
        [(0x2000, 0x2800),     (0x2000, 0x2800)],
        [(0x2800, 0x3000),     (0x2800, 0x3000)],
        [(0x3000, 0x3800),     (0x3000, 0x3800)],
        [(0x3800, 0x4000),     (0x3800, 0x4000)],
        [(0x4000, 0x5000),     (0x4000, 0x5000)],
        [(0x5000, 0x6000),     (0x5000, 0x6000)],
        [(0x6000, 0x7000),     (0x6000, 0x7000)],
        [(0x7000, 0x8000),     (0x7000, 0x8000)],
        [(0x8000, 0xa000),     (0x8000, 0xa000)],
        [(0xa000, 0xc000),     (0xa000, 0xc000)],
        [(0xc000, 0xe000),     (0xc000, 0xe000)],
        [(0xe000, 0x10000),    (0xe000, 0x10000)],
        [(0x10000, 0x14000),   (0x10000, 0x14000)],
        [(0x14000, 0x18000),   (0x14000, 0x18000)],
        [(0x18000, 0x1c000),   (0x18000, 0x1c000)],
        [(0x1c000, 0x20000),   (0x1c000, 0x20000)],
        [(0x20000, 0x28000),   (0x20000, 0x28000)],
        [(0x28000, 0x30000),   (0x28000, 0x30000)],
        [(0x30000, 0x38000),   (0x30000, 0x38000)],
        [(0x38000, 0x40000),   (0x38000, 0x40000)],
        [(0x40000, 0x50000),   (0x40000, 0x50000)],
        [(0x50000, 0x60000),   (0x50000, 0x60000)],
        [(0x60000, 0x70000),   (0x60000, 0x70000)],
        [(0x70000, 0x80000),   (0x70000, 0x80000)],
        [(0x80000, 0xa0000),   (0x80000, 0xa0000)],
        [(0xa0000, 0xc0000),   (0xa0000, 0xc0000)],
        [(0xc0000, 0xe0000),   (0xc0000, 0xe0000)],
        [(0xe0000, 0x100000),  (0xe0000, 0x100000)],
        [(0x100000, 0x140000), (0x100000, 0x140000)],
        [(0x140000, 0x180000), (0x140000, 0x180000)],
        [(0x180000, 0x1c0000), (0x180000, 0x1c0000)],
        [(0x1c0000, 0x200000), (0x1c0000, 0x200000)],
        [(0x200000, 0x280000), (0x200000, 0x280000)],
        [(0x280000, 0x300000), (0x280000, 0x300000)],
        [(0x300000, 0x380000), (0x300000, 0x380000)],
        [(0x380000, 0x400000), (0x380000, 0x400000)],
        [(0x400000, 0x500000), (0x400000, 0x500000)],
        [(0x500000, 0x600000), (0x500000, 0x600000)],
        [(0x600000, 0x700000), (0x600000, 0x700000)],
        [(0x700000, 0x800000), (0x700000, 0x800000)],
        [(0x800000, 0xa00000), (0x800000, 0xa00000)],
        [(0xa00000, 0xc00000), (0xa00000, 0xc00000)],
        [(0xc00000, 0xe00000), (0xc00000, 0xe00000)],
        [(0xe00000, None),     (0xe00000, None)], # no upper bound
    ]

    @switch_to_intel_syntax
    def get_malloc_state(self):
        # fast path
        address = Symbol.resolve_address("__malloc_state")
        if address is not None:
            return address
        if not is_x86():
            err("Specify --malloc_state when the __malloc_state symbol is unavailable on this architecture")
            return None

        # slow path
        # Do not use AddressUtil.parse_address("malloc").
        # For libc without symbols, the malloc@plt of the main binary will be resolved.
        # You can definitely get the address of malloc by finding the libc path and looking for the GOT of libc itself.
        libc = ProcessMap.process_lookup_path("libuClibc-")
        if libc is None:
            return self.find_malloc_state()
        ret = gdb.execute("got --no-pager --quiet --file {:s} <malloc>".format(
            GefUtil.quote_gdb_argument(libc.path),
        ), to_string=True)
        if not ret:
            return None
        elem = Color.remove_color(ret).splitlines()[0].split()
        if elem[-1].endswith(">"):
            malloc = int(elem[-2], 16)
        else:
            malloc = int(elem[-1], 16)

        # heuristic search from assembly
        # malloc refers to __malloc_lock before __malloc_state, so each candidate is checked like find_malloc_state
        lines = gdb.execute("x/40i {:#x}".format(malloc), to_string=True)
        if is_x86_64():
            for line in lines.splitlines():
                m = re.search(r"\[rip\+0x\w+\].*#\s*(0x\w+)", line)
                if m:
                    malloc_state = int(m.group(1), 16)
                    if self.is_malloc_state(malloc_state):
                        return malloc_state
        elif is_x86_32():
            base = None
            regname = None
            for line in lines.splitlines():
                if base is None:
                    # the pc line starts with `=> `
                    m = re.search(r"^(?:=>)?\s*(0x\w+).+:\s+add\s+(\S+),\s*(0x\w+)", line)
                    if m:
                        base = int(m.group(1), 16) + int(m.group(3), 16)
                        regname = m.group(2)
                        continue
                else:
                    m = re.search(r"(?:DWORD PTR |lea\s+\w+,\s*)\[(\w+)\+(0x\w+)\]", line)
                    if m and m.group(1) == regname:
                        malloc_state = base + int(m.group(2), 16)
                        if self.is_malloc_state(malloc_state):
                            return malloc_state

        return None

    def is_malloc_state(self, address):
        """Return True if `address` looks like malloc_state initialized by malloc_init_state()."""
        ptrsize = runtime.current_arch.ptrsize
        nfast = 10
        if ptrsize == 8:
            nfast = 11
        bins_offset = nfast + 3
        data = read_memory(address, (bins_offset + 96 * 2) * ptrsize, safe=True)
        if data is None:
            return False
        words = slice_unpack(data, ptrsize)
        # max_fast is SMALLBIN_WIDTH or more, with the flags in the low 2 bits (a lock is 0, 1 or 2)
        if not 8 <= words[0] & ~3 <= 0xb0:
            return False
        if not is_valid_addr(words[nfast + 1]): # top
            return False
        # bin_at(i) is two words before bins[2*i]; bins[0:2] are unused.
        if words[bins_offset] or words[bins_offset + 1]:
            return False
        for index in range(1, 96):
            head = address + (bins_offset + index * 2 - 2) * ptrsize
            fd, bk = words[bins_offset + index * 2:bins_offset + index * 2 + 2]
            if fd == bk == head:
                continue
            if not fd or not bk or fd % (2 * ptrsize) or bk % (2 * ptrsize):
                return False
            # a corrupted heap (e.g., an overwritten bk of a free chunk) may break one of the links back to the bin
            if read_int_from_memory(fd + 3 * ptrsize, safe=True) == head:
                continue
            if read_int_from_memory(bk + 2 * ptrsize, safe=True) != head:
                return False
        return True

    def find_malloc_state(self):
        filepath = Path.get_filepath() or Path.get_remote_filepath()
        elf = Elf.get_elf(filepath)
        if elf is None or not elf.is_valid() or elf.e_type != Elf.ET_EXEC:
            return None
        loads = [phdr for phdr in elf.phdrs if phdr.p_type == Elf.Phdr.PT_LOAD]
        if not loads:
            return None
        ptrsize = runtime.current_arch.ptrsize
        nfast = 10
        if ptrsize == 8:
            nfast = 11
        bins_offset = nfast + 3
        nwords = bins_offset + 96 * 2
        for phdr in loads:
            if not phdr.p_flags & Elf.Phdr.PF_W:
                continue
            base = phdr.p_vaddr
            end = base + phdr.p_memsz - phdr.p_memsz % ptrsize
            for start in range(base, end, 0x10000):
                data = read_memory(start, min(end - start, 0x10000 + (nwords - 1) * ptrsize), safe=True)
                if data is None:
                    continue
                words = slice_unpack(data, ptrsize)
                for i in range(len(words) - nwords + 1):
                    # quick checks before is_malloc_state()
                    if not 8 <= words[i] & ~3 <= 0xb0:
                        continue
                    if words[i + bins_offset] or words[i + bins_offset + 1]:
                        continue
                    if self.is_malloc_state(start + i * ptrsize):
                        return start + i * ptrsize
        return None

    def read_malloc_state(self, specified_malloc_state_ptr):
        """
        struct malloc_state {
          /* The maximum chunk size to be eligible for fastbin */
          size_t  max_fast;   /* low 2 bits used as flags */

          /* Fastbins */
          mfastbinptr      fastbins[NFASTBINS];

          /* Base of the topmost chunk -- not otherwise kept in a bin */
          mchunkptr        top;

          /* The remainder from the most recent split of a small request */
          mchunkptr        last_remainder;

          /* Normal bins packed as described above */
          mchunkptr        bins[NBINS * 2];

          /* Bitmap of bins. Trailing zero map handles cases of largest binned size */
          unsigned int     binmap[BINMAPSIZE+1];

          /* Tunable parameters */
          unsigned long     trim_threshold;
          size_t  top_pad;
          size_t  mmap_threshold;

          /* Memory map support */
          int              n_mmaps;
          int              n_mmaps_max;
          int              max_n_mmaps;

          /* Cache malloc_getpagesize */
          unsigned int     pagesize;

          /* Track properties of MORECORE */
          unsigned int     morecore_properties;

          /* Statistics */
          size_t  mmapped_mem;
          size_t  sbrked_mem;
          size_t  max_sbrked_mem;
          size_t  max_mmapped_mem;
          size_t  max_total_mem;
        };
        """

        malloc_state = {}
        if specified_malloc_state_ptr is None:
            malloc_state["address"] = current = self.get_malloc_state()
            if current is None:
                return None
        else:
            malloc_state["address"] = current = specified_malloc_state_ptr

        malloc_state["max_fast"] = max_fast = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize

        malloc_state["max_fast_flags"] = []
        if max_fast & 1:
            malloc_state["max_fast_flags"] += ["ANYCHUNKS_BIT"]
        if max_fast & 2:
            malloc_state["max_fast_flags"] += ["FASTCHUNKS_BIT"]

        if is_64bit():
            self.NFASTBINS = 11
        else:
            self.NFASTBINS = 10
        malloc_state["fastbins"] = []
        for i in range(self.NFASTBINS):
            n = read_int_from_memory(current)
            size = self.fast_size_table[i][is_32bit()]
            malloc_state["fastbins"].append((current, n, size))
            current += runtime.current_arch.ptrsize

        malloc_state["top"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["last_remainder"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize

        self.NBINS = 96
        self.NSMALLBINS = 32
        self.NLARGEBINS = self.NBINS - self.NSMALLBINS

        malloc_state["smallbins"] = []
        for i in range(self.NSMALLBINS):
            n = read_int_from_memory(current)
            p = read_int_from_memory(current + runtime.current_arch.ptrsize)
            size = self.size_table[i][is_32bit()]
            malloc_state["smallbins"].append((current, n, p, size))
            current += runtime.current_arch.ptrsize * 2

        malloc_state["largebins"] = []
        for i in range(self.NLARGEBINS):
            n = read_int_from_memory(current)
            p = read_int_from_memory(current + runtime.current_arch.ptrsize)
            size = self.size_table[i + self.NSMALLBINS][is_32bit()]
            malloc_state["largebins"].append((current, n, p, size))
            current += runtime.current_arch.ptrsize * 2

        self.BINMAPSIZE = 3
        malloc_state["binmap"] = []
        for _ in range(self.BINMAPSIZE + 1):
            x = read_int32_from_memory(current)
            malloc_state["binmap"].append(x)
            current += 4

        malloc_state["trim_threshold"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["top_pad"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["mmap_threshold"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["n_mmaps"] = read_int32_from_memory(current)
        current += 4
        malloc_state["n_mmaps_max"] = read_int32_from_memory(current)
        current += 4
        malloc_state["max_n_mmaps"] = read_int32_from_memory(current)
        current += 4
        malloc_state["pagesize"] = read_int32_from_memory(current)
        current += 4
        malloc_state["morecore_properties"] = morecore_properties = read_int32_from_memory(current)
        current += 4
        malloc_state["morecore_properties_flags"] = []
        if morecore_properties & 1:
            malloc_state["morecore_properties_flags"] += ["MORECORE_CONTIGUOUS_BIT"]
        if is_64bit():
            current += 4 # pad
        malloc_state["mmaped_mem"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["sbrked_mem"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["max_sbrked_mem"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["max_mmaped_mem"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize
        malloc_state["max_total_mem"] = read_int_from_memory(current)
        current += runtime.current_arch.ptrsize

        try:
            top_sz = read_int_from_memory(malloc_state["top"] + runtime.current_arch.ptrsize) & ~0b11
            heap_end = malloc_state["top"] + top_sz
            # a corrupted size of top (e.g., House of Force) is limited by the mapping of top
            section = ProcessMap.process_lookup_address(malloc_state["top"])
            if section is not None:
                heap_end = min(heap_end, section.page_end)
            # sbrked_mem counts from the break before sysmalloc() aligns the first chunk (e.g., after a foreign sbrk(4))
            malloc_state["heap_base"] = align(heap_end - malloc_state["sbrked_mem"], runtime.current_arch.ptrsize * 2)
        except gdb.MemoryError:
            malloc_state["heap_base"] = 0

        return GefUtil.dict_to_namedtuple("MallocState", malloc_state)

    def check_heap_base(self, malloc_state):
        # top is bin_at(av, 1), which is the address of bins[0], until the first sysmalloc() (e.g., only mmap is used)
        if malloc_state.top == malloc_state.smallbins[0][0] or malloc_state.sbrked_mem == 0:
            err("The heap is not initialized yet")
            return False
        # after mmap is used instead of brk, sbrked_mem also counts the mmapped part apart from the heap
        if malloc_state.morecore_properties & 1 == 0: # MORECORE_CONTIGUOUS_BIT
            warn("The heap is not contiguous, so the heap base may be wrong")
        if malloc_state.heap_base is None or not is_valid_addr(malloc_state.heap_base):
            err("Could not find the heap base")
            return False
        return True

    def read_fastbin(self, address):
        nodes = []
        seen = set()
        while address:
            if address in seen:
                return nodes, "{:#x} (loop detected)".format(address)
            if address % (runtime.current_arch.ptrsize * 2):
                return nodes, "{:#x} (unaligned chunk)".format(address)
            chunk = uClibcNgHeap.uClibcChunk(address, from_base=True)
            try:
                size = chunk.size
                next_address = chunk.get_fwd_ptr(self.args.safe_linking_decode)
            except gdb.MemoryError:
                return nodes, "{:#x} (unreadable chunk)".format(address)
            if next_address is None or size < runtime.current_arch.ptrsize * 4 or size % (runtime.current_arch.ptrsize * 2):
                return nodes, "{:#x} (invalid chunk)".format(address)
            seen.add(address)
            nodes.append(address)
            address = next_address
        return nodes, None

    def init_bins_info(self, malloc_state):
        self.bins_info = {
            "fastbins": {},
            "small_bins": {},
            "large_bins": {},
        }
        # (kind, index) -> where the list is corrupted
        self.bins_errors = {}
        # fastbins
        for i in range(self.NFASTBINS):
            addr, n, size = malloc_state.fastbins[i]
            seen, error = self.read_fastbin(n)
            self.bins_info["fastbins"][i] = seen
            # the chunks after the corrupted link are shown as used
            if error:
                self.bins_errors[("fastbins", i)] = error
                err("Corrupted fastbins[{:d}]: {:s}; the states of the chunks after it are unknown".format(i, error))
        # smallbins / unsortedbin
        for i in range(len(malloc_state.smallbins)):
            addr, n, p, size = malloc_state.smallbins[i]
            seen = []
            seen_addresses = set()
            while n and addr - runtime.current_arch.ptrsize * 2 != n:
                if n in seen_addresses:
                    self.bins_errors[("small_bins", i)] = "{:#x} (loop detected)".format(n)
                    break
                next_n = uClibcNgHeap.uClibcChunk(n, from_base=True).fwd
                if next_n is None:
                    self.bins_errors[("small_bins", i)] = "{:#x} (unreadable chunk)".format(n)
                    break
                seen.append(n)
                seen_addresses.add(n)
                n = next_n
            self.bins_info["small_bins"][i] = seen
        # largebins
        for i in range(len(malloc_state.largebins)):
            addr, n, p, size = malloc_state.largebins[i]
            seen = []
            seen_addresses = set()
            while n and addr - runtime.current_arch.ptrsize * 2 != n:
                if n in seen_addresses:
                    self.bins_errors[("large_bins", i)] = "{:#x} (loop detected)".format(n)
                    break
                next_n = uClibcNgHeap.uClibcChunk(n, from_base=True).fwd
                if next_n is None:
                    self.bins_errors[("large_bins", i)] = "{:#x} (unreadable chunk)".format(n)
                    break
                seen.append(n)
                seen_addresses.add(n)
                n = next_n
            self.bins_info["large_bins"][i] = seen

        # make table
        # dict[address] = ["bins info1", "bins info2", ...]
        self.bins_dict_for_address = {}
        for fastbin_idx, fastbin_list in self.bins_info["fastbins"].items():
            position_table = GefUtil.make_position_table(fastbin_list)
            for address in fastbin_list:
                pos = position_table[address]
                sz = self.fast_size_table[fastbin_idx][is_32bit()]
                if isinstance(sz, int):
                    sz = "{:#x}".format(sz)
                else:
                    sz = str(sz)
                m = "fastbins[idx={:d},sz={:s}][{:s}/{:d}]".format(fastbin_idx, sz, pos, len(fastbin_list))
                self.bins_dict_for_address.setdefault(address, []).append(m)
        for smallbin_idx, smallbin_list in self.bins_info["small_bins"].items():
            position_table = GefUtil.make_position_table(smallbin_list)
            for address in smallbin_list:
                pos = position_table[address]
                if smallbin_idx == self.UNSORTED_BIN:
                    m = "unsortedbins[{:s}/{:d}]".format(pos, len(smallbin_list))
                else:
                    size = self.size_table[smallbin_idx][is_32bit()]
                    if isinstance(size, tuple):
                        sz = "{:#x}-{:#x}".format(size[0], size[1])
                    else:
                        sz = size
                    m = "smallbins[idx={:d},sz={:s}][{:s}/{:d}]".format(smallbin_idx, sz, pos, len(smallbin_list))
                self.bins_dict_for_address.setdefault(address, []).append(m)
        for largebin_idx, largebin_list in self.bins_info["large_bins"].items():
            position_table = GefUtil.make_position_table(largebin_list)
            for address in largebin_list:
                pos = position_table[address]
                size = self.size_table[self.NSMALLBINS + largebin_idx][is_32bit()]
                if size[1] is None:
                    sz = "{:#x}-".format(size[0])
                else:
                    sz = "{:#x}-{:#x}".format(size[0], size[1])
                m = "largebins[idx={:d},sz={:s}][{:s}/{:d}]".format(
                    self.NSMALLBINS + largebin_idx, sz, pos, len(largebin_list),
                )
                self.bins_dict_for_address.setdefault(address, []).append(m)
        return

    def get_bins_info(self, malloc_state, address):
        info = list(self.bins_dict_for_address.get(address, []))
        if address == malloc_state.top:
            info.append("top")
        return info

    def chunk_to_str(self, malloc_state, chunk):
        info = self.bins_dict_for_address.get(chunk.chunk_base_address)
        if info:
            is_fastbin = info[0].startswith("fastbins[")
            return chunk.to_str(is_fastbin=is_fastbin, safe_linking=self.args.safe_linking_decode)
        if chunk.chunk_base_address == malloc_state.top:
            return chunk.to_str(is_top=True)
        return chunk.to_str(is_used=True)

    def iter_chunks(self, malloc_state, dump_start):
        pbar = ProgressBar(total=max(malloc_state.top - dump_start, 0))
        addr = dump_start
        try:
            while True:
                if addr > malloc_state.top:
                    self.err_add_out("Corrupted: chunk > top")
                    break
                chunk = uClibcNgHeap.uClibcChunk(addr, from_base=True)
                try:
                    size = chunk.size
                except gdb.MemoryError:
                    self.err_add_out("Corrupted: cannot read the chunk at {:#x}".format(addr))
                    break
                yield chunk
                if addr == malloc_state.top:
                    break
                if size < runtime.current_arch.ptrsize * 4 or size % (runtime.current_arch.ptrsize * 2):
                    if self.is_fencepost(addr):
                        self.info_add_out("End of a segment at the fenceposts ({:#x}); top ({:#x}) is in another one".format(
                            addr, malloc_state.top,
                        ))
                        self.info_add_out("Give its first chunk as LOCATION of uclibc-ng-chunks to walk it")
                        break
                    self.err_add_out("Corrupted: invalid chunk size")
                    break
                addr += size
                pbar.update(size)
        finally:
            pbar.close()
        return

    def is_fencepost(self, addr):
        # sysmalloc() ends a segment that the next one does not follow (e.g., after a foreign sbrk)
        # with 2 fenceposts of size SIZE_SZ, and the first one loses PREV_INUSE when the old top is freed.
        ptrsize = runtime.current_arch.ptrsize
        size1 = read_int_from_memory(addr + ptrsize, safe=True)
        size2 = read_int_from_memory(addr + ptrsize * 2, safe=True)
        if size1 is None or size2 is None:
            return False
        if size1 & ~3 != ptrsize:
            return False
        return size2 == ptrsize | 1

    def dump_malloc_state(self, malloc_state):
        chunk_size_color = Config.get("theme.heap_chunk_size")

        # malloc_init_state() sets max_fast at the first malloc, and all the fields are 0 until then
        if malloc_state.max_fast == 0:
            self.info_add_out("malloc_state is not initialized yet")

        self.verbose_add_out("malloc_state: {!s}".format(ProcessMap.lookup(malloc_state.address)))
        max_fast_flags = "|".join(malloc_state.max_fast_flags)
        self.verbose_add_out("max_fast:            {:#x} ({:s})".format(malloc_state.max_fast, max_fast_flags))

        self.out.append(titlify("Fast Bins"))
        for i in range(self.NFASTBINS):
            addr, n, size = malloc_state.fastbins[i]
            if n != 0 or self.args.verbose:
                if isinstance(size, int):
                    colored_size = Color.colorify("{:#4x}".format(size), chunk_size_color)
                else:
                    colored_size = Color.colorify(size, chunk_size_color)
                self.out.append("fastbins[idx={:d}, size={:s}, @{!s}]: fd={!s}".format(
                    i, colored_size,
                    ProcessMap.lookup(addr),
                    ProcessMap.lookup(n),
                ))

            if n != 0:
                nodes, error = self.read_fastbin(n)
                for n in nodes:
                    chunk = uClibcNgHeap.uClibcChunk(n, from_base=True)
                    self.out.append(" -> {}".format(
                        chunk.to_str(is_fastbin=True, safe_linking=self.args.safe_linking_decode),
                    ))
                if error:
                    self.err_add_out("Corrupted fastbins[{:d}]: {:s}".format(i, error))

        self.verbose_add_out("top:                 {!s}".format(ProcessMap.lookup(malloc_state.top)))
        self.verbose_add_out("last_remainder:      {!s}".format(ProcessMap.lookup(malloc_state.last_remainder)))

        self.out.append(titlify("Unsorted Bin / Small Bins"))
        for i in range(len(malloc_state.smallbins)):
            addr, n, p, size = malloc_state.smallbins[i]
            if (n and addr - runtime.current_arch.ptrsize * 2 != n) or self.args.verbose:
                if isinstance(size, tuple):
                    colored_size = Color.colorify("{:#x}-{:#x}".format(*size), chunk_size_color)
                else:
                    colored_size = Color.colorify(size, chunk_size_color)
                self.out.append("{:s}[idx={:d}, size={:s}, @{!s}]: fd={!s}, bk={!s}".format(
                    ["small_bins", "unsorted_bin"][i == self.UNSORTED_BIN],
                    i, colored_size,
                    ProcessMap.lookup(addr),
                    ProcessMap.lookup(n),
                    ProcessMap.lookup(p),
                ))

            if n and addr - runtime.current_arch.ptrsize * 2 != n:
                seen = {addr - runtime.current_arch.ptrsize * 2}
                while is_valid_addr(n) and n not in seen:
                    seen.add(n)
                    chunk = uClibcNgHeap.uClibcChunk(n, from_base=True)
                    try:
                        self.out.append(" -> {}".format(chunk.to_str()))
                    except gdb.MemoryError:
                        self.err_add_out("Corrupted {:s}[{:d}]: {:#x} (unreadable chunk)".format(
                            ["small_bins", "unsorted_bin"][i == self.UNSORTED_BIN], i, n,
                        ))
                        break
                    n = chunk.fwd

        self.out.append(titlify("Large Bins"))
        for i in range(len(malloc_state.largebins)):
            addr, n, p, size = malloc_state.largebins[i]
            # all bins are 0 before malloc_init_state()
            if (n and addr - runtime.current_arch.ptrsize * 2 != n) or self.args.verbose:
                if size[1] is None:
                    colored_size = Color.colorify("{:#x}-".format(size[0]), chunk_size_color)
                else:
                    colored_size = Color.colorify("{:#x}-{:#x}".format(*size), chunk_size_color)
                self.out.append("large_bins[idx={:d}, size={:s}, @{!s}]: fd={!s}, bk={!s}".format(
                    self.NSMALLBINS + i, colored_size,
                    ProcessMap.lookup(addr),
                    ProcessMap.lookup(n),
                    ProcessMap.lookup(p),
                ))

            if n and addr - runtime.current_arch.ptrsize * 2 != n:
                seen = {addr - runtime.current_arch.ptrsize * 2}
                while is_valid_addr(n) and n not in seen:
                    seen.add(n)
                    chunk = uClibcNgHeap.uClibcChunk(n, from_base=True)
                    try:
                        self.out.append(" -> {}".format(chunk.to_str()))
                    except gdb.MemoryError:
                        self.err_add_out("Corrupted large_bins[{:d}]: {:#x} (unreadable chunk)".format(
                            self.NSMALLBINS + i, n,
                        ))
                        break
                    n = chunk.fwd

        for i in range(self.BINMAPSIZE + 1):
            self.verbose_add_out("binmap[{:d}]:           {:#x}".format(i, malloc_state.binmap[i]))
        self.verbose_add_out("trim_threshold:      {:#x}".format(malloc_state.trim_threshold))
        self.verbose_add_out("top_pad:             {:#x}".format(malloc_state.top_pad))
        self.verbose_add_out("mmap_threshold:      {:#x}".format(malloc_state.mmap_threshold))
        self.verbose_add_out("n_mmaps:             {:#x}".format(malloc_state.n_mmaps))
        self.verbose_add_out("n_mmaps_max:         {:#x}".format(malloc_state.n_mmaps_max))
        self.verbose_add_out("max_n_mmaps:         {:#x}".format(malloc_state.max_n_mmaps))
        self.verbose_add_out("pagesize:            {:#x}".format(malloc_state.pagesize))
        mp_flags = "|".join(malloc_state.morecore_properties_flags)
        self.verbose_add_out("morecore_properties: {:#x} ({:s})".format(malloc_state.morecore_properties, mp_flags))
        self.verbose_add_out("mmaped_mem:          {:#x}".format(malloc_state.mmaped_mem))
        self.verbose_add_out("sbrked_mem:          {:#x}".format(malloc_state.sbrked_mem))
        self.verbose_add_out("max_sbrked_mem:      {:#x}".format(malloc_state.max_sbrked_mem))
        self.verbose_add_out("max_mmaped_mem:      {:#x}".format(malloc_state.max_mmaped_mem))
        self.verbose_add_out("max_total_mem:       {:#x}".format(malloc_state.max_total_mem))
        self.verbose_add_out("(heap_base):         {:#x}".format(malloc_state.heap_base))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        self.out = []

        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return
        self.dump_malloc_state(malloc_state)
        self.print_output()
        return



@register_command
class UclibcNgVisualHeapCommand(UclibcNgHeapDumpCommand, BufferingOutput):
    """Visualize chunks on a heap for uClibc-ng."""

    _cmdline_ = "uclibc-ng-visual-heap"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the address of the first contiguous chunk (default: malloc_state.heap_base).")
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-c", dest="max_count", type=AddressUtil.parse_address,
                        help="Maximum count to parse. It is used when there is a very large amount of chunks.")
    parser.add_argument("-f", "--full", action="store_true",
                        help="display the same line without omitting.")
    parser.add_argument("-d", "--dark-color", action="store_true",
                        help="use the dark color if chunk is allocated.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = None

    normal_colors = [
        Color.redify,
        Color.greenify,
        Color.blueify,
        Color.yellowify,
    ]
    dark_colors = [
        lambda x: Color.colorify(x, "bright_black"),
        lambda x: Color.colorify(x, "graphite"),
    ]

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def generate_visual_chunk(self, malloc_state, chunk, idx):

        def group_key(x):
            # The decoded fd row is kept apart from the following rows.
            return (decode_fd and x[0] == 1, x[1])

        unpack = GefUtil.get_unpack()
        # an mmapped chunk is outside the heap that ends at top
        if chunk.has_m_bit():
            display_end = len(chunk.data)
        else:
            display_end = max(malloc_state.top + runtime.current_arch.ptrsize * 4 - chunk.chunk_base_address, 0)
        data = slicer(chunk.data[:display_end], runtime.current_arch.ptrsize * 2)
        group_line_threshold = 8

        addr = chunk.chunk_base_address
        width = runtime.current_arch.ptrsize * 2 + 2
        has_bins_info = False

        base_bins_info = ", ".join(self.bins_dict_for_address.get(chunk.chunk_base_address, []))
        decode_fd = self.args.safe_linking_decode and "fastbins" in base_bins_info

        out_tmp = []
        # Group rows to display rows with the same value together.
        for (_, blk), blks in itertools.groupby(enumerate(data), key=group_key):
            repeat_count = len(list(blks))
            dascii = GefUtil.bytes_to_ascii(blk)
            if len(blk) < runtime.current_arch.ptrsize * 2:
                offset1 = addr - chunk.chunk_base_address
                offset2 = addr - malloc_state.heap_base
                raw = " ".join("{:02x}".format(x) for x in blk)
                out_tmp.append("{:#x}|{:+#08x}|{:+#08x}: {:s} | {:s} |".format(
                    addr, offset1, offset2, raw, dascii,
                ))
                break
            d1, d2 = unpack(blk[:runtime.current_arch.ptrsize]), unpack(blk[runtime.current_arch.ptrsize:])

            if self.args.full or repeat_count < group_line_threshold:
                # non-collapsed line
                for _ in range(repeat_count):
                    bins_info = self.get_bins_info(malloc_state, addr)
                    if bins_info:
                        bins_info = " <-  {:s}".format(", ".join(bins_info))
                        has_bins_info = True
                    else:
                        bins_info = ""

                    fd = d1
                    if decode_fd and chunk.address == addr:
                        fd ^= addr >> uClibcNgHeap.get_page_shift()

                    offset1 = addr - chunk.chunk_base_address
                    offset2 = addr - malloc_state.heap_base
                    out_tmp.append("{:#x}|{:+#08x}|{:+#08x}: {:#0{:d}x} {:#0{:d}x} | {:s} | {:s}".format(
                        addr, offset1, offset2, fd, width, d2, width, dascii, bins_info,
                    ).rstrip())
                    addr += runtime.current_arch.ptrsize * 2
            else:
                # collapsed line
                bins_info = self.get_bins_info(malloc_state, addr)
                if bins_info:
                    bins_info = " <-  {:s}".format(", ".join(bins_info))
                    has_bins_info = True
                else:
                    bins_info = ""

                offset1 = addr - chunk.chunk_base_address
                offset2 = addr - malloc_state.heap_base
                out_tmp.append("{:#x}|{:+#08x}|{:+#08x}: {:#0{:d}x} {:#0{:d}x} | {:s} | {:s}".format(
                    addr, offset1, offset2, d1, width, d2, width, dascii, bins_info,
                ).rstrip())
                addr += runtime.current_arch.ptrsize * 2 * repeat_count
                out_tmp.append("* {:#d} lines, {:#x} bytes".format(
                    repeat_count - 1, (repeat_count - 1) * runtime.current_arch.ptrsize * 2,
                ))

        # coloring
        if self.args.dark_color and not has_bins_info:
            color_func = self.dark_colors[idx % len(self.dark_colors)]
        else:
            color_func = self.normal_colors[idx % len(self.normal_colors)]
        self.out.append("\n".join(map(color_func, out_tmp)))

        # corrupted case
        if len(chunk.data) > display_end:
            self.out.append(Color.boldify("..."))
        return

    def generate_visual_heap(self, malloc_state, dump_start, max_count):
        sect = ProcessMap.process_lookup_address(dump_start)
        if sect:
            end = sect.page_end
            for mapping in sorted(ProcessMap.get_process_maps(), key=lambda m: m.page_start):
                if mapping.page_start == end and mapping.is_readable():
                    end = mapping.page_end
        else:
            # If qemu-user 8.1 or higher, the process_lookup_address to obtain the section list uses
            # info proc mappings internally.
            # This is fast, but does not return an accurate list in some cases.
            # For example, sparc64 may not include the heap area.
            # So it detects the end of the page from malloc_state.top.
            try:
                end = malloc_state.top + uClibcNgHeap.uClibcChunk(malloc_state.top, from_base=True).size
            except gdb.MemoryError:
                self.out.append("Unreadable top chunk @ {:#x}".format(malloc_state.top))
                return

        pbar = ProgressBar(total=end - dump_start)

        addr = dump_start
        i = 0

        while addr < end:
            chunk = uClibcNgHeap.uClibcChunk(addr, from_base=True)
            msg = None
            size = 0
            try:
                if end - addr < runtime.current_arch.ptrsize * 2:
                    msg = "incomplete chunk header"
                else:
                    size = chunk.size
                    if self.is_fencepost(addr):
                        # the fenceposts are drawn as one chunk of 2 rows
                        chunk.data = read_memory(addr, runtime.current_arch.ptrsize * 4)
                        self.generate_visual_chunk(malloc_state, chunk, i)
                        self.info_add_out("End of a segment at the fenceposts ({:#x}); top ({:#x}) is in another one".format(
                            addr, malloc_state.top,
                        ))
                        self.info_add_out("Give its first chunk as LOCATION to walk it")
                        break
                    if size < runtime.current_arch.ptrsize * 4 or size % (runtime.current_arch.ptrsize * 2):
                        msg = "invalid chunk size"
                    elif addr != malloc_state.top and addr + size > malloc_state.top:
                        msg = "addr + chunk.size > malloc_state.top"
                    elif addr + size > end:
                        msg = "addr + chunk.size > sect.page_end"

                if msg:
                    self.out.append("{} Corrupted ({})".format(Color.colorify("[!]", "bold red"), msg))
                    readable_end = min(end, malloc_state.top + runtime.current_arch.ptrsize * 4)
                    if sect is None:
                        readable_end = min(readable_end, (addr & get_pagesize_mask_high()) + get_pagesize())
                    chunk.data = read_memory(addr, max(readable_end - addr, 0))
                else:
                    if addr == malloc_state.top:
                        read_size = min(size, runtime.current_arch.ptrsize * 4)
                    else:
                        read_size = size
                    chunk.data = read_memory(addr, read_size)
            except gdb.MemoryError:
                self.out.append("Unreadable chunk @ {:#x}".format(addr))
                break

            self.generate_visual_chunk(malloc_state, chunk, i)
            if msg or addr == malloc_state.top:
                break
            addr += size
            i += 1
            pbar.update(size)

            if max_count and max_count <= i:
                break

        pbar.close()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.max_count is not None and args.max_count <= 0:
            err("Invalid maximum count")
            return
        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        if not self.check_heap_base(malloc_state):
            return

        self.init_bins_info(malloc_state)

        if args.location is None:
            dump_start = malloc_state.heap_base
        else:
            dump_start = args.location
            if not is_valid_addr(dump_start):
                err("Invalid heap start: {:#x}".format(dump_start))
                return

        self.out = []
        Cache.reset_gef_caches(all=True)
        chunk = uClibcNgHeap.uClibcChunk(dump_start, from_base=True)
        if malloc_state.heap_base <= dump_start <= malloc_state.top:
            self.generate_visual_heap(malloc_state, dump_start, args.max_count)
        elif chunk.has_m_bit():
            # an mmapped chunk is outside the heap and alone
            chunk.data = read_memory(dump_start, chunk.size, safe=True)
            if chunk.data is None:
                err("Unreadable chunk @ {:#x}".format(dump_start))
                return
            self.generate_visual_chunk(malloc_state, chunk, 0)
        else:
            err("Invalid heap start: {:#x}".format(dump_start))
            return
        self.print_output()
        return

@register_command
class UclibcNgTopCommand(UclibcNgHeapDumpCommand):
    """Display heap top chunk for uClibc-ng."""

    _cmdline_ = "uclibc-ng-top"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    _syntax_ = parser.format_help()

    _note_ = None

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        if not self.check_heap_base(malloc_state):
            return

        info("malloc_state.top: {:#x}".format(malloc_state.top))
        chunk = uClibcNgHeap.uClibcChunk(malloc_state.top, from_base=True)
        gef_print(chunk.to_str(is_top=True))
        gef_print(chunk.str_detail(False))
        return


@register_command
class UclibcNgChunkCommand(UclibcNgHeapDumpCommand):
    """Display information on a heap chunk for uClibc-ng."""

    _cmdline_ = "uclibc-ng-chunk"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the address to interpret as a chunk.")
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-b", "--as-base", action="store_true",
                        help="use LOCATION as chunk base address (chunk_base_address = chunk_address - ptrsize * 2).")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    _syntax_ = parser.format_help()

    _note_ = None

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        self.init_bins_info(malloc_state)
        chunk = uClibcNgHeap.uClibcChunk(args.location, from_base=args.as_base)
        try:
            gef_print(self.chunk_to_str(malloc_state, chunk))
            gef_print(chunk.str_detail(chunk.chunk_base_address in self.bins_dict_for_address))
        except gdb.MemoryError:
            err("Invalid address")
            return

        info = self.get_bins_info(malloc_state, chunk.chunk_base_address)
        if info:
            freelist_hint_color = Config.get("theme.heap_freelist_hint")
            gef_print("  Found freelist/top: {:s}".format(Color.colorify(", ".join(info), freelist_hint_color)))
        else:
            gef_print("  Found freelist/top: None")
        return


@register_command
class UclibcNgChunksCommand(UclibcNgHeapDumpCommand, BufferingOutput):
    """Display information on all heap chunks for uClibc-ng."""

    _cmdline_ = "uclibc-ng-chunks"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the address interpreted as the beginning of a contiguous chunk. (default: heap base)")
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-b", "--nb-byte", type=AddressUtil.parse_address, default=0,
                        help="hexdump N first byte(s) from the chunk base.")
    parser.add_argument("-o", "--peek-offset", type=AddressUtil.parse_address, default=0,
                        help="the offset to start dumping from when using --nb-byte.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "about the annotation:",
        '  - "fastbins[idx=2,sz=0x20][1/2]"',
        "    - idx: 0-origin index.",
        "    - sz : the size of the chunk including metadata.",
        "    - 1/ : a position in the free-list.",
        "    -  /2: parsed free-list length up to a corrupted link.",
        '  - "largebins[idx=32,sz=0x100-0x140][1/1]"',
        "    - idx: 0-origin index that `i-th idx` means `bins[i*2 : (i+1)*2]`.",
        "    - sz : the size range of the chunk including metadata.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def print_heap_chunks(self, malloc_state, dump_start):
        freelist_hint_color = Config.get("theme.heap_freelist_hint")
        for chunk in self.iter_chunks(malloc_state, dump_start):
            line = self.chunk_to_str(malloc_state, chunk)
            info = self.get_bins_info(malloc_state, chunk.chunk_base_address)
            if info:
                line += Color.colorify("  <-  {:s}".format(", ".join(info)), freelist_hint_color)
            self.out.append(line)

            # peek nbyte
            if self.args.nb_byte and chunk.chunk_base_address != malloc_state.top:
                peek_addr = chunk.chunk_base_address + self.args.peek_offset
                peeked_data = read_memory(peek_addr, self.args.nb_byte, safe=True)
                if peeked_data is None:
                    self.err_add_out("Cannot read {:#x} bytes at {:#x}".format(self.args.nb_byte, peek_addr))
                else:
                    self.out.append(hexdump(peeked_data, 0x10, base=peek_addr))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.nb_byte < 0:
            err("Invalid number of bytes to peek")
            return

        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        if not self.check_heap_base(malloc_state):
            return

        self.init_bins_info(malloc_state)

        if args.location is None:
            dump_start = malloc_state.heap_base
        else:
            dump_start = args.location

        self.out = []
        self.print_heap_chunks(malloc_state, dump_start)
        self.print_output(check_terminal_size=True)
        return


@register_command
class UclibcNgParseCommand(UclibcNgHeapDumpCommand, BufferingOutput):
    """Display information on all heap chunks as Pwngdb style for uClibc-ng."""

    _cmdline_ = "uclibc-ng-parse"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = UclibcNgChunksCommand._note_

    def make_line(self, malloc_state, chunk, width, prev_width):
        info = self.bins_dict_for_address.get(chunk.chunk_base_address)
        if info:
            color = Config.get("theme.heap_chunk_address_freed")
            status = "Freed"
            if info[0].startswith("fastbins["):
                fd_str = "{:<#{:d}x}".format(chunk.get_fwd_ptr(self.args.safe_linking_decode), width)
                bk_str = "{:<{:d}s}".format("-", width)
            else:
                fd_str = "{:<#{:d}x}".format(chunk.fd, width)
                bk_str = "{:<#{:d}x}".format(chunk.bk, width)
        else:
            if chunk.chunk_base_address == malloc_state.top:
                color = Config.get("theme.heap_chunk_address_freed")
                status = "Top"
            else:
                color = Config.get("theme.heap_chunk_address_used")
                status = "Used"
            fd_str = "{:<{:d}s}".format("-", width)
            bk_str = "{:<{:d}s}".format("-", width)

        if chunk.has_p_bit():
            prev_size_str = "({:#x})".format(chunk.get_prev_chunk_size())
        else:
            prev_size_str = "{:#x}".format(chunk.get_prev_chunk_size())

        return "{:s}  {:<{:d}s}  {:<#{:d}x}  {:s}  {:s}  {:s}  {:s}".format(
            Color.colorify("{:<#{:d}x}".format(chunk.chunk_base_address, width), color),
            prev_size_str,
            prev_width,
            chunk.size,
            width,
            Color.colorify("{:{:d}s}".format(status, width), color),
            fd_str,
            bk_str,
            ", ".join(self.get_bins_info(malloc_state, chunk.chunk_base_address)),
        )

    def parse_heap(self, malloc_state, dump_start):
        if is_64bit():
            width = 14
            prev_width = 20
        else:
            width = 10
            prev_width = 12
        fmt = "{:{:d}s}  {:{:d}s}  {:{:d}s}  {:{:d}s}  {:{:d}s}  {:{:d}s}  {:s}"
        legend = ["addr", width, "prev_size", prev_width, "size", width, "status", width, "fd", width, "bk", width, "hint"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for chunk in self.iter_chunks(malloc_state, dump_start):
            self.out.append(self.make_line(malloc_state, chunk, width, prev_width))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        if not self.check_heap_base(malloc_state):
            return

        self.init_bins_info(malloc_state)
        self.out = []
        self.parse_heap(malloc_state, malloc_state.heap_base)
        self.print_output(check_terminal_size=True)
        return


@register_command
class UclibcNgBinsSimpleCommand(UclibcNgHeapDumpCommand):
    """Simply display information on the bins for uClibc-ng."""

    _cmdline_ = "uclibc-ng-bins-simple"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("--skip-size", action="store_true", help="skip size information.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    _syntax_ = parser.format_help()

    _note_ = None

    def bins_simple(self, malloc_state):

        def get_size(c):
            if self.args.skip_size:
                return ""
            try:
                return " (sz:{:#x})".format(uClibcNgHeap.uClibcChunk(c, from_base=True).size)
            except gdb.MemoryError:
                return ""

        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        gef_print(titlify("malloc_state: {:s}".format(
            Symbol.format(malloc_state.address, show_address=True, nocolor=True)),
            color="bold", msg_color="bold",
        ))

        # fastbins
        gef_print(titlify("fastbins"))
        for i, chunks in self.bins_info["fastbins"].items():
            m = [Symbol.format(c, show_address=True) for c in chunks]
            error = self.bins_errors.get(("fastbins", i))
            if error:
                m.append(Color.colorify(error, corrupted_msg_color))
            if m or self.args.verbose:
                size = self.fast_size_table[i][is_32bit()]
                if isinstance(size, int):
                    gef_print("{:#x} [{:d}]: {:s}".format(size, i, " -> ".join(m)).rstrip())
                else:
                    gef_print("[{:d}]: {:s}".format(i, " -> ".join(m)).rstrip())

        # unsorted bin
        gef_print(titlify("unsorted bin"))
        chunks = self.bins_info["small_bins"][self.UNSORTED_BIN]
        m = ["{:s}{:s}".format(Symbol.format(c, show_address=True), get_size(c)) for c in chunks]
        error = self.bins_errors.get(("small_bins", self.UNSORTED_BIN))
        if error:
            m.append(Color.colorify(error, corrupted_msg_color))
        if m or self.args.verbose:
            gef_print("any [{:d}]: {:s}".format(self.UNSORTED_BIN, " <-> ".join(m)).rstrip())

        # small bins
        gef_print(titlify("small bins"))
        for i, chunks in self.bins_info["small_bins"].items():
            size = self.size_table[i][is_32bit()]
            if not isinstance(size, tuple):
                continue
            m = [Symbol.format(c, show_address=True) for c in chunks]
            error = self.bins_errors.get(("small_bins", i))
            if error:
                m.append(Color.colorify(error, corrupted_msg_color))
            if m or self.args.verbose:
                gef_print("{:#x} [{:d}]: {:s}".format(size[0], i, " <-> ".join(m)).rstrip())

        # large bins
        gef_print(titlify("large bins"))
        for i, chunks in self.bins_info["large_bins"].items():
            m = ["{:s}{:s}".format(Symbol.format(c, show_address=True), get_size(c)) for c in chunks]
            error = self.bins_errors.get(("large_bins", i))
            if error:
                m.append(Color.colorify(error, corrupted_msg_color))
            if m or self.args.verbose:
                size_min, size_max = self.size_table[self.NSMALLBINS + i][is_32bit()]
                if size_max is None:
                    label = "{:#x}-".format(size_min)
                else:
                    label = "{:#x}-{:#x}".format(size_min, size_max)
                gef_print("{:s} [{:d}]: {:s}".format(label, self.NSMALLBINS + i, " <-> ".join(m)).rstrip())

        # top / last_remainder
        gef_print(titlify("malloc_state"))
        top = malloc_state.top
        gef_print("top: {:s}{:s}".format(Symbol.format(top, show_address=True), get_size(top)))
        lm = malloc_state.last_remainder
        gef_print("last_remainder: {:s}{:s}".format(Symbol.format(lm, show_address=True), get_size(lm)))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        self.init_bins_info(malloc_state)
        self.bins_simple(malloc_state)
        return


@register_command
class UclibcNgArenaCommand(UclibcNgHeapDumpCommand, BufferingOutput):
    """Display information on the malloc_state for uClibc-ng."""

    _cmdline_ = "uclibc-ng-arena"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = None

    def parse_malloc_state(self, malloc_state):
        # the program may have its own `struct malloc_state`, so the debuginfo is used only if the offsets fit
        ptrsize = runtime.current_arch.ptrsize
        offsets = {
            "max_fast": 0, "fastbins": ptrsize, "top": ptrsize * (self.NFASTBINS + 1),
            "last_remainder": ptrsize * (self.NFASTBINS + 2), "bins": ptrsize * (self.NFASTBINS + 3),
        }
        result = None
        cmd = "p ((struct malloc_state*) {:#x})[0]".format(malloc_state.address)
        if all(GefUtil.offsetof("struct malloc_state", k) == v for k, v in offsets.items()):
            try:
                result = gdb.execute(cmd, to_string=True)
            except gdb.error:
                pass

        if result is not None:
            title = titlify("[malloc_state - parsed via debuginfo] --- {:s}".format(cmd))
            self.out.append(title)
            self.out.extend(result.splitlines())
        else:
            title = titlify("[malloc_state - parsed heuristically] --- {:#x}".format(malloc_state.address))
            self.out.append(title)
            self.out.append("$1 = {")
            self.out.append("  max_fast = {:#x},".format(malloc_state.max_fast))
            self.out.append("  fastbins = {")
            for i, (_, n, _) in enumerate(malloc_state.fastbins):
                self.out.append("    [{:#x}] = {:#x},".format(i, n))
            self.out.append("  },")
            self.out.append("  top = {:#x},".format(malloc_state.top))
            self.out.append("  last_remainder = {:#x},".format(malloc_state.last_remainder))
            self.out.append("  bins = {")
            for i, (_, n, p, _) in enumerate(malloc_state.smallbins + malloc_state.largebins):
                self.out.append("    [{:#x}] = {:#x},".format(i * 2, n))
                self.out.append("    [{:#x}] = {:#x},".format(i * 2 + 1, p))
            self.out.append("  },")
            self.out.append("  binmap = {")
            for i, x in enumerate(malloc_state.binmap):
                self.out.append("    [{:#x}] = {:#x},".format(i, x))
            self.out.append("  },")
            self.out.append("  trim_threshold = {:#x},".format(malloc_state.trim_threshold))
            self.out.append("  top_pad = {:#x},".format(malloc_state.top_pad))
            self.out.append("  mmap_threshold = {:#x},".format(malloc_state.mmap_threshold))
            self.out.append("  n_mmaps = {:#x},".format(malloc_state.n_mmaps))
            self.out.append("  n_mmaps_max = {:#x},".format(malloc_state.n_mmaps_max))
            self.out.append("  max_n_mmaps = {:#x},".format(malloc_state.max_n_mmaps))
            self.out.append("  pagesize = {:#x},".format(malloc_state.pagesize))
            self.out.append("  morecore_properties = {:#x},".format(malloc_state.morecore_properties))
            self.out.append("  mmapped_mem = {:#x},".format(malloc_state.mmaped_mem))
            self.out.append("  sbrked_mem = {:#x},".format(malloc_state.sbrked_mem))
            self.out.append("  max_sbrked_mem = {:#x},".format(malloc_state.max_sbrked_mem))
            self.out.append("  max_mmapped_mem = {:#x},".format(malloc_state.max_mmaped_mem))
            self.out.append("  max_total_mem = {:#x},".format(malloc_state.max_total_mem))
            self.out.append("}")
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        self.out = []
        self.parse_malloc_state(malloc_state)

        # colorize
        if not Color.disable_color():
            for i in range(len(self.out)):
                self.out[i] = re.sub("  ([a-zA-Z_]+) =", "  \033[36m\\1\033[0m =", self.out[i])
                self.out[i] = re.sub(" = (0x[0-9a-f]+)", " = \033[34m\\1\033[0m", self.out[i])

        self.print_output()
        return


@register_command
class UclibcNgSnapshotCommand(UclibcNgHeapDumpCommand):
    """Take a snapshot of heap for uClibc-ng."""

    _cmdline_ = "uclibc-ng-snapshot"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links to mark freed chunks (default: plain links).")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "The snapshot can be compared by `uclibc-ng-snapshot-compare`, or by `heap snapshot-compare` with 2 files.",
    ])

    def dump_heap(self, malloc_state):
        heap_base = malloc_state.heap_base
        section = ProcessMap.lookup(heap_base).section
        if section is None:
            err("Failed to get memory range")
            return None

        raw = read_memory(heap_base, section.page_end - heap_base, safe=True)
        if raw is None:
            err("Failed to dump memory")
            return None

        self.init_bins_info(malloc_state)
        chunks = []
        for chunk in self.iter_chunks(malloc_state, heap_base):
            addr = chunk.chunk_base_address
            chunks.append({
                "start_offset": addr - heap_base,
                "size": chunk.size,
                "end_offset": addr - heap_base + chunk.size - runtime.current_arch.ptrsize * 2,
                "used": addr != malloc_state.top and addr not in self.bins_dict_for_address,
                "extra": ",".join(self.get_bins_info(malloc_state, addr)),
            })

        meta = {
            "heap_base": heap_base,
            "dump_start": heap_base,
            "top": malloc_state.top,
            "ptrsize": runtime.current_arch.ptrsize,
            "endian": Endian.endian_str(),
            "chunks": chunks,
        }
        return raw, meta

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        if not self.check_heap_base(malloc_state):
            return

        self.out = []
        ret = self.dump_heap(malloc_state)
        for line in self.out:
            gef_print(line)
        if ret is None:
            return
        raw, meta = ret

        raw_fd, raw_filepath = GefUtil.mkstemp(
            prefix="uclibc-ng-heap-ss",
            dt=datetime.datetime.now().strftime("%H%M%S"),
            suffix=".raw",
        )
        with os.fdopen(raw_fd, "wb") as f:
            f.write(raw)
        # GEF_TEMP_DIR has no sticky bit, so a link put by another user must not be followed.
        base, _ = os.path.splitext(raw_filepath)
        try:
            json_fd = os.open(base + ".json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as e:
            err("Failed to create {:s}.json: {!s}".format(base, e))
            return
        with os.fdopen(json_fd, "w") as f:
            json.dump(meta, f)

        UclibcNgSnapshotCommand.last_dumped_filepath = raw_filepath
        info("Snapshot successful: {:s}".format(raw_filepath))
        return


@register_command
class UclibcNgSnapshotCompareCommand(UclibcNgSnapshotCommand, BufferingOutput):
    """Compare current heap with a previously saved uclibc-ng-snapshot."""

    _cmdline_ = "uclibc-ng-snapshot-compare"
    _category_ = "05-b. Heap - uClibc-ng"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("file_path", metavar="FILE_PATH", nargs="?",
                        help="the filepath to compare (default: last dumped file).")
    parser.add_argument("file_path2", metavar="FILE_PATH2", nargs="?", help="the filepath to compare.")
    parser.add_argument("-e", "--extra", action="store_true", help="display extra chunk info.")
    parser.add_argument("-f", "--full", action="store_true", help="display after `top` chunk.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} /path/to/snapshot1                     # compare the current memory and file1",
        "{0:s} /path/to/snapshot1 /path/to/snapshot2  # compare file1 and file2",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Please specify the file obtained by the `uclibc-ng-snapshot` command.",
        "Usually, it is saved in /tmp/gef/uclibc-ng-heap-ss-...",
    ])

    @parse_args
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        from gef.commands.heap.glibc import (
            GlibcHeapSnapshotCommand,
            GlibcHeapSnapshotCompareCommand,
        )

        if args.file_path is not None and args.file_path2 is not None:
            ret1 = GlibcHeapSnapshotCommand.read_snapshot(args.file_path)
            ret2 = GlibcHeapSnapshotCommand.read_snapshot(args.file_path2)
            file_path1 = os.path.basename(args.file_path)
            file_path2 = os.path.basename(args.file_path2)
            use_current = False
        else:
            if not is_alive():
                warn("No debugging session active")
                return
            if is_qemu_system() or is_kgdb() or is_vmware() or is_wine():
                warn("This command is not supported in the current GDB mode")
                return
            try:
                malloc_state = self.read_malloc_state(args.malloc_state)
            except gdb.MemoryError:
                err("Could not read malloc_state")
                return
            if malloc_state is None:
                err("Could not find malloc_state")
                return

            if not self.check_heap_base(malloc_state):
                return

            self.out = []
            ret1 = self.dump_heap(malloc_state)
            for line in self.out:
                gef_print(line)
            file_path1 = "Current memory"
            use_current = True

            if args.file_path is None:
                if not hasattr(UclibcNgSnapshotCommand, "last_dumped_filepath"):
                    err("Invalid filepath")
                    return
                ret2 = GlibcHeapSnapshotCommand.read_snapshot(UclibcNgSnapshotCommand.last_dumped_filepath)
                file_path2 = os.path.basename(UclibcNgSnapshotCommand.last_dumped_filepath)
            else:
                ret2 = GlibcHeapSnapshotCommand.read_snapshot(args.file_path)
                file_path2 = os.path.basename(args.file_path)

        GlibcHeapSnapshotCompareCommand.compare_snapshots(self, ret1, file_path1, ret2, file_path2, use_current)
        return


@register_command
class UclibcNgDumpImageCommand(UclibcNgHeapDumpCommand):
    """Visualize chunks on a heap as composition image for uClibc-ng."""

    _cmdline_ = "uclibc-ng-dump-image"
    _category_ = "05-b. Heap - uClibc-ng"
    _aliases_ = [] # re-overwrite

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the address interpreted as the beginning of a contiguous chunk. (default: heap base)")
    parser.add_argument("--malloc_state", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state.")
    parser.add_argument("-c", dest="max_count", type=AddressUtil.parse_address,
                        help="maximum number of chunks to parse; use when the number of chunks is very large.")
    parser.add_argument("-t", "--include-top", action="store_true", help="include top chunk.")
    parser.add_argument("-p", "--save-as-png", action="store_true", help="save as png.")
    parser.add_argument("-S", "--scale", type=float, default=1.0, help="magnification to enlarge or reduce the image.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode Safe-Linking fastbin links during traversal and display (default: plain links).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        Color.colorify("In-use chunks", "underline") + " are displayed alternately in " + \
        Color.colorify("dark gray", "gray") + " and " + Color.colorify("light gray", "cloud") + ".",
        Color.colorify("Freed chunks", "underline") + " are displayed alternately in " + \
        Color.colorify("muted red", "orange") + " and " + Color.colorify("muted yellow", "lemon_yellow") + ".",
        "In both cases, the color is determined by whether the chunk's position from the beginning",
        "is odd-numbered or even-numbered.",
        Color.colorify("Corrupted chunks", "underline") + " are displayed in " + Color.colorify("red", "red") + ".",
        "",
        "The image is made with 16000px height (the limit of ImageMagick 6 on Ubuntu 22.04 and older),",
        "and then resized to the terminal; small chunks may disappear.",
    ])

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        from gef.commands.heap.glibc import GlibcHeapDumpImageCommand

        if not math.isfinite(args.scale) or args.scale <= 0:
            err("Invalid scale")
            return

        try:
            GefUtil.which("convert") # imagemagick
        except FileNotFoundError as e:
            err("{}".format(e))
            return

        if args.max_count is not None and args.max_count <= 0:
            err("Invalid maximum count")
            return

        try:
            malloc_state = self.read_malloc_state(args.malloc_state)
        except gdb.MemoryError:
            err("Could not read malloc_state")
            return
        if malloc_state is None:
            err("Could not find malloc_state")
            return

        if not self.check_heap_base(malloc_state):
            return

        self.init_bins_info(malloc_state)

        if args.location is None:
            dump_start = malloc_state.heap_base
        else:
            dump_start = args.location

        # parse chunks
        self.out = []
        line_nums = []
        used_or_freed = []
        for chunk in self.iter_chunks(malloc_state, dump_start):
            addr = chunk.chunk_base_address
            if addr == malloc_state.top and not args.include_top:
                break
            # iter_chunks yields a chunk before checking it, so a corrupted size beyond top is clipped to top
            # and drawn in red (None), so that it does not take the whole image.
            size = chunk.size
            if addr < malloc_state.top < addr + size:
                size = malloc_state.top - addr
                used_or_freed.append(None)
            else:
                used_or_freed.append(addr != malloc_state.top and addr not in self.bins_dict_for_address)
            line_nums.append(max((size - runtime.current_arch.ptrsize * 4) // (runtime.current_arch.ptrsize * 2) + 1, 1))
            if args.max_count and args.max_count <= len(line_nums):
                break

        # make image
        image_path = GlibcHeapDumpImageCommand.make_raw_image(line_nums, used_or_freed)
        if image_path:
            try:
                cmd = GlibcHeapDumpImageCommand.make_command_line(self, image_path)
                if cmd is None:
                    return
                ret = GefUtil.os_system(cmd)
            finally:
                os.unlink(image_path)

            if ret != 0:
                err("Failed to convert")
            elif args.save_as_png:
                info("Saved as {!r}".format(image_path[:-4] + ".png"))

        for line in self.out:
            gef_print(line)
        return
