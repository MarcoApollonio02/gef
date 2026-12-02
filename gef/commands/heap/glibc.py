"""GEF glibc heap commands (category 05-a) extracted from the monolithic gef.py.

Glibc heap commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import bisect
import collections
import datetime
import hashlib
import itertools
import json
import math
import os
import re
import shlex
import struct
import sys
import zlib

import gdb

from gef.commands.base import (
    BufferingOutput,
    GenericCommand,
    exclude_specific_arch,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_specific_arch,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.config import Config
from gef.core.events import EventHooking
from gef.core.heap import GlibcHeapBinsDump
from gef.core.instruction import get_insn_prev
from gef.core.kernel import Kernel
from gef.core.memory import (
    hexdump,
    is_valid_addr,
    read_cstring_from_memory,
    read_int_from_memory,
    read_memory,
    u32,
    u64,
)
from gef.core.process import (
    Path,
    Pid,
    ProcessMap,
    get_pagesize,
    get_pagesize_mask_high,
    get_pagesize_mask_low,
    is_alive,
    is_arm,
    is_32bit,
    is_64bit,
    is_arm32,
    is_arm64,
    is_ppc32,
    is_riscv32,
    is_x86_32,
    is_x86_64,
    is_x86,
    is_xtensa,
    is_qemu_system,
    is_kgdb,
    is_vmware,
    is_wine,
)
from gef.core.registers import get_register, to_unsigned_long
from gef.core.symbols import ModuleLoader, Symbol
from gef.core.syscall import Syscall
from gef.core.types import GlibcHeap
from gef.core.utils import GEF_TEMP_DIR, GefUtil, ProgressBar, get_libc_version, slicer, slice_unpack

@register_command
class GlibcHeapCommand(GenericCommand):
    """The base command to get information about the Glibc heap structure."""

    _cmdline_ = "heap"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("arena")
    subparsers.add_parser("arenas")
    subparsers.add_parser("bins")
    subparsers.add_parser("bins-simple")
    subparsers.add_parser("chunk")
    subparsers.add_parser("chunks")
    subparsers.add_parser("top")
    subparsers.add_parser("try-free")
    subparsers.add_parser("try-malloc")
    subparsers.add_parser("try-realloc")
    subparsers.add_parser("try-calloc")
    subparsers.add_parser("tcache-index-helper")
    subparsers.add_parser("find-fake-fast")
    subparsers.add_parser("extract-heap-addr")
    subparsers.add_parser("calc-protected-fd")
    subparsers.add_parser("visual-heap")
    subparsers.add_parser("dump-image")
    subparsers.add_parser("tracer")
    subparsers.add_parser("parse")
    subparsers.add_parser("snapshot")
    subparsers.add_parser("snapshot-compare")
    subparsers.add_parser("timeline")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Supports up to glibc 2.43.",
        "- 2.15+: GEF treats malloc_par.pagesize as absent (always None).",
        "- 2.19+: malloc_state.next_free is handled.",
        "- 2.23+: malloc_state.attached_threads is handled.",
        "- 2.24+: GEF treats malloc_par.max_total_mem as absent (always None).",
        "- 2.24+: MALLOC_ALIGNMENT changes for ppc32/mipsn32/riscv32 affect NFASTBINS and bin-size tables.",
        "- 2.26: tcache is introduced.",
        "- 2.26+: MALLOC_ALIGNMENT changes for x86_32 affect NFASTBINS and bin-size tables.",
        "- 2.27+: malloc_state layout handling changes (have_fastchunks/fastbins offsets).",
        "- 2.30: tcache_perthread_struct.counts element size changes 1->2 bytes.",
        "- 2.32: Safe-Linking (pointer mangling) for tcache/fastbins fd is supported.",
        "- 2.34+: GEF no longer uses the __malloc_hook-based strategy to locate main_arena.",
        "- 2.35: heap_info.pagesize is handled.",
        "- 2.35: malloc_par.{thp_pagesize,hp_pagesize,hp_flags} are handled.",
        "- 2.42: TCACHE_MAX_BINS 64->76 (+12 large bins, arch-dependent size ranges).",
        "- 2.42: tcache_perthread_struct.counts changes to num_slots.",
        "- 2.43: fastbins are removed.",
        "- 2.43: TCACHE_FILL_COUNT 7->16.",
        "",
        "Under qemu-user, multi-threaded mips/mipsn32/mips64/m68k targets may produce unreliable TLS/heap results",
        "because ExecAsm/ExecSyscall can fail after thread switches.",
    ])

    def __init__(self):
        super().__init__(prefix=True)
        self.add_setting("tcache_max_count", -1, "Max chunks per tcache bin (if configured by GLIBC_TUNABLES)")
        return

    @parse_args
    def do_invoke(self, args):
        self.usage()
        return



@register_command
class GlibcHeapTopCommand(GenericCommand):
    """Display heap top chunk."""

    _cmdline_ = "heap top"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["top-chunk"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        # get top
        top = arena.top
        info("arena.top: {:#x}".format(top))
        top += runtime.current_arch.ptrsize * 2
        # get_arena does not read the top chunk, so it may be invalid (e.g., a corrupted arena.top)
        try:
            gef_print(GlibcHeap.GlibcChunk(arena, top).psprint())
        except gdb.MemoryError:
            err("Invalid address")
            return
        return


@register_command
class GlibcHeapArenasCommand(GenericCommand):
    """List heap arenas."""

    _cmdline_ = "heap arenas"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["arenas"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # main_arena
        arena = GlibcHeap.get_main_arena()

        if arena is None:
            err("Could not find glibc main arena")
            return

        gef_print(titlify("main_arena"))
        gef_print("{}".format(arena))

        # thread arena
        gef_print(titlify("thread_arena"))
        seen = {arena.addr}
        arena = arena.get_next()
        if arena is None:
            gef_print("Not found")
        while arena:
            if arena.addr in seen:
                corrupted_msg_color = Config.get_gef_setting("theme.heap_corrupted_msg")
                gef_print(Color.colorify("{:#x} [Loop detected]".format(arena.addr), corrupted_msg_color))
                break
            seen.add(arena.addr)
            gef_print("{}".format(arena))
            arena = arena.get_next()
        return


@register_command
class GlibcHeapArenaCommand(GenericCommand, BufferingOutput):
    """Display information on a heap arena."""

    _cmdline_ = "heap arena"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["arena"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def parse_arena(self, arena):
        """Parse and append a formatted representation of the given arena's structure
        to the output list."""
        try:
            layout = GlibcHeap.MallocStateStruct(0)
            if GlibcHeap.valid_debug_type(
                "struct malloc_state", layout, ("mutex", "flags", "top", "bins", "next", "system_mem")
            ) is None:
                raise gdb.error("Invalid malloc_state layout")
            cmd = "p ((struct malloc_state*) {:#x})[0]".format(arena.addr)
            title = titlify("[arena - parsed via debuginfo] --- {:s}".format(cmd))
            result = gdb.execute(cmd, to_string=True)
            self.out.append(title)
            self.out.extend(result.splitlines())
        except gdb.error:
            title = titlify("[arena - parsed heuristically] --- {:#x}".format(arena.addr))
            self.out.append(title)
            self.out.append("$1 = {")
            self.out.append("  mutex = {:#x},".format(int(arena.mutex)))
            self.out.append("  flags = {:#x},".format(int(arena.flags)))
            if get_libc_version() >= (2, 27) and get_libc_version() < (2, 43):
                self.out.append("  have_fastchunks = {:#x},".format(int(arena.have_fastchunks)))
            if get_libc_version() < (2, 43):
                self.out.append("  fastbinsY = {")
                for i in range(int(arena.num_fastbins)):
                    self.out.append("    [{:#x}] = {:#x},".format(i, int(arena.fastbinsY[i])))
                self.out.append("  },")
            self.out.append("  top = {:#x},".format(int(arena.top)))
            self.out.append("  last_remainder = {:#x},".format(int(arena.last_remainder)))
            self.out.append("  bins = {")
            for i in range(int(arena.num_bins)):
                self.out.append("    [{:#x}] = {:#x},".format(i, int(arena.bins[i])))
            self.out.append("  },")
            self.out.append("  binmap = {")
            for i in range(int(arena.num_binmap)):
                self.out.append("    [{:#x}] = {:#x},".format(i, int(arena.binmap[i])))
            self.out.append("  },")
            self.out.append("  next = {:#x},".format(int(arena.next)))
            if get_libc_version() >= (2, 19):
                self.out.append("  next_free = {:#x},".format(int(arena.next_free)))
            if get_libc_version() >= (2, 23):
                self.out.append("  attached_threads = {:#x},".format(int(arena.attached_threads)))
            self.out.append("  system_mem = {:#x},".format(int(arena.system_mem)))
            self.out.append("  max_system_mem = {:#x},".format(int(arena.max_system_mem)))
            self.out.append("}")
        return

    def parse_mp(self):
        """Parse and append a formatted representation of the malloc_par (mp_) structure
        to the output list."""
        mp = Symbol.resolve_address("mp_")
        if mp is None:
            mp = GlibcHeap.search_for_mp_()
            if mp is None:
                self.out.append(titlify("[mp_]"))
                self.out.append("Could not find &mp_")
                return

        try:
            layout = GlibcHeap.MallocPar(0)
            if GlibcHeap.valid_debug_type(
                "struct malloc_par", layout, ("trim_threshold", "top_pad", "mmap_threshold", "sbrk_base")
            ) is None:
                raise gdb.error("Invalid malloc_par layout")
            cmd = "p ((struct malloc_par*) {:#x})[0]".format(mp)
            title = titlify("[mp_ - parsed via debuginfo] --- {:s}".format(cmd))
            result = gdb.execute(cmd, to_string=True)
            self.out.append(title)
            self.out.extend(result.splitlines())
        except gdb.error:
            mp = GlibcHeap.MallocPar(mp)
            self.out.append(titlify("[mp_ - parsed heuristically] --- {:#x}".format(mp.addr)))
            self.out.append("$1 = {")
            self.out.append("  trim_threshold = {:#x},".format(int(mp.trim_threshold)))
            self.out.append("  top_pad = {:#x},".format(int(mp.top_pad)))
            self.out.append("  mmap_threshold = {:#x},".format(int(mp.mmap_threshold)))
            self.out.append("  arena_test = {:#x},".format(int(mp.arena_test)))
            self.out.append("  arena_max = {:#x},".format(int(mp.arena_max)))
            if get_libc_version() >= (2, 43):
                self.out.append("  thp_mode = {:#x},".format(int(mp.thp_mode)))
            if get_libc_version() >= (2, 35):
                self.out.append("  thp_pagesize = {:#x},".format(int(mp.thp_pagesize)))
                self.out.append("  hp_pagesize = {:#x},".format(int(mp.hp_pagesize)))
                self.out.append("  hp_flags = {:#x},".format(int(mp.hp_flags)))
            self.out.append("  n_mmaps = {:#x},".format(int(mp.n_mmaps)))
            self.out.append("  n_mmaps_max = {:#x},".format(int(mp.n_mmaps_max)))
            self.out.append("  max_n_mmaps = {:#x},".format(int(mp.max_n_mmaps)))
            self.out.append("  no_dyn_threshold = {:#x},".format(int(mp.no_dyn_threshold)))
            if get_libc_version() < (2, 15):
                self.out.append("  pagesize = {:#x},".format(int(mp.pagesize)))
            self.out.append("  mmapped_mem = {:#x},".format(int(mp.mmapped_mem)))
            self.out.append("  max_mmapped_mem = {:#x},".format(int(mp.max_mmapped_mem)))
            if get_libc_version() < (2, 24):
                self.out.append("  max_total_mem = {:#x},".format(int(mp.max_total_mem)))
            self.out.append("  sbrk_base = {:#x},".format(int(mp.sbrk_base)))
            if get_libc_version() >= (2, 26):
                if get_libc_version() < (2, 42):
                    self.out.append("  tcache_bins = {:#x},".format(int(mp.tcache_bins)))
                else:
                    self.out.append("  tcache_small_bins = {:#x},".format(int(mp.tcache_bins)))
                self.out.append("  tcache_max_bytes = {:#x},".format(int(mp.tcache_max_bytes)))
                self.out.append("  tcache_count = {:#x},".format(int(mp.tcache_count)))
                self.out.append("  tcache_unsorted_limit = {:#x},".format(int(mp.tcache_unsorted_limit)))
            self.out.append("}")
        return

    def parse_heap_info(self, arena):
        """Parse and append a formatted representation of the _heap_info structure
        for the given arena to the output list."""
        if arena.is_main_arena:
            self.out.append(titlify("[heap_info]"))
            self.out.append("Not thread arena")
            return

        heap_info = arena.addr & get_pagesize_mask_high()

        try:
            layout = GlibcHeap.HeapInfo(0)
            if GlibcHeap.valid_debug_type("struct _heap_info", layout, ("ar_ptr", "prev", "size", "mprotect_size")) is None:
                raise gdb.error("Invalid heap_info layout")
            cmd = "p ((struct _heap_info*) {:#x})[0]".format(heap_info)
            title = titlify("[heap_info - parsed via debuginfo] --- {:s}".format(cmd))
            result = gdb.execute(cmd, to_string=True)
            self.out.append(title)
            self.out.extend(result.splitlines())
        except gdb.error:
            heap_info = GlibcHeap.HeapInfo(heap_info)
            self.out.append(titlify("[heap_info - parsed heuristically] --- {:#x}".format(heap_info.addr)))
            self.out.append("$1 = {")
            self.out.append("  ar_ptr = {:#x},".format(int(heap_info.ar_ptr)))
            self.out.append("  prev = {:#x},".format(int(heap_info.prev)))
            self.out.append("  size = {:#x},".format(int(heap_info.size)))
            self.out.append("  mprotect_size = {:#x},".format(int(heap_info.mprotect_size)))
            if get_libc_version() >= (2, 35):
                self.out.append("  pagesize = {:#x},".format(int(heap_info.pagesize)))
            self.out.append("  pad = {},".format(heap_info.pad))
            self.out.append("}")
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        # dump
        self.out = []
        self.parse_arena(arena)
        self.parse_mp()
        self.parse_heap_info(arena)

        # colorize
        if not Color.disable_color():
            for i in range(len(self.out)):
                self.out[i] = re.sub("  ([a-zA-Z_]+) =", "  \033[36m\\1\033[0m =", self.out[i])
                self.out[i] = re.sub(" = (0x[0-9a-f]+)", " = \033[34m\\1\033[0m", self.out[i])

        self.print_output()
        return


@register_command
class GlibcHeapChunkCommand(GenericCommand):
    """Display information on a heap chunk."""

    _cmdline_ = "heap chunk"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["chunk"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the address to interpret as a chunk.")
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-b", "--as-base", action="store_true",
                        help="use LOCATION as chunk base address (chunk_base_address = chunk_address - ptrsize * 2).")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # An mmap chunk can exist before the first arena allocation.
        chunk = GlibcHeap.GlibcChunk(None, args.location, from_base=args.as_base)
        try:
            if chunk.has_m_bit():
                gef_print(chunk.psprint())
                gef_print("  Found freelist/top: None")
                return
        except gdb.MemoryError:
            err("Invalid address")
            return

        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        # get chunk
        chunk.arena = arena

        # dump
        try:
            gef_print(chunk.psprint())
        except gdb.MemoryError:
            err("Invalid address")
            return

        # extra information
        info = []
        info.extend(arena.get_bins_info(chunk, skip_top=True))
        if chunk.chunk_base_address == arena.top:
            info.append("top")

        if info:
            freelist_hint_color = Config.get_gef_setting("theme.heap_freelist_hint")
            gef_print("  Found freelist/top: {:s}".format(Color.colorify(", ".join(info), freelist_hint_color)))
        else:
            gef_print("  Found freelist/top: None")
        return


@register_command
class GlibcHeapChunksCommand(GenericCommand, BufferingOutput):
    """Display information on all heap chunks."""

    _cmdline_ = "heap chunks"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["chunks"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the address interpreted as the beginning of a contiguous chunk. (default: arena.heap_base)")
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-b", "--nb-byte", type=AddressUtil.parse_address,
                        help="temporarily override `heap_chunks.peek_nb_byte`.")
    parser.add_argument("-o", "--peek-offset", type=AddressUtil.parse_address,
                        help="temporarily override `heap_chunks.peek_offset`.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} -a 0x7ffff0000020",
        "{0:s} -a 1",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "about the annotation:",
        '  - "tcache[idx=7,sz=0x90][1/2]"',
        "    - idx: 0-origin index.",
        "    - sz : the size of the chunk including metadata.",
        "    - 1/ : a position in the free-list.",
        "    -  /2: parsed free-list length including corrupted chunks.",
        "           NOT the value of tcache_perthread_struct.count[idx], be careful!",
        '  - "largebins[idx=98,sz=0x1000-0x1200][8/8]"',
        "    - idx: 0-origin index that `i-th idx` means `bins[i*2 : (i+1)*2]`.",
        "    - sz : the size range of the chunk including metadata.",
        "    - 8/ : a position in the free-list. largebins are sorted in descending order of size,",
        "           and malloc takes the smallest chunk that fits (the second one if there are several of the size).",
        "    -  /8: parsed free-list length including corrupted chunks.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        self.add_setting("peek_nb_byte", 0, "Hexdump N first byte(s) from the chunk base (0 to disable)")
        self.add_setting("peek_offset", 0, "the offset to start dumping from when using peek_nb_byte")
        return

    def print_heap_chunks(self, arena, heaps, peek_nb, peek_offset):
        """Iterate and display heap chunks in the given heaps, with corruption checks and optional memory peeking."""
        # Do not show if top is broken, as it affects exit conditions.
        if is_32bit() and arena.top % 0x08:
            self.err_add_out("arena.top is corrupted")
            return
        elif is_64bit() and arena.top % 0x10:
            self.err_add_out("arena.top is corrupted")
            return

        # It continues even if last_remainder is broken because it doesn't affect the exit condition.
        if is_32bit() and arena.last_remainder % 0x08:
            self.warn_add_out("arena.last_remainder is corrupted")
        elif is_64bit() and arena.last_remainder % 0x10:
            self.warn_add_out("arena.last_remainder is corrupted")

        freelist_hint_color = Config.get_gef_setting("theme.heap_freelist_hint")
        for dump_start, dump_end, top in heaps:
            current_chunk = GlibcHeap.GlibcChunk(arena, dump_start, from_base=True)
            pbar = ProgressBar(total=max(dump_end - dump_start, 0))

            while True:
                if current_chunk.chunk_base_address == top:
                    top_str = Color.colorify(" <-  top", freelist_hint_color)
                    self.out.append("{!s} {:s}".format(current_chunk, top_str))
                    break
                if current_chunk.chunk_base_address > dump_end:
                    if top is None:
                        self.err_add_out("Corrupted: chunk > end of heap")
                    else:
                        self.err_add_out("Corrupted: chunk > top")
                    break
                if current_chunk.size == 0:
                    # EOF (or the last fencepost of an old heap)
                    break

                line = str(current_chunk)

                # in or not in free-list
                info = arena.get_bins_info(current_chunk)
                if info:
                    freelist_hint = Color.colorify("  <-  {:s}".format(", ".join(info)), freelist_hint_color)
                    line += freelist_hint

                self.out.append(line)

                # peek nbyte
                if peek_nb:
                    peek_addr = current_chunk.chunk_base_address + peek_offset
                    peeked_data = read_memory(peek_addr, peek_nb, safe=True)
                    if peeked_data is None:
                        self.err_add_out("Cannot read peek data at {:#x}".format(peek_addr))
                    else:
                        self.out.append(hexdump(peeked_data, 0x10, base=peek_addr))

                # goto next
                pbar.update(current_chunk.size)
                next_chunk = current_chunk.get_next_chunk()
                if next_chunk is None:
                    break
                if not is_valid_addr(next_chunk.address):
                    self.err_add_out("Corrupted: next_chunk_address is invalid")
                    break
                current_chunk = next_chunk
            pbar.close()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if args.nb_byte is not None:
            peek_nb = args.nb_byte
        else:
            peek_nb = Config.get_gef_setting("heap_chunks.peek_nb_byte")
        if peek_nb < 0:
            err("Invalid number of bytes to peek")
            return

        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        if args.location is not None and not is_valid_addr(args.location):
            err("Invalid heap start: {:#x}".format(args.location))
            return

        heaps = arena.get_heaps(args.location)
        if not heaps:
            # LOCATION is outside the heaps (e.g., fake chunks), so it is walked to top.
            heaps = [(args.location, arena.top, arena.top)]

        if args.peek_offset is not None:
            peek_offset = args.peek_offset
        else:
            peek_offset = Config.get_gef_setting("heap_chunks.peek_offset")

        self.out = []
        self.print_heap_chunks(arena, heaps, peek_nb, peek_offset)
        self.print_output(check_terminal_size=True)
        return


@register_command
class GlibcHeapParseCommand(GenericCommand, BufferingOutput):
    """Display information on all heap chunks as Pwngdb style."""

    _cmdline_ = "heap parse"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["parseheap"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} -a 0x7ffff0000020",
        "{0:s} -a 1",
    ]).format(_cmdline_)

    _note_ = GlibcHeapChunksCommand._note_

    def make_line(self, arena, chunk):
        if is_64bit():
            width = 14
        else:
            width = 10
        if is_64bit():
            prev_width = 20
        else:
            prev_width = 12

        info = arena.get_bins_info(chunk)
        hint = ", ".join(info)

        if arena.is_chunk_in_freelists(chunk):
            chunk_freed_color = Config.get_gef_setting("theme.heap_chunk_address_freed")
            chunk_base_addr_str = Color.colorify("{:<#{:d}x}".format(chunk.chunk_base_address, width), chunk_freed_color)
            used_str = Color.colorify("{:{:d}s}".format("Freed", width), chunk_freed_color)
            if arena.is_chunk_in_tcache(chunk) or arena.is_chunk_in_fastbins(chunk):
                fd_str = "{:<#{:d}x}".format(chunk.get_fwd_ptr(True), width)
                bk_str = "{:<{:d}s}".format("-", width)
            else:
                fd_str = "{:<#{:d}x}".format(chunk.fd, width)
                bk_str = "{:<#{:d}x}".format(chunk.bk, width)
        elif chunk.chunk_base_address == arena.top:
            chunk_freed_color = Config.get_gef_setting("theme.heap_chunk_address_freed")
            chunk_base_addr_str = Color.colorify("{:<#{:d}x}".format(chunk.chunk_base_address, width), chunk_freed_color)
            used_str = Color.colorify("{:{:d}s}".format("Top", width), chunk_freed_color)
            fd_str = "{:<{:d}s}".format("-", width)
            bk_str = "{:<{:d}s}".format("-", width)
        else:
            chunk_used_color = Config.get_gef_setting("theme.heap_chunk_address_used")
            chunk_base_addr_str = Color.colorify("{:<#{:d}x}".format(chunk.chunk_base_address, width), chunk_used_color)
            used_str = Color.colorify("{:{:d}s}".format("Used", width), chunk_used_color)
            fd_str = "{:<{:d}s}".format("-", width)
            bk_str = "{:<{:d}s}".format("-", width)

        if chunk.has_p_bit():
            prev_size_str = "({:#x})".format(chunk.get_prev_chunk_size())
        else:
            prev_size_str = "{:#x}".format(chunk.get_prev_chunk_size())

        return "{:s}  {:<{:d}s}  {:<#{:d}x}  {:s}  {:s}  {:s}  {:s}".format(
            chunk_base_addr_str,
            prev_size_str,
            prev_width,
            chunk.size,
            width,
            used_str,
            fd_str,
            bk_str,
            hint,
        )

    def parse_heap(self, arena, heaps):
        # Do not show if top is broken, as it affects exit conditions.
        if is_32bit() and arena.top % 0x08:
            self.err_add_out("arena.top is corrupted")
            return
        elif is_64bit() and arena.top % 0x10:
            self.err_add_out("arena.top is corrupted")
            return

        # It continues even if last_remainder is broken because it doesn't affect the exit condition.
        if is_32bit() and arena.last_remainder % 0x08:
            self.warn_add_out("arena.last_remainder is corrupted")
        elif is_64bit() and arena.last_remainder % 0x10:
            self.warn_add_out("arena.last_remainder is corrupted")

        if is_64bit():
            width = 14
        else:
            width = 10
        if is_64bit():
            prev_width = 20
        else:
            prev_width = 12
        fmt = "{:{:d}s}  {:{:d}s}  {:{:d}s}  {:{:d}s}  {:{:d}s}  {:{:d}s}  {:s}"
        legend = ["addr", width, "prev_size", prev_width, "size", width, "status", width, "fd", width, "bk", width, "hint"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for dump_start, dump_end, top in heaps:
            current_chunk = GlibcHeap.GlibcChunk(arena, dump_start, from_base=True)
            pbar = ProgressBar(total=max(dump_end - dump_start, 0))
            while True:
                if current_chunk.chunk_base_address == top:
                    self.out.append(self.make_line(arena, current_chunk))
                    break
                if current_chunk.chunk_base_address > dump_end:
                    if top is None:
                        self.err_add_out("Corrupted: chunk > end of heap")
                    else:
                        self.err_add_out("Corrupted: chunk > top")
                    break
                if current_chunk.size == 0:
                    # EOF (or the last fencepost of an old heap)
                    break

                line = self.make_line(arena, current_chunk)
                self.out.append(line)

                # goto next
                pbar.update(current_chunk.size)
                next_chunk = current_chunk.get_next_chunk()
                if next_chunk is None:
                    break
                if not is_valid_addr(next_chunk.address):
                    self.err_add_out("Corrupted: next_chunk_address is invalid")
                    break
                current_chunk = next_chunk
            pbar.close()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        self.out = []
        self.parse_heap(arena, arena.get_heaps())
        self.print_output(check_terminal_size=True)
        return


@register_command
class GlibcHeapBinsSimpleCommand(GenericCommand):
    """Simply display information on the bins of an arena."""

    _cmdline_ = "heap bins-simple"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["bs", "heapinfo"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-s", "--skip-size", action="store_true", help="skip size information.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} -a 0x7ffff0000020 -v",
        "{0:s} -a 1 -v",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The meaning of the tcache expression:",
        "  e.g.: 0x70 [5] (7/7): 0x55555557e480",
        "    0x70: size; [5]: tcache index;",
        "    (7/7): tcache_perthread_struct.counts[i] / TCACHE_FILL_COUNT (2.42+: TCACHE_FILL_COUNT - num_slots[i])",
    ])

    def bins_simple(self, arenas):

        def get_size(arena, c, from_base=True):
            if self.args.skip_size:
                return ""
            try:
                sz = GlibcHeap.GlibcChunk(arena, c, from_base=from_base).size
                return " (sz:{:#x})".format(sz)
            except gdb.MemoryError:
                return ""

        corrupted_msg_color = Config.get_gef_setting("theme.heap_corrupted_msg")
        libc_version = get_libc_version()

        # iterate arena ------------------------------------------------------------------------------------------------------
        for arena in arenas:
            gef_print(titlify("arena: {:s}".format(
                Symbol.format(arena.addr, show_address=True, nocolor=True)),
                color="bold", msg_color="bold",
            ))

            # tcache ---------------------------------------------------------------------------------------------------------
            TCACHE_SMALL_BINS = arena.TCACHE_SMALL_BINS()
            TCACHE_FILL_COUNT = arena.TCACHE_FILL_COUNT()

            gef_print(titlify("tcache"))
            if libc_version < (2, 26):
                info("No tcache in this version of libc")
            else:
                if arena.tcache_perthread_struct is None:
                    info("Not found tcache_perthread_struct")
                    tcache_lists = {}
                else:
                    tcache_lists = arena.get_tcache_list()
                for i, chunks in tcache_lists.items():
                    m = []
                    for c in chunks:
                        if isinstance(c, str):
                            m.append(Color.colorify(c, corrupted_msg_color))
                        elif libc_version < (2, 42) or i < TCACHE_SMALL_BINS:
                            m.append(Symbol.format(c, show_address=True))
                        else:
                            m.append("{:s}{:s}".format(
                                Symbol.format(c, show_address=True), get_size(arena, c, from_base=False),
                            ))
                    if m or self.args.verbose:
                        count = arena.tcachebins_i_count(i)
                        if "size" in GlibcHeap.get_binsize_table()["tcache"][i]:
                            size = GlibcHeap.get_binsize_table()["tcache"][i]["size"]
                            gef_print("{:#x} [{:d}] ({:d}/{:d}): {:s}".format(
                                size, i, count, TCACHE_FILL_COUNT, " -> ".join(m),
                            ).rstrip())
                        else:
                            size_min = GlibcHeap.get_binsize_table()["tcache"][i]["size_min"]
                            size_max = GlibcHeap.get_binsize_table()["tcache"][i]["size_max"]
                            gef_print("{:#x}-{:#x} [{:d}] ({:d}/{:d}): {:s}".format(
                                size_min, size_max, i, count, TCACHE_FILL_COUNT, " -> ".join(m),
                            ).rstrip())

            # fastbins -------------------------------------------------------------------------------------------------------
            gef_print(titlify("fastbins"))
            if libc_version < (2, 43):
                for i, chunks in arena.get_fastbins_list().items():
                    m = []
                    for c in chunks:
                        if isinstance(c, str):
                            m.append(Color.colorify(c, corrupted_msg_color))
                        else:
                            m.append(Symbol.format(c, show_address=True))
                    if m or self.args.verbose:
                        bin_table = GlibcHeap.get_binsize_table()["fastbins"]
                        if i in bin_table:
                            gef_print("{:#x} [{:d}]: {:s}".format(bin_table[i]["size"], i, " -> ".join(m)).rstrip())
                        else:
                            gef_print("[{:d}]: {:s}".format(i, " -> ".join(m)).rstrip())
            else:
                info("No fastbins in this version of libc")

            # unsorted bin ---------------------------------------------------------------------------------------------------
            gef_print(titlify("unsorted bin"))
            for chunks in arena.get_unsortedbin_list().values():
                m = []
                for c in chunks:
                    if isinstance(c, str):
                        m.append(Color.colorify(c, corrupted_msg_color))
                    else:
                        m.append("{:s}{:s}".format(Symbol.format(c, show_address=True), get_size(arena, c)))
                if m or self.args.verbose:
                    gef_print("any [0]: {:s}".format(" <-> ".join(m)).rstrip())

            # small bins -----------------------------------------------------------------------------------------------------
            gef_print(titlify("small bins"))
            for i, chunks in arena.get_smallbins_list().items():
                m = []
                for c in chunks:
                    if isinstance(c, str):
                        m.append(Color.colorify(c, corrupted_msg_color))
                    else:
                        m.append(Symbol.format(c, show_address=True))
                if m or self.args.verbose:
                    size = GlibcHeap.get_binsize_table()["small_bins"][i]["size"]
                    gef_print("{:#x} [{:d}]: {:s}".format(size, i, " <-> ".join(m)).rstrip())

            # large bins -----------------------------------------------------------------------------------------------------
            gef_print(titlify("large bins"))
            for i, chunks in arena.get_largebins_list().items():
                m = []
                for c in chunks:
                    if isinstance(c, str):
                        m.append(Color.colorify(c, corrupted_msg_color))
                    else:
                        m.append("{:s}{:s}".format(Symbol.format(c, show_address=True), get_size(arena, c)))
                if m or self.args.verbose:
                    bin_size = GlibcHeap.get_binsize_table()["large_bins"].get(i)
                    if bin_size is None:
                        label = "unused"
                    elif "size_max" in bin_size:
                        label = "{:#x}-{:#x}".format(bin_size["size_min"], bin_size["size_max"])
                    else:
                        label = "{:#x}-".format(bin_size["size_min"])
                    gef_print("{:s} [{:d}]: {:s}".format(label, i, " <-> ".join(m)).rstrip())

            gef_print(titlify("arena"))
            # top ------------------------------------------------------------------------------------------------------------
            top = arena.top
            gef_print("top: {:s}{:s}".format(Symbol.format(top, show_address=True), get_size(arena, top)))

            # last_remainder -------------------------------------------------------------------------------------------------
            lm = arena.last_remainder
            gef_print("last_remainder: {:s}{:s}".format(Symbol.format(lm, show_address=True), get_size(arena, lm)))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        if args.all:
            arenas = GlibcHeap.get_all_arenas()
        else:
            arenas = [arena]

        self.bins_simple(arenas)
        return


@register_command
class GlibcHeapBinsCommand(GenericCommand, GlibcHeapBinsDump, BufferingOutput):
    """Display information about the bins of an arena."""

    _cmdline_ = "heap bins"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["bins"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} -a 0x7ffff0000020 -v",
        "{0:s} -a 1 -v",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(prefix=True)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        if args.all:
            arenas = GlibcHeap.get_all_arenas()
        else:
            arenas = [arena]

        # doit
        self.out = []
        for arena in arenas:
            self.out.append(titlify("arena: {:s}".format(
                Symbol.format(arena.addr, show_address=True, nocolor=True)),
                color="bold", msg_color="bold",
            ))

            # tcache
            self.print_tcache(arena, args.verbose)

            # fastbins
            self.print_fastbin(arena, args.verbose)

            # unsorted bin
            self.out.append(titlify("unsorted bin"))
            nb_chunk = self.pprint_bin(arena, 0, "unsorted_bin", args.verbose)
            self.info_add_out("Found {:d} valid chunks in unsorted bin (when traced from `bk`)".format(nb_chunk))

            # small bins
            self.out.append(titlify("small bins"))
            bins = {}
            for i in range(1, 63):
                nb_chunk = self.pprint_bin(arena, i, "small_bins", args.verbose)
                if nb_chunk > 0:
                    bins[i] = nb_chunk
            self.info_add_out("Found {:d} valid chunks in {:d} small bins (when traced from `bk`)".format(
                sum(bins.values()), len(bins),
            ))

            # large bins
            self.out.append(titlify("large bins"))
            bins = {}
            for i in range(63, 126):
                nb_chunk = self.pprint_bin(arena, i, "large_bins", args.verbose)
                if nb_chunk > 0:
                    bins[i] = nb_chunk
            self.info_add_out("Found {:d} valid chunks in {:d} large bins (when traced from `bk`)".format(
                sum(bins.values()), len(bins),
            ))
        self.print_output(check_terminal_size=True)
        return


@register_command
class GlibcHeapTcachebinsCommand(GenericCommand, GlibcHeapBinsDump, BufferingOutput):
    """Display information about the Tcache of an arena."""

    _cmdline_ = "heap bins tcache"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["tcachebins"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-i", "--index-filter", type=AddressUtil.parse_address,
                        help="filter by tcache index.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        # Determine if we are using libc with tcache built in (2.26+)
        if get_libc_version() < (2, 26):
            info("No tcache in this version of libc")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        if args.all:
            arenas = GlibcHeap.get_all_arenas()
        else:
            arenas = [arena]

        # doit
        self.out = []
        if args.all:
            # get_freelist_cache uses the tcaches of all threads, so the override does not change the cache.
            tcaches = GlibcHeap.get_thread_tcaches(arenas)
            for thread_num, arena, tcache in tcaches:
                arena.tcache_override = tcache
                try:
                    self.out.append(titlify("thread {:d}, arena: {:s}".format(
                        thread_num, Symbol.format(arena.addr, show_address=True, nocolor=True)),
                        color="bold", msg_color="bold",
                    ))
                    self.print_tcache(arena, args.verbose, args.index_filter)
                finally:
                    del arena.tcache_override
            if not tcaches:
                self.err_add_out("Not found tcache_perthread_struct in any thread")
        else:
            self.out.append(titlify("arena: {:s}".format(
                Symbol.format(arena.addr, show_address=True, nocolor=True)),
                color="bold", msg_color="bold",
            ))
            self.print_tcache(arena, args.verbose, args.index_filter)
        self.print_output(check_terminal_size=True)
        return


@register_command
class GlibcHeapFastbinsYCommand(GenericCommand, GlibcHeapBinsDump, BufferingOutput):
    """Display information about the fastbinsY of an arena."""

    _cmdline_ = "heap bins fast"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["fastbins"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-i", "--index-filter", type=AddressUtil.parse_address,
                        help="filter by fastbins index.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        if args.all:
            arenas = GlibcHeap.get_all_arenas()
        else:
            arenas = [arena]

        # doit
        self.out = []
        for arena in arenas:
            self.out.append(titlify("arena: {:s}".format(
                Symbol.format(arena.addr, show_address=True, nocolor=True)),
                color="bold", msg_color="bold",
            ))
            self.print_fastbin(arena, args.verbose, args.index_filter)
        self.print_output(check_terminal_size=True)
        return


@register_command
class GlibcHeapUnsortedBinsCommand(GenericCommand, GlibcHeapBinsDump, BufferingOutput):
    """Display information about the Unsorted Bins of an arena."""

    _cmdline_ = "heap bins unsorted"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["unsortedbin"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        if args.all:
            arenas = GlibcHeap.get_all_arenas()
        else:
            arenas = [arena]

        # doit
        self.out = []
        for arena in arenas:
            self.out.append(titlify("arena: {:s}".format(
                Symbol.format(arena.addr, show_address=True, nocolor=True)),
                color="bold", msg_color="bold",
            ))
            self.out.append(titlify("unsorted bin"))
            nb_chunk = self.pprint_bin(arena, 0, "unsorted_bin", args.verbose)
            self.info_add_out("Found {:d} valid chunks in unsorted bin (when traced from `bk`)".format(nb_chunk))
        self.print_output(check_terminal_size=True)
        return


@register_command
class GlibcHeapSmallBinsCommand(GenericCommand, GlibcHeapBinsDump, BufferingOutput):
    """Display information about the Small Bins of an arena."""

    _cmdline_ = "heap bins small"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["smallbins"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-i", "--index-filter", type=AddressUtil.parse_address,
                        help="filter by smallbins index.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        self.dump_indexed_bins(args, "small_bins", range(1, 63))
        return


@register_command
class GlibcHeapLargeBinsCommand(GenericCommand, GlibcHeapBinsDump, BufferingOutput):
    """Display information about the Large Bins of an arena."""

    _cmdline_ = "heap bins large"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["largebins"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-i", "--index-filter", type=AddressUtil.parse_address,
                        help="filter by largebins index.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display empty bins.")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        self.dump_indexed_bins(args, "large_bins", range(63, 126))
        return


@register_command
class GlibcHeapTryFreeCommand(GenericCommand):
    """Emulate with unicorn to check errors when freeing a chunk."""

    _cmdline_ = "heap try-free"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["try-free"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the memory address to be freed.")
    parser.add_argument("-a", "--free-addr", dest="caller_address", type=AddressUtil.parse_address,
                        help="the memory address of free().")
    parser.add_argument("-c", "--command", action="append", default=[],
                        help="command to be executed after emulation succeeds, with the memory state temporarily reflected.")
    parser.add_argument("-B", "--initial-brk", type=AddressUtil.parse_address,
                        help="[FOR DEVELOPER] used internally in gef, please don't use it.")
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x555555579930",
        "{0:s} -a 0x7ffff7cadd30 0x555555579930    # need free address when no symbol",
        '{0:s} -c "visual-heap" 0x555555579930     # execute visual-heap',
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "It may work even if NOT Glibc (untested).",
        "It may be detected as a failure even though it actually succeeded.",
        "  - Any system call was called",
        "  - Any interrupt was raised",
        "  - An instruction that unicorn does not support was executed",
        "They are emulated to the best extent possible, but the emulation may be incomplete.",
        "  - The address returned by mmap can differ from the actual one; this is an emulation limitation.",
        "The failure message may not be detected because it is searched for heuristically.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def get_caller_address(self, name):
        """Resolve and return the caller address for a given symbol name,
        considering user input, GOT, and real addresses."""
        # user specified address
        if self.args.caller_address is not None:
            return self.args.caller_address

        # searching through symbols
        caller_address = None

        # GOT pattern (e.g., &'malloc@got.plt'), to follow the GOT of the binary even if it is overwritten.
        # The PLT itself is not called: an unresolved GOT goes to _dl_runtime_resolve that unicorn cannot emulate
        # (e.g., xsavec), and the PLT of x86_32 PIC needs the GOT in ebx, which may be another value.
        got = Symbol.resolve_address("'{:s}@got.plt'".format(name))
        if got is not None:
            # If you use GOT, only userland binary's GOT is valid (libc GOT is invalid)
            filepath = Path.get_filepath(append_proc_root_prefix=False)
            x = ProcessMap.lookup(got)
            if x and x.section and x.section.path == filepath:
                caller_address = read_int_from_memory(got)
                # an unresolved GOT points to the PLT of the binary
                x = ProcessMap.lookup(caller_address)
                if x and x.section and x.section.path != filepath:
                    return caller_address

        # real address (not PLT)
        return GlibcHeap.resolve_function(name)

    def make_patch_info(self, caller_address, arg1, arg2):
        """Prior to running unicorn-emulate, generate a patch to be applied."""
        # The emulation starts at the function and stops when it returns to an address without any mapping
        # (below mmap_min_addr). A call instruction is not patched at $pc, since $pc may be on the emulated path
        # (e.g., stopped at free), and then the emulated function would execute the call again and again.
        return_address = 0x1000
        patches = {}
        if is_x86_64():
            # the return address below the red zone, aligned as a call does
            sp = ((runtime.current_arch.sp - 128) & ~0xf) - 8
            regs_new = {"$rdi": arg1, "$rsi": arg2, "$rsp": sp}
            patches[sp] = return_address.to_bytes(8, "little")

        elif is_x86_32():
            # the return address and the arguments, aligned as a call does
            sp = ((runtime.current_arch.sp - 128) & ~0xf) - 4
            regs_new = {"$esp": sp}
            if arg2 is None:
                arg2 = 0
            patches[sp] = b"".join((x & 0xffff_ffff).to_bytes(4, "little") for x in (return_address, arg1, arg2))

        elif is_arm32():
            # Check if caller_address is thumb2 (bit 0 is already set for the value of a GOT entry)
            if (caller_address & 1) == 0:
                # The reason for checking only 3 instructions is that xxx@plt is 3 instructions.
                insns = list(Disasm.gdb_disassemble(caller_address, nb_insn=3))
                # pattern 1 (thumb2)
                #   0x4085fdb0 <realloc@plt>:                    @ <UNDEFINED> instruction: 0xe7fd4778
                #   0x4085fdb4 <realloc@plt+4>:  add     r12, pc, #0, 12
                #   0x4085fdb8 <realloc@plt+8>:  add     r12, r12, #240, 20      @ 0xf0000
                # in fact:
                #   0x4085fdb1 <realloc@plt>:    bx      pc
                if insns and "UNDEFINED" in insns[0].operands:
                    caller_address += 1
                else:
                    # pattern 2 (thumb2)
                    #   0x408abb60 <__GI___libc_malloc>:     push    {r3, r4, r5, r6, r7, lr}
                    #   0x408abb62 <__GI___libc_malloc+2>:   mov     r6, r0
                    #   0x408abb64 <__GI___libc_malloc+4>:   ldr     r3, [pc, #548]
                    # pattern 2' (thumb2 with only 32-bit instructions)
                    #   0x180e0 <realloc>:      stmdb   sp!, {r4, r5, r6, r7, r8, r9, r10, r11, lr}
                    #   0x180e4 <realloc+4>:    ldr.w   r8, [pc, #784]  @ 0x183f8 <realloc+792>
                    # gdb selects the mode by the symbols (e.g., the mapping symbol $t), and bit 0 forces Thumb.
                    # So it is Thumb if both are disassembled in the same way. Only the first instruction is compared,
                    # since gdb carries the IT block state over and may add a condition to the following ones.
                    asm = None
                    thumb_asm = None
                    if insns:
                        asm = (insns[0].mnemonic, insns[0].operands)
                    for insn in Disasm.gdb_disassemble(caller_address | 1, nb_insn=1):
                        thumb_asm = (insn.mnemonic, insn.operands)
                    if any(insn.address % 4 == 2 for insn in insns):
                        caller_address += 1
                    elif asm is not None and asm == thumb_asm:
                        caller_address += 1
                    else:
                        # pattern 3 (ARM)
                        #   0x4085fdc0 <calloc@plt>:     add     r12, pc, #0, 12
                        #   0x4085fdc4 <calloc@plt+4>:   add     r12, r12, #240, 20      @ 0xf0000
                        #   0x4085fdc8 <calloc@plt+8>:   ldr     pc, [r12, #152]!        @ 0x98
                        pass
            regs_new = {"$r0": arg1, "$r1": arg2, "$lr": return_address}

        elif is_arm64():
            regs_new = {"$x0": arg1, "$x1": arg2, "$x30": return_address}

        # create namedtuple
        dic = {}
        dic["regs_new"] = {r: v for r, v in regs_new.items() if v is not None}
        dic["regs_old"] = {r: get_register(r) for r, v in regs_new.items() if v is not None}
        dic["patches"] = patches
        dic["start_address"] = caller_address
        dic["stop_address"] = return_address
        return GefUtil.dict_to_namedtuple("Info", dic)

    def get_reason(self, emulator):
        """From the emulator state, get the reason why the run failed."""
        if emulator.failed and "UC_ERR_READ_UNMAPPED" in emulator.failed:
            return "Memory read error"

        if emulator.failed and "UC_ERR_WRITE_UNMAPPED" in emulator.failed:
            return "Memory write error"

        # heuristic search:
        # In cases where emulation fails, an interrupt or system call has occurred.
        # When execution stops, any memory that has been modified up to this point will
        # likely contain a pointer to the error message, so scan the pointer-aligned
        # words the run modified and read their `after` value as a candidate pointer.
        ptrsize = runtime.current_arch.ptrsize
        word_addrs = set()
        for addr, change in emulator.changed_mem.items():
            if change["after"] != change["before"]:
                word_addrs.add(addr & ~(ptrsize - 1))
        message_strings = set()
        for word_addr in word_addrs:
            try:
                ptr = int.from_bytes(bytes(emulator.emu.mem_read(word_addr, ptrsize)), "little")
            except Exception:
                continue
            s = read_cstring_from_memory(ptr)
            if not s:
                continue
            if len(s) <= ptrsize: # too short
                continue
            if " " not in s: # wrong message
                continue
            # The messages of malloc_printerr have the function name (e.g., "free(): invalid pointer"), except for
            # "corrupted size vs. prev_size ...", "corrupted double-linked list" and "break adjusted to free malloc space".
            has_function_name = "(" in s and ")" in s
            if not has_function_name and not s.startswith(("corrupted ", "break adjusted ")): # wrong message
                continue
            message_strings.add(s)
        if message_strings:
            if len(message_strings) == 1:
                return list(message_strings)[0]
            return str(list(message_strings))

        if emulator.failed and "UC_ERR_INSN_INVALID" in emulator.failed:
            return "Maybe try to execute unicorn unsupported instruction"
        return emulator.failed or "???"

    def get_syscall(self, sysno):
        """Get the number and the name of the system call recorded by the emulator."""
        if sysno is None:
            return None

        # match against syscall_table
        syscall_entry = Syscall.get_syscall_table().nr_table.get(sysno, None)
        if syscall_entry:
            syscall_name = syscall_entry.name
        else:
            syscall_name = "???"
        return sysno, syscall_name

    def get_allocated_address(self, emulator):
        """From the emulator state, get the allocated address (the return register)."""
        if is_x86_64():
            reg = "$rax"
        elif is_x86_32():
            reg = "$eax"
        elif is_arm32():
            reg = "$r0"
        elif is_arm64():
            reg = "$x0"
        return emulator.from_emu(emulator.emu.reg_read(emulator.regs[reg]))

    def print_result(self, name, emulator):
        """Print the result of an emulation run, displaying errors or success messages based on system call outcomes."""
        if emulator.failed is not None:
            # fail
            success = False

            # The system call that could not be emulated (not the first one, which may have been emulated)
            syscall = self.get_syscall(emulator.failed_syscall)
            if syscall:
                err("Trace failed: system call emulation error: {:d} (={:s})".format(syscall[0], syscall[1]))

            # If abort was called, the message is written by write*, but __libc_message of 2.23-2.25 opens /dev/tty
            # before it. So by investigating the changed memory address regardless of the system call,
            # the reason may be found.
            reason = self.get_reason(emulator)
            err("{:s} failed: {:s}".format(name, Color.boldify(reason)))
        else:
            # success
            success = True

            # The system call that could be emulated (the first one encountered during emulation)
            syscall = self.get_syscall(emulator.last_syscall)
            if syscall:
                info("System call emulated: {:d} (={:s})".format(syscall[0], syscall[1]))

            if name == "free":
                ok("{:s} succeeded".format(name))
            else:
                allocated_address = self.get_allocated_address(emulator)
                # realloc(ptr, 0) frees ptr and returns NULL
                if allocated_address == 0 and not (name == "realloc" and self.args.size == 0):
                    success = False
                    err("{:s} failed: {:s}".format(name, Color.boldify("NULL returned")))
                else:
                    ok("{:s} succeeded: {:s}".format(name, Color.colorify_hex(allocated_address, "bold")))
        return success

    def changed_mem_patches(self, emulator):
        """Coalesce the bytes the emulation modified into {address: bytes} patches."""
        changed = {}
        for addr, change in emulator.changed_mem.items():
            if change["after"] != change["before"]:
                changed[emulator.from_emu(addr)] = change["after"]
        patches = {}
        start = None
        buf = bytearray()
        for addr in sorted(changed):
            if start is not None and addr == start + len(buf):
                buf.append(changed[addr])
            else:
                if start is not None:
                    patches[start] = bytes(buf)
                start, buf = addr, bytearray([changed[addr]])
        if start is not None:
            patches[start] = bytes(buf)
        return patches

    @ModuleLoader.load_capstone
    @ModuleLoader.load_unicorn
    def doit(self, name, arg1, arg2):
        """For each of free, malloc, realloc, and calloc, generate a patch to memory,
        emulate the execution, read the result directly from the emulator, then undo the patch."""
        caller_address = self.get_caller_address(name)
        if caller_address is None:
            err("Could not find `{:s}`".format(name))
            return
        # a value wider than the pointer is truncated by `set $reg` of 32-bit arches
        width = runtime.current_arch.ptrsize * 8
        if any(value is not None and not AddressUtil.fits_width(value, width) for value in (caller_address, arg1, arg2)):
            err("Argument exceeds the pointer width")
            return

        # make patch info
        # The arguments of free, malloc, realloc, and calloc are at most 2
        try:
            patch_info = self.make_patch_info(caller_address, arg1, arg2)
        except gdb.error as e: # e.g., cannot disassemble an invalid -a on ARM32
            err("Invalid address of `{:s}`: {!s}".format(name, e))
            return

        tag = PatchCommand.PatchInfo.get_unique_tag()
        # the temporary patches clear the redo history, so restore it after reverting them
        redo_history = PatchCommand.redo_history[:]
        try:
            # modify (registers, memories)
            for regname, regvalue in patch_info.regs_new.items():
                if self.args.verbose:
                    info("set {:s}={:#x}".format(regname, regvalue))
                gdb.execute("set {:s}={:#x}".format(regname, regvalue))
            for patch_addr, patch_code in patch_info.patches.items():
                if self.args.verbose:
                    info("patch hex {:#x} {:s}".format(patch_addr, patch_code.hex()))
                PatchCommand.PatchInfo(patch_addr, patch_code, tag=tag).patch(silent=not self.args.verbose)

            # execute: run the emulation in-process and read its result directly, instead of
            # invoking the `unicorn-emulate` command and parsing its text output.
            # equivalent to `unicorn-emulate -f <start_address> -t <stop_address> -A -E`.
            kwargs = {
                "start_insn": patch_info.start_address,
                "end_insn": patch_info.stop_address,
                "nb_gadget": None,
                "add_sse": False,
                "verbose": False,
                "quiet": False,
                "only_insns": False,
                "patch_got": True,    # -A
                "emulate_mmap": True, # -E
                "initial_brk": getattr(self.args, "initial_brk", None),
            }
            # we read the emulator state directly, so suppress its printed dump unless -v
            emulator = UnicornEmulateCommand.run_in_process(kwargs, suppress_output=not self.args.verbose)

            # print
            if emulator is not None:
                success = self.print_result(name, emulator)

                # temporarily execute command
                if success and self.args.command:
                    # temporarily reflects changes in memory
                    patches = self.changed_mem_patches(emulator)
                    skipped = 0
                    for addr, value in patches.items():
                        section = ProcessMap.lookup(addr).section
                        pages = range(addr & emulator.page_mask, addr + len(value), emulator.page_size)
                        if (
                            section is None or not section.is_writable() or addr + len(value) > section.page_end
                            or any(page in emulator.synthetic_pages for page in pages)
                        ):
                            skipped += 1
                            continue
                        PatchCommand.PatchInfo(addr, value, tag=tag).patch(silent=not self.args.verbose)
                    if skipped:
                        warn("Skipped {:d} emulated memory change(s) outside the original writable mappings".format(skipped))
                    # do command
                    for cmd in self.args.command:
                        try:
                            gef_print(titlify(cmd, color="bold", msg_color="bold"))
                            gdb.execute(cmd)
                        except Exception:
                            exc_type, exc_value, exc_traceback = sys.exc_info()
                            gef_print(exc_value)
        except gdb.error as e:
            err("Emulation setup failed: {!s}".format(e))
        finally:
            # revert (registers, memories, thread locking)
            for regname, regvalue in patch_info.regs_old.items():
                if self.args.verbose:
                    info("set {:s}={:#x}".format(regname, regvalue))
                gdb.execute("set {:s}={:#x}".format(regname, regvalue))
            if tag in PatchCommand.PatchInfo.get_tag_set():
                PatchCommand.PatchInfo.revert_to_tag(tag, silent=not self.args.verbose)
            if tag not in PatchCommand.PatchInfo.get_tag_set():
                PatchCommand.redo_history[:] = redo_history
            Cache.reset_gef_caches()
            if self.args.verbose:
                info("patch revert ok")
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    def do_invoke(self, args):
        self.doit("free", args.address, None)
        return



@register_command
class GlibcHeapTryMallocCommand(GlibcHeapTryFreeCommand):
    """Emulate with unicorn to check errors when allocating a chunk."""

    _cmdline_ = "heap try-malloc"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["try-malloc"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address,
                        help="the size to be allocated.")
    parser.add_argument("-a", "--malloc-addr", dest="caller_address", type=AddressUtil.parse_address,
                        help="the memory address of malloc().")
    parser.add_argument("-c", "--command", action="append", default=[],
                        help="command to be executed after emulation succeeds, with the memory state temporarily reflected.")
    parser.add_argument("-B", "--initial-brk", type=AddressUtil.parse_address,
                        help="[FOR DEVELOPER] used internally in gef, please don't use it.")
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x120",
        "{0:s} -a 0x7ffff7cad650 0x120    # need malloc address when no symbol",
        '{0:s} -c "visual-heap" 0x120     # execute visual-heap',
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    def do_invoke(self, args):
        self.doit("malloc", args.size, None)
        return



@register_command
class GlibcHeapTryReallocCommand(GlibcHeapTryFreeCommand):
    """Emulate with unicorn to check errors when re-allocating a chunk."""

    _cmdline_ = "heap try-realloc"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["try-realloc"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the memory address to be re-allocated.")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address,
                        help="the size to be re-allocated.")
    parser.add_argument("-a", "--realloc-addr", dest="caller_address", type=AddressUtil.parse_address,
                        help="the memory address of realloc().")
    parser.add_argument("-c", "--command", action="append", default=[],
                        help="command to be executed after emulation succeeds, with the memory state temporarily reflected.")
    parser.add_argument("-B", "--initial-brk", type=AddressUtil.parse_address,
                        help="[FOR DEVELOPER] used internally in gef, please don't use it.")
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x555555579930 0x120",
        "{0:s} -a 0x7ffff7cae0a0 0x555555579930 0x120    # need realloc address when no symbol",
        '{0:s} -c "visual-heap" 0x555555579930 0x120     # execute visual-heap',
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    def do_invoke(self, args):
        self.doit("realloc", args.address, args.size)
        return



@register_command
class GlibcHeapTryCallocCommand(GlibcHeapTryFreeCommand):
    """Emulate with unicorn to check errors when allocating a zero-initialized chunk."""

    _cmdline_ = "heap try-calloc"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["try-calloc"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address,
                        help="the size to be allocated.")
    parser.add_argument("nmemb", metavar="NMEMB", type=AddressUtil.parse_address,
                        help="the number of blocks.")
    parser.add_argument("-a", "--calloc-addr", dest="caller_address", type=AddressUtil.parse_address,
                        help="the memory address of calloc().")
    parser.add_argument("-c", "--command", action="append", default=[],
                        help="command to be executed after emulation succeeds, with the memory state temporarily reflected.")
    parser.add_argument("-B", "--initial-brk", type=AddressUtil.parse_address,
                        help="[FOR DEVELOPER] used internally in gef, please don't use it.")
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x10 1",
        "{0:s} -a 0x7ffff7cae7a0 0x10 1    # need calloc address when no symbol",
        '{0:s} -c "visual-heap" 0x10 1     # execute visual-heap',
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    def do_invoke(self, args):
        self.doit("calloc", args.size, args.nmemb)
        return



@register_command
class GlibcHeapTcacheIndexHelperCommand(GenericCommand):
    """Helper for calculating tcache index etc."""
    _cmdline_ = "heap tcache-index-helper"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-i", "--index", type=AddressUtil.parse_address,
                        help="the index of tcache entry (0 ~ 63 (~glibc 2.41) or 75 (glibc 2.42~)).")
    parser.add_argument("-c", "--count-addr", type=AddressUtil.parse_address,
                        help="the address of &tcache.counts[i].")
    parser.add_argument("-e", "--entry-addr", type=AddressUtil.parse_address,
                        help="the address of &tcache.entries[i].")
    _syntax_ = parser.format_help()

    def print_tcache_info(self, arena, index):
        """Print addresses of tcache count and entry for the specified bin index in the given arena."""
        if index < 0:
            err("Invalid index (< 0)")
            return
        if index >= arena.TCACHE_MAX_BINS():
            err("Invalid index (>= TCACHE_MAX_BINS)")
            return

        # counts / num_slots
        if get_libc_version() < (2, 42):
            count_addr = arena.addrof_tcachebins_i_count(index)
            info("&tcache.counts[{:d}] = {!s}".format(index, ProcessMap.lookup(count_addr)))
        else:
            num_slots_addr = arena.addrof_tcachebins_i_count(index)
            info("&tcache.num_slots[{:d}] = {!s}".format(index, ProcessMap.lookup(num_slots_addr)))

        # entries
        entry_addr = arena.addrof_tcachebins_i(index)
        info("&tcache.entries[{:d}] = {!s}".format(index, ProcessMap.lookup(entry_addr)))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        # Determine if we are using libc with tcache built in (2.26+)
        if get_libc_version() < (2, 26):
            err("No tcache in this version of libc")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        if arena.tcache_perthread_struct is None:
            err("Not found tcache_perthread_struct")
            return

        # doit
        info("heap_base: {!s}".format(ProcessMap.lookup(arena.heap_base)))
        info("tcache: {!s} (tcache_perthread_struct)".format(ProcessMap.lookup(arena.tcache_perthread_struct)))

        if (args.index, args.count_addr, args.entry_addr) == (None, None, None):
            self.print_tcache_info(arena, 0)
            return

        if args.index is not None:
            self.print_tcache_info(arena, args.index)

        if args.count_addr is not None:
            if get_libc_version() < (2, 30):
                index = args.count_addr - arena.addrof_tcachebins_i_count(0)
            else:
                if args.count_addr % 2 == 1:
                    err("Invalid address (count_addr % 2 == 1)")
                    return
                index = (args.count_addr - arena.addrof_tcachebins_i_count(0)) // 2
            self.print_tcache_info(arena, index)

        if args.entry_addr is not None:
            if args.entry_addr % runtime.current_arch.ptrsize != 0:
                err("Invalid address (entry_addr % ptrsize != 0)")
                return
            index = (args.entry_addr - arena.addrof_tcachebins_i(0)) // runtime.current_arch.ptrsize
            self.print_tcache_info(arena, index)
        return


@register_command
class GlibcHeapFindFakeFastCommand(GenericCommand, BufferingOutput):
    """Find candidate fake fast chunks from RW memory."""

    _cmdline_ = "heap find-fake-fast"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--include-heap", action="store_true", help="heap is also included in the search target.")
    parser.add_argument("--aligned", action="store_true", help="search only aligned chunks.")
    parser.add_argument("size", metavar="SIZE", type=AddressUtil.parse_address, help="search target size.")
    parser.add_argument("--region-size-threshold", type=AddressUtil.parse_address, default=0x0200_0000,
                        help="threshold for region size to skip search. (default: %(default)#x)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "It is not possible to find candidates that straddle the two regions.",
    ])

    def print_result(self, m, addr):
        """Display the result of a memory search, including address, flags, and a memory dump with colored highlights."""
        if m.path == "":
            path = "unknown"
        else:
            path = m.path
        address = ProcessMap.lookup(addr)
        self.info_add_out("Found at {!s} in {!r} [{!s}]".format(address, path, m.permission))

        # flag with coloring (the same as other heap commands)
        flags = GlibcHeap.GlibcChunk(None, addr, from_base=True).flags_as_string()
        if flags:
            self.out.append("    [{:s}]".format(flags))

        # dump the words up to the inaccessible address
        nb_word = 2 # the size field was read
        while nb_word < 6 and is_valid_addr(addr + runtime.current_arch.ptrsize * (nb_word + 1) - 1):
            nb_word += 1
        if is_64bit():
            res = gdb.execute("x/{:d}xg {:#x}".format(nb_word, addr), to_string=True)
        else:
            res = gdb.execute("x/{:d}xw {:#x}".format(nb_word, addr), to_string=True)

        for line in res.splitlines():
            self.out.append("    {:s}".format(line))

        if nb_word < 6:
            inaccessible = ProcessMap.lookup(addr + runtime.current_arch.ptrsize * nb_word)
            self.warn_add_out("Areas from {!s} are inaccessible and display truncated.".format(inaccessible))
        return

    def find_fake_fast(self, target_size):
        """Scan memory regions for fake fastbin chunks matching the target size and display findings."""
        unpack = GefUtil.get_unpack()
        if is_64bit():
            # fastbin_index() casts the size to unsigned int, so the upper 4 bytes of the size field can be anything
            mask = 0xffff_fff0
        else:
            mask = ~0x7

        if self.args.aligned:
            unit = GlibcHeap.HeapInfo.MALLOC_ALIGNMENT()
        else:
            unit = 0x1

        page_size = get_pagesize()
        ZERO_PAGE = b"\0" * page_size
        target_size &= mask
        reader = lambda addr, size: read_memory(addr, size, safe=True)
        vmmap = ProcessMap.get_process_maps_exclude_special_regions()

        for m in vmmap:
            # RW permission required
            if not (m.permission & Permission.READ):
                continue
            if not (m.permission & Permission.WRITE):
                continue

            # ignore "[heap]" or not
            if m.path.startswith("[heap]"):
                if not self.args.include_heap:
                    continue

            # skip if too large region
            if m.size >= self.args.region_size_threshold:
                if m.path == "":
                    path = "unknown"
                else:
                    path = m.path
                self.info_add_out("{!r} is skipped since too large ({:#x} >= {:#x})".format(
                    path, m.size, self.args.region_size_threshold,
                ))
                continue

            # A region may have unreadable pages (e.g., the guard page at the start of a thread stack), so skip only them.
            found_readable = False
            for chunk_addr, data in GefUtil.iter_readable_chunks(m.page_start, m.page_end, m.size, reader, merge_adjacent=True):
                if data is None:
                    continue
                found_readable = True

                # Scanning page-by-page.
                # glibc aligns the user data (chunk2mem), so the base of an aligned chunk is 2 * SIZE_SZ before it
                # (e.g., i386 has the base at 8 mod 16).
                pos = -(chunk_addr + runtime.current_arch.ptrsize * 2) % unit
                while pos < len(data):
                    if pos % page_size < unit:
                        # fast check for all zero, because there may be huge mmap-ed memory
                        page_pos = pos - pos % page_size
                        if data[page_pos:page_pos + page_size] == ZERO_PAGE:
                            pos += page_size
                            continue

                    pos_of_size_start = pos + runtime.current_arch.ptrsize
                    pos_of_size_end = pos + runtime.current_arch.ptrsize * 2
                    size_candidate = data[pos_of_size_start:pos_of_size_end]

                    # even if it is found near the end of region, it cannot be used.
                    if len(size_candidate) != runtime.current_arch.ptrsize:
                        break

                    # check if it's the size you want
                    size_candidate = unpack(size_candidate)
                    if (size_candidate & mask) != target_size:
                        pos += unit
                        continue

                    # found
                    self.print_result(m, chunk_addr + pos)
                    pos += unit

            if not found_readable:
                self.warn_add_out("Cannot read region {:#x}-{:#x}; skipped".format(m.page_start, m.page_end))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        MIN_SIZE = GlibcHeap.HeapInfo.MIN_SIZE()
        if args.size < MIN_SIZE:
            err("Wrong size")
            return

        self.out = []
        self.find_fake_fast(args.size)
        self.print_output(check_terminal_size=True)
        return


@register_command
class GlibcHeapExtractHeapAddrCommand(GenericCommand):
    """Extract heap address from protected `fd` pointer of single linked-list (glibc 2.32~)."""

    _cmdline_ = "heap extract-heap-addr"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("value", metavar="VALUE", nargs="?", type=AddressUtil.parse_address,
                       help="the value to extract.")
    group.add_argument("--source", action="store_true",
                       help="shows the source instead of displaying extracted value.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x000055500000C7F9",
    ]).format(_cmdline_)

    def reveal(self, fd):
        # https://smallkirby.hatenablog.com/entry/safeunlinking
        fd &= (1 << (runtime.current_arch.ptrsize * 8)) - 1
        ptr = fd
        for shift in range(12, runtime.current_arch.ptrsize * 8, 12):
            ptr ^= fd >> shift
        return ptr & ~0xfff

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if args.source:
            s = GefUtil.get_source(GlibcHeapExtractHeapAddrCommand.reveal)
            gef_print(s)
            return

        extracted_ptr = self.reveal(args.value)
        note = "Safe-Linking decode"
        # the terminal node holds protected NULL (= pos >> 12)
        if not is_valid_addr(extracted_ptr) and is_valid_addr(args.value << 12):
            extracted_ptr = args.value << 12
            note = "fd << 12, terminal node"
        extracted_ptr = ProcessMap.lookup(extracted_ptr)
        gef_print("Protected fd pointer: {:#x}".format(args.value))
        gef_print(" -> Extracted heap address: {!s} (={:s})".format(extracted_ptr, note))
        return


@register_command
class GlibcHeapCalcProtectedFdCommand(GenericCommand):
    """Calculate a valid value as protected `fd` pointer of single linked-list (glibc 2.32~)."""

    _cmdline_ = "heap calc-protected-fd"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("fd", type=AddressUtil.parse_address, help="the fd value.")
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the address to interpret as a chunk.")
    parser.add_argument("-b", "--as-base", action="store_true",
                        help="use LOCATION as chunk base address (chunk_base_address = chunk_address - ptrsize * 2).")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0 0x5555555594e0",
        "{0:s} 0 0x5555555594e0 -b",
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        loc = args.location
        if args.as_base:
            loc += runtime.current_arch.ptrsize * 2
        ptr = AddressUtil.normalize_address((loc >> 12) ^ args.fd, memalign_size=runtime.current_arch.ptrsize)
        gef_print("Protected fd pointer: {:#x}".format(ptr))
        return


@register_command
class GlibcHeapVisualHeapCommand(GenericCommand, BufferingOutput):
    """Visualize chunks on a heap."""

    _cmdline_ = "heap visual-heap"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["visual-heap"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the address interpreted as the beginning of a contiguous chunk. (default: arena.heap_base)")
    parser.add_argument("-a", dest="arena_addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-c", dest="max_count", type=AddressUtil.parse_address,
                        help="maximum number of chunks to parse; use when the number of chunks is very large.")
    parser.add_argument("-f", "--full", action="store_true",
                        help="display the same line without omitting.")
    parser.add_argument("-d", "--dark-color", action="store_true",
                        help="use the dark color if chunk is allocated.")
    parser.add_argument("-s", "--safe-linking-decode", action="store_true",
                        help="decode safe-linking encoded pointer if tcache or fastbins.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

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

    def generate_visual_chunk(self, chunk, idx, top):
        """Generate a visual, colorized representation of a heap chunk's contents,
        grouping repeated rows and annotating bin info."""

        def group_key(x):
            # The decoded fd row is kept apart from the following rows.
            return (decode_fd and x[0] == 1, x[1])

        unpack = GefUtil.get_unpack()
        # The data of a corrupted chunk may end in the middle of a row, so the last partial row is not shown.
        row_size = runtime.current_arch.ptrsize * 2
        data = slicer(chunk.data[:len(chunk.data) - len(chunk.data) % row_size], row_size)
        group_line_threshold = 8

        arena = chunk.arena
        addr = chunk.chunk_base_address
        width = runtime.current_arch.ptrsize * 2 + 2
        exceed_top = False
        has_bins_info = False

        fd_bins_info = ", ".join(arena.get_bins_info(chunk.address))
        decode_fd = self.args.safe_linking_decode and ("tcache" in fd_bins_info or "fastbins" in fd_bins_info)

        out_tmp = []
        # Group rows to display rows with the same value together.
        for (_, blk), blks in itertools.groupby(enumerate(data), key=group_key):
            repeat_count = len(list(blks))
            d1, d2 = unpack(blk[:runtime.current_arch.ptrsize]), unpack(blk[runtime.current_arch.ptrsize:])
            dascii = GefUtil.bytes_to_ascii(blk)

            if self.args.full or repeat_count < group_line_threshold:
                # non-collapsed line
                for _ in range(repeat_count):
                    bins_info = arena.get_bins_info(addr)
                    if bins_info:
                        bins_info = " <-  {:s}".format(", ".join(bins_info))
                        has_bins_info = True
                    else:
                        bins_info = ""

                    fd = d1
                    if self.args.safe_linking_decode:
                        if chunk.address == addr and ("tcache" in bins_info or "fastbins" in bins_info):
                            fd = chunk.get_fwd_ptr(True)

                    offset1 = addr - chunk.chunk_base_address
                    offset2 = addr - arena.heap_base
                    out_tmp.append("{:#x}|{:+#08x}|{:+#08x}: {:#0{:d}x} {:#0{:d}x} | {:s} | {:s}".format(
                        addr, offset1, offset2, fd, width, d2, width, dascii, bins_info,
                    ).rstrip())
                    addr += runtime.current_arch.ptrsize * 2

                    # an old heap of a thread arena has no top
                    if top is not None and addr > top + runtime.current_arch.ptrsize * 4:
                        exceed_top = True
                        break
            else:
                # collapsed line
                bins_info = arena.get_bins_info(addr)
                if bins_info:
                    bins_info = " <-  {:s}".format(", ".join(bins_info))
                    has_bins_info = True
                else:
                    bins_info = ""

                offset1 = addr - chunk.chunk_base_address
                offset2 = addr - arena.heap_base
                out_tmp.append("{:#x}|{:+#08x}|{:+#08x}: {:#0{:d}x} {:#0{:d}x} | {:s} | {:s}".format(
                    addr, offset1, offset2, d1, width, d2, width, dascii, bins_info,
                ).rstrip())
                addr += runtime.current_arch.ptrsize * 2 * repeat_count
                out_tmp.append("* {:#d} lines, {:#x} bytes".format(
                    repeat_count - 1, (repeat_count - 1) * runtime.current_arch.ptrsize * 2,
                ))

            if exceed_top:
                break

        # coloring
        if self.args.dark_color and not has_bins_info:
            color_func = self.dark_colors[idx % len(self.dark_colors)]
        else:
            color_func = self.normal_colors[idx % len(self.normal_colors)]
        self.out.append("\n".join(map(color_func, out_tmp)))

        # corrupted case
        if exceed_top:
            self.out.append(Color.boldify("..."))
        return

    def generate_visual_heap(self, arena, dump_start, top, max_count):
        """Generate a visual representation of the heap by iterating over chunks,
        handling corruption and optional progress display."""
        sect = ProcessMap.process_lookup_address(dump_start)
        if sect:
            end = sect.page_end
        else:
            # If qemu-user 8.1 or higher, the `process_lookup_address` to obtain the section list
            # uses `info proc mappings` internally.
            # This is fast, but does not return an accurate list in some cases.
            # For example, sparc64 may not include the heap area.
            # So it detects the end of the page from arena.top.
            end = arena.top + GlibcHeap.GlibcChunk(arena, arena.top, from_base=True).size

        # An old heap of a thread arena ends with the fencepost of size 0 instead of top,
        # so the data of a corrupted chunk is shown up to the end of the mapping.
        # top may be outside the mapping (e.g., a corrupted top), so the data is also limited to the mapping.
        if top is None:
            data_end = end
        else:
            data_end = min(top + 0x10, end)

        pbar = ProgressBar(total=end - dump_start)

        addr = dump_start
        i = 0
        while addr < end:
            chunk = GlibcHeap.GlibcChunk(arena, addr + runtime.current_arch.ptrsize * 2)
            # corrupt check
            if chunk.size == 0:
                if top is None:
                    break # the last fencepost of an old heap
                msg = "{} Corrupted (chunk.size == 0)".format(Color.colorify("[!]", "bold red"))
                self.out.append(msg)
                chunk.data = read_memory(addr, max(data_end - addr, 0), safe=True) or b""
                self.generate_visual_chunk(chunk, i, top)
                break
            elif chunk.size % (runtime.current_arch.ptrsize * 2):
                # a row is 2 words, and the fencepost (2 words) is also a multiple of it
                msg = "{} Corrupted (chunk.size is not aligned)".format(Color.colorify("[!]", "bold red"))
                self.out.append(msg)
                chunk.data = read_memory(addr, max(data_end - addr, 0), safe=True) or b""
                self.generate_visual_chunk(chunk, i, top)
                break
            elif top is not None and addr != top and addr + chunk.size > top:
                msg = "{} Corrupted (addr + chunk.size > arena.top)".format(Color.colorify("[!]", "bold red"))
                self.out.append(msg)
                chunk.data = read_memory(addr, max(data_end - addr, 0), safe=True) or b""
                self.generate_visual_chunk(chunk, i, top)
                break
            elif addr + chunk.size > end:
                msg = "{} Corrupted (addr + chunk.size > sect.page_end)".format(Color.colorify("[!]", "bold red"))
                self.out.append(msg)
                chunk.data = read_memory(addr, max(data_end - addr, 0), safe=True) or b""
                self.generate_visual_chunk(chunk, i, top)
                break
            # maybe not corrupted
            chunk.data = read_memory(addr, chunk.size, safe=True)
            if chunk.data is None:
                msg = "{} Corrupted (Memory access denied)".format(Color.colorify("[!]", "bold red"))
                self.out.append(msg)
                break
            self.generate_visual_chunk(chunk, i, top)
            # top is the last chunk, even if the mapping continues (e.g., heap_trim keeps mprotect_size)
            if addr == top:
                break
            addr += chunk.size
            i += 1

            pbar.update(chunk.size)

            if max_count and max_count <= i:
                break

        pbar.close()
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        # The heaps of a thread arena may be below heap_base, so LOCATION is checked against each heap.
        heaps = arena.get_heaps(args.location)
        if args.location is not None:
            if not heaps or not is_valid_addr(args.location):
                err("Invalid heap start: {:#x}".format(args.location))
                return

        self.out = []
        for dump_start, _, top in heaps:
            self.generate_visual_heap(arena, dump_start, top, args.max_count)
        self.print_output()
        return


@register_command
class GlibcHeapDumpImageCommand(GenericCommand):
    """Visualize chunks on a heap as composition image."""

    _cmdline_ = "heap dump-image"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["dump-image"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the address interpreted as the beginning of a contiguous chunk. (default: arena.heap_base)")
    parser.add_argument("-a", dest="arena_addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("-c", dest="max_count", type=AddressUtil.parse_address,
                        help="maximum number of chunks to parse; use when the number of chunks is very large.")
    parser.add_argument("-t", "--include-top", action="store_true", help="include top chunk.")
    parser.add_argument("-s", "--save-as-png", action="store_true", help="save as png.")
    parser.add_argument("-S", "--scale", type=float, default=1.0, help="magnification to enlarge or reduce the image.")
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

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def collect_chunks(self, arena, dump_start, top, max_count):
        sect = ProcessMap.process_lookup_address(dump_start)
        if sect:
            end = sect.page_end
        else:
            # If qemu-user 8.1 or higher, the `process_lookup_address` to obtain the section list
            # uses `info proc mappings` internally.
            # This is fast, but does not return an accurate list in some cases.
            # For example, sparc64 may not include the heap area.
            # So it detects the end of the page from arena.top.
            end = arena.top + GlibcHeap.GlibcChunk(arena, arena.top, from_base=True).size

        pbar = ProgressBar(total=end - dump_start)

        # The data of chunks is not read, since only the size and whether it is used are drawn.
        # A corrupted chunk is drawn up to the limit (e.g., top) with `corrupted_size`,
        # so that it does not take the whole image.
        chunks = []
        err_msg = None
        addr = dump_start
        i = 0
        while addr < end:
            chunk = GlibcHeap.GlibcChunk(arena, addr + runtime.current_arch.ptrsize * 2)
            # corrupt check
            if chunk.size == 0:
                if top is None:
                    break # the last fencepost of an old heap of a thread arena
                err_msg = "{} Corrupted (chunk.size == 0)".format(Color.colorify("[!]", "bold red"))
                chunk.corrupted_size = 0
                chunks.append(chunk)
                break
            elif top is not None and addr != top and addr + chunk.size > top:
                err_msg = "{} Corrupted (addr + chunk.size > arena.top)".format(Color.colorify("[!]", "bold red"))
                chunk.corrupted_size = max(top - addr, 0)
                chunks.append(chunk)
                break
            elif addr + chunk.size > end:
                err_msg = "{} Corrupted (addr + chunk.size > sect.page_end)".format(Color.colorify("[!]", "bold red"))
                # e.g., the size of top is overwritten (House of Force)
                if chunk.is_top() and not self.args.include_top:
                    break
                chunk.corrupted_size = end - addr
                chunks.append(chunk)
                break
            # maybe not corrupted
            if not is_valid_addr(addr + chunk.size - 1):
                err_msg = "{} Corrupted (Memory access denied)".format(Color.colorify("[!]", "bold red"))
                break

            if chunk.is_top():
                if not self.args.include_top:
                    break
            chunks.append(chunk)
            if chunk.is_top():
                break
            addr += chunk.size
            i += 1

            pbar.update(chunk.size)

            if max_count and max_count <= i:
                break

        pbar.close()
        return chunks, err_msg

    def generate_image(self, chunks):
        MIN_SIZE = GlibcHeap.HeapInfo.MIN_SIZE()
        MALLOC_ALIGNMENT = GlibcHeap.HeapInfo.MALLOC_ALIGNMENT()

        def chunk_size_to_line_number(chunk):
            size = getattr(chunk, "corrupted_size", chunk.size)
            line_num = ((size - MIN_SIZE) // MALLOC_ALIGNMENT) + 1
            return max(line_num, 1)

        def chunk_state(chunk):
            if hasattr(chunk, "corrupted_size"):
                return None # corrupted
            return chunk.is_real_used()

        line_nums = [chunk_size_to_line_number(c) for c in chunks]
        used_or_freed = [chunk_state(c) for c in chunks]
        return GlibcHeapDumpImageCommand.make_raw_image(line_nums, used_or_freed)

    @staticmethod
    def make_raw_image(line_nums, used_or_freed):
        total = sum(line_nums)
        if total <= 0:
            return None

        used_cols = [
            b"\xb3\xb3\xb3",  # 70% gray (179)
            b"\x4d\x4d\x4d",  # 30% gray (77)
        ]

        freed_cols = [
            b"\xc6\x6b\x5b",  # muted red
            b"\xd8\xb4\x5a",  # muted yellow
        ]

        corrupted_col = b"\xff\x00\x00" # red

        # The policy.xml of ImageMagick 6 on Ubuntu 20.04/22.04 limits the width and height to 16KP
        # (32KP on 24.04 and ImageMagick 7). The image is resized to the terminal after all.
        target_h = 16000
        target_w = 1

        # assign to target_h by ratio (rounding error is absorbed by accumulator)
        data_parts = []
        acc = 0 # error accumulation (numerator side)
        for i, (h, u) in enumerate(zip(line_nums, used_or_freed)):
            if u is None:
                color = corrupted_col
            elif u:
                color = used_cols[i & 1]
            else:
                color = freed_cols[i & 1]

            acc += h * target_h
            px = acc // total
            acc = acc % total

            px = int(px)
            if px <= 0:
                continue

            data_parts.append(color * (px * target_w))

        data = b"".join(data_parts)

        tmp_fd, tmp_path = GefUtil.mkstemp(prefix="heap-dump-image", suffix=".raw")
        with os.fdopen(tmp_fd, "wb") as fdw:
            fdw.write(data)
        return tmp_path

    def make_command_line(self, image_path):
        img_height = os.path.getsize(image_path) // 3 # RGB
        img_width = 1

        command_options = [
            "-size {:d}x{:d}".format(img_width, img_height),
            "-depth 8",
        ]

        # terminal size (number of characters)
        term_height, term_width = GefUtil.get_terminal_size()
        # it's too tight, so make it slightly smaller.
        term_width *= 0.95
        term_height *= 0.95
        # number of pixels per character
        font_width_px = 6
        font_height_px = 12
        # pixel dimensions of the terminal
        term_width_px = int(term_width * font_width_px * self.args.scale)
        term_height_px = int(term_height * font_height_px * self.args.scale)
        # convert option
        command_options.extend([
            "-filter Box",
            "-resize {:d}x{:d}!".format(term_width_px, term_height_px),
        ])

        if self.args.save_as_png:
            # GEF_TEMP_DIR has no sticky bit, so the png is created here, not by following a link put by another user.
            png_path = image_path[:-4] + ".png"
            try:
                os.close(os.open(png_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644))
            except OSError as e:
                err("Failed to create {:s}: {!s}".format(png_path, e))
                return None
            cmd = "{:s} {:s} {:s} {:s}".format(
                shlex.quote(GefUtil.which("convert")),
                " ".join(command_options),
                shlex.quote("rgb:" + image_path), shlex.quote("PNG:" + png_path),
            )
        else:
            cmd = "{:s} {:s} {:s} sixel:-".format(
                shlex.quote(GefUtil.which("convert")),
                " ".join(command_options),
                shlex.quote("rgb:" + image_path),
            )
        return cmd

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if not math.isfinite(args.scale) or args.scale <= 0:
            err("Invalid scale")
            return

        try:
            GefUtil.which("convert") # imagemagick
        except FileNotFoundError as e:
            err("{}".format(e))
            return

        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        # The heaps of a thread arena may be below heap_base, so LOCATION is checked against each heap.
        heaps = arena.get_heaps(args.location)
        if args.location is not None:
            if not heaps or not is_valid_addr(args.location):
                err("Invalid heap start: {:#x}".format(args.location))
                return

        # parse chunks
        chunks = []
        err_msg = None
        for dump_start, _, top in heaps:
            heap_chunks, err_msg = self.collect_chunks(arena, dump_start, top, args.max_count)
            chunks.extend(heap_chunks)
            if err_msg:
                break

        # make image
        image_path = self.generate_image(chunks)
        if image_path:
            try:
                cmd = self.make_command_line(image_path)
                if cmd is None:
                    return
                ret = GefUtil.os_system(cmd)
            finally:
                os.unlink(image_path)

            if ret != 0:
                err("Failed to convert")
            elif args.save_as_png:
                info("Saved as {!r}".format(image_path[:-4] + ".png"))

        if err_msg:
            gef_print(err_msg)
        return


class GlibcHeapTimelineEntryBreakpoint(gdb.Breakpoint):
    """Track allocator calls and install return breakpoints."""

    def __init__(self, name, address, state):
        super().__init__("*{:#x}".format(address), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.state = state
        return

    def stop(self):
        if not self.state["enabled"] or gdb.selected_inferior() != self.state["inferior"]:
            return False
        # The internal stop does not run the stop handler of gef, so the caches still have the memory read
        # at the previous call (e.g., the arguments on the stack of x86_32).
        Cache.reset_gef_caches()
        tid = Pid.get_tid()
        if tid in self.state["active"]:
            return False
        # A used return breakpoint is disabled but not deleted until the next reported stop, which does not come
        # while recording. So delete them here, otherwise they pile up and slow down every stop.
        for bp in list(self.state["returns"]):
            if bp.is_valid() and bp.enabled:
                continue
            if bp.is_valid():
                bp.delete()
            self.state["returns"].discard(bp)
        try:
            count = 1
            if self.name in ("calloc", "realloc"):
                count = 2
            arguments = []
            for index in range(count):
                _, value = runtime.current_arch.get_ith_parameter(index)
                arguments.append(value)
            self.state["active"].add(tid)
            bp = GlibcHeapTimelineReturnBreakpoint(self.state, self.name, arguments, tid)
            self.state["returns"].add(bp)
        except Exception as e:
            self.state["active"].discard(tid)
            warn("Heap timeline tracing failed: {!s}".format(e))
        return False


class GlibcHeapTimelineReturnBreakpoint(gdb.FinishBreakpoint):
    """Capture allocator results when traced calls return."""

    def __init__(self, state, name, arguments, tid):
        super().__init__(gdb.newest_frame(), internal=True)
        self.silent = True
        self.state = state
        self.name = name
        self.arguments = arguments
        self.tid = tid
        return

    def stop(self):
        # It is kept in state["returns"] to be deleted by the next entry breakpoint.
        self.state["active"].discard(self.tid)
        if not self.state["enabled"] or gdb.selected_inferior() != self.state["inferior"]:
            return False
        if Pid.get_tid() != self.tid:
            return False
        if self.state["skip_remaining"]:
            self.state["skip_remaining"] -= 1
            return False
        try:
            label = "{:s}({:s})".format(self.name, ", ".join("{:#x}".format(x) for x in self.arguments))
            result = None
            if self.name != "free":
                result = AddressUtil.parse_address(runtime.current_arch.return_register)
                label += " -> {:#x}".format(result)
            GlibcHeapTimelineCommand.capture(
                self.state, label, "observed", self.name, self.arguments, result,
            )
        except Exception as e:
            warn("Heap timeline capture failed: {!s}".format(e))
        return False

    def out_of_scope(self): # noqa: V105
        self.state["active"].discard(self.tid)
        self.state["returns"].discard(self)
        return


@register_command
class GlibcHeapTimelineCommand(GenericCommand):
    """Record and inspect glibc heap states and emulated allocator calls."""

    _cmdline_ = "heap timeline"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("action", nargs="?", default="start", choices=("start", "stop", "clear", "status", "mark"))
    parser.add_argument("--skip", type=int, default=0, metavar="N",
                        help="skip the first N allocator returns after the baseline.")
    parser.add_argument("values", nargs="*")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} start --skip 100",
        "{0:s} status",
    ]).format(_cmdline_)

    _note_ = "Start the web viewer when recording begins. Emulate from a selected state in the browser."

    def __init__(self):
        super().__init__(complete="use_user_complete")
        # The port is fixed, so that reloading the browser reconnects to a new recording.
        self.add_setting("listen_address", "0.0.0.0", "Address the viewer listens on (e.g., 127.0.0.1 to close it to others)")
        self.add_setting("listen_port", 61234, "Port the viewer listens on (0 for a free port)")
        return

    def complete(self, text, word):
        words = text.split()
        if not words or (len(words) == 1 and not text.endswith(" ")):
            return [name for name in ("start", "stop", "clear", "status", "mark") if name.startswith(word or "")]
        if words[0] == "start" and "--skip" not in words:
            prefix = ""
            if not text.endswith(" "):
                prefix = words[-1]
            if "--skip".startswith(prefix):
                if word is None:
                    return ["--skip"]
                return ["--skip"[len(prefix) - len(word):]]
        return []

    states = {}
    exit_hook_installed = False
    stop_hook_installed = False
    html = r"""
    <!doctype html>
    <html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Heap Timeline</title>
    <style>
    :root{color-scheme:dark;font:14px/1.5 system-ui,sans-serif;background:#111827;color:#e5e7eb}
    *{box-sizing:border-box}body{margin:0;--timeline-width:260px}
    header,main{width:max(100%,calc(var(--timeline-width) + 728px + var(--right-width,400px)))}
    header{padding:14px 16px;border-bottom:1px solid #374151;display:flex;gap:10px;align-items:center}
    #historyBack{margin-left:6px}#noteButton{margin-left:auto;display:flex;align-items:center;gap:6px}
    #noteButton svg{width:17px;height:17px}.note-panel{position:absolute;right:12px;top:56px;z-index:10}
    .note-panel{width:300px;max-width:calc(100vw - 24px);max-height:calc(100vh - 68px);overflow:auto}
    .note-panel[hidden]{display:none}.note-panel h2{margin:0 0 8px}
    .note-panel h3{font-size:11px;margin:10px 0 4px;color:#9ca3af;text-transform:uppercase}
    .legend{display:grid;grid-template-columns:1fr;gap:4px}
    .legend span{display:flex;align-items:center;gap:7px}.legend i{width:14px;height:14px;flex:none;border-radius:3px}
    .legend .observed{background:#34d399}.legend .emulated{background:#c084fc}
    .legend .failed{background:#f87171}
    .legend .alloc{background:#15803d}.legend .release{background:#b91c1c}
    .legend .changed-chunk{background:#164e63}
    .legend .corrupt{background:#7f1d1d}.legend .data-change{background:#92400e}
    .shortcuts{display:grid;gap:4px;font-size:12px}
    .shortcuts kbd{display:inline-block;padding:1px 4px;border:1px solid #6b7280;border-radius:3px}
    .shortcuts kbd{background:#111827;font:11px ui-monospace,monospace}
    h1{font-size:20px;margin:0}h2{font-size:16px;margin:16px 0 6px}small,.muted{color:#9ca3af}
    button{background:#374151;color:inherit;border:1px solid #6b7280;border-radius:5px;padding:6px 10px;cursor:pointer}
    button:hover{background:#4b5563}main{display:grid}
    main{grid-template-columns:var(--timeline-width) minmax(720px,1fr) 8px minmax(400px,var(--right-width,1.1fr))}
    main{height:calc(100vh - 57px)}aside{display:flex;flex-direction:column;min-height:0;border-right:1px solid #374151}
    aside{position:relative}#timelineResize{position:absolute;right:-5px;top:0;bottom:0;width:10px}
    #timelineResize{z-index:2;cursor:col-resize;touch-action:none}
    #timelineResize::after{content:"";position:absolute;left:4px;top:0;bottom:0;width:2px;background:#374151}
    #timelineResize:hover::after,#timelineResize:focus-visible::after{background:#60a5fa}
    .content,.right{overflow:auto;padding:0 12px 12px}
    .pane-title{height:30px;display:flex;align-items:center;background:#111827}
    .pane-title{border-bottom:1px solid #374151;color:#9ca3af;font-size:11px;font-weight:600;letter-spacing:.04em}
    aside>.pane-title{padding:0 7px}.content>.pane-title,.right>.pane-title{margin:0 -12px 8px;padding:0 12px}
    .content>.pane-title,.right>.pane-title{position:sticky;top:0;z-index:3}
    .content>#title{margin:0 0 6px}.panel>h2:first-child{margin:0 0 6px}
    .right>details.panel:first-of-type{margin-top:0}
    #rightResize{cursor:col-resize;touch-action:none;position:relative;border-left:1px solid #374151}
    #rightResize{border-right:1px solid #374151}
    #rightResize::after{content:"";position:absolute;left:2px;top:0;bottom:0;width:2px;background:#374151}
    #rightResize:hover::after,#rightResize:focus-visible::after{background:#60a5fa}
    .timeline-tools{padding:8px;display:grid;gap:5px;border-bottom:1px solid #374151}
    .timeline-tools input,.timeline-tools select{width:100%;background:#1f2937;color:inherit;
    border:1px solid #6b7280;padding:6px}
    .batch-editor{position:relative}.batch-script{display:block;width:100%;min-height:100px;resize:vertical;padding:6px}
    .batch-script{background:#111827;color:inherit;border:1px solid #6b7280;font:13px/1.5 ui-monospace,monospace}
    .batch-hint{position:absolute;right:24px;bottom:8px;display:flex;gap:12px;color:#9ca3af}
    .batch-hint{background:#111827;font:11px ui-monospace,monospace}
    .batch-script:not(:placeholder-shown)+.batch-hint .batch-tab{display:none}
    #emulateButton{margin-top:8px}#emulateStatus{display:block;margin-top:6px}
    #timeline{overflow:auto;min-height:0;flex:1;padding:0 7px}
    .event{display:block;width:100%;height:52px;text-align:left;margin:0 0 2px;padding:4px 6px;font-size:11px;line-height:1.2}
    .event{border:1px solid #374151;background:#1f2937}
    .event.selected{border-color:#60a5fa;background:#1e3a5f}.event.virtual{border-left:4px solid #c084fc}
    .event.real{border-left:4px solid #34d399}.event.signal{border-left-color:#ef4444}
    .event.failed{border-left-color:#f87171}
    .event.group{position:relative;display:flex;align-items:center;height:26px;margin-bottom:4px}
    .event.group{border-left:4px solid #818cf8;background:#263245}
    .event.group button{padding:2px 5px;font-size:11px;border:0;background:transparent}
    .event.group .group-toggle{width:100%;height:100%;padding:2px 26px 2px 2px;text-align:left}
    .event.group .group-toggle{overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
    .event.group .group-delete{position:absolute;right:3px;top:3px;width:20px;height:20px;padding:0}
    .event.group .group-delete{color:#fca5a5;line-height:1;opacity:0}
    .event.group:hover .group-delete,.event.group:focus-within .group-delete{opacity:1}
    .event b,.event span{display:block;overflow:hidden}.event b{font-size:12px;white-space:nowrap}
    .event span{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow-wrap:anywhere}
    .error{color:#fca5a5;white-space:pre-wrap}
    .panel{border:1px solid #374151;border-radius:6px;padding:9px;margin:9px 0;background:#1f2937}
    details.panel{padding:7px 9px}summary{cursor:pointer;font-weight:600}details.panel>div{margin-top:8px}
    #emulatePanel summary{font-size:16px}
    .badge{background:#334155;border-radius:8px;padding:1px 6px;margin-left:8px;font-size:12px}
    table{width:100%;border-collapse:collapse;font:13px/1.5 ui-monospace,monospace}
    th,td{padding:4px 6px;text-align:left;border-bottom:1px solid #374151}
    td{overflow-wrap:anywhere}th{color:#9ca3af}.free{color:#fbbf24}.used{color:#86efac}
    tr.changed,.dump-chunk.changed{background-color:#164e63}
    tr.allocated,.dump-chunk.allocated{background-color:#22c55e55}
    tr.released,.dump-chunk.released{background-color:#f8717155}
    #chunks{overflow-x:auto}#chunks table{table-layout:fixed;min-width:650px}
    #chunks th:first-child{width:230px}#chunks th:nth-child(2){width:75px}
    #chunks th:nth-child(3){width:70px}#chunks th:nth-child(4){width:75px}
    tr.heap-region td{background:#273449;color:#93c5fd;font-weight:600}
    .unknown{color:#9ca3af}tr.corrupt td{background:#7f1d1d88}.corrupt-label{color:#fca5a5}
    tr.corrupt td:first-child{box-shadow:inset 6px 0 #ef4444}
    tr.allocated td:first-child{box-shadow:inset 6px 0 #22c55e}
    tr.released td:first-child{box-shadow:inset 6px 0 #f87171}
    .bar{height:6px;min-width:8px;border-radius:4px;background:#34d399}.bar.free{background:#fbbf24}
    .chain{font:13px/1.6 ui-monospace,monospace;overflow-wrap:anywhere;margin:4px 0}
    .chain .address-link{padding:0;border:0;background:transparent;color:#93c5fd;font:inherit;text-decoration:underline}
    .chain .address-link{user-select:text}.chain .address-link:hover{filter:brightness(1.2)}
    .chain .bin-added{background:#7f1d1d;color:#fecaca;border-radius:3px;padding:1px 3px;font-weight:600}
    .chain .bin-removed{background:#14532d;color:#bbf7d0;border-radius:3px;padding:1px 3px}
    .chain .bin-removed{text-decoration:underline line-through}
    .legend .bin-added{background:#7f1d1d}.legend .bin-removed{background:#14532d}
    .fold button{width:100%;text-align:left;background:#273449;border:0;color:#93c5fd}
    tr.chunk-row{cursor:pointer}tr.chunk-row.selected{outline:2px solid #60a5fa;outline-offset:-2px}
    .dump-controls{display:flex;gap:8px;margin:8px 0}
    .dump-chunk{border-left:6px solid #374151;margin:8px 0;padding:6px 8px;border-radius:4px}
    .dump-chunk.corrupt{background-image:linear-gradient(#7f1d1d88,#7f1d1d88);border-left-color:#ef4444}
    .dump-chunk.allocated{border-left-color:#22c55e}.dump-chunk.released{border-left-color:#f87171}
    .dump-chunk.selected{outline:1px solid #e5e7eb}.dump-chunk h3{font-size:13px;margin:0 0 6px}
    .dump-chunk pre{overflow:auto;margin:0;white-space:pre;font:13px/1.5 ui-monospace,monospace}
    .dump-line{display:block}.dump-word.changed{background:#92400e;color:#fff}
    .dump-line.old-value{color:#fbbf24}.dump-line.fd-decoded{color:#93c5fd}
    .dump-address.jump-target{background:#713f12;color:#facc15;font-weight:700;border-radius:3px}
    .dump-line.gap{color:#9ca3af}
    .pointer{padding:0;border:0;background:transparent;color:#93c5fd;font:inherit;text-decoration:underline}
    #addressDialog{width:min(760px,calc(100vw - 32px));max-height:calc(100vh - 32px);overflow:auto}
    #addressDialog{background:#1f2937;color:#e5e7eb;border:1px solid #6b7280;border-radius:8px;padding:12px}
    #addressDialog::backdrop{background:#000a}.dialog-header{display:flex;align-items:center;gap:16px}
    .dialog-header h2{margin:0;flex:1}#addressData{overflow:auto;margin:12px 0 0;white-space:pre}
    #addressData{font:13px/1.5 ui-monospace,monospace}
    </style>
    <header><h1>Heap Timeline</h1><small id="status">Connecting</small>
    <button id="prevEvent">Prev</button><small id="position"></small>
    <button id="nextEvent">Next</button><button id="latest">Latest</button>
    <button id="historyBack" hidden>Back (Esc)</button>
    <button id="noteButton" aria-expanded="false" aria-controls="notePanel">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
    <circle cx="12" cy="12" r="9"></circle><path d="M12 11v6M12 7h.01"></path></svg>Help</button></header>
    <div id="notePanel" class="panel note-panel" hidden><h2>Color guide</h2>
    <h3>Timeline</h3><div class="legend">
    <span><i class="observed"></i>Observed</span>
    <span><i class="emulated"></i>Emulated</span>
    <span><i class="failed"></i>Emulation failed</span></div>
    <h3>Heap state &amp; emulation</h3><div class="legend">
    <span><i class="alloc"></i>Allocated now</span>
    <span><i class="release"></i>Freed now</span>
    <span><i class="changed-chunk"></i>Changed since previous state</span>
    <span><i class="corrupt"></i>Corrupt chunk</span></div>
    <h3>Bins &amp; data</h3><div class="legend">
    <span><i class="bin-added"></i>Added to bin</span>
    <span><i class="bin-removed"></i>Removed from bin</span>
    <span><i class="data-change"></i>Changed word</span></div>
    <h2>Keys</h2><div class="shortcuts">
    <span><kbd>↑</kbd><kbd>↓</kbd> Move focus</span></div></div>
    <main id="main"><aside><div class="pane-title">Timeline</div>
    <div class="timeline-tools"><input id="eventSearch" placeholder="Address or text">
    <select id="operationFilter"><option value="all">All operations</option><option value="malloc">malloc</option>
    <option value="calloc">calloc</option><option value="realloc">realloc</option><option value="free">free</option>
    <option value="signal">Signals</option><option value="mark">Marks</option></select>
    <button id="clearIdentity" hidden>Show all chunks</button><small id="timelineMessage" class="error"></small>
    </div><div id="timeline" tabindex="0" aria-label="Timeline events"></div>
    <div id="timelineResize" role="separator" tabindex="0" aria-label="Resize timeline"
    aria-orientation="vertical" aria-valuemin="180" aria-valuenow="260"></div></aside><div class="content">
    <div class="pane-title">Heap state &amp; emulation</div>
    <h2 id="title">Waiting for events</h2><div id="summary" class="muted"></div><div id="error" class="error"></div>
    <details class="panel" id="emulatePanel"><summary id="emulateTitle">Emulated batch from selected state</summary>
    <div class="batch-editor"><textarea id="batchScript" class="batch-script" rows="5" spellcheck="false"
    placeholder="$1 = malloc(0x30); // save pointer&#10;free($1);&#10;free($heapbase+0x400);"></textarea>
    <span class="batch-hint"><span class="batch-tab">Tab: insert example</span>
    <span>Ctrl+Enter: run batch</span></span></div>
    <button id="emulateButton" title="Ctrl+Enter" aria-keyshortcuts="Control+Enter">Emulate batch</button>
    <small id="emulateStatus" class="muted"></small></details>
    <section class="panel"><h2>Chunk layout</h2><div id="chunks" tabindex="0" aria-label="Chunk layout"></div></section></div>
    <div id="rightResize" role="separator" tabindex="0" aria-label="Resize data pane"
    aria-orientation="vertical" aria-valuemin="400"></div>
    <div class="right"><div class="pane-title">Bins &amp; data</div>
    <details class="panel"><summary>Bin chains <span id="binCount" class="badge">0</span></summary>
    <div id="bins"></div></details>
    <details class="panel"><summary>Changes from previous observation <span id="changeCount" class="badge">0</span>
    </summary><div id="changes"></div></details>
    <section class="panel"><h2>Chunk data</h2><div id="dumpTitle" class="muted">Select a chunk row</div>
    <div class="dump-controls"><button id="moreLower" hidden>More at lower addresses</button></div>
    <div id="dumpData"></div><div class="dump-controls"><button id="moreHigher" hidden>More at higher addresses</button></div>
    </section></div></main>
    <dialog id="addressDialog" aria-labelledby="addressTitle"><div class="dialog-header">
    <h2 id="addressTitle"></h2><button id="addressClose" aria-label="Close" title="Close (Esc)">×</button></div>
    <div id="addressInfo" class="muted"></div><pre id="addressData"></pre></dialog>
    <script>
    let events=[];let selected=null;let selectedChunk=null;let follow=true;let loading=false;let runningBatch=false;
    let session=null;
    let dumpStart=0;let dumpEnd=0;let dumpVersion=0;let popupVersion=0;let identityFilter=null;
    let visibleEvents=[];let visibleOffsets=[0];let timelineOrder=[];let searchOrder=[];const historyViews=[];
    const eventHeight=54;const groupHeight=30;
    const expanded=new Set();const expandedDumps=new Set();const dumpCache=new Map();
    const collapsedGroups=new Set();
    const byId=id=>document.getElementById(id);
    const hex=value=>value===null?'none':'0x'+value.toString(16);
    function add(parent,tag,value,klass){const item=document.createElement(tag);item.textContent=value;
      if(klass)item.className=klass;parent.append(item);return item}
    function clear(id){byId(id).replaceChildren()}
    function chunkMap(event){const map=new Map();if(event&&event.heap_base!==null){
      for(const chunk of event.chunks)map.set(event.heap_base+chunk.start_offset,chunk)}return map}
    function chunkSize(chunk){return chunk.size_hex||hex(chunk.size)}
    function describe(chunk){if(!chunk)return 'none';const state=chunk.corrupt?'corrupt':
      chunk.used===null?'unknown':chunk.used?'in use':'free';
      return chunkSize(chunk)+' '+state+(chunk.extra?' / '+chunk.extra:'')}
    function chunkChanged(before,after){return !before||!after||before.size!==after.size||
      before.used!==after.used||before.corrupt!==after.corrupt||before.data_hash!==after.data_hash}
    function colorChunk(node,chunk,address,changed,targets){const target=targets.find(item=>item.address===address);
      node.classList.toggle('changed',changed);node.classList.toggle('corrupt',Boolean(chunk.corrupt));
      node.classList.toggle('allocated',target?.kind==='alloc');
      node.classList.toggle('released',target?.kind==='release')}
    function addDumpLink(parent,event,address,klass=''){
      const label=address===null?'none':typeof address==='number'?hex(address):String(address);
      if(!event||!Number.isSafeInteger(address))return add(parent,'span',label,klass);
      const link=add(parent,'button',label,'address-link'+(klass?' '+klass:''));
      link.type='button';link.title='Inspect '+label+' in '+event.display_id;
      link.onclick=()=>showAddressDump(event,address);return link}
    function drawBinChain(event,oldEvent,name,index,chain,oldChain){const initial=oldChain===null;
      oldChain=oldChain||[];const positions=new Map();
      for(let i=0;i<chain.length;i++){if(!positions.has(chain[i]))positions.set(chain[i],{indices:[],next:0});
        positions.get(chain[i]).indices.push(i)}
      const matches=[];const retained=new Set();
      if(initial)for(let i=0;i<chain.length;i++)retained.add(i);
      for(const value of oldChain){const entry=positions.get(value);let position=-1;
        if(entry&&entry.next<entry.indices.length)position=entry.indices[entry.next++];
        matches.push(position);if(position>=0)retained.add(position)}
      const removed=new Map();let anchor=chain.length;
      for(let i=oldChain.length-1;i>=0;i--){if(matches[i]>=0){anchor=matches[i];continue}
        if(!removed.has(anchor))removed.set(anchor,[]);removed.get(anchor).push(oldChain[i])}
      const row=add(byId('bins'),'div','','chain');add(row,'span',name+'['+index+']: ');
      let first=true;for(let i=0;i<=chain.length;i++){
        for(const value of (removed.get(i)||[]).reverse()){
          if(!first)add(row,'span',' -> ');first=false;
          const node=addDumpLink(row,oldEvent,value,'bin-removed');
          node.title=typeof value==='number'?'Removed from bin; '+node.title:'Removed from bin'}
        if(i===chain.length)break;
        if(!first)add(row,'span',' -> ');first=false;
        const node=addDumpLink(row,event,chain[i],retained.has(i)?'':'bin-added');
        if(!retained.has(i))node.title=typeof chain[i]==='number'?'Added to bin; '+node.title:'Added to bin'}}
    function eventTargets(event){return (event.targets||[]).map(item=>({
      address:item.address-2*event.ptrsize,kind:item.role}))}
    function previous(event){return event.comparison_parent===null?null:events[event.comparison_parent-1]}
    async function loadDump(event,chunk){const key=event.number+':'+chunk.start_offset;
      if(!dumpCache.has(key)){const response=await fetch('/api/chunk?event='+event.number+
          '&offset='+chunk.start_offset);
        if(!response.ok)throw new Error('Cannot load chunk data');
        const payload=await response.json();dumpCache.set(key,payload.hex)}
      return dumpCache.get(key)}
    async function showAddressDump(event,address){const dialog=byId('addressDialog');const version=++popupVersion;
      const output=byId('addressData');output.replaceChildren();output.className='';
      byId('addressTitle').textContent=event.display_id+' / '+hex(address);
      if(!dialog.open)dialog.showModal();
      const index=chunkIndex(event,address);
      if(index<0){byId('addressInfo').textContent='No recorded chunk at this address';return}
      const chunk=event.chunks[index];const start=event.heap_base+chunk.start_offset;
      const base=previous(event);const old=chunkMap(base).get(start);output.className='dump-chunk';
      colorChunk(output,chunk,start,chunkChanged(old,chunk),eventTargets(event));
      byId('addressInfo').textContent='Chunk '+hex(start)+' / '+chunkSize(chunk)+' / 16-byte rows / '+
        event.ptrsize+'-byte words ('+event.endian+'-endian)';
      if(!chunk.captured_size){output.textContent='No captured data';return}
      output.textContent='Loading...';
      try{const data=await loadDump(event,chunk);if(version!==popupVersion||!dialog.open)return;
        let oldData='';
        if(old&&old.captured_size){oldData=await loadDump(base,old);if(version!==popupVersion||!dialog.open)return}
        output.textContent='';drawWords(output,event,chunk,index,data,oldData,address);
        output.querySelector('.jump-target')?.scrollIntoView({block:'center'})}
      catch(error){if(version===popupVersion&&dialog.open)output.textContent=error.message}}
    function saveHistory(){historyViews.push({selected,selectedChunk:selectedChunk?{...selectedChunk}:null,
      dumpStart,dumpEnd,identityFilter,search:byId('eventSearch').value,
      operation:byId('operationFilter').value,follow,timelineScroll:byId('timeline').scrollTop,
      contentScroll:document.querySelector('.content').scrollTop,
      rightScroll:document.querySelector('.right').scrollTop});
      byId('historyBack').hidden=false}
    function selectChunk(event,index,jumpAddress=null){selectedChunk={number:event.number,index,jumpAddress};
      dumpStart=Math.max(0,index-1);dumpEnd=Math.min(event.chunks.length-1,index+1);
      const words=16/event.ptrsize;
      byId('dumpTitle').textContent='Around '+hex(event.heap_base+event.chunks[index].start_offset)+
        ' / 16-byte rows, '+(words===2?'two':'four')+' '+event.ptrsize+'-byte words ('+event.endian+'-endian)';
      const chunks=byId('chunks');let row=chunks.querySelector('tr.chunk-row[data-index="'+index+'"]');
      if(!row){render();row=chunks.querySelector('tr.chunk-row[data-index="'+index+'"]')}
      chunks.querySelector('tr.chunk-row.selected')?.classList.remove('selected');
      row?.classList.add('selected');row?.scrollIntoView({block:'nearest'});
      showDump(event,jumpAddress!==null)}
    function chunkIndex(event,value){let low=0;let high=event.chunks.length-1;let target=-1;
      if(!Number.isSafeInteger(value)||event.heap_base===null)return -1;
      while(low<=high){const middle=(low+high)>>1;
        const start=event.heap_base+event.chunks[middle].start_offset;
        if(value<start)high=middle-1;else{target=middle;low=middle+1}}
      if(target>=0){const chunk=event.chunks[target];const start=event.heap_base+chunk.start_offset;
        const length=Math.min(Math.max(chunk.size,2*event.ptrsize),chunk.captured_size??chunk.size);
        if(value>=start+length)target=-1}
      return target}
    function addPointer(parent,event,value,label){const target=chunkIndex(event,value);
      if(target<0){add(parent,'span',label);return}
      const pointer=add(parent,'button',label,'pointer');pointer.title='Jump to '+hex(value);
      pointer.onclick=()=>{saveHistory();selectChunk(event,target,value)}}
    function drawWords(output,event,chunk,index,data,oldData,popupAddress=null){
      const address=event.heap_base+chunk.start_offset;
      const wordHex=event.ptrsize*2;const rowBytes=16;const wordCount=rowBytes/event.ptrsize;
      const addressWidth=wordHex+4;const reverse=event.endian==='little';
      const first=address-address%rowBytes;const rows=[];
      for(let rowAddress=first;rowAddress<address+data.length/2;rowAddress+=rowBytes){
        const words=[];let ascii='';let oldAscii='';
        for(let column=0;column<wordCount;column++){
          const offset=rowAddress+column*event.ptrsize-address;
          const raw=offset>=0?data.slice(offset*2,offset*2+wordHex):'';
          const old=offset>=0?oldData.slice(offset*2,offset*2+wordHex):'';
          if(!raw){words.push(null);ascii+=' '.repeat(event.ptrsize);oldAscii+=' '.repeat(event.ptrsize);continue}
          const value=raw.match(/../g)||[];if(reverse)value.reverse();
          const word='0x'+value.join('').padStart(wordHex,'0');
          const comparable=old.length===raw.length;
          const oldBytes=old.match(/../g)||[];if(reverse)oldBytes.reverse();
          const oldValue=comparable?'0x'+oldBytes.join('').padStart(wordHex,'0'):'none';
          words.push({text:word,oldValue,changed:comparable&&raw!==old});
          for(let byte=0;byte<event.ptrsize;byte++){
            const current=raw.slice(byte*2,byte*2+2);const prior=old.slice(byte*2,byte*2+2);
            const character=parseInt(current,16);const priorCharacter=parseInt(prior,16);
            ascii+=current?(character>=32&&character<=126?String.fromCharCode(character):'.'):' ';
            oldAscii+=prior?(priorCharacter>=32&&priorCharacter<=126?String.fromCharCode(priorCharacter):'.'):' '}}
        rows.push({address:rowAddress,words,ascii,oldAscii,changed:words.some(word=>word?.changed)})}
      const key=event.number+':'+chunk.start_offset;const preview=popupAddress===null&&index!==selectedChunk.index;
      const jump=popupAddress!==null?popupAddress:
        selectedChunk?.number===event.number&&selectedChunk.index===index?selectedChunk.jumpAddress:null;
      const redraw=()=>{if(popupAddress!==null)showAddressDump(event,popupAddress);else showDump(event)};
      const full=expandedDumps.has(key);
      const keep=new Set();for(let i=0;i<rows.length;i++){
        const jumpRow=Number.isSafeInteger(jump)&&rows[i].address<=jump&&jump<rows[i].address+rowBytes;
        if(full||jumpRow||(preview?i<3||i>=rows.length-2:i<6||i>=rows.length-3||rows[i].changed)){
          for(let j=Math.max(0,i-1);j<=Math.min(rows.length-1,i+1);j++)keep.add(j)}}
      let hidden=0;for(let i=0;i<rows.length;i++){
        if(!keep.has(i)){hidden++;continue}
        if(hidden){const gap=add(output,'span',hidden+' words hidden (click to expand)','dump-line gap');
          gap.style.cursor='pointer';gap.onclick=()=>{expandedDumps.add(key);redraw()};hidden=0}
        const line=add(output,'span','','dump-line');
        const addressLabel=add(line,'span','0x'+rows[i].address.toString(16).padStart(wordHex,'0'),'dump-address');
        if(Number.isSafeInteger(jump)&&rows[i].address<=jump&&jump<rows[i].address+rowBytes){
          addressLabel.classList.add('jump-target');addressLabel.title='Jump target '+hex(jump)}
        add(line,'span',': ');
        for(const word of rows[i].words){
          if(word){const span=add(line,'span','',word.changed?'dump-word changed':'dump-word');
            if(popupAddress!==null)add(span,'span',word.text);
            else addPointer(span,event,Number(word.text),word.text)}
          else add(line,'span',' '.repeat(wordHex+2));
          add(line,'span','  ')}
        add(line,'span','|'+rows[i].ascii.padEnd(rowBytes,' ')+'|');
        const fdAddress=address+2*event.ptrsize;
        if(rows[i].address<=fdAddress&&fdAddress<rows[i].address+rowBytes&&
          chunk.fd_decoded!==undefined&&chunk.fd_decoded!==null){
          const column=(fdAddress-rows[i].address)/event.ptrsize;
          const padding=addressWidth+column*(wordHex+4)-12;
          const decodedLine=add(output,'span',' '.repeat(padding)+'fd decoded: ','dump-line fd-decoded');
          const decoded=Number(chunk.fd_decoded);
          const label='0x'+decoded.toString(16).padStart(wordHex,'0');
          if(popupAddress!==null)add(decodedLine,'span',label);
          else addPointer(decodedLine,event,decoded,label)}
        if(rows[i].changed){const oldLine=add(output,'span',' '.repeat(addressWidth-11)+'Old value: ',
          'dump-line old-value');
          for(const word of rows[i].words)
            add(oldLine,'span',(word?word.oldValue:'').padEnd(wordHex+2)+'  ');
          add(oldLine,'span','|'+rows[i].oldAscii.padEnd(rowBytes,' ')+'|')}}
      if(hidden){const gap=add(output,'span',hidden+' words hidden (click to expand)','dump-line gap');
        gap.style.cursor='pointer';gap.onclick=()=>{expandedDumps.add(key);redraw()}}
      if(full&&rows.length>12){const button=add(output,'button','Collapse unchanged words');
        button.onclick=()=>{expandedDumps.delete(key);redraw()}}}
    async function showDump(event,focus=false){const version=++dumpVersion;clear('dumpData');
      const base=previous(event);const oldChunks=chunkMap(base);const targets=eventTargets(event);
      byId('moreLower').hidden=dumpStart===0;byId('moreHigher').hidden=dumpEnd===event.chunks.length-1;
      for(let i=dumpStart;i<=dumpEnd;i++){const chunk=event.chunks[i];
        const address=event.heap_base+chunk.start_offset;
        const block=add(byId('dumpData'),'section','','dump-chunk');
        const old=oldChunks.get(address);colorChunk(block,chunk,address,chunkChanged(old,chunk),targets);
        if(i===selectedChunk.index)block.classList.add('selected');
        const position=i<selectedChunk.index?'Lower address':
          i===selectedChunk.index?'Selected':'Higher address';
        add(block,'h3',position+' / '+hex(address)+' / '+chunkSize(chunk)+
          (address===event.top?' / top header only':chunk.corrupt?' / corrupted':''));
        const output=add(block,'pre','Loading...');
        if(!chunk.captured_size){output.textContent='No captured data';continue}
        try{const data=await loadDump(event,chunk);if(version!==dumpVersion)return;
          let oldData='';
          if(old&&old.captured_size){oldData=await loadDump(base,old);if(version!==dumpVersion)return}
          output.textContent='';drawWords(output,event,chunk,i,data,oldData)}
        catch(error){if(version!==dumpVersion)return;output.textContent=error.message}}
      if(focus)requestAnimationFrame(()=>{if(version!==dumpVersion)return;
        const block=byId('dumpData').querySelector('.selected');const pane=block.closest('.right');
        const target=block.querySelector('.jump-target')||block;
        pane.scrollTop+=target.getBoundingClientRect().top-pane.getBoundingClientRect().top-12})}
    function chunkRow(table,event,chunk,index,changed,targets){const row=table.appendChild(document.createElement('tr'));
      row.classList.add('chunk-row');row.dataset.index=String(index);row.title='Inspect chunk data';
      if(selectedChunk?.number===event.number&&selectedChunk.index===index)row.classList.add('selected');
      row.onclick=click=>{const selection=window.getSelection();
        if(click.target.closest('button')||selection&&!selection.isCollapsed&&
          row.contains(selection.anchorNode))return;
        selectChunk(event,index);byId('chunks').focus({preventScroll:true})};
      const address=event.heap_base+chunk.start_offset;
      colorChunk(row,chunk,address,changed,targets);
      const addressCell=add(row,'td',hex(address)+' ');
      if(chunk.corrupt)add(addressCell,'strong','CORRUPT','corrupt-label');
      const history=add(addressCell,'button','history');history.title='Filter timeline to this chunk';
      history.onclick=()=>{saveHistory();identityFilter=chunk.identity;byId('clearIdentity').hidden=false;
        byId('clearIdentity').textContent='Chunk #'+chunk.identity+' - Show all';
        byId('timeline').scrollTop=0;applyTimelineFilter()};
      add(row,'td','+'+hex(address-(chunk.region_base??event.heap_base)));
      const size=row.appendChild(document.createElement('td'));add(size,'span',chunkSize(chunk));
      const bar=add(size,'div','','bar'+(chunk.used?'':' free'));
      bar.style.width=Math.min(100,Math.max(8,Math.log2(chunk.size+1)*5))+'%';
      const state=chunk.corrupt?'corrupt':chunk.used===null?'unknown':chunk.used?'in use':'free';
      add(row,'td',state,state==='in use'?'used':state);add(row,'td',chunk.extra)}
    function rebuildTimelineOrder(){const children=new Map();const groups=new Map();const roots=[];
      for(const event of events){if(event.deleted)continue;
        if(event.group_id){if(!groups.has(event.group_id))groups.set(event.group_id,
            {group:true,id:event.group_id,parent:event.group_parent,events:[],first:event.number});
          groups.get(event.group_id).events.push(event);continue}
        if(event.parent===null)roots.push(event);
        else{if(!children.has(event.parent))children.set(event.parent,[]);
          children.get(event.parent).push(event)}}
      for(const group of groups.values()){
        group.events.sort((a,b)=>a.group_step-b.group_step);
        if(!children.has(group.parent))children.set(group.parent,[]);
        children.get(group.parent).push(group)}
      timelineOrder=[];searchOrder=[];
      const stack=roots.reverse().map(node=>({node,depth:0,visible:true}));
      while(stack.length){const {node,depth,visible}=stack.pop();node.viewIndent=depth;
        if(node.group){if(visible)timelineOrder.push(node);
          const show=visible&&!collapsedGroups.has(node.id);
          for(let i=node.events.length-1;i>=0;i--)
            stack.push({node:node.events[i],depth:depth+1,visible:show});
          continue}
        searchOrder.push(node);if(visible)timelineOrder.push(node);
        const siblings=children.get(node.number)||[];
        siblings.sort((a,b)=>(a.first||a.number)-(b.first||b.number));
        for(let i=siblings.length-1;i>=0;i--)
          stack.push({node:siblings[i],depth:depth+1,visible})}}
    function matchingEvents(){const query=byId('eventSearch').value.trim().toLowerCase();
      const operation=byId('operationFilter').value;
      if(!query&&operation==='all'&&identityFilter===null)return timelineOrder;
      return searchOrder.filter(event=>{
        if(operation!=='all'&&event.operation!==operation)return false;
        if(identityFilter!==null){const base=previous(event);
          const old=base?.chunks.find(chunk=>chunk.identity===identityFilter);
          const now=event.chunks.find(chunk=>chunk.identity===identityFilter);
          const target=(event.targets||[]).some(item=>item.identity===identityFilter);
          if(!target&&!now&&!old)return false;
          if(!target&&old&&now&&!chunkChanged(old,now))return false}
        if(query&&!event.label.toLowerCase().includes(query)&&
          !event.display_id.toLowerCase().includes(query)&&
          !event.chunks.some(chunk=>hex(event.heap_base+chunk.start_offset).includes(query)))return false;
        return true})}
    function timelineIndex(offset){let low=0;let high=visibleEvents.length;
      while(low<high){const middle=(low+high)>>1;
        if(visibleOffsets[middle+1]<=offset)low=middle+1;else high=middle}
      return low}
    function renderTimeline(){visibleEvents=matchingEvents();const timeline=byId('timeline');
      visibleOffsets=[0];for(const event of visibleEvents)
        visibleOffsets.push(visibleOffsets.at(-1)+(event.group?groupHeight:eventHeight));
      const scroll=timeline.scrollTop;const height=timeline.clientHeight||600;
      const first=Math.max(0,timelineIndex(scroll)-5);
      const last=Math.min(visibleEvents.length,timelineIndex(scroll+height)+12);
      timeline.replaceChildren();const top=add(timeline,'div','');top.style.height=visibleOffsets[first]+'px';
      for(let i=first;i<last;i++){const event=visibleEvents[i];
        if(event.group){const row=add(timeline,'div','','event group');
          const indent=Math.min(event.viewIndent,8)*16;
          row.style.marginLeft=indent+'px';row.style.width='calc(100% - '+indent+'px)';
          const closed=collapsedGroups.has(event.id);
          const toggle=add(row,'button',event.id+' ('+event.events.length+')','group-toggle');
          toggle.setAttribute('aria-expanded',String(!closed));
          toggle.title=(closed?'Expand ':'Collapse ')+event.id;
          toggle.onclick=()=>{if(closed)collapsedGroups.delete(event.id);else collapsedGroups.add(event.id);
            rebuildTimelineOrder();if(!timelineOrder.some(item=>item.number===selected)){
              let parent=event.parent;
              while(parent&&!timelineOrder.some(item=>item.number===parent))parent=events[parent-1]?.parent;
              selected=parent||events.find(item=>!item.deleted)?.number||null;follow=false}
            render();byId('timeline').focus({preventScroll:true})};
          const remove=add(row,'button','×','group-delete');
          remove.title='Delete this batch and its descendants';
          remove.setAttribute('aria-label',remove.title);
          remove.onclick=()=>deleteGroup(event);
          continue}
        const button=add(timeline,'button','','event '+(event.kind==='observed'?'real':'virtual')+
          (event.operation==='signal'?' signal':'')+(event.kind==='failed'?' failed':'')+
          (event.number===selected?' selected':''));
        const indent=Math.min(event.viewIndent,8)*16;
        button.style.marginLeft=indent+'px';button.style.width='calc(100% - '+indent+'px)';
        button.title=event.display_id+' '+event.label;
        add(button,'b',event.display_id+'  '+(event.operation||event.kind));
        add(button,'span',event.label);
        button.onclick=()=>{selected=event.number;follow=false;render();byId('timeline').focus({preventScroll:true})}}
      const bottom=add(timeline,'div','');
      bottom.style.height=visibleOffsets[visibleEvents.length]-visibleOffsets[last]+'px';
      if(!visibleEvents.length)add(timeline,'p','No matching events','muted');
      timeline.scrollTop=scroll;
      const position=visibleEvents.filter(event=>!event.group).findIndex(event=>event.number===selected);
      const count=visibleEvents.filter(event=>!event.group).length;
      byId('position').textContent=position<0?'0 / '+count:position+1+' / '+count}
    function applyTimelineFilter(){follow=false;const matches=matchingEvents();
      if(matches.length&&!matches.some(event=>event.number===selected)){
        const prior=matches.filter(event=>!event.group&&event.number<=selected);
        selected=(prior.at(-1)||matches[0]).number;follow=false;
        render();return}
      renderTimeline()}
    function jumpEvent(delta){const index=visibleEvents.findIndex(event=>event.number===selected);
      if(!visibleEvents.length)return;
      let next=Math.max(0,Math.min(visibleEvents.length-1,index+delta));
      while(visibleEvents[next]?.group&&next+delta>=0&&next+delta<visibleEvents.length)next+=delta;
      if(visibleEvents[next]?.group)return;
      selected=visibleEvents[next].number;follow=false;
      const timeline=byId('timeline');const rowTop=visibleOffsets[next];const rowBottom=visibleOffsets[next+1];
      if(rowTop<timeline.scrollTop)timeline.scrollTop=rowTop;
      else if(rowBottom>timeline.scrollTop+timeline.clientHeight)
        timeline.scrollTop=rowBottom-timeline.clientHeight;
      render()}
    function render(){renderTimeline();clear('chunks');clear('bins');clear('changes');clear('error');
      const event=events[selected-1];if(!event)return;
      if(!selectedChunk||selectedChunk.number!==event.number){
        selectedChunk=null;dumpVersion++;byId('dumpTitle').textContent='Select a chunk row';
        clear('dumpData');byId('moreLower').hidden=true;byId('moreHigher').hidden=true}
      byId('title').textContent=event.display_id+'  '+event.label;
      byId('emulateTitle').textContent='Emulated batch from '+event.display_id;
      byId('emulateButton').disabled=runningBatch||!event.replay_ready;
      if(!runningBatch)byId('emulateStatus').textContent=event.replay_ready?'':'Snapshot unavailable for this state';
      byId('summary').textContent=event.kind+' / arena '+event.arena_name+' / thread '+event.thread_id+
        ' / heap base '+hex(event.heap_base)+' / top '+hex(event.top)+' / '+event.regions.length+
        ' heaps / '+event.chunks.length+' chunks';
      if(event.error)add(byId('error'),'p',event.error);
      const base=previous(event);const before=chunkMap(base);const after=chunkMap(event);
      const targets=eventTargets(event);
      const changedAddresses=new Set([...before.keys(),...after.keys()].filter(address=>
        chunkChanged(before.get(address),after.get(address))));
      const visible=new Set();
      for(let i=0;i<event.chunks.length;i++)if(i===0||event.chunks[i].region_base!==event.chunks[i-1].region_base)
        visible.add(i);
      if(base){for(const address of changedAddresses){
        let index=event.chunks.findIndex(chunk=>event.heap_base+chunk.start_offset>=address);
        if(index<0)index=event.chunks.length-1;
        for(let i=Math.max(0,index-3);i<=Math.min(event.chunks.length-1,index+3);i++)visible.add(i)}
        if(selectedChunk&&selectedChunk.number===event.number)visible.add(selectedChunk.index);
        for(const target of targets){const index=event.chunks.findIndex(chunk=>
          event.heap_base+chunk.start_offset===target.address);
          if(index>=0)visible.add(index)}}
      if(event.top===null&&!event.chunks.length){add(byId('chunks'),'p','Heap is not initialized','muted')}
      else{const table=byId('chunks').appendChild(document.createElement('table'));
        const head=table.appendChild(document.createElement('tr'));
        for(const name of ['Address','Offset','Size','State','Bin'])add(head,'th',name);
        for(let i=0;i<event.chunks.length;){
          if(!base||visible.has(i)){
            const chunk=event.chunks[i];
            if(event.regions.length>1&&
              (i===0||chunk.region_base!==event.chunks[i-1].region_base)){
              const regionRow=table.appendChild(document.createElement('tr'));regionRow.className='heap-region';
              const cell=regionRow.appendChild(document.createElement('td'));cell.colSpan=5;
              cell.textContent='Heap region '+hex(chunk.region_base)}
            chunkRow(table,event,chunk,i,changedAddresses.has(event.heap_base+chunk.start_offset),targets);
            i++;continue}
          const start=i;while(i<event.chunks.length&&!visible.has(i))i++;
          const key=event.number+':'+start+':'+i;const count=i-start;
          const row=table.appendChild(document.createElement('tr'));row.className='fold';
          const cell=row.appendChild(document.createElement('td'));cell.colSpan=5;
          const button=add(cell,'button',(expanded.has(key)?'Hide ':'Show ')+count+' unchanged chunks');
          button.onclick=()=>{if(expanded.has(key))expanded.delete(key);else expanded.add(key);render()};
          if(expanded.has(key))for(let j=start;j<i;j++)chunkRow(table,event,event.chunks[j],j,false,targets)}}
      let binCount=0;let displayedBins=0;
      for(const name of new Set([...Object.keys(event.bins),...Object.keys(base?.bins||{})])){
        const now=event.bins[name]||{};const old=base?.bins[name]||{};
        for(const index of new Set([...Object.keys(now),...Object.keys(old)])){
          const chain=now[index]||[];const oldChain=base?old[index]||[]:null;
          if(chain.length)binCount++;
          if(!chain.length&&(!oldChain||!oldChain.length))continue;
          displayedBins++;drawBinChain(event,base,name,index,chain,oldChain)}}
      byId('binCount').textContent=binCount;
      if(!displayedBins)add(byId('bins'),'p','Empty','muted');
      if(!base){byId('changeCount').textContent=0;
        add(byId('changes'),'p','No previous state','muted');return}
      add(byId('changes'),'small','Compared with '+base.display_id+'  '+base.label);
      const addresses=[...new Set([...before.keys(),...after.keys()])].sort((a,b)=>a-b);
      let changeCount=0;for(const address of addresses){const a=before.get(address);const b=after.get(address);
        if(a&&b&&a.size===b.size&&a.used===b.used&&a.corrupt===b.corrupt&&
          a.extra===b.extra&&a.data_hash===b.data_hash)continue;
        changeCount++;const detail=a&&b&&a.data_hash!==b.data_hash?' / data changed':'';
        const row=add(byId('changes'),'div','','chain');
        addDumpLink(row,b?event:base,address);
        add(row,'span','  '+describe(a)+' -> '+describe(b)+detail)}
      if(base.top!==event.top){changeCount++;
        const row=add(byId('changes'),'div','','chain');add(row,'span','top: ');
        addDumpLink(row,base,base.top);add(row,'span',' -> ');addDumpLink(row,event,event.top)}
      for(const name of new Set([...Object.keys(base.bins),...Object.keys(event.bins)])){
        const old=base.bins[name]||{};const now=event.bins[name]||{};
        for(const index of new Set([...Object.keys(old),...Object.keys(now)])){
          const a=old[index]||[];const b=now[index]||[];
          if(JSON.stringify(a)===JSON.stringify(b))continue;changeCount++;
          const row=add(byId('changes'),'div','','chain');add(row,'span',name+'['+index+']: ');
          for(let i=0;i<a.length;i++){if(i)add(row,'span',' -> ');addDumpLink(row,base,a[i])}
          add(row,'span',' => ');
          for(let i=0;i<b.length;i++){if(i)add(row,'span',' -> ');addDumpLink(row,event,b[i])}}}
      byId('changeCount').textContent=changeCount;
      if(!changeCount)add(byId('changes'),'p','No changes','muted')}
    function applyDeleted(numbers){let changed=false;const removed=new Set(numbers);
      for(const number of removed){const event=events[number-1];if(!event||event.deleted)continue;
        event.deleted=true;event.replay_ready=false;event.chunks=[];event.bins={};event.targets=[];
        for(const key of dumpCache.keys())if(key.startsWith(number+':'))dumpCache.delete(key);
        changed=true}
      if(removed.has(selected)){
        let parent=events[selected-1]?.parent;
        while(parent&&events[parent-1]?.deleted)parent=events[parent-1]?.parent;
        selected=parent||events.find(event=>!event.deleted)?.number||null;follow=false}
      for(const view of historyViews)if(removed.has(view.selected)){
        let parent=events[view.selected-1]?.parent;
        while(parent&&events[parent-1]?.deleted)parent=events[parent-1]?.parent;
        view.selected=parent||events.find(event=>!event.deleted)?.number||null;
        view.selectedChunk=null}
      if(selectedChunk&&removed.has(selectedChunk.number)){selectedChunk=null;dumpVersion++}
      return changed}
    async function deleteGroup(group){const message=byId('timelineMessage');message.textContent='Deleting...';
      try{const response=await fetch('/api/batch/delete',{method:'POST',
          headers:{'Content-Type':'application/json'},body:JSON.stringify({group:group.id})});
        const result=await response.json();if(!response.ok)throw new Error(result.error||'Delete failed');
        applyDeleted(result.deleted);collapsedGroups.delete(group.id);rebuildTimelineOrder();render();
        byId('timeline').focus({preventScroll:true});
        message.textContent='Deleted '+group.id}
      catch(error){message.textContent=error.message}}
    async function refresh(){if(loading)return;loading=true;try{const after=events.at(-1)?.number??0;
        const response=await fetch('/api/events?after='+after,{cache:'no-store'});
        if(!response.ok)throw new Error('Connection failed');const data=await response.json();
        if(session!==null&&data.session!==session){location.reload();return}
        session=data.session;
        for(const event of data.events)events.push(event);
        const changed=applyDeleted(data.deleted||[]);
        if(data.events.length||changed)rebuildTimelineOrder();
        byId('status').textContent=(data.recording?'Recording':'Stopped')+' / '+
          events.filter(event=>!event.deleted).length+' events'+
          (data.recording&&data.skip_remaining?' / skipping '+data.skip_remaining+' calls':'');
        if(follow||!events[selected-1])selected=events.findLast(event=>!event.deleted)?.number??null;
        if(data.events.length||changed){render();if(follow){const index=visibleEvents.findIndex(event=>event.number===selected);
            byId('timeline').scrollTop=visibleOffsets[Math.max(0,index-4)]||0;renderTimeline()}}}
      catch(error){byId('status').textContent='Disconnected'}
      finally{loading=false}}
    byId('latest').onclick=()=>{follow=true;identityFilter=null;byId('clearIdentity').hidden=true;
      byId('eventSearch').value='';byId('operationFilter').value='all';
      selected=events.findLast(event=>!event.deleted)?.number??null;byId('timeline').scrollTop=0;render();
      const index=visibleEvents.findIndex(event=>event.number===selected);
      byId('timeline').scrollTop=visibleOffsets[Math.max(0,index-4)]||0;renderTimeline()};
    async function restoreHistory(){if(!historyViews.length)return;
      const view=historyViews.pop();byId('historyBack').hidden=!historyViews.length;
      selected=view.selected;selectedChunk=view.selectedChunk;dumpStart=view.dumpStart;dumpEnd=view.dumpEnd;
      identityFilter=view.identityFilter;follow=view.follow;
      byId('eventSearch').value=view.search;byId('operationFilter').value=view.operation;
      byId('clearIdentity').hidden=identityFilter===null;
      if(identityFilter!==null)byId('clearIdentity').textContent='Chunk #'+identityFilter+' - Show all';
      byId('timeline').scrollTop=view.timelineScroll;render();
      if(selectedChunk){const event=events[selectedChunk.number-1];if(event)await showDump(event)}
      byId('timeline').scrollTop=view.timelineScroll;renderTimeline();
      document.querySelector('.content').scrollTop=view.contentScroll;
      document.querySelector('.right').scrollTop=view.rightScroll}
    byId('historyBack').onclick=restoreHistory;
    byId('noteButton').onclick=()=>{const panel=byId('notePanel');panel.hidden=!panel.hidden;
      byId('noteButton').setAttribute('aria-expanded',String(!panel.hidden))};
    function resizeTimeline(width){
      const value=Math.round(Math.max(180,width));
      document.body.style.setProperty('--timeline-width',value+'px');
      byId('timelineResize').setAttribute('aria-valuenow',value)}
    function resizeRight(width){
      const value=Math.round(Math.max(400,width));
      document.body.style.setProperty('--right-width',value+'px');
      byId('rightResize').setAttribute('aria-valuenow',value)}
    const timelineResize=byId('timelineResize');
    timelineResize.onpointerdown=event=>{timelineResize.setPointerCapture(event.pointerId);
      document.body.style.userSelect='none';document.body.style.cursor='col-resize'};
    timelineResize.onpointermove=event=>{if(timelineResize.hasPointerCapture(event.pointerId)){
      resizeTimeline(event.clientX-byId('main').getBoundingClientRect().left)}};
    timelineResize.onpointerup=event=>{resizeTimeline(event.clientX-byId('main').getBoundingClientRect().left);
      timelineResize.releasePointerCapture(event.pointerId)};
    timelineResize.onlostpointercapture=()=>{document.body.style.userSelect='';document.body.style.cursor=''};
    timelineResize.onkeydown=event=>{if(event.key!=='ArrowLeft'&&event.key!=='ArrowRight')return;
      event.preventDefault();const width=document.querySelector('aside').getBoundingClientRect().width;
      resizeTimeline(width+(event.key==='ArrowRight'?20:-20))};
    const rightResize=byId('rightResize');
    rightResize.onpointerdown=event=>{rightResize.setPointerCapture(event.pointerId);
      document.body.style.userSelect='none';document.body.style.cursor='col-resize'};
    rightResize.onpointermove=event=>{if(rightResize.hasPointerCapture(event.pointerId)){
      resizeRight(byId('main').getBoundingClientRect().right-event.clientX)}};
    rightResize.onpointerup=event=>{resizeRight(byId('main').getBoundingClientRect().right-event.clientX);
      rightResize.releasePointerCapture(event.pointerId)};
    rightResize.onlostpointercapture=()=>{document.body.style.userSelect='';document.body.style.cursor=''};
    rightResize.onkeydown=event=>{if(event.key!=='ArrowLeft'&&event.key!=='ArrowRight')return;
      event.preventDefault();const width=document.querySelector('.right').getBoundingClientRect().width;
      resizeRight(width+(event.key==='ArrowLeft'?20:-20))};
    rightResize.setAttribute('aria-valuenow',Math.round(document.querySelector('.right').getBoundingClientRect().width));
    window.addEventListener('resize',()=>{
      timelineResize.setAttribute('aria-valuenow',Math.round(document.querySelector('aside').getBoundingClientRect().width));
      rightResize.setAttribute('aria-valuenow',Math.round(document.querySelector('.right').getBoundingClientRect().width))});
    byId('addressClose').onclick=()=>byId('addressDialog').close();
    byId('addressDialog').onclose=()=>popupVersion++;
    document.addEventListener('keydown',event=>{if(event.key!=='Escape')return;
      if(byId('addressDialog').open){event.preventDefault();byId('addressDialog').close();return}
      if(!byId('notePanel').hidden){byId('notePanel').hidden=true;
        byId('noteButton').setAttribute('aria-expanded','false');return}
      if(historyViews.length)restoreHistory()});
    byId('prevEvent').onclick=()=>jumpEvent(-1);
    byId('nextEvent').onclick=()=>jumpEvent(1);
    byId('clearIdentity').onclick=()=>{identityFilter=null;byId('clearIdentity').hidden=true;applyTimelineFilter()};
    byId('eventSearch').oninput=()=>{byId('timeline').scrollTop=0;applyTimelineFilter()};
    byId('operationFilter').onchange=()=>{byId('timeline').scrollTop=0;applyTimelineFilter()};
    byId('timeline').onscroll=()=>renderTimeline();
    byId('timeline').onkeydown=event=>{if(event.key!=='ArrowUp'&&event.key!=='ArrowDown')return;
      if(event.altKey||event.ctrlKey||event.metaKey||event.shiftKey||event.isComposing)return;
      event.preventDefault();jumpEvent(event.key==='ArrowDown'?1:-1);
      byId('timeline').focus({preventScroll:true})};
    byId('chunks').onkeydown=event=>{if(event.key!=='ArrowUp'&&event.key!=='ArrowDown')return;
      if(event.altKey||event.ctrlKey||event.metaKey||event.shiftKey||event.isComposing)return;
      const selection=window.getSelection();
      if(selection&&!selection.isCollapsed&&byId('chunks').contains(selection.anchorNode))return;
      const current=events[selected-1];if(!current?.chunks.length)return;
      event.preventDefault();const step=event.key==='ArrowDown'?1:-1;
      const index=selectedChunk?.number===current.number?selectedChunk.index:step>0?-1:current.chunks.length;
      const next=Math.max(0,Math.min(current.chunks.length-1,index+step));
      if(next===index)return;
      selectChunk(current,next);byId('chunks').focus({preventScroll:true})};
    byId('emulateButton').onclick=async()=>{const button=byId('emulateButton');
      const script=byId('batchScript').value;if(!script.trim()){
        byId('emulateStatus').textContent='Enter a batch script';return}
      runningBatch=true;button.disabled=true;byId('emulateStatus').textContent='Emulating batch...';follow=false;
      try{const response=await fetch('/api/emulate-batch',{method:'POST',
          headers:{'Content-Type':'application/json'},body:JSON.stringify({event:selected,script})});
        const result=await response.json();if(!response.ok)throw new Error(result.error||'Batch failed');
        const numbers=result.events||[];const last=numbers.at(-1);
        if(!last)throw new Error(result.error||'No events were created');
        for(let attempt=0;attempt<30&&!events[last-1];attempt++){
          await refresh();if(!events[last-1])await new Promise(resolve=>setTimeout(resolve,100))}
        if(!events[last-1])throw new Error('The new events were not received');
        identityFilter=null;byId('clearIdentity').hidden=true;
        byId('eventSearch').value='';byId('operationFilter').value='all';
        selected=last;render();
        const index=visibleEvents.findIndex(event=>event.number===selected);
        byId('timeline').scrollTop=visibleOffsets[Math.max(0,index-3)]||0;renderTimeline();
        const name=events[last-1].display_id;
        byId('emulateStatus').textContent=result.error?
          'Stopped at '+name+': '+result.error:'Emulated '+numbers.length+' calls at '+name}
      catch(error){byId('emulateStatus').textContent=error.message}
      finally{runningBatch=false;button.disabled=!events[selected-1]?.replay_ready}};
    byId('batchScript').onkeydown=event=>{if(event.key==='Tab'&&!event.shiftKey&&!event.altKey&&
        !event.ctrlKey&&!event.metaKey&&!event.isComposing&&!event.currentTarget.value.trim()){
        event.preventDefault();const editor=event.currentTarget;editor.value=editor.placeholder;
        editor.setSelectionRange(editor.value.length,editor.value.length);return}
      if(event.key!=='Enter'||!event.ctrlKey||event.repeat||
        event.isComposing||event.altKey||event.metaKey||event.shiftKey)return;
      const button=byId('emulateButton');if(button.disabled)return;
      event.preventDefault();button.click()};
    byId('moreLower').onclick=()=>{if(!selectedChunk)return;dumpStart=Math.max(0,dumpStart-1);
      const event=events[selectedChunk.number-1];if(event)showDump(event)};
    byId('moreHigher').onclick=()=>{if(!selectedChunk)return;
      const event=events[selectedChunk.number-1];
      if(event){dumpEnd=Math.min(event.chunks.length-1,dumpEnd+1);showDump(event)}};
    setInterval(refresh,1000);refresh();
    </script></html>
    """.replace("\n    ", "\n").strip()

    @staticmethod
    def start_server(state):
        """Serve the embedded viewer and its state and batch endpoints."""
        if state["server"] is not None:
            return state["url"]
        import http.server
        import threading
        import urllib.parse

        class Handler(http.server.BaseHTTPRequestHandler):
            """Handler for embedded viewer."""

            def do_GET(self): # noqa: V105
                """Serve the viewer, recorded events, and chunk bytes."""
                path, _, query = self.path.partition("?")
                if path == "/":
                    body = GlibcHeapTimelineCommand.html.encode("utf-8")
                    content_type = "text/html; charset=utf-8"
                elif path == "/api/events":
                    after_text = urllib.parse.parse_qs(query).get("after", ["0"])[0]
                    if not after_text.isdecimal():
                        self.send_error(400)
                        return
                    after = int(after_text)
                    payload = {
                        "events": state["events"][after:], "recording": state["enabled"],
                        "deleted": sorted(state["deleted"]), "skip_remaining": state["skip_remaining"],
                        "session": state["session"],
                    }
                    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    content_type = "application/json; charset=utf-8"
                elif path == "/api/chunk":
                    params = urllib.parse.parse_qs(query)
                    try:
                        number = int(params["event"][0])
                        offset = int(params["offset"][0])
                        digest = state["data"][number][offset]
                        compressed, stored = state["blobs"][digest]
                    except (KeyError, IndexError, ValueError):
                        self.send_error(404)
                        return
                    data = stored
                    if compressed:
                        data = zlib.decompress(stored)
                    body = json.dumps({"hex": data.hex()}).encode("ascii")
                    content_type = "application/json; charset=utf-8"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except BrokenPipeError:
                    pass
                return

            def do_POST(self): # noqa: V105
                """Dispatch batch operations to the GDB event loop."""
                if self.path not in ("/api/emulate-batch", "/api/batch/delete"):
                    self.send_error(404)
                    return
                # A page of another site can send a simple request (e.g., text/plain) without a preflight
                if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                    self.send_error(415)
                    return
                try:
                    batch = self.path == "/api/emulate-batch"
                    length = int(self.headers.get("Content-Length", "0"))
                    limit = 1024
                    if batch:
                        limit = 131072
                    if not 0 < length <= limit:
                        raise ValueError("Invalid request size")
                    request = json.loads(self.rfile.read(length))
                    if batch:
                        source_number = int(request["event"])
                        script = request["script"]
                    else:
                        group_id = request["group"]
                    result = {}
                    done = threading.Event()

                    def perform():
                        try:
                            if batch:
                                result.update(GlibcHeapTimelineCommand.emulate_batch(state, source_number, script))
                            else:
                                result["deleted"] = GlibcHeapTimelineCommand.delete_batch(state, group_id)
                        except Exception as e:
                            result["error"] = str(e)
                        finally:
                            done.set()
                        return

                    gdb.post_event(perform)
                    timeout = 60
                    if batch:
                        timeout = 300
                    if not done.wait(timeout):
                        result = {"error": "GDB did not complete the emulation"}
                    status = 409
                    if (batch and "events" in result) or (not batch and "deleted" in result):
                        status = 200
                except (KeyError, ValueError, TypeError, RuntimeError) as e:
                    result = {"error": str(e)}
                    status = 400
                body = json.dumps(result).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except BrokenPipeError:
                    pass
                return

            def log_message(self, format, *args): # noqa: V105
                return

        address = Config.get_gef_setting("heap_timeline.listen_address")
        server = http.server.ThreadingHTTPServer((address, Config.get_gef_setting("heap_timeline.listen_port")), Handler)
        state["server"] = server
        if address in ("0.0.0.0", ""):
            address = "127.0.0.1"
        state["url"] = "http://{:s}:{:d}/".format(address, server.server_port)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return state["url"]

    @staticmethod
    def stop_server(state):
        if state["server"] is None:
            return
        state["server"].shutdown()
        state["server"].server_close()
        state["server"] = None
        state["url"] = None
        return

    @staticmethod
    def stop_recording(state):
        state["enabled"] = False
        for bp in state["breakpoints"] + list(state["returns"]):
            if bp.is_valid():
                bp.delete()
        state["breakpoints"].clear()
        state["returns"].clear()
        state["active"].clear()
        return

    @staticmethod
    def on_exit(event):
        state = GlibcHeapTimelineCommand.states.get(event.inferior)
        if state is not None:
            GlibcHeapTimelineCommand.stop_recording(state)
        return

    @staticmethod
    def on_stop(event):
        if not isinstance(event, gdb.SignalEvent):
            return
        if event.stop_signal not in ("SIGABRT", "SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE"):
            return
        state = GlibcHeapTimelineCommand.get_state()
        if state is None or not state["enabled"] or state["preview_label"] is not None:
            return
        try:
            GlibcHeapTimelineCommand.capture(
                state, event.stop_signal, "observed", "signal", (), None,
            )
        except Exception as e:
            warn("Heap timeline signal capture failed: {!s}".format(e))
        return

    @staticmethod
    def get_state(create=False):
        """Return the timeline state for the selected inferior."""
        inferior = gdb.selected_inferior()
        state = GlibcHeapTimelineCommand.states.get(inferior)
        if state is not None and is_alive() and state["pid"] != inferior.pid:
            GlibcHeapTimelineCommand.stop_recording(state)
            GlibcHeapTimelineCommand.stop_server(state)
            del GlibcHeapTimelineCommand.states[inferior]
            state = None
        if state is None and create:
            state = {
                "inferior": inferior, "pid": inferior.pid, "enabled": False, "skip_remaining": 0,
                "events": [], "serial": 0, "breakpoints": [], "returns": set(),
                "active": set(), "preview_label": None, "preview_parent": None,
                "preview_operation": None, "preview_arguments": (),
                "identity_serial": 0, "server": None, "url": None, "data": {}, "aux_data": {},
                "blobs": {}, "observed_serial": 0,
                "batch_serials": {}, "batch_context": None, "groups": {}, "deleted": set(),
                "latest_observed_by_arena": {}, "pending_event": None,
                "session": "{:x}".format(int.from_bytes(os.urandom(8), "little")),
            }
            GlibcHeapTimelineCommand.states[inferior] = state
        return state

    @staticmethod
    def select_arena(operation, arguments, result):
        """Choose the arena owning an allocator target, or the current thread's arena."""
        arenas = GlibcHeap.get_all_arenas()
        if not arenas:
            return None
        target = None
        if operation in ("malloc", "calloc", "realloc") and result:
            target = result
        elif operation in ("free", "realloc") and arguments and arguments[0]:
            target = arguments[0]
        if target is not None:
            header = target - runtime.current_arch.ptrsize * 2
            for arena in arenas:
                try:
                    regions = GlibcHeapTimelineCommand.heap_regions(arena, arena.top)
                except (OSError, AttributeError, gdb.MemoryError, RuntimeError, TypeError):
                    continue
                if any(region["start"] <= header < region["end"] for region in regions):
                    return arena
        try:
            tls = runtime.current_arch.get_tls()
            if tls is not None:
                page_size = get_pagesize()
                center = tls & ~(page_size - 1)
                endian = "big" if Endian.is_big_endian() else "little"
                best = None
                for page in (center - page_size, center, center + page_size):
                    if page < 0:
                        continue
                    raw = read_memory(page, page_size, safe=True) or b""
                    for arena in arenas:
                        needle = arena.addr.to_bytes(runtime.current_arch.ptrsize, endian)
                        offset = raw.find(needle)
                        while offset >= 0:
                            distance = abs(page + offset - tls)
                            if best is None or distance < best[0]:
                                best = (distance, arena)
                            offset = raw.find(needle, offset + 1)
                if best is not None:
                    return best[1]
        except (gdb.error, OSError, AttributeError, TypeError):
            pass
        return arenas[0]

    @staticmethod
    def heap_regions(arena, top):
        """Find the chunk ranges in a main arena or a chain of heap_info regions."""
        if arena.is_main_arena:
            base = arena.heap_base
            mapping = ProcessMap.lookup(base)
            if mapping is None or mapping.section is None:
                raise OSError("Heap mapping is unavailable")
            start = base
            if runtime.current_arch.ptrsize == 4 and GlibcHeap.HeapInfo.MALLOC_ALIGNMENT() == 0x10:
                start += runtime.current_arch.ptrsize * 2
            return [{"base": base, "start": start, "end": mapping.section.page_end, "top": top}]
        mapping = ProcessMap.lookup(top)
        if mapping is None or mapping.section is None:
            raise OSError("The top chunk mapping is unavailable")
        # heap_for_ptr() aligns down to heap_max_size(), which is HEAP_MAX_SIZE (2 * DEFAULT_MMAP_THRESHOLD_MAX).
        # The mapping start is not used, since adjacent mappings are merged (e.g., 1MB heaps of 32-bit, mmapped chunks).
        if runtime.current_arch.ptrsize == 4:
            heap_max_size = 2 * 512 * 1024
        else:
            heap_max_size = 2 * 4 * 1024 * 1024 * 8
        # 2.35-2.41 use hp_pagesize * 4 instead if glibc.malloc.hugetlb sets hp_pagesize.
        if get_libc_version() >= (2, 35) and get_libc_version() < (2, 42):
            mp = Symbol.resolve_address("mp_")
            if mp is None:
                mp = GlibcHeap.search_for_mp_()
            if mp is not None:
                hp_pagesize = int(GlibcHeap.MallocPar(mp).hp_pagesize)
                if hp_pagesize:
                    heap_max_size = hp_pagesize * 4
        address = top & ~(heap_max_size - 1)
        if not is_valid_addr(address) or int(GlibcHeap.HeapInfo(address).ar_ptr) != arena.addr:
            address = mapping.section.page_start
        regions = []
        seen = set()
        while len(regions) < 256:
            if address in seen:
                raise OSError("heap_info chain contains a loop")
            seen.add(address)
            info = GlibcHeap.HeapInfo(address)
            previous = int(info.prev)
            start = arena.heap_base if previous == 0 else address + info.sizeof
            end = address + int(info.size)
            # qemu-user does not merge the mappings that mprotect made rw one by one, so a heap may be split.
            if int(info.ar_ptr) != arena.addr or not address < start < end or not is_valid_addr(end - 1):
                raise OSError("Invalid heap_info at {:#x}".format(address))
            regions.append({
                "base": address, "start": start, "end": end,
                "top": top if start <= top < end else None
            })
            if previous == 0:
                break
            address = previous
        else:
            raise OSError("heap_info chain is too long")
        if not any(region["top"] is not None for region in regions):
            raise OSError("The top chunk is outside heap_info regions")
        return sorted(regions, key=lambda region: region["start"])

    @staticmethod
    def walk_chunks(start, end, top):
        """Walk one mapped heap region until its top, fencepost, or a corrupt header."""
        chunks = []
        errors = []
        mapping = ProcessMap.lookup(start)
        if mapping is None or mapping.section is None:
            return chunks, ["Heap mapping is unavailable"], start
        limit = min(end, mapping.section.page_end)
        if end > limit:
            errors.append("Heap region exceeds mapped memory")
        if top is not None and not start <= top < limit:
            errors.append("Top chunk is outside the heap mapping")
            top = None
        ptrsize = runtime.current_arch.ptrsize
        alignment = GlibcHeap.HeapInfo.MALLOC_ALIGNMENT()
        minimum = GlibcHeap.HeapInfo.MIN_SIZE()
        endian = "big" if Endian.is_big_endian() else "little"
        address = start
        covered = start
        while address < limit and len(chunks) < 100000:
            header = read_memory(address, ptrsize * 2, safe=True)
            if header is None or len(header) != ptrsize * 2:
                errors.append("Unreadable chunk header at {:#x}".format(address))
                chunks.append({
                    "start_offset": address - start, "size": 0,
                    "used": None, "extra": "Unreadable header", "corrupt": True,
                })
                break
            size = int.from_bytes(header[ptrsize:ptrsize * 2], endian) & ~7
            fencepost = top is None and size == ptrsize * 2 and address + size <= limit
            chunk = {
                "start_offset": address - start, "size": size, "used": True if fencepost else None,
                "extra": "fencepost" if fencepost else "", "corrupt": False,
            }
            reason = None
            if size < minimum and not fencepost:
                reason = "Chunk size is too small"
            elif size % alignment and not fencepost and (address != top or size % ptrsize):
                reason = "Chunk size is not aligned"
            elif address + size > limit:
                reason = "Chunk exceeds the heap mapping"
            elif top is not None and address < top < address + size:
                reason = "Chunk overlaps the top chunk"
            if reason is not None:
                chunk["corrupt"] = True
                chunk["extra"] = reason
                chunk["size_hex"] = "{:#x}".format(size)
                errors.append("{:#x}: {:s}".format(address, reason))
            chunks.append(chunk)
            covered = address + (ptrsize * 2 if reason is not None else size)
            if reason is not None or address == top or fencepost:
                break
            address += size
        if len(chunks) == 100000:
            errors.append("Chunk walk stopped after 100000 entries")
        return chunks, errors, covered

    @staticmethod
    def store_blob(state, data):
        data = bytes(data)
        digest = hashlib.blake2b(data, digest_size=32).digest()
        if digest not in state["blobs"]:
            packed = zlib.compress(data, 1)
            if len(packed) < len(data):
                state["blobs"][digest] = (True, packed)
            else:
                state["blobs"][digest] = (False, data)
        return digest

    @staticmethod
    def make_display_id(state, parent, number):
        """Assign a stable label to an observed or emulated state."""
        if parent is None:
            state["observed_serial"] += 1
            return "#{:02d}".format(state["observed_serial"])
        group = state["batch_context"]
        group["events"].append(number)
        return "{:s}-E{:d}".format(group["id"], group["step"])

    @staticmethod
    def capture(state, label, kind, operation=None, arguments=(), result=None):
        """Capture heap layout, bins, and memory needed for replay."""
        Cache.reset_gef_caches()
        chunks = []
        bins = {}
        errors = []
        heap_base = None
        top = None
        arena = None
        regions = []
        try:
            arena = GlibcHeapTimelineCommand.select_arena(operation, arguments, result)
            if arena is None:
                raise OSError("No glibc arena is available")
            str(arena)
            heap_base = arena.heap_base
            top = arena.top
        except (OSError, AttributeError, gdb.MemoryError, RuntimeError, TypeError):
            errors.append("Cannot read the arena")
        if arena is not None and heap_base is not None and is_valid_addr(heap_base):
            try:
                regions = GlibcHeapTimelineCommand.heap_regions(arena, top)
            except (OSError, AttributeError, gdb.MemoryError, RuntimeError, TypeError) as e:
                errors.append("Cannot locate arena heaps: {!s}".format(e))
        elif heap_base is not None:
            errors.append("Heap base is outside mapped memory")
        if not regions and arena is not None and arena.is_main_arena:
            heap_base = ProcessMap.get_section_base_address("[heap]")
            mapping = ProcessMap.lookup(heap_base) if heap_base is not None else None
            if mapping is not None and mapping.section is not None:
                regions = [{
                    "base": heap_base, "start": heap_base,
                    "end": mapping.section.page_end, "top": top
                }]
        if regions:
            for region in regions:
                walked, walk_errors, covered = GlibcHeapTimelineCommand.walk_chunks(
                    region["start"], region["end"], region["top"],
                )
                region["covered_end"] = covered
                errors.extend(walk_errors)
                for chunk in walked:
                    address = region["start"] + chunk["start_offset"]
                    chunk["start_offset"] = address - heap_base
                    chunk["region_base"] = region["base"]
                chunks.extend(walked)
            chunks.sort(key=lambda chunk: chunk["start_offset"])
            bin_valid = arena is not None
            if arena is not None:
                # In the stop() of a breakpoint, no thread is stopped, and the other threads cannot be read nor execute
                # ExecAsm. Then only the tcache of the selected thread (the caller of the allocator) is used.
                if not gdb.selected_thread().is_stopped():
                    try:
                        tcaches = GlibcHeap.get_selected_thread_tcaches(GlibcHeap.get_all_arenas())
                    except (gdb.error, OSError, AttributeError):
                        tcaches = []
                    if tcaches:
                        _, arena.tcache_override = tcaches[0]
                    else:
                        arena.tcache_override = None
                getters = (
                    ("tcache", arena.get_tcache_list),
                    ("fast", arena.get_fastbins_list),
                    ("unsorted", arena.get_unsortedbin_list),
                    ("small", arena.get_smallbins_list),
                    ("large", arena.get_largebins_list),
                )
                for name, getter in getters:
                    try:
                        groups = getter()
                        bins[name] = {index: tuple(chain) for index, chain in groups.items() if chain}
                        if any(isinstance(value, str) for chains in groups.values() for value in chains):
                            errors.append("{:s} bin chain is corrupted".format(name))
                            bin_valid = False
                    except Exception as e:
                        bins[name] = {0: ("Corrupted: {!s}".format(e),)}
                        errors.append("Cannot read {:s} bins: {!s}".format(name, e))
                        bin_valid = False
            for chunk in chunks:
                address = heap_base + chunk["start_offset"]
                if address == top:
                    chunk["used"] = False
                    chunk["extra"] = "top"
                elif chunk["extra"] == "fencepost":
                    continue
                elif not chunk["corrupt"] and bin_valid:
                    try:
                        current = GlibcHeap.GlibcChunk(arena, address, from_base=True)
                        chunk["used"] = current.is_real_used()
                        chunk["extra"] = ",".join(arena.get_bins_info(current))
                        if "tcache" in chunk["extra"] or "fastbins" in chunk["extra"]:
                            chunk["fd_decoded"] = current.get_fwd_ptr(True)
                    except Exception as e:
                        errors.append("Cannot classify chunk at {:#x}: {!s}".format(address, e))
                        bin_valid = False
        prior_number = None
        if arena is not None:
            prior_number = state["latest_observed_by_arena"].get(arena.addr)
        if kind == "emulated":
            prior_number = state["preview_parent"]
            if prior_number is not None and (
                arena is None or
                state["events"][prior_number - 1]["arena_addr"] != arena.addr
            ):
                prior_number = None
        prior_event = None
        if prior_number is not None:
            prior_event = state["events"][prior_number - 1]
        prior_chunks = {}
        if prior_event is not None and prior_event["heap_base"] is not None:
            prior_chunks = {
                prior_event["heap_base"] + chunk["start_offset"]: chunk for chunk in prior_event["chunks"]
            }
        chunk_data = {}
        aux_data = []
        replay_ready = arena is not None and heap_base is not None and top is not None and bool(regions)
        heap_end = None
        current_chunks = {}
        header_size = runtime.current_arch.ptrsize * 2
        for chunk in chunks:
            offset = chunk["start_offset"]
            address = heap_base + offset
            previous = prior_chunks.get(address)
            if previous is not None and not (previous["used"] is False and chunk["used"] is True):
                chunk["identity"] = previous["identity"]
            else:
                state["identity_serial"] += 1
                chunk["identity"] = state["identity_serial"]
            current_chunks[address] = chunk
            length = max(0, chunk["size"])
            if chunk["corrupt"]:
                length = header_size
            if address == top:
                length = min(length, header_size)
            data = read_memory(address, length, safe=True) or b""
            chunk["captured_size"] = len(data)
            if len(data) != length or chunk["corrupt"]:
                replay_ready = False
            digest = GlibcHeapTimelineCommand.store_blob(state, data)
            chunk["data_hash"] = None
            if data:
                chunk["data_hash"] = digest.hex()
            chunk_data[offset] = digest
            if address == top and not chunk["corrupt"] and chunk["size"] > header_size:
                if arena is not None and arena.is_main_arena:
                    heap_end = address + chunk["size"]
                tail = read_memory(address + header_size, chunk["size"] - header_size, safe=True)
                if tail is None or len(tail) != chunk["size"] - header_size:
                    replay_ready = False
                else:
                    aux_data.append((address + header_size, GlibcHeapTimelineCommand.store_blob(state, tail)))
            elif address == top and not chunk["corrupt"]:
                if arena is not None and arena.is_main_arena:
                    heap_end = address + chunk["size"]
        for region in regions:
            for start, end in ((region["base"], region["start"]), (region["covered_end"], region["end"])):
                if end <= start:
                    continue
                raw = read_memory(start, end - start, safe=True)
                if raw is None or len(raw) != end - start:
                    replay_ready = False
                    continue
                aux_data.append((start, GlibcHeapTimelineCommand.store_blob(state, raw)))
        if arena is not None:
            try:
                main_arena = arena if arena.is_main_arena else GlibcHeap.GlibcArena()
                if not arena.is_main_arena:
                    main_top = main_arena.top
                    heap_end = main_top + GlibcHeap.GlibcChunk(main_arena, main_top, from_base=True).size
                mapping = ProcessMap.lookup(main_arena.addr)
                section = mapping.section if mapping is not None else None
                if section is None or not section.is_writable():
                    replay_ready = False
                else:
                    start = section.page_start if section.size <= 0x100000 else main_arena.addr
                    length = section.size if section.size <= 0x100000 else main_arena.sizeof
                    raw = read_memory(start, length, safe=True)
                    if raw is None or len(raw) != length:
                        replay_ready = False
                    else:
                        aux_data.append((start, GlibcHeapTimelineCommand.store_blob(state, raw)))
                tls = runtime.current_arch.get_tls()
                if tls is None:
                    replay_ready = False
                else:
                    page_size = get_pagesize()
                    center = tls & ~(page_size - 1)
                    arena_bytes = arena.addr.to_bytes(runtime.current_arch.ptrsize, "big" if Endian.is_big_endian() else "little")
                    has_arena = False
                    has_center = False
                    for page in (center - page_size, center, center + page_size):
                        mapping = ProcessMap.lookup(page)
                        section = mapping.section if mapping is not None else None
                        if section is None or not section.is_writable() or page + page_size > section.page_end:
                            continue
                        raw = read_memory(page, page_size, safe=True)
                        if raw is None or len(raw) != page_size:
                            continue
                        aux_data.append((page, GlibcHeapTimelineCommand.store_blob(state, raw)))
                        has_center = has_center or page == center
                        has_arena = has_arena or arena_bytes in raw
                    if not has_center:
                        errors.append("Cannot capture thread-local allocator state")
                        replay_ready = False
                    elif not has_arena:
                        errors.append("Selected thread does not own this arena")
                        replay_ready = False
            except (gdb.error, OSError, AttributeError, TypeError):
                replay_ready = False
        targets = []
        if operation == "free" and arguments and arguments[0]:
            targets.append({"address": arguments[0], "role": "release"})
        if operation in ("malloc", "calloc", "realloc") and result:
            targets.append({"address": result, "role": "alloc"})
        if operation == "realloc" and arguments and arguments[0] and result is not None:
            # A failed realloc returns NULL and keeps the chunk, while realloc(p, 0) frees it and returns NULL.
            if result:
                released = arguments[0] != result
            else:
                released = len(arguments) > 1 and arguments[1] == 0
            if released:
                targets.append({"address": arguments[0], "role": "release"})
        if kind == "emulated" and operation in ("malloc", "calloc", "realloc") and result is None:
            for address, chunk in current_chunks.items():
                previous = prior_chunks.get(address)
                if address != top and chunk["used"] is True and (previous is None or previous["used"] is False):
                    targets.append({"address": address + header_size, "role": "alloc"})
                    break
        for target in targets:
            address = target["address"] - header_size
            chunk = current_chunks.get(address) or prior_chunks.get(address)
            target["identity"] = None
            if chunk is not None:
                target["identity"] = chunk["identity"]
        if heap_end is None:
            replay_ready = False
        state["serial"] += 1
        parent = None
        if kind == "emulated":
            parent = state["preview_parent"]
        display_id = GlibcHeapTimelineCommand.make_display_id(state, parent, state["serial"])
        group = state["batch_context"]
        arena_addr = None
        arena_name = "unknown"
        if arena is not None:
            arena_addr = arena.addr
            arena_name = "{:#x}".format(arena_addr)
            if arena.is_main_arena:
                arena_name = "main_arena"
        event = {
            "number": state["serial"], "label": label, "kind": kind,
            "heap_base": heap_base, "top": top, "chunks": chunks, "bins": bins,
            "arena_addr": arena_addr, "arena_name": arena_name,
            "regions": [{"base": region["base"], "start": region["start"], "end": region["end"]} for region in regions],
            "ptrsize": runtime.current_arch.ptrsize, "endian": "big" if Endian.is_big_endian() else "little",
            "thread_id": Pid.get_tid(),
            "parent": parent, "comparison_parent": prior_number, "error": "\n".join(errors) or None,
            "operation": operation, "result": result, "targets": targets,
            "replay_ready": replay_ready, "heap_end": heap_end,
            "display_id": display_id,
        }
        if group is not None:
            event.update({"group_id": group["id"], "group_parent": group["parent"], "group_step": group["step"]})
        state["data"][event["number"]] = chunk_data
        state["aux_data"][event["number"]] = aux_data
        if kind == "emulated":
            # emulate_from publishes it after correcting the result, since the viewer does not fetch an event again
            state["pending_event"] = event
        else:
            state["events"].append(event)
        if kind == "observed" and arena is not None:
            state["latest_observed_by_arena"][arena.addr] = event["number"]
        return event

    @staticmethod
    def resolve_batch_value(expression, variables, ptrsize):
        """Resolve a batch expression, or defer a value not yet assigned."""
        limit = 1 << (ptrsize * 8)
        compact = re.sub(r"\s+", "", expression)
        tokens = re.findall(r"\$[A-Za-z][A-Za-z0-9_]*|\$[0-9]+|0[xX][0-9a-fA-F]+|[0-9]+|[+-]", compact)
        if not tokens or "".join(tokens) != compact:
            raise ValueError("Invalid expression: {:s}".format(expression))
        value = 0
        sign = 1
        need_value = True
        symbolic = False
        for token in tokens:
            if token in ("+", "-"):
                if need_value:
                    raise ValueError("Invalid expression: {:s}".format(expression))
                sign = 1
                if token == "-":
                    sign = -1
                need_value = True
                continue
            if not need_value:
                raise ValueError("Invalid expression: {:s}".format(expression))
            if token.startswith("$"):
                name = token[1:]
                if name not in variables:
                    raise ValueError("Unknown variable: {:s}".format(token))
                item = variables[name]
            else:
                base = 10
                if token.lower().startswith("0x"):
                    base = 16
                item = int(token, base)
            if item is None:
                symbolic = True
                item = 0
            if not 0 <= item < limit:
                raise ValueError("Expression is out of range: {:s}".format(expression))
            value += sign * item
            need_value = False
        if need_value or (not symbolic and not 0 <= value < limit):
            raise ValueError("Expression is out of range: {:s}".format(expression))
        if symbolic:
            return None
        return value

    @staticmethod
    def emulate_batch(state, source_number, script):
        """Validate and execute a batch from a saved heap state."""
        if not isinstance(script, str) or not 0 < len(script) <= 65536:
            raise ValueError("Enter a batch script of at most 65536 characters")
        if not 1 <= source_number <= len(state["events"]):
            raise ValueError("Unknown timeline event")
        source = state["events"][source_number - 1]
        if source["heap_base"] is None:
            raise ValueError("The selected state has no heap base")
        lengths = {"malloc": 1, "free": 1, "calloc": 2, "realloc": 2}
        statements = []
        for line_number, line in enumerate(script.splitlines(), 1):
            for statement in line.split("//", 1)[0].split(";"):
                statement = statement.strip()
                if not statement:
                    continue
                match = re.fullmatch(
                    r"(?:\$([A-Za-z][A-Za-z0-9_]*|[0-9]+)\s*=\s*)?"
                    r"(malloc|free|calloc|realloc)\s*\(([^()]*)\)", statement,
                )
                if match is None:
                    raise ValueError("Invalid statement on line {:d}: {:s}".format(line_number, statement))
                variable, name, raw_arguments = match.groups()
                expressions = tuple(part.strip() for part in raw_arguments.split(","))
                if len(expressions) != lengths[name] or variable == "heapbase" or (variable and name == "free"):
                    raise ValueError("Invalid assignment or argument count on line {:d}".format(line_number))
                statements.append((line_number, variable, name, expressions))
        if not statements:
            raise ValueError("The batch has no operations")
        known = {"heapbase": source["heap_base"]}
        for statement in statements:
            try:
                for expression in statement[3]:
                    GlibcHeapTimelineCommand.resolve_batch_value(expression, known, source["ptrsize"])
            except ValueError as e:
                raise ValueError("Line {:d}: {!s}".format(statement[0], e)) from e
            if statement[1]:
                known[statement[1]] = None
        if state["batch_context"] is not None:
            raise RuntimeError("Another batch is active")
        group_number = state["batch_serials"].get(source_number, 0) + 1
        group = {
            "id": "{:s}-B{:d}".format(source["display_id"], group_number),
            "parent": source_number, "events": [], "step": 0,
        }
        state["batch_serials"][source_number] = group_number
        state["groups"][group["id"]] = group
        state["batch_context"] = group
        variables = {"heapbase": source["heap_base"]}
        created = []
        current = source_number
        try:
            for line_number, variable, name, expressions in statements:
                try:
                    arguments = []
                    for value in expressions:
                        arguments.append(GlibcHeapTimelineCommand.resolve_batch_value(value, variables, source["ptrsize"]))
                    arguments = tuple(arguments)
                    group["step"] += 1
                    event = GlibcHeapTimelineCommand.emulate_from(state, current, name, arguments, variable)
                except Exception as e:
                    message = "Line {:d}: {!s}".format(line_number, e)
                    if created:
                        return {"events": created, "error": message}
                    raise ValueError(message) from e
                created.append(event["number"])
                if event["kind"] == "failed":
                    return {"events": created, "error": "Line {:d}: {:s}".format(line_number, event["error"])}
                if variable:
                    if event["result"] is None:
                        return {"events": created, "error": "Line {:d}: Return value unavailable".format(line_number)}
                    variables[variable] = event["result"]
                current = event["number"]
            return {"events": created}
        finally:
            state["batch_context"] = None
            if not group["events"]:
                del state["groups"][group["id"]]
                state["batch_serials"][source_number] -= 1

    @staticmethod
    def delete_batch(state, group_id):
        """Remove a batch and descendants, then release unused snapshots."""
        group = state["groups"].get(group_id)
        if group is None or group.get("deleted"):
            raise ValueError("Unknown batch")
        children = {}
        for event in state["events"]:
            if event["parent"] is not None and not event.get("deleted"):
                children.setdefault(event["parent"], []).append(event["number"])
        removed = set()
        pending = list(group["events"])
        while pending:
            number = pending.pop()
            if number in removed:
                continue
            removed.add(number)
            pending.extend(children.get(number, ()))
        for number in removed:
            event = state["events"][number - 1]
            event.update({"deleted": True, "chunks": [], "bins": {}, "targets": [], "replay_ready": False})
            state["data"].pop(number, None)
            state["aux_data"].pop(number, None)
            child_group = state["groups"].get(event.get("group_id"))
            if child_group is not None:
                child_group["deleted"] = True
        state["deleted"].update(removed)
        used = set()
        for data in state["data"].values():
            used.update(data.values())
        for data in state["aux_data"].values():
            used.update(digest for _, digest in data)
        for digest in tuple(state["blobs"]):
            if digest not in used:
                del state["blobs"][digest]
        return sorted(removed)

    @staticmethod
    def emulate_from(state, source_number, name, arguments, assignment=None):
        """Replay one allocator call from a snapshot and restore live memory."""
        from gef.commands.memory.patch import PatchCommand
        if not is_alive() or gdb.selected_inferior() != state["inferior"]:
            raise RuntimeError("The recorded process is not stopped")
        thread = gdb.selected_thread()
        if thread is None or not thread.is_stopped():
            raise RuntimeError("Stop the selected thread before emulating")
        if state["preview_label"] is not None:
            raise RuntimeError("Another emulation is active")
        lengths = {"malloc": 1, "free": 1, "calloc": 2, "realloc": 2}
        if name not in lengths or len(arguments) != lengths[name]:
            raise ValueError("Specify a supported operation and its arguments")
        if not 1 <= source_number <= len(state["events"]):
            raise ValueError("Unknown timeline event")
        source = state["events"][source_number - 1]
        if source["thread_id"] != Pid.get_tid():
            raise RuntimeError("Select the thread that recorded this state before emulating")
        header_size = source["ptrsize"] * 2
        if any(not 0 <= value < 1 << (source["ptrsize"] * 8) for value in arguments):
            raise ValueError("Argument exceeds the pointer width")
        if not source["replay_ready"]:
            raise RuntimeError("This state has no complete allocator snapshot")
        segments = list(state["aux_data"][source_number])
        segments.extend(
            (source["heap_base"] + offset, digest)
            for offset, digest in state["data"][source_number].items()
        )
        patches = []
        tag = PatchCommand.PatchInfo.get_unique_tag()
        # the temporary patches clear the redo history, so restore it after reverting them
        redo_history = PatchCommand.redo_history[:]
        try:
            for address, digest in segments:
                compressed, stored = state["blobs"][digest]
                data = stored
                if compressed:
                    data = zlib.decompress(stored)
                if not data:
                    continue
                mapping = ProcessMap.lookup(address)
                section = None
                if mapping is not None:
                    section = mapping.section
                if section is None or not section.is_writable() or address + len(data) > section.page_end:
                    raise RuntimeError("Snapshot memory is no longer writable at {:#x}".format(address))
                current = read_memory(address, len(data), safe=True)
                if current is None or len(current) != len(data):
                    raise RuntimeError("Cannot read current memory at {:#x}".format(address))
                if bytes(current) == data:
                    continue
                patch = PatchCommand.PatchInfo(address, data, tag=tag)
                patch.patch(silent=True)
                patches.append(patch)
            values = ["{:#x}".format(value) for value in arguments]
            label = "{:s}({:s})".format(name, ", ".join(values))
            if assignment:
                label = "${:s} = {:s}".format(assignment, label)
            state["preview_parent"] = source_number
            state["preview_label"] = label
            state["preview_operation"] = name
            state["preview_arguments"] = tuple(arguments)
            command = "heap try-{:s} -B {:#x} -c {:s} {:s}".format(
                name, source["heap_end"], GefUtil.quote_gdb_argument("heap timeline mark"), " ".join(values),
            )
            state["pending_event"] = None
            try:
                output = gdb.execute(command, to_string=True)
            except gdb.error as e:
                output = str(e)
            # `heap timeline mark` of the command keeps the event in pending_event, and it is published after the result
            # is corrected below, since the viewer does not fetch an event again.
            event = state["pending_event"]
            state["pending_event"] = None
            if event is not None:
                if name != "free":
                    match = re.search(r"{:s} succeeded: (0x[0-9a-fA-F]+)".format(name), Color.remove_color(output))
                    if match:
                        result = int(match.group(1), 16)
                        event["result"] = result
                        event["label"] += " -> {:#x}".format(result)
                        event["targets"] = [target for target in event["targets"] if target["role"] != "alloc"]
                        targets = []
                        if result:
                            targets.append((result, "alloc"))
                        if name == "realloc" and arguments[0] and arguments[0] != result:
                            targets.append((arguments[0], "release"))
                        for address, role in targets:
                            if any(target["address"] == address and target["role"] == role for target in event["targets"]):
                                continue
                            chunk = None
                            if event["heap_base"] is not None:
                                offset = address - header_size - event["heap_base"]
                                chunk = next((chunk for chunk in event["chunks"] if chunk["start_offset"] == offset), None)
                            if chunk is None and source["heap_base"] is not None:
                                offset = address - header_size - source["heap_base"]
                                chunk = next((chunk for chunk in source["chunks"] if chunk["start_offset"] == offset), None)
                            identity = None
                            if chunk is not None:
                                identity = chunk["identity"]
                            event["targets"].append({"address": address, "role": role, "identity": identity})
                state["events"].append(event)
                return event
            state["serial"] += 1
            failed = dict(source)
            display_id = GlibcHeapTimelineCommand.make_display_id(state, source_number, state["serial"])
            group = state["batch_context"]
            for key in ("group_id", "group_parent", "group_step"):
                failed.pop(key, None)
            failed.update({
                "number": state["serial"], "label": label, "kind": "failed",
                "parent": source_number, "comparison_parent": source_number,
                "operation": name,
                "result": None, "targets": [],
                "error": Color.remove_color(output).strip() or "Emulation did not complete",
                "display_id": display_id,
            })
            if group is not None:
                failed.update({"group_id": group["id"], "group_parent": group["parent"], "group_step": group["step"]})
            state["data"][failed["number"]] = state["data"][source_number]
            state["aux_data"][failed["number"]] = state["aux_data"][source_number]
            state["events"].append(failed)
            return failed
        finally:
            state["pending_event"] = None
            state["preview_label"] = None
            state["preview_parent"] = None
            state["preview_operation"] = None
            state["preview_arguments"] = ()
            rollback_error = None
            for patch in reversed(patches):
                try:
                    patch.revert(silent=True)
                except Exception as e:
                    rollback_error = e
            if rollback_error is None:
                PatchCommand.redo_history[:] = redo_history
            Cache.reset_gef_caches()
            if rollback_error is not None:
                raise RuntimeError("Cannot restore current memory: {!s}".format(rollback_error))

    @parse_args
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        """Control recording and capture manual timeline marks."""
        action = args.action
        values = args.values
        if args.skip < 0:
            err("--skip must be non-negative")
            return
        if args.skip and action != "start":
            err("--skip is only available for start")
            return
        state = self.get_state()
        if action in ("start", "mark"):
            if not is_alive() or not (is_x86() or is_arm()):
                err("A running x86_32, x86_64, ARM32, or ARM64 process is required")
                return
        if action == "clear":
            if state is not None:
                self.stop_recording(state)
                self.stop_server(state)
                del self.states[state["inferior"]]
            info("Heap timeline cleared")
            return
        if action == "stop":
            if state is not None:
                self.stop_recording(state)
                info("Recording stopped. Viewer: {:s}".format(state["url"]))
            return
        if action == "status":
            if state is None or state["url"] is None:
                err("No heap timeline is available")
                return
            info("Viewer: {:s}  Events: {:d}".format(state["url"], len(state["events"])))
            return
        if action == "start":
            if values or (state is not None and state["enabled"]):
                err("Invalid arguments or recording is already active")
                return
            addresses = {}
            for name in ("malloc", "free", "calloc", "realloc"):
                address = Symbol.resolve_address(name)
                if address is None:
                    err("Cannot resolve {:s}".format(name))
                    return
                addresses[name] = address
            if addresses["malloc"] != Symbol.resolve_address("__libc_malloc"):
                err("The process must use glibc malloc")
                return
            if state is None:
                state = self.get_state(create=True)
            state["skip_remaining"] = args.skip
            baseline = self.capture(state, "baseline", "observed", "baseline")
            if baseline is None:
                return
            try:
                for name, address in addresses.items():
                    state["breakpoints"].append(GlibcHeapTimelineEntryBreakpoint(name, address, state))
            except Exception as e:
                self.stop_recording(state)
                err("Cannot set breakpoints: {!s}".format(e))
                return
            state["enabled"] = True
            try:
                url = self.start_server(state)
            except OSError as e:
                # Recording without the viewer cannot be seen (stop and status use the url)
                self.stop_recording(state)
                del self.states[state["inferior"]]
                err("Cannot start the viewer: {!s}".format(e))
                return
            if not self.exit_hook_installed:
                EventHooking.gef_on_exit_hook(self.on_exit)
                GlibcHeapTimelineCommand.exit_hook_installed = True
            if not self.stop_hook_installed:
                EventHooking.gef_on_stop_hook(self.on_stop)
                GlibcHeapTimelineCommand.stop_hook_installed = True
            info("Heap timeline started. Baseline [{:d}], viewer: {:s}".format(baseline["number"], url))
            if self.from_tty and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                import webbrowser
                webbrowser.open(url, new=2)
            return
        if state is None:
            err("No heap timeline is available")
            return
        if action == "mark":
            if len(values) > 1:
                err("mark accepts at most one label")
                return
            label = "manual"
            if values:
                label = values[0]
            kind = "observed"
            operation = "mark"
            arguments = ()
            if state["preview_label"] is not None:
                label = state["preview_label"]
                kind = "emulated"
                operation = state["preview_operation"]
                arguments = state["preview_arguments"]
            event = self.capture(state, label, kind, operation, arguments)
            if event is not None:
                info("Event [{:d}] recorded".format(event["number"]))
            return
        return


@register_command
class GlibcHeapSnapshotCommand(GenericCommand):
    """Take a snapshot of heap."""

    _cmdline_ = "heap snapshot"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("--all", action="store_true", help="dump all arenas.")
    _syntax_ = parser.format_help()

    last_dumped_filepaths = {} # arena address -> the last snapshot, the default of heap snapshot-compare

    @staticmethod
    def dump_heap(arena, metadata_only=False):
        raw = b""
        if not metadata_only:
            try:
                section = ProcessMap.lookup(arena.heap_base).section
                region_size = section.page_end - arena.heap_base
            except Exception:
                err("Failed to get memory range")
                return None

            raw = read_memory(arena.heap_base, region_size, safe=True)
            if raw is None:
                err("Failed to dump memory")
                return None

            # heap snapshot-compare needs top in the dump. It may be outside of it, e.g., when a thread arena
            # has a new heap below heap_base, or top is corrupted.
            if not 0 <= arena.top - arena.heap_base <= len(raw):
                err("The top chunk {:#x} is outside the dumped range {:#x}-{:#x}".format(
                    arena.top, arena.heap_base, arena.heap_base + len(raw),
                ))
                return None

        # info
        try:
            heap_base = arena.heap_base
            dump_start = heap_base
            if arena.is_main_arena:
                if runtime.current_arch.ptrsize == 4 and GlibcHeap.HeapInfo.MALLOC_ALIGNMENT() == 0x10:
                    dump_start += 8

            info = {
                "heap_base": arena.heap_base,
                "dump_start": dump_start,
                "top": arena.top,
                "ptrsize": runtime.current_arch.ptrsize,
                "endian": Endian.endian_str(),
                "arena": arena.addr,
            }

            chunks = []
            current_chunk = GlibcHeap.GlibcChunk(arena, dump_start, from_base=True)
            while True:
                """
                0x555555fa9500|+0x00000: 0x0000000000000020 0x0000000000000041  <- start_offset
                0x555555fa9510|+0x00010: 0x726f7272652d736c 0x2d746f6e6e61632d
                0x555555fa9520|+0x00020: 0x7269642d6e65706f 0x622d79726f746365
                0x555555fa9530|+0x00030: 0x72637365642d6461 0x696c2f726f747069  <- end_offset
                """
                # before reading the size, since a chunk after top may be unreadable
                if current_chunk.chunk_base_address > arena.top:
                    break
                start_offset = current_chunk.chunk_base_address - heap_base
                chunks.append({
                    "start_offset": start_offset,
                    "size": current_chunk.size,
                    "end_offset": start_offset + current_chunk.size - (runtime.current_arch.ptrsize * 2),
                    "used": current_chunk.is_real_used(),
                    "extra": "",
                })
                if current_chunk.size == 0:
                    break
                chunks[-1]["extra"] = ",".join(arena.get_bins_info(current_chunk))
                if current_chunk.chunk_base_address == arena.top:
                    break

                next_chunk = current_chunk.get_next_chunk()
                if next_chunk is None:
                    break
                if not is_valid_addr(next_chunk.address):
                    break
                current_chunk = next_chunk

            info["chunks"] = chunks
        except Exception as e:
            err("Failed to parse the chunks: {!s}".format(e))
            return None

        return raw, info

    @staticmethod
    def take_snapshot(arena, arena_name):
        ret = GlibcHeapSnapshotCommand.dump_heap(arena)
        if ret is None:
            return None
        raw, info = ret

        raw_fd, raw_filepath = GefUtil.mkstemp(
            prefix="heap-ss-{:s}".format(arena_name),
            dt=datetime.datetime.now().strftime("%H%M%S"),
            suffix=".raw",
        )
        os.fdopen(raw_fd, "wb").write(raw)

        # GEF_TEMP_DIR has no sticky bit, so a link put by another user must not be followed.
        base, _ = os.path.splitext(raw_filepath)
        try:
            json_fd = os.open(base + ".json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as e:
            err("Failed to create {:s}.json: {!s}".format(base, e))
            return None
        with os.fdopen(json_fd, "w") as f:
            json.dump(info, f)

        GlibcHeapSnapshotCommand.last_dumped_filepaths[arena.addr] = raw_filepath
        return raw_filepath

    @staticmethod
    def read_snapshot(filepath):
        if os.path.basename(filepath) == filepath:
            filepath = os.path.join(GEF_TEMP_DIR, filepath)

        base, _ = os.path.splitext(filepath)
        raw_path = base + ".raw"
        json_path = base + ".json"

        if not os.path.isfile(raw_path):
            err("Invalid file path (.raw)")
            return None
        if not os.path.isfile(json_path):
            err("Invalid file path (.json)")
            return None

        try:
            with open(raw_path, "rb") as file:
                raw = file.read()
        except OSError as e:
            err("Cannot read snapshot {:s}: {:s}".format(raw_path, str(e)))
            return None
        if not raw:
            err("Invalid file path (.raw)")
            return None
        try:
            with open(json_path) as file:
                info = json.load(file)
        except (OSError, ValueError) as e:
            err("Cannot read snapshot {:s}: {:s}".format(json_path, str(e)))
            return None
        return raw, info

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # parse arena
        arena = GlibcHeap.get_arena(args.arena_addr)

        if arena is None:
            err("No valid arena")
            return

        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        all_arenas = GlibcHeap.get_all_arenas()
        if args.all:
            arenas = all_arenas
        else:
            arenas = [arena]

        # doit
        # The file name has the number of the arena (as -a takes), or the address if it is not in the list.
        arena_addrs = [a.addr for a in all_arenas]
        for arena in arenas:
            if arena.addr in arena_addrs:
                arena_name = "arena{:d}".format(arena_addrs.index(arena.addr))
            else:
                arena_name = "arena-{:#x}".format(arena.addr)
            path = self.take_snapshot(arena, arena_name)
            if path:
                info("Snapshot successful: {:s}".format(path))
        return



@register_command
class GlibcHeapSnapshotCompareCommand(GenericCommand, BufferingOutput):
    """Compare current heap with a previously saved heap-snapshot."""

    _cmdline_ = "heap snapshot-compare"
    _category_ = "05-a. Heap - Glibc"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", "--arena-addr", type=AddressUtil.parse_address,
                        help="the address or number to interpret as an arena. (default: main_arena)")
    parser.add_argument("file_path", metavar="FILE_PATH", nargs="?",
                        help="the filepath to compare (default: last dumped file).")
    parser.add_argument("file_path2", metavar="FILE_PATH2", nargs="?", help="the filepath to compare.")
    parser.add_argument("-e", "--extra", action="store_true", help="display extra chunk info.")
    parser.add_argument("-f", "--full", action="store_true", help="display after `top` chunk.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} /path/to/snapshot1                     # compare the current memory and file1",
        "{0:s} /path/to/snapshot1 /path/to/snapshot2  # compare file1 and file2",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Please specify the file obtained by the `heap snapshot` command.",
        "Usually, it is saved in /tmp/gef/heap-snashot-arenaN-...",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_FILENAME)
        return

    class LightRangeDict:
        DEFAULT_UNSET = object()

        def __init__(self):
            self.starts = []
            self.items = []
            self.default = self.DEFAULT_UNSET
            return

        def add(self, start, stop, value):
            if not (start < stop):
                raise ValueError("start must be < stop")

            i = bisect.bisect_left(self.starts, start)

            if 0 < i and start < self.items[i - 1][1]:
                raise ValueError("overlapping range")

            if i < len(self.items) and self.items[i][0] < stop:
                raise ValueError("overlapping range")

            self.starts.insert(i, start)
            self.items.insert(i, (start, stop, value))
            return None

        def __getitem__(self, key):
            i = bisect.bisect_right(self.starts, key) - 1
            if 0 <= i:
                start, stop, value = self.items[i]
                if key < stop:
                    return value
            if self.default is not self.DEFAULT_UNSET:
                return self.default
            raise KeyError(key)

        def setdefault(self, default):
            self.default = default
            return

    def compare(self, raw1, info1, raw2, info2):
        ptrsize = self.compare_ptrsize
        double_ptrsize = ptrsize * 2
        hex_width = double_ptrsize + 2

        if self.args.full:
            max_size = max(len(raw1), len(raw2))
        else:
            max_size = max(
                info1["top"] + double_ptrsize - info1["heap_base"],
                info2["top"] + double_ptrsize - info2["heap_base"],
            )

        # the widths of the columns, shared by the legend, the lines and the extra lines
        if self.use_current:
            addr_width = AddressUtil.get_format_address_width() # the same as str(Address)
        else:
            addr_width = hex_width
        offset_width = max(8, len("{:+#x}".format(max_size)))
        line_width = max(6, len("{:+d}".format(max_size // double_ptrsize)))

        # legend
        fwidth = hex_width * 2 + 7 + double_ptrsize
        fmt = " {:{:d}s} {:{:d}s} {:{:d}s}  {:{:d}s} {:{:d}s}"
        legend = [
            "Address", addr_width, "Offset", offset_width, "Line", line_width,
            self.file_path1, fwidth, self.file_path2, fwidth,
        ]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        color_dict = {
            # same, is_size, is_underline, is_used
            (True, True, True, True): "underline magenta",
            (True, True, True, False): "underline magenta",
            (True, True, False, True): "magenta",
            (True, True, False, False): "magenta",
            (True, False, True, True): "underline graphite",
            (True, False, True, False): "underline",
            (True, False, False, True): "graphite",
            (True, False, False, False): "",
            (False, True, True, True): "bold underline magenta",
            (False, True, True, False): "bold underline magenta",
            (False, True, False, True): "bold magenta",
            (False, True, False, False): "bold magenta",
            (False, False, True, True): "bold underline graphite",
            (False, False, True, False): "bold underline",
            (False, False, False, True): "bold graphite",
            (False, False, False, False): "bold",
        }

        start_offset_list1 = {c["start_offset"] for c in info1["chunks"]}
        start_offset_list2 = {c["start_offset"] for c in info2["chunks"]}
        end_offset_list1 = {c["end_offset"] for c in info1["chunks"] if c["size"] != 0}
        end_offset_list2 = {c["end_offset"] for c in info2["chunks"] if c["size"] != 0}
        if self.args.extra:
            prefix_blank = " " * (addr_width + offset_width + line_width + 4)
            extra_dict1 = {c["start_offset"]: c["extra"] for c in info1["chunks"]}
            extra_dict2 = {c["start_offset"]: c["extra"] for c in info2["chunks"]}

        used_dict1 = self.LightRangeDict()
        used_dict1.setdefault(False)
        used_dict2 = self.LightRangeDict()
        used_dict2.setdefault(False)
        for index, (info, used_dict) in enumerate(((info1, used_dict1), (info2, used_dict2)), 1):
            for ch in info["chunks"]:
                if ch["size"] == 0:
                    self.warn_add_out("Snapshot {:d}: zero-size chunk at {:#x} (offset {:+#x}); heap walk stopped".format(
                        index, info["heap_base"] + ch["start_offset"], ch["start_offset"],
                    ))
                    continue
                used_dict.add(ch["start_offset"], ch["start_offset"] + ch["size"], ch["used"])

        if self.compare_endian == "little":
            fmt = "<"
        else:
            fmt = ">"
        fmt += AddressUtil.pack_str(ptrsize)

        # process block
        for pos in ProgressBar(range(0, max_size, double_ptrsize), disable=self.args.quiet):
            # skip or not
            raw16_1 = raw1[pos : pos + double_ptrsize]
            raw16_2 = raw2[pos : pos + double_ptrsize]

            # coloring
            hex_1 = []
            hex_2 = []
            ascii_1 = []
            ascii_2 = []
            is_line_same = True

            # unpack
            values1 = [struct.unpack(fmt, raw16_1[i:i + ptrsize])[0] for i in range(0, len(raw16_1) - ptrsize + 1, ptrsize)]
            values2 = [struct.unpack(fmt, raw16_2[i:i + ptrsize])[0] for i in range(0, len(raw16_2) - ptrsize + 1, ptrsize)]

            # check size, underline, used
            is_size1 = pos in start_offset_list1
            is_size2 = pos in start_offset_list2
            is_underline1 = pos in end_offset_list1
            is_underline2 = pos in end_offset_list2
            is_used1 = used_dict1[pos]
            is_used2 = used_dict2[pos]

            # cmp
            for i in range(2):
                try:
                    v1 = values1[i]
                    h1 = "{:#0{:d}x}".format(v1, hex_width)
                    a1 = GefUtil.bytes_to_ascii(raw16_1[i * ptrsize : (i + 1) * ptrsize])
                except IndexError:
                    v1 = None
                    h1 = " " * hex_width
                    a1 = " " * ptrsize
                try:
                    v2 = values2[i]
                    h2 = "{:#0{:d}x}".format(v2, hex_width)
                    a2 = GefUtil.bytes_to_ascii(raw16_2[i * ptrsize : (i + 1) * ptrsize])
                except IndexError:
                    v2 = None
                    h2 = " " * hex_width
                    a2 = " " * ptrsize

                # element coloring
                is_same = v1 == v2
                is_line_same &= is_same
                is_size1_e = is_size1 & (i == 1)
                is_size2_e = is_size2 & (i == 1)
                hex_1.append(Color.colorify(h1, color_dict[is_same, is_size1_e, is_underline1, is_used1]))
                ascii_1.append(Color.colorify(a1, color_dict[is_same, is_size1_e, is_underline1, is_used1]))
                hex_2.append(Color.colorify(h2, color_dict[is_same, is_size2_e, is_underline2, is_used2]))
                ascii_2.append(Color.colorify(a2, color_dict[is_same, is_size2_e, is_underline2, is_used2]))

            # blank coloring
            sep1 = Color.colorify(" ", color_dict[True, False, is_underline1, is_used1])
            sep2 = Color.colorify(" ", color_dict[True, False, is_underline2, is_used2])
            hex_1_joined = sep1.join(hex_1)
            hex_2_joined = sep2.join(hex_2)
            ascii_1_joined = sep1.join(ascii_1)
            ascii_2_joined = sep2.join(ascii_2)

            if self.args.extra:
                # make extra line
                extra1 = extra_dict1.get(pos, "")
                extra2 = extra_dict2.get(pos, "")
                if extra1 or extra2:
                    line = "{:s} {:{:d}s} {:{:d}s}".format(prefix_blank, extra1, fwidth, extra2, fwidth)
                    self.out.append(line.rstrip())

            # make line
            if self.use_current:
                addr = ProcessMap.lookup(info1["heap_base"] + pos)
            else:
                # the address of another process is not colored by the current memory map
                addr = "{:#0{:d}x}".format(info1["heap_base"] + pos, addr_width)
            if is_line_same:
                line_prefix = " "
            else:
                line_prefix = "+"
            line = "{:s}{!s}|{:+#0{:d}x}|{:+0{:d}d}: {:s} | {:s} | {:s} | {:s} |".format(
                line_prefix,
                addr, pos, offset_width, pos // double_ptrsize, line_width,
                hex_1_joined, ascii_1_joined,
                hex_2_joined, ascii_2_joined,
            )
            self.out.append(line)
        return

    def compare_snapshots(self, ret1, file_path1, ret2, file_path2, use_current):
        if ret1 is None or ret2 is None:
            return
        raw1, info1 = ret1
        raw2, info2 = ret2
        formats = []
        for raw, info in ((raw1, info1), (raw2, info2)):
            if not isinstance(info, dict):
                err("Invalid snapshot metadata")
                return
            try:
                ptrsize = info.get("ptrsize")
                if ptrsize is None:
                    chunk = info["chunks"][0]
                    width = chunk["start_offset"] + chunk["size"] - chunk["end_offset"]
                    if width % 2 == 0:
                        ptrsize = width // 2
                    else:
                        ptrsize = None
                endian = info.get("endian")
                if endian is None and ptrsize in (4, 8):
                    # A snapshot before 2026-11-03 has no endian, so take the one that reads the size of the first chunk.
                    chunk = info["chunks"][0]
                    field = raw[chunk["start_offset"] + ptrsize:chunk["start_offset"] + ptrsize * 2]
                    for candidate in ["little", "big"]:
                        if len(field) == ptrsize and (int.from_bytes(field, candidate) & ~0b111) == chunk["size"]:
                            endian = candidate
                            break
                chunks = info["chunks"]
                if (
                    ptrsize not in (4, 8) or endian not in ("little", "big")
                    or type(info["heap_base"]) is not int or type(info["top"]) is not int
                    or not 0 <= info["top"] - info["heap_base"] <= len(raw)
                    or not isinstance(chunks, list)
                ):
                    raise ValueError
                for chunk in chunks:
                    if (
                        not isinstance(chunk, dict)
                        or any(type(chunk[key]) is not int for key in ("start_offset", "end_offset", "size"))
                        or type(chunk["used"]) is not bool or not isinstance(chunk["extra"], str)
                        or chunk["start_offset"] < 0 or chunk["size"] < 0
                    ):
                        raise ValueError
            except (KeyError, IndexError, TypeError, ValueError):
                err("Invalid snapshot metadata")
                return
            formats.append((ptrsize, endian))
        if formats[0] != formats[1]:
            err("Snapshot architecture mismatch")
            return
        self.compare_ptrsize, self.compare_endian = formats[0]
        if use_current:
            # only the current memory needs to match the process (two files are compared with each other)
            if self.compare_ptrsize != runtime.current_arch.ptrsize or self.compare_endian != Endian.endian_str():
                err("Snapshot architecture mismatch with the current process")
                return
        if len(raw1) % self.compare_ptrsize or len(raw2) % self.compare_ptrsize:
            err("Invalid snapshot size")
            return

        # doit
        self.out = []
        self.use_current = use_current
        self.file_path1 = file_path1
        self.file_path2 = file_path2
        try:
            self.compare(memoryview(raw1), info1, memoryview(raw2), info2)
        except (KeyError, TypeError, ValueError):
            err("Invalid snapshot metadata")
            return
        self.print_output(check_terminal_size=True)
        return

    @parse_args
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.file_path is not None and args.file_path2 is not None:
            ret1 = GlibcHeapSnapshotCommand.read_snapshot(self.args.file_path)
            ret2 = GlibcHeapSnapshotCommand.read_snapshot(self.args.file_path2)
            file_path1 = os.path.basename(self.args.file_path)
            file_path2 = os.path.basename(self.args.file_path2)
            use_current = False
        else:
            if not is_alive():
                warn("No debugging session active")
                return
            if is_qemu_system() or is_kgdb() or is_vmware() or is_wine():
                warn("This command is not supported in the current GDB mode")
                return
            if runtime.current_arch is None:
                err("Unsupported architecture")
                return
            # parse arena
            arena = GlibcHeap.get_arena(args.arena_addr)

            if arena is None:
                err("No valid arena")
                return

            if arena.heap_base is None or not is_valid_addr(arena.heap_base):
                err("Heap is not initialized")
                return

            ret1 = GlibcHeapSnapshotCommand.dump_heap(arena)
            file_path1 = "Current memory"
            use_current = True

            if args.file_path is None:
                # the last snapshot of the same arena (not of the last arena of --all)
                last_dumped_filepath = GlibcHeapSnapshotCommand.last_dumped_filepaths.get(arena.addr)
                if last_dumped_filepath is None:
                    err("Invalid filepath")
                    return
                ret2 = GlibcHeapSnapshotCommand.read_snapshot(last_dumped_filepath)
                file_path2 = os.path.basename(last_dumped_filepath)
            else:
                ret2 = GlibcHeapSnapshotCommand.read_snapshot(self.args.file_path)
                file_path2 = os.path.basename(self.args.file_path)

        self.compare_snapshots(ret1, file_path1, ret2, file_path2, use_current)
        return



class TraceMallocBreakpoint(gdb.Breakpoint):
    """Track allocations for malloc() etc."""

    def __init__(self, name, loc, output_filename):
        super().__init__("*{:#x}".format(loc.value), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.loc = loc
        self.output_filename = output_filename
        GlibcHeapTracerCommand.add_breakpoint(self)
        return

    def check_nested(self):
        tid = Pid.get_tid()
        for bp in gdb.breakpoints():
            try:
                if bp.__class__.__name__ in ["TraceMallocRetBreakpoint", "TraceReallocRetBreakpoint"]:
                    if bp.traced_inferior == self.traced_inferior and tid == bp.tid:
                        if bp.enabled:
                            return True
            except Exception:
                pass
        return False

    def stop(self):
        if gdb.selected_inferior() != self.traced_inferior:
            return False

        Cache.reset_gef_caches()

        # fast return if nested break
        if self.check_nested():
            return False

        # set bp to return address
        if self.name in ["malloc", "valloc", "pvalloc"]:
            _, size = runtime.current_arch.get_ith_parameter(0)
            nmemb = 1
            memptr = None
            alignment = None
        elif self.name == "calloc":
            _, nmemb = runtime.current_arch.get_ith_parameter(0)
            _, size = runtime.current_arch.get_ith_parameter(1)
            memptr = None
            alignment = None
        elif self.name in ["aligned_alloc", "memalign", "aligned_alloc/memalign"]:
            _, alignment = runtime.current_arch.get_ith_parameter(0)
            _, size = runtime.current_arch.get_ith_parameter(1)
            nmemb = 1
            memptr = None
        elif self.name == "posix_memalign":
            _, memptr = runtime.current_arch.get_ith_parameter(0)
            _, alignment = runtime.current_arch.get_ith_parameter(1)
            _, size = runtime.current_arch.get_ith_parameter(2)
            nmemb = 1

        TraceMallocRetBreakpoint(self.name, nmemb, size, memptr, alignment, self.output_filename)
        return False



class TraceMallocRetBreakpoint(gdb.Breakpoint):
    """Internal breakpoint to retrieve the return value of malloc() etc."""

    def __init__(self, name, nmemb, size, memptr, alignment, output_filename):
        ret_addr = GlibcHeapTracerCommand.get_return_address()
        super().__init__("*{:#x}".format(ret_addr), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.nmemb = nmemb
        self.size = size
        self.memptr = memptr
        self.alignment = alignment
        self.output_filename = output_filename
        self.tid = Pid.get_tid()
        GlibcHeapTracerCommand.clear_disabled_breakpoints()
        GlibcHeapTracerCommand.add_breakpoint(self)
        return

    def search_allocated_index(self, addr):
        for idx, (_action_index, allocated, _size) in enumerate(self.state["allocated"]):
            if allocated.value == addr.value:
                return idx
        return None

    def search_freed_index(self, addr):
        for idx, (_action_index, freed, _size) in enumerate(self.state["freed"]):
            if freed.value == addr.value:
                return idx
        return None

    def show_information(self, allocated):

        def get_offset_str(v):
            if v == 0:
                return ""
            for arena in arenas:
                if arena.heap_base is None:
                    return ""
                heap_base = arena.heap_base
                size = to_unsigned_long(arena.system_mem)
                if heap_base <= v < heap_base + size:
                    return Color.colorify("${:+#x}".format(v - heap_base), "lilac")
            return ""

        def get_result():
            text1 = "{!s}{:s}{:s}".format(
                allocated,
                Color.colorify("#{:d}".format(self.state["action_index"]), "bold cyan"),
                get_offset_str(allocated.value),
            )
            padlen = 28 - len(Color.remove_color(text1))
            text1 += " " * padlen
            return text1

        def get_function_and_args():
            if self.name in ["malloc", "valloc", "pvalloc"]:
                text2 = "{:s}({:#x})".format(
                    self.name, self.size,
                )
            elif self.name == "calloc":
                text2 = "{:s}({:#x}, {:#x})".format(
                    self.name, self.nmemb, self.size,
                )
            elif self.name in ["aligned_alloc", "memalign", "aligned_alloc/memalign"]:
                text2 = "{:s}({:#x}, {:#x})".format(
                    self.name, self.alignment, self.size,
                )
            elif self.name == "posix_memalign":
                text2 = "{:s}({:#x}, {:#x}, {:#x})".format(
                    self.name, self.memptr, self.alignment, self.size,
                )
            return text2

        def get_caller():
            try:
                caller = GlibcHeapTracerCommand.get_call_address(runtime.current_arch.pc)
                return Symbol.format(caller, missing="NO_SYMBOL", show_address=True)
            except Exception:
                return ""

        # dump
        arenas = GlibcHeapTracerCommand.get_arenas()
        line = "{:s} - {:s} = {:s} @ {:s}".format(
            Color.colorify("Heap-Analysis", "bold yellow"),
            get_result(),
            get_function_and_args(),
            get_caller(),
        )
        gef_print(line)

        if self.output_filename:
            open(self.output_filename, "a").write(Color.remove_color(line) + "\n")
        return

    def check_inconsistency(self, allocated):
        from gef.commands.debugging.context import ContextExtraCommand
        idx = self.search_allocated_index(allocated)
        if idx is None:
            return False

        msg = []
        msg.append(Color.colorify("Heap-Analysis", "bold yellow"))
        msg.append("Heap inconsistency detected:")
        msg.append("Attempting to allocate used address: {!s}".format(allocated))
        ContextExtraCommand.push_context_message("warn", "\n".join(msg))
        return True

    def update_list(self, allocated):
        # pop from freed list if it was in it
        idx = self.search_freed_index(allocated)
        if idx is not None:
            self.state["freed"].pop(idx)

        # add it to alloc-ed list
        item = (self.state["action_index"], allocated, self.nmemb * self.size)
        self.state["allocated"].append(item)
        return

    def stop(self):
        # check if expected thread
        if gdb.selected_inferior() != self.traced_inferior or Pid.get_tid() != self.tid:
            return False

        # invalidate
        self.enabled = False
        Cache.reset_gef_caches()

        # count up action index
        self.state["action_index"] += 1

        # get returned address
        if self.name == "posix_memalign":
            # it returns an error number without storing on failure, so show it as NULL like a failed malloc
            if GlibcHeapTracerCommand.get_return_value() & 0xffffffff:
                allocated = 0
            else:
                allocated = read_int_from_memory(self.memptr)
        else:
            allocated = GlibcHeapTracerCommand.get_return_value()
        allocated = ProcessMap.lookup(allocated)

        # show information
        self.show_information(allocated)

        # fast return if NULL
        if allocated.value == 0:
            return False

        # check inconsistency
        ret = self.check_inconsistency(allocated)
        if ret:
            return True # break

        # update list
        self.update_list(allocated)

        return False



class TraceReallocBreakpoint(gdb.Breakpoint):
    """Track re-allocations for realloc() etc."""

    def __init__(self, name, loc, output_filename):
        super().__init__("*{:#x}".format(loc.value), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.loc = loc
        self.output_filename = output_filename
        GlibcHeapTracerCommand.add_breakpoint(self)
        return

    def check_nested(self):
        tid = Pid.get_tid()
        for bp in gdb.breakpoints():
            try:
                if bp.__class__.__name__ in ["TraceMallocRetBreakpoint", "TraceReallocRetBreakpoint"]:
                    if bp.traced_inferior == self.traced_inferior and tid == bp.tid:
                        if bp.enabled:
                            return True
            except Exception:
                pass
        return False

    def search_freed_index(self, addr):
        for idx, (_action_index, freed, _size) in enumerate(self.state["freed"]):
            if freed.value == addr.value:
                return idx
        return None

    def check_double_free(self, to_free):
        from gef.commands.debugging.context import ContextExtraCommand
        if to_free.value == 0:
            return False

        idx = self.search_freed_index(to_free)
        if idx is None:
            return False

        msg = []
        msg.append(Color.colorify("Heap-Analysis", "bold yellow"))
        msg.append("Double-free detected:")
        msg.append("{!s} is freed but it is already in the freed list".format(
            to_free,
        ))
        ContextExtraCommand.push_context_message("warn", "\n".join(msg))
        return True

    def stop(self):
        if gdb.selected_inferior() != self.traced_inferior:
            return False

        Cache.reset_gef_caches()

        # fast return if nested break
        if self.check_nested():
            return False

        # set bp to return address
        _, old_loc = runtime.current_arch.get_ith_parameter(0)
        old_loc = ProcessMap.lookup(old_loc)
        if self.name == "realloc":
            nmemb = 1
            _, size = runtime.current_arch.get_ith_parameter(1)
        elif self.name == "reallocarray":
            _, nmemb = runtime.current_arch.get_ith_parameter(1)
            _, size = runtime.current_arch.get_ith_parameter(2)

        # check double free before realloc, since it may free the old chunk by free (e.g., uClibc-ng)
        ret = self.check_double_free(old_loc)
        if ret:
            return True # break

        TraceReallocRetBreakpoint(self.name, old_loc, nmemb, size, self.output_filename)
        return False



class TraceReallocRetBreakpoint(gdb.Breakpoint):
    """Internal breakpoint to retrieve the return value of realloc() etc."""

    def __init__(self, name, old_loc, nmemb, size, output_filename):
        ret_addr = GlibcHeapTracerCommand.get_return_address()
        super().__init__("*{:#x}".format(ret_addr), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.old_loc = old_loc
        self.nmemb = nmemb
        self.size = size
        self.tid = Pid.get_tid()
        self.output_filename = output_filename
        GlibcHeapTracerCommand.clear_disabled_breakpoints()
        GlibcHeapTracerCommand.add_breakpoint(self)
        return

    def search_allocated_index(self, addr):
        for idx, (_action_index, allocated, _size) in enumerate(self.state["allocated"]):
            if allocated.value == addr.value:
                return idx
        return None

    def search_freed_index(self, addr):
        for idx, (_action_index, freed, _size) in enumerate(self.state["freed"]):
            if freed.value == addr.value:
                return idx
        return None

    def show_information(self, new_loc):

        def get_offset_str(v):
            if v == 0:
                return ""
            for arena in arenas:
                if arena.heap_base is None:
                    return ""
                heap_base = arena.heap_base
                size = to_unsigned_long(arena.system_mem)
                if heap_base <= v < heap_base + size:
                    return Color.colorify("${:+#x}".format(v - heap_base), "lilac")
            return ""

        def get_result():
            text1 = "{!s}{:s}{:s}".format(
                new_loc,
                Color.colorify("#{:d}".format(self.state["action_index"]), "bold cyan"),
                get_offset_str(new_loc.value),
            )
            padlen = 28 - len(Color.remove_color(text1))
            text1 += " " * padlen
            return text1

        def get_function_and_args():
            # get action index
            idx = self.search_allocated_index(self.old_loc)
            if idx is None:
                action_index_s = ""
            else:
                action_index = self.state["allocated"][idx][0]
                action_index_s = "{:s}".format(Color.colorify("#{:d}".format(action_index), "bold cyan"))

            if self.old_loc.value != 0:
                old_loc_text = self.old_loc
            else:
                old_loc_text = Color.boldify("NULL")
            if self.name == "realloc":
                text2 = "{:s}({!s}{:s}{:s}, {:#x})".format(
                    self.name, old_loc_text, action_index_s, get_offset_str(self.old_loc.value), self.size,
                )
            elif self.name == "reallocarray":
                text2 = "{:s}({!s}{:s}{:s}, {:#x}, {:#x})".format(
                    self.name, old_loc_text, action_index_s, get_offset_str(self.old_loc.value), self.nmemb, self.size,
                )
            return text2

        def get_result_type():
            if self.old_loc.value == 0:
                result_type = Color.colorify("return new chunk", "bold yellow")
            elif self.old_loc.value != new_loc.value:
                result_type = Color.colorify("return another chunk", "bold red")
            else:
                result_type = Color.colorify("return same chunk", "bold green")
            return result_type

        def get_caller():
            try:
                caller = GlibcHeapTracerCommand.get_call_address(runtime.current_arch.pc)
                return Symbol.format(caller, missing="NO_SYMBOL", show_address=True)
            except Exception:
                return ""

        # dump
        arenas = GlibcHeapTracerCommand.get_arenas()
        line = "{:s} - {:s} = {:s} @ {:s} // {:s}".format(
            Color.colorify("Heap-Analysis", "bold yellow"),
            get_result(),
            get_function_and_args(),
            get_caller(),
            get_result_type(),
        )
        gef_print(line)

        if self.output_filename:
            open(self.output_filename, "a").write(Color.remove_color(line) + "\n")
        return

    def check_inconsistency(self, new_loc):
        from gef.commands.debugging.context import ContextExtraCommand
        if self.old_loc.value == new_loc.value:
            return False

        idx = self.search_allocated_index(new_loc)
        if idx is None:
            return False

        msg = []
        msg.append(Color.colorify("Heap-Analysis", "bold yellow"))
        msg.append("Heap inconsistency detected:")
        msg.append("Attempting to allocate used address: {!s}".format(new_loc))
        ContextExtraCommand.push_context_message("warn", "\n".join(msg))
        return True

    def update_list(self, new_loc):
        if self.old_loc.value == 0:
            # pop from freed list if it was in it
            idx = self.search_freed_index(new_loc)
            if idx is not None:
                self.state["freed"].pop(idx)
        elif self.old_loc.value != new_loc.value:
            # move from allocated list to freed list if it was in it, since realloc frees the old chunk
            idx = self.search_allocated_index(self.old_loc)
            if idx is not None:
                item = self.state["allocated"].pop(idx)
                item = (self.state["action_index"], item[1], item[2])
                self.state["freed"].append(item)
            # pop from freed list if it was in it
            idx = self.search_freed_index(new_loc)
            if idx is not None:
                self.state["freed"].pop(idx)
        else:
            # pop from allocated list if it was in it
            idx = self.search_allocated_index(self.old_loc)
            if idx is not None:
                self.state["allocated"].pop(idx)

        # add new item to alloc-ed list
        item = (self.state["action_index"], new_loc, self.nmemb * self.size)
        self.state["allocated"].append(item)
        return

    def stop(self):
        # check if expected thread
        if gdb.selected_inferior() != self.traced_inferior or Pid.get_tid() != self.tid:
            return False

        # invalidate
        self.enabled = False
        Cache.reset_gef_caches()

        # count up action index
        self.state["action_index"] += 1

        # get returned address
        new_loc = GlibcHeapTracerCommand.get_return_value()
        new_loc = ProcessMap.lookup(new_loc)

        # show information
        self.show_information(new_loc)

        # fast return if NULL
        if new_loc.value == 0:
            return False

        # check inconsistency
        ret = self.check_inconsistency(new_loc)
        if ret:
            return True # break

        # update list
        self.update_list(new_loc)

        return False



class TraceFreeBreakpoint(gdb.Breakpoint):
    """Track calls to free() and attempts to detect inconsistencies."""

    def __init__(self, name, loc, output_filename):
        super().__init__("*{:#x}".format(loc.value), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.loc = loc
        self.output_filename = output_filename
        GlibcHeapTracerCommand.add_breakpoint(self)
        return

    def check_nested(self, to_free):
        tid = Pid.get_tid()
        for bp in gdb.breakpoints():
            if isinstance(bp, TraceFreeRetBreakpoint) and bp.enabled:
                if (
                    bp.traced_inferior == self.traced_inferior
                    and bp.tid == tid and bp.to_free == to_free.value
                ):
                    return True
        return False

    def search_allocated_index(self, addr):
        if addr.value == 0:
            return None

        for idx, (_action_index, allocated, _size) in enumerate(self.state["allocated"]):
            if allocated.value == addr.value:
                return idx
        return None

    def search_freed_index(self, addr):
        for idx, (_action_index, freed, _size) in enumerate(self.state["freed"]):
            if freed.value == addr.value:
                return idx
        return None

    def show_information(self, to_free):

        def get_offset_str(v):
            if v == 0:
                return ""
            for arena in arenas:
                if arena.heap_base is None:
                    return ""
                heap_base = arena.heap_base
                size = to_unsigned_long(arena.system_mem)
                if heap_base <= v < heap_base + size:
                    return Color.colorify("${:+#x}".format(v - heap_base), "lilac")
            return ""

        def get_result():
            return " " * 28

        def get_function_and_args():
            # get action index
            idx = self.search_allocated_index(to_free)
            if idx is None:
                action_index_s = ""
            else:
                action_index = self.state["allocated"][idx][0]
                action_index_s = "{:s}".format(Color.colorify("#{:d}".format(action_index), "bold cyan"))

            value = to_free
            if to_free.value == 0:
                value = Color.boldify("NULL")
            text2 = "free({!s}{:s}{:s})".format(value, action_index_s, get_offset_str(to_free.value))
            return text2

        def get_caller():
            try:
                caller = GlibcHeapTracerCommand.get_call_address(GlibcHeapTracerCommand.get_return_address())
                return Symbol.format(caller, missing="NO_SYMBOL", show_address=True)
            except Exception:
                return ""

        # dump
        arenas = GlibcHeapTracerCommand.get_arenas()
        line = "{:s} - {:s} = {:s} @ {:s}".format(
            Color.colorify("Heap-Analysis", "bold yellow"),
            get_result(),
            get_function_and_args(),
            get_caller(),
        )
        gef_print(line)

        if self.output_filename:
            open(self.output_filename, "a").write(Color.remove_color(line) + "\n")
        return

    def check_double_free(self, to_free):
        from gef.commands.debugging.context import ContextExtraCommand
        if to_free.value == 0:
            return False

        idx = self.search_freed_index(to_free)
        if idx is None:
            return False

        msg = []
        msg.append(Color.colorify("Heap-Analysis", "bold yellow"))
        msg.append("Double-free detected:")
        msg.append("{!s} is freed but it is already in the freed list".format(
            to_free,
        ))
        ContextExtraCommand.push_context_message("warn", "\n".join(msg))
        return True

    def check_inconsistency(self, to_free):
        from gef.commands.debugging.context import ContextExtraCommand
        idx = self.search_allocated_index(to_free)
        if idx is not None:
            return False

        msg = []
        msg.append(Color.colorify("Heap-Analysis", "bold yellow"))
        msg.append("Heap inconsistency detected:")
        msg.append("Attempting to free an unknown value: {!s}".format(to_free))
        ContextExtraCommand.push_context_message("warn", "\n".join(msg))
        return True

    def is_drained_tcache(self, to_free):
        # tcache_thread_shutdown of glibc 2.26-2.42 frees the tcache after draining its entries
        libc_version = get_libc_version(silent=True)
        if libc_version is None or libc_version < (2, 26) or libc_version >= (2, 43):
            return False
        chunk = GlibcHeap.GlibcChunk(None, to_free.value)
        try:
            if chunk.size not in GlibcHeap.get_tcache_perthread_struct_sizes():
                return False
        except gdb.MemoryError:
            return False
        if libc_version < (2, 30):
            sizeof_counts = GlibcHeap.GlibcArena.TCACHE_MAX_BINS()
        else:
            sizeof_counts = GlibcHeap.GlibcArena.TCACHE_MAX_BINS() * 2
        # the entries are all NULL, while the counts are left
        entries_size = runtime.current_arch.ptrsize * GlibcHeap.GlibcArena.TCACHE_MAX_BINS()
        entries = read_memory(to_free.value + sizeof_counts, entries_size, safe=True)
        if entries is None:
            return False
        return not any(entries)

    def update_list(self, to_free):
        # move from allocated list to freed list
        idx = self.search_allocated_index(to_free)
        item = self.state["allocated"].pop(idx)
        item = (self.state["action_index"], item[1], item[2])
        self.state["freed"].append(item)
        return

    def stop(self):
        if gdb.selected_inferior() != self.traced_inferior:
            return False

        Cache.reset_gef_caches()

        # get the address to free
        _, to_free = runtime.current_arch.get_ith_parameter(0)
        to_free = ProcessMap.lookup(to_free)

        if self.check_nested(to_free):
            return False

        # count up action index
        self.state["action_index"] += 1

        # show information
        self.show_information(to_free)

        # fast return if free(NULL)
        if to_free.value == 0:
            return False

        # glibc 2.26-2.42 frees the tcache (allocated by _int_malloc, not by malloc) and its entries (freed already)
        # by tcache_thread_shutdown at the thread exit, so do not check what libc frees by itself
        if self.search_allocated_index(to_free) is None:
            libc = gdb.solib_name(self.loc.value)
            if libc is not None and libc == gdb.solib_name(GlibcHeapTracerCommand.get_return_address()):
                return False
            # the callers in a static binary are not told from libc
            if self.is_drained_tcache(to_free):
                return False

        # check double free
        ret = self.check_double_free(to_free)
        if ret:
            return True # break

        # check free(unknown address)
        ret = self.check_inconsistency(to_free)
        if ret:
            return True # break

        # update list
        self.update_list(to_free)

        # FinishBreakpoint cannot be set on a dummy frame (e.g., `call (void)free(p)` from gdb), nor without the caller
        frame = gdb.newest_frame().older()
        if frame is not None and frame.type() != gdb.DUMMY_FRAME:
            TraceFreeRetBreakpoint(to_free)

        return False



@register_command
class GlibcHeapTracerCommand(GenericCommand):
    """Trace malloc/free to check heap integrity for UAF / Double-Free."""

    _cmdline_ = "heap tracer"
    _category_ = "05-a. Heap - Glibc"
    _aliases_ = ["heap-analysis-helper"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-d", "--dump-current-list", action="store_true", help="show the tracked allocations.")
    parser.add_argument("-o", "--output", action="store_true", help="also dump to file.")
    parser.add_argument("-r", "--reset", action="store_true", help="remove breakpoints etc.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Note that splits and consolidates (which are performed inside `malloc` and `free`) are not tracked.",
        "So this is not a strict trace.",
    ])

    heap_states = {}

    @staticmethod
    def get_state(inferior=None):
        if inferior is None:
            inferior = gdb.selected_inferior()
        return GlibcHeapTracerCommand.heap_states.get(inferior, {
            "allocated": [], "freed": [], "breakpoints": [], "action_index": 0,
        })

    @staticmethod
    def add_breakpoint(bp):
        bp.traced_inferior = gdb.selected_inferior()
        bp.state = GlibcHeapTracerCommand.get_state(bp.traced_inferior)
        if hasattr(gdb.Breakpoint, "inferior") and bp.thread is None:
            bp.inferior = bp.traced_inferior.num
        bp.state["breakpoints"].append(bp)
        return

    @staticmethod
    def clear_disabled_breakpoints(force=False, inferior=None):
        state = GlibcHeapTracerCommand.get_state(inferior)
        for bp in state["breakpoints"][:]:
            if not bp.is_valid():
                state["breakpoints"].remove(bp)
                continue
            if force is False:
                if not isinstance(bp, (TraceMallocRetBreakpoint, TraceReallocRetBreakpoint, TraceFreeRetBreakpoint)):
                    continue
                if bp.enabled:
                    continue
            bp.delete()
            state["breakpoints"].remove(bp)
        return

    @staticmethod
    def get_arenas():
        # other libcs (e.g., musl) and glibc of an unknown version have no arena, and get_arena shows errors for them
        if get_libc_version(silent=True) is None:
            return []
        try:
            GlibcHeap.search_for_main_arena()
        except OSError:
            return []
        return GlibcHeap.get_all_arenas()

    @staticmethod
    def get_return_address():
        frame = gdb.newest_frame().older()
        # gdb may not unwind at the entry (e.g., __libc_malloc of MicroBlaze)
        if frame is None:
            return Kernel.get_return_address()
        return frame.pc()

    @staticmethod
    def get_call_address(ret_addr):
        insn = get_insn_prev(ret_addr)
        # the arches with the delay slot (e.g., MIPS, SPARC and HPPA) return after it,
        # except for a call without it (e.g., `balc` of MIPS R6)
        if runtime.current_arch.has_delay_slot and not runtime.current_arch.is_call(insn):
            prev_insn = get_insn_prev(insn.address)
            if prev_insn is not None and runtime.current_arch.is_call(prev_insn):
                insn = prev_insn
        return insn.address

    @staticmethod
    def get_return_value():
        # the windowed ABI of Xtensa returns in a(N+2) of the caller of callN (e.g., a10 for call8)
        if is_xtensa():
            insn = get_insn_prev()
            if insn is not None and runtime.current_arch.is_call(insn):
                regnum = int(re.sub(r"\D", "", insn.mnemonic)) + 2
                return AddressUtil.parse_address("$a{:d}".format(regnum))
        return AddressUtil.parse_address(runtime.current_arch.return_register)

    def dump_tracked_allocations(self):
        state = self.get_state()
        if state["allocated"]:
            ok("Tracked as in-use chunks:")
            for action_idx, addr, sz in state["allocated"]:
                gef_print("{:d}: {!s} = allocate({:#x})".format(action_idx, addr, sz))
        else:
            ok("No allocated chunk tracked")

        if state["freed"]:
            ok("Tracked as freed chunks:")
            for action_idx, addr, _sz in state["freed"]:
                gef_print("{:#d}: free({!s})".format(action_idx, addr))
        else:
            ok("No freed chunk tracked")
        return

    def set_breakpoints(self, verbose):

        def setup_breakpoints(bp_class, name):
            if verbose:
                ok("Tracking {:s}()".format(name))
            address = GlibcHeap.resolve_function(name)
            if address is None:
                if verbose:
                    warn("breakpoint setup failed: {:s}".format(name))
                return
            # the callers in the same module enter after the TOC/GP setup (e.g., PPC64 ELFv2 and Alpha)
            address = ProcessMap.lookup(Kernel.get_local_entry(address))
            # aligned_alloc of glibc 2.37 and earlier is an alias of memalign, so trace them by 1 breakpoint
            for bp in state["breakpoints"]:
                if isinstance(bp, bp_class) and bp.loc.value == address.value:
                    bp.name += "/" + name
                    return
            bp_class(name, address, self.output_filename)
            return

        # a new objfile may change the resolved functions (e.g., libc loaded after `starti`), so set them again
        state = self.get_state()
        for bp in state["breakpoints"][:]:
            if not isinstance(bp, (TraceMallocBreakpoint, TraceReallocBreakpoint, TraceFreeBreakpoint)):
                continue
            if bp.is_valid():
                bp.delete()
            state["breakpoints"].remove(bp)

        setup_breakpoints(TraceMallocBreakpoint, "malloc")

        setup_breakpoints(TraceFreeBreakpoint, "free")

        setup_breakpoints(TraceReallocBreakpoint, "realloc")
        setup_breakpoints(TraceReallocBreakpoint, "reallocarray")

        setup_breakpoints(TraceMallocBreakpoint, "calloc")

        setup_breakpoints(TraceMallocBreakpoint, "aligned_alloc")
        setup_breakpoints(TraceMallocBreakpoint, "memalign")
        setup_breakpoints(TraceMallocBreakpoint, "posix_memalign")
        setup_breakpoints(TraceMallocBreakpoint, "valloc")
        setup_breakpoints(TraceMallocBreakpoint, "pvalloc")

        return

    def setup(self):
        self.clean(None)
        if not GlibcHeapTracerCommand.heap_states:
            EventHooking.gef_on_exit_hook(self.clean)
            gdb.events.new_objfile.connect(self.on_new_objfile)
        inferior = gdb.selected_inferior()
        GlibcHeapTracerCommand.heap_states[inferior] = self.get_state(inferior)
        self.set_breakpoints(verbose=True)
        return

    def on_new_objfile(self, event):
        if gdb.selected_inferior() not in GlibcHeapTracerCommand.heap_states:
            return
        # exec replaces the program, so the breakpoints and the tracked chunks are stale.
        # gdb loads the new program of exec before it reports the stop, so the thread is still running.
        objfile = event.new_objfile
        if objfile.filename == objfile.progspace.filename:
            thread = gdb.selected_thread()
            if thread is not None and thread.is_running():
                self.clean(None)
                return
        self.set_breakpoints(verbose=False)
        return

    def clean(self, event):
        if event is not None:
            inferior = event.inferior
        else:
            inferior = gdb.selected_inferior()
        if inferior not in GlibcHeapTracerCommand.heap_states:
            return
        ok("{:s} - Cleaning up".format(Color.colorify("Heap-Analysis", "bold yellow")))
        GlibcHeapTracerCommand.clear_disabled_breakpoints(force=True, inferior=inferior)
        del GlibcHeapTracerCommand.heap_states[inferior]

        if not GlibcHeapTracerCommand.heap_states:
            EventHooking.gef_on_exit_unhook(self.clean)
            gdb.events.new_objfile.disconnect(self.on_new_objfile)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.dump_current_list:
            self.dump_tracked_allocations()
            return

        if args.reset:
            self.clean(None)
            return

        if args.output:
            tmp_fd, tmp_path = GefUtil.mkstemp(prefix="heap-tracer", suffix=".log")
            os.fdopen(tmp_fd, "w").write("")
            self.output_filename = tmp_path
        else:
            self.output_filename = ""

        self.setup()
        if self.output_filename:
            info("Heap trace log: {:s}".format(os.path.abspath(self.output_filename)))
        return



class TraceFreeRetBreakpoint(gdb.FinishBreakpoint):
    """Track the lifetime of a free() call."""

    def __init__(self, to_free):
        super().__init__(gdb.newest_frame(), internal=True)
        self.silent = True
        self.tid = Pid.get_tid()
        self.to_free = to_free.value
        GlibcHeapTracerCommand.clear_disabled_breakpoints()
        GlibcHeapTracerCommand.add_breakpoint(self)
        return

    def stop(self):
        self.enabled = False
        return False

    def out_of_scope(self): # noqa: V105
        self.enabled = False
        return
