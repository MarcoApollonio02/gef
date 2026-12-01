"""GEF glibc heap commands (category 05-a) extracted from the monolithic gef.py.

Glibc heap commands.

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import collections
import datetime
import itertools
import json
import math
import os
import re
import shlex
import sys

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
from gef.core.address import AddressUtil, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.config import Config
from gef.core.events import EventHooking
from gef.core.heap import GlibcHeapBinsDump
from gef.core.instruction import get_insn_prev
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
    is_32bit,
    is_64bit,
    is_arm32,
    is_arm64,
    is_ppc32,
    is_riscv32,
    is_x86_32,
    is_x86_64,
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
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = [
        "{0:s} 0x555555579930",
        "{0:s} -a 0x7ffff7cadd30 0x555555579930    # need free address when no symbol",
        '{0:s} -c "visual-heap" 0x555555579930     # execute visual-heap',
    ]
    _example_ = "\n".join(_example_).format(_cmdline_)

    _note_ = [
        "It may work even if NOT Glibc (untested).",
        "It may be detected as a failure even though it actually succeeded.",
        "  - Any system call was called",
        "  - Any interrupt was raised",
        "  - An instruction that unicorn does not support was executed",
        "They are emulated to the best extent possible, but the emulation may be incomplete.",
        "  - The address returned by mmap can differ from the actual one; this is an emulation limitation.",
        "The failure message may not be detected because it is searched for heuristically.",
    ]
    _note_ = "\n".join(_note_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    def get_caller_address(self, name):
        """Resolve and return the caller address for a given symbol name,
        considering user input, PLT, and real addresses."""
        # user specified address
        if self.args.caller_address is not None:
            return self.args.caller_address

        # searching through symbols
        caller_address = None

        # PLT pattern (e.g., &'malloc@plt')
        try:
            caller_address = int(gdb.parse_and_eval("&'{:s}@plt'".format(name)))
        except gdb.error:
            pass
        if caller_address is not None:
            # If you use PLT, only userland binary's PLT is valid (libc PLT is invalid)
            x = ProcessMap.lookup_address(caller_address)
            if x and x.section and x.section.path == Path.get_filepath(append_proc_root_prefix=False):
                return caller_address

        # real address (not PLT)
        try:
            caller_address = int(gdb.parse_and_eval("&{:s}".format(name)))
        except gdb.error:
            pass
        return caller_address

    def make_patch_info(self, caller_address, arg1, arg2):
        """Prior to running unicorn-emulate, generate a patch to be applied."""
        patches = {}
        if is_x86_64():
            regs_new = {"$rdi": arg1, "$rsi": arg2, "$rax": caller_address}
            patches[runtime.current_arch.pc] = bytes.fromhex("ffd0") # call rax
            stop_address = runtime.current_arch.pc + 2

        elif is_x86_32():
            regs_new = {"$edi": arg1, "$esi": arg2, "$eax": caller_address}
            patches[runtime.current_arch.pc] = bytes.fromhex("5657ffd0") # push esi; push edi; call eax
            stop_address = runtime.current_arch.pc + 4

        elif is_arm32():
            # Check if caller_address is thumb2
            # The reason for checking only 3 instructions is that xxx@plt is 3 instructions.
            res = gdb.execute("x/3i {:#x}".format(caller_address), to_string=True)
            # pattern 1 (thumb2)
            #   0x4085fdb0 <realloc@plt>:                    @ <UNDEFINED> instruction: 0xe7fd4778
            #   0x4085fdb4 <realloc@plt+4>:  add     r12, pc, #0, 12
            #   0x4085fdb8 <realloc@plt+8>:  add     r12, r12, #240, 20      @ 0xf0000
            # in fact:
            #   0x4085fdb1 <realloc@plt>:    bx      pc
            if "UNDEFINED" in res.splitlines()[0]:
                caller_address += 1
            else:
                # pattern 2 (thumb2)
                #   0x408abb60 <__GI___libc_malloc>:     push    {r3, r4, r5, r6, r7, lr}
                #   0x408abb62 <__GI___libc_malloc+2>:   mov     r6, r0
                #   0x408abb64 <__GI___libc_malloc+4>:   ldr     r3, [pc, #548]
                addrs = [int(x.strip().split()[0], 16) for x in res.splitlines()]
                if any(a % 4 == 2 for a in addrs):
                    caller_address += 1
                else:
                    # pattern 3 (ARM)
                    #   0x4085fdc0 <calloc@plt>:     add     r12, pc, #0, 12
                    #   0x4085fdc4 <calloc@plt+4>:   add     r12, r12, #240, 20      @ 0xf0000
                    #   0x4085fdc8 <calloc@plt+8>:   ldr     pc, [r12, #152]!        @ 0x98
                    pass
            # Check current $pc is thumb2
            if runtime.current_arch.is_thumb():
                regs_new = {"$r0": arg1, "$r1": arg2, "$r2": caller_address}
                patches[runtime.current_arch.pc & ~1] = bytes.fromhex("9047") # blx r2
                stop_address = (runtime.current_arch.pc & ~1) + 2
            else:
                regs_new = {"$r0": arg1, "$r1": arg2, "$r2": caller_address}
                patches[runtime.current_arch.pc] = bytes.fromhex("32ff2fe1") # blx r2
                stop_address = runtime.current_arch.pc + 4

        elif is_arm64():
            regs_new = {"$x0": arg1, "$x1": arg2, "$x2": caller_address}
            patches[runtime.current_arch.pc] = bytes.fromhex("40003fd6") # blr x2
            stop_address = runtime.current_arch.pc + 4

        # create namedtuple
        dic = {}
        dic["regs_new"] = {r: v for r, v in regs_new.items() if v is not None}
        dic["regs_old"] = {r: get_register(r) for r, v in regs_new.items() if v is not None}
        dic["patches"] = patches
        dic["stop_address"] = stop_address
        Info = collections.namedtuple("Info", dic.keys())
        return Info(*dic.values())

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
        word_addrs = {addr & ~(ptrsize - 1) for addr, change in emulator.changed_mem.items()
                      if change["after"] != change["before"]}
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
            if " " not in s or "(" not in s or ")" not in s: # wrong message
                continue
            message_strings.add(s)
        if message_strings:
            if len(message_strings) == 1:
                return list(message_strings)[0]
            return str(list(message_strings))

        if emulator.failed and "UC_ERR_INSN_INVALID" in emulator.failed:
            return "Maybe try to execute unicorn unsupported instruction"
        return "???"

    def get_syscall(self, emulator):
        """From the emulator state, get information about the system call that was called."""
        # the first syscall number encountered during emulation, recorded by the emulator
        if emulator.last_syscall is None:
            return None

        # match against syscall_table
        syscall_entry = Syscall.get_syscall_table().nr_table.get(emulator.last_syscall, None)
        syscall_name = syscall_entry.name if syscall_entry else "???"
        return emulator.last_syscall, syscall_name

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
        syscall = self.get_syscall(emulator)
        if emulator.failed is not None:
            # fail
            success = False

            # The system call that could not be emulated
            if syscall:
                err("Trace failed: system call emulation error: {:d} (={:s})".format(syscall[0], syscall[1]))

            # If write* system call was called, it is assumed that an abort was called.
            # By investigating the changed memory address, the reason may be found.
            if not syscall or "write" in syscall[1]:
                reason = self.get_reason(emulator)
                err("{:s} failed: {:s}".format(name, Color.boldify(reason)))
        else:
            # success
            success = True

            # The system call that could be emulated
            if syscall:
                info("System call emulated: {:d} (={:s})".format(syscall[0], syscall[1]))

            if name == "free":
                ok("{:s} succeeded".format(name))
            else:
                allocated_address = self.get_allocated_address(emulator)
                ok("{:s} succeeded: {:s}".format(name, Color.colorify_hex(allocated_address, "bold")))
        return success

    def changed_mem_patches(self, emulator):
        """Coalesce the bytes the emulation modified into {address: bytes} patches."""
        changed = {emulator.from_emu(addr): change["after"]
                   for addr, change in emulator.changed_mem.items()
                   if change["after"] != change["before"]}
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
        from gef.commands.debugging.emulate import UnicornEmulateCommand
        from gef.commands.memory.patch import PatchCommand
        caller_address = self.get_caller_address(name)
        if caller_address is None:
            err("Could not find `{:s}`".format(name))
            return

        # make patch info
        # The arguments of free, malloc, realloc, and calloc are at most 2
        patch_info = self.make_patch_info(caller_address, arg1, arg2)

        # modify (registers, memories)
        for regname, regvalue in patch_info.regs_new.items():
            if self.args.verbose:
                info("set {:s}={:#x}".format(regname, regvalue))
            gdb.execute("set {:s}={:#x}".format(regname, regvalue))
        tag = PatchCommand.PatchInfo.get_unique_tag()
        for patch_addr, patch_code in patch_info.patches.items():
            if self.args.verbose:
                info("patch hex {:#x} {:s}".format(patch_addr, patch_code.hex()))
            PatchCommand.PatchInfo(patch_addr, patch_code, tag=tag).patch(silent=not self.args.verbose)

        # execute: run the emulation in-process and read its result directly, instead of
        # invoking the `unicorn-emulate` command and parsing its text output.
        # equivalent to `unicorn-emulate -t <stop_address> -A -E`.
        kwargs = {
            "start_insn": runtime.current_arch.pc,
            "end_insn": patch_info.stop_address,
            "nb_gadget": None,
            "add_sse": False,
            "verbose": False,
            "quiet": False,
            "only_insns": False,
            "patch_got": True,    # -A
            "emulate_mmap": True, # -E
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
                for addr, value in patches.items():
                    PatchCommand.PatchInfo(addr, value, tag=tag).patch(silent=not self.args.verbose)
                # do command
                for cmd in self.args.command:
                    try:
                        gef_print(titlify(cmd, color="bold", msg_color="bold"))
                        gdb.execute(cmd)
                    except Exception:
                        exc_type, exc_value, exc_traceback = sys.exc_info()
                        gef_print(exc_value)

        # revert (registers, memories, thread locking)
        for regname, regvalue in patch_info.regs_old.items():
            if self.args.verbose:
                info("set {:s}={:#x}".format(regname, regvalue))
            gdb.execute("set {:s}={:#x}".format(regname, regvalue))
        PatchCommand.PatchInfo.revert_to_tag(tag, silent=not self.args.verbose)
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
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = [
        "{0:s} 0x120",
        "{0:s} -a 0x7ffff7cad650 0x120    # need malloc address when no symbol",
        '{0:s} -c "visual-heap" 0x120     # execute visual-heap',
    ]
    _example_ = "\n".join(_example_).format(_cmdline_)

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
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = [
        "{0:s} 0x555555579930 0x120",
        "{0:s} -a 0x7ffff7cae0a0 0x555555579930 0x120    # need realloc address when no symbol",
        '{0:s} -c "visual-heap" 0x555555579930 0x120     # execute visual-heap',
    ]
    _example_ = "\n".join(_example_).format(_cmdline_)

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
    parser.add_argument("-v", "--verbose", action="store_true", help="show internal state.")
    _syntax_ = parser.format_help()

    _example_ = [
        "{0:s} 0x10 1",
        "{0:s} -a 0x7ffff7cae7a0 0x10 1    # need calloc address when no symbol",
        '{0:s} -c "visual-heap" 0x10 1     # execute visual-heap',
    ]
    _example_ = "\n".join(_example_).format(_cmdline_)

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

    @staticmethod
    def dump_heap(arena):
        # data
        try:
            section = ProcessMap.lookup_address(arena.heap_base).section
            page_start = section.page_start
            region_size = section.size
        except Exception:
            err("Failed to get memory range")
            return None

        try:
            raw = read_memory(page_start, region_size)
        except gdb.MemoryError:
            err("Failed to dump memory")
            return None

        # info
        try:
            heap_base = arena.heap_base
            dump_start = heap_base
            if arena.is_main_arena:
                if (is_x86_32() or is_riscv32() or is_ppc32()) and get_libc_version() >= (2, 26):
                    dump_start += 8

            info = {
                "heap_base": arena.heap_base,
                "dump_start": dump_start,
                "top": arena.top,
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
                start_offset = current_chunk.chunk_base_address - heap_base
                chunks.append({
                    "start_offset": start_offset,
                    "size": current_chunk.size,
                    "end_offset": start_offset + current_chunk.size - (runtime.current_arch.ptrsize * 2),
                    "used": current_chunk.is_real_used(),
                    "extra": "",
                })
                if current_chunk.chunk_base_address > arena.top:
                    break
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
        except Exception:
            return None

        return raw, info

    @staticmethod
    def take_snapshot(arena, arena_index):
        ret = GlibcHeapSnapshotCommand.dump_heap(arena)
        if ret is None:
            return None
        raw, info = ret

        raw_fd, raw_filepath = GefUtil.mkstemp(
            prefix="heap-ss-arena{:d}".format(arena_index),
            dt=datetime.datetime.now().strftime("%H%M%S"),
            suffix=".raw",
        )
        os.fdopen(raw_fd, "wb").write(raw)

        base, _ = os.path.splitext(raw_filepath)
        json.dump(info, open(base + ".json", "w"))

        GlibcHeapSnapshotCommand.last_dumped_filepath = raw_filepath
        return raw_filepath

    @staticmethod
    def read_snapshot(filepath):
        if os.path.basename(filepath) == filepath:
            filepath = os.path.join(GEF_TEMP_DIR, filepath)

        base, _ = os.path.splitext(filepath)
        raw_path = base + ".raw"
        json_path = base + ".json"

        if not os.path.exists(raw_path) or os.path.getsize(raw_path) == 0:
            err("Invalid file path (.raw)")
            return None
        if not os.path.exists(json_path) or os.path.getsize(json_path) == 0:
            err("Invalid file path (.json)")
            return None

        try:
            raw = open(raw_path, "rb").read()
        except gdb.MemoryError:
            return None
        try:
            info = json.loads(open(json_path).read())
        except Exception:
            return None
        return raw, info

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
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
        for i, arena in enumerate(arenas):
            path = self.take_snapshot(arena, i)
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

    _example_ = [
        "{0:s} /path/to/snapshot1                     # compare the current memory and file1",
        "{0:s} /path/to/snapshot1 /path/to/snapshot2  # compare file1 and file2",
    ]
    _example_ = "\n".join(_example_).format(_cmdline_)

    _note_ = [
        "Please specify the file obtained by the `heap snapshot` command.",
        "Usually, it is saved in /tmp/gef/heap-snashot-arenaN-...",
    ]
    _note_ = "\n".join(_note_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_FILENAME)
        return

    class LightRangeDict:
        def __init__(self):
            self.starts = []
            self.items = []
            return

        def add(self, start, stop, value):
            import bisect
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
            import bisect
            i = bisect.bisect_right(self.starts, key) - 1
            if 0 <= i:
                start, stop, value = self.items[i]
                if key < stop:
                    return value
            if hasattr(self, "default"):
                return self.default
            raise KeyError(key)

        def setdefault(self, default):
            self.default = default
            return

    def compare(self, raw1, info1, raw2, info2):
        ptrsize = runtime.current_arch.ptrsize
        assert len(raw1) % ptrsize == 0
        assert len(raw2) % ptrsize == 0

        double_ptrsize = ptrsize * 2
        hex_width = double_ptrsize + 2

        if self.args.full:
            max_size = max(len(raw1), len(raw2))
        else:
            max_size = max(
                info1["top"] + double_ptrsize - info1["heap_base"],
                info2["top"] + double_ptrsize - info2["heap_base"],
            )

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
        end_offset_list1 = {c["end_offset"] for c in info1["chunks"]}
        end_offset_list2 = {c["end_offset"] for c in info2["chunks"]}
        if self.args.extra:
            prefix_blank = " " * (AddressUtil.get_format_address_width() + 18)
            fwidth = (double_ptrsize + 2) * 2 + 7 + double_ptrsize
            extra_dict1 = {c["start_offset"]: c["extra"] for c in info1["chunks"]}
            extra_dict2 = {c["start_offset"]: c["extra"] for c in info2["chunks"]}

        used_dict1 = self.LightRangeDict()
        used_dict1.setdefault(False)
        for ch in info1["chunks"]:
            used_dict1.add(ch["start_offset"], ch["start_offset"] + ch["size"], ch["used"])
        used_dict2 = self.LightRangeDict()
        used_dict2.setdefault(False)
        for ch in info2["chunks"]:
            used_dict2.add(ch["start_offset"], ch["start_offset"] + ch["size"], ch["used"])

        def to_ascii(v):
            s = ""
            for i in range(ptrsize):
                c = (v >> (8 * i)) & 0xff
                s += chr(c) if 0x20 <= c < 0x7f else "."
            return s

        # process block
        tqdm = GefUtil.get_tqdm(not self.args.quiet)
        for pos in tqdm(range(0, max_size, double_ptrsize), leave=False):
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
            values1 = slice_unpack(raw16_1, ptrsize)
            values2 = slice_unpack(raw16_2, ptrsize)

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
                    a1 = to_ascii(v1)
                except IndexError:
                    v1 = None
                    h1 = " " * hex_width
                    a1 = " " * ptrsize
                try:
                    v2 = values2[i]
                    h2 = "{:#0{:d}x}".format(v2, hex_width)
                    a2 = to_ascii(v2)
                except IndexError:
                    v2 = None
                    h2 = " " * hex_width
                    a2 = " " * ptrsize

                # element coloring
                is_same = (v1 is None) or (v2 is None) or v1 == v2
                is_line_same &= is_same
                is_size1_e = is_size1 & (i == 1)
                is_size2_e = is_size2 & (i == 1)
                hex_1.append(Color.colorify(h1, color_dict[is_same, is_size1_e, is_underline1, is_used1]))
                ascii_1.append(Color.colorify(a1, color_dict[is_same, is_size1_e, is_underline1, is_used1]))
                hex_2.append(Color.colorify(h2, color_dict[is_same, is_size2_e, is_underline2, is_used2]))
                ascii_2.append(Color.colorify(a2, color_dict[is_same, is_size2_e, is_underline2, is_used2]))

            # blank coloring
            sep1 = Color.colorify(" ", " ".join(color_dict[True, False, is_underline1, is_used1]))
            sep2 = Color.colorify(" ", " ".join(color_dict[True, False, is_underline2, is_used2]))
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
            addr = ProcessMap.lookup_address(info1["dump_start"] + pos)
            line = "{:s}{!s}|{:+#08x}|{:+06d}: {:s} | {:s} | {:s} | {:s} |".format(
                " " if is_line_same else "+",
                addr, pos, pos // double_ptrsize,
                hex_1_joined, ascii_1_joined,
                hex_2_joined, ascii_2_joined,
            )
            self.out.append(line)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @require_arch_set
    def do_invoke(self, args):
        if args.file_path is not None and args.file_path2 is not None:
            ret1 = GlibcHeapSnapshotCommand.read_snapshot(self.args.file_path)
            ret2 = GlibcHeapSnapshotCommand.read_snapshot(self.args.file_path2)
            file_path1 = os.path.basename(self.args.file_path)
            file_path2 = os.path.basename(self.args.file_path2)
        else:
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

            if args.file_path is None:
                if not hasattr(GlibcHeapSnapshotCommand, "last_dumped_filepath"):
                    err("Invalid filepath")
                    return
                ret2 = GlibcHeapSnapshotCommand.read_snapshot(GlibcHeapSnapshotCommand.last_dumped_filepath)
                file_path2 = os.path.basename(GlibcHeapSnapshotCommand.last_dumped_filepath)
            else:
                ret2 = GlibcHeapSnapshotCommand.read_snapshot(self.args.file_path)
                file_path2 = os.path.basename(self.args.file_path)

        if ret1 is None or ret2 is None:
            return
        raw1, info1 = ret1
        raw2, info2 = ret2

        # legend
        self.out = []
        fwidth = (runtime.current_arch.ptrsize * 2 + 2) * 2 + 7 + (runtime.current_arch.ptrsize * 2)
        fmt = " {:{:d}s} {:8s} {:6s}  {:{:d}s} {:{:d}s}"
        legend = [
            "Address", AddressUtil.get_format_address_width(), "Offset", "Line",
            file_path1, fwidth, file_path2, fwidth,
        ]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        # doit
        self.compare(memoryview(raw1), info1, memoryview(raw2), info2)
        self.print_output(check_terminal_size=True)
        return


class TraceMallocBreakpoint(gdb.Breakpoint):
    """Track allocations for malloc() etc."""

    def __init__(self, name, loc, output_filename):
        super().__init__("*{:#x}".format(loc.value), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.loc = loc
        self.output_filename = output_filename
        return

    def check_nested(self):
        tid = Pid.get_tid()
        for bp in gdb.breakpoints():
            try:
                if bp.__class__.__name__ in ["TraceMallocRetBreakpoint", "TraceReallocRetBreakpoint"]:
                    if tid == bp.tid:
                        if bp.enabled:
                            return True
            except Exception:
                pass
        return False

    def stop(self):
        Cache.reset_gef_caches()

        # fast return if nested break
        if self.check_nested():
            return False

        # set bp to return address
        if self.name in ["malloc", "valloc"]:
            _, size = runtime.current_arch.get_ith_parameter(0)
            nmemb = 1
            memptr = None
            alignment = None
        elif self.name == "calloc":
            _, nmemb = runtime.current_arch.get_ith_parameter(0)
            _, size = runtime.current_arch.get_ith_parameter(1)
            memptr = None
            alignment = None
        elif self.name in ["aligned_alloc", "memalign"]:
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
        ret_addr = gdb.newest_frame().older().pc()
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
        return

    def search_allocated_index(self, addr):
        for idx, (_action_index, allocated, _size) in enumerate(GlibcHeapTracerCommand.heap_allocated_list):
            if allocated.value == addr.value:
                return idx
        return None

    def search_freed_index(self, addr):
        for idx, (_action_index, freed, _size) in enumerate(GlibcHeapTracerCommand.heap_freed_list):
            if freed.value == addr.value:
                return idx
        return None

    def show_information(self, allocated):

        def get_offset_str(v):
            if v == 0:
                return ""
            arenas = GlibcHeap.get_all_arenas()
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
                Color.colorify("#{:d}".format(GlibcHeapTracerCommand.heap_action_index), "bold cyan"),
                get_offset_str(allocated.value),
            )
            padlen = 28 - len(Color.remove_color(text1))
            text1 += " " * padlen
            return text1

        def get_function_and_args():
            if self.name in ["malloc", "valloc"]:
                text2 = "{:s}({:#x})".format(
                    self.name, self.size,
                )
            elif self.name == "calloc":
                text2 = "{:s}({:#x}, {:#x})".format(
                    self.name, self.nmemb, self.size,
                )
            elif self.name in ["aligned_alloc", "memalign"]:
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
                caller = get_insn_prev().address
                caller = ProcessMap.lookup_address(caller)
                sym = Symbol.get_symbol_string(caller.value, nosymbol_string=" <NO_SYMBOL>")
                return "{!s}{:s}".format(caller, sym)
            except Exception:
                return ""

        # dump
        line = "{:s} - {:s} = {:s} @ {:s}".format(
            Color.colorify("Heap-Analysis", "bold yellow"),
            get_result(),
            get_function_and_args(),
            get_caller(),
        )
        gef_print(line)

        if self.output_filename:
            open(self.output_filename, "a").write(line + "\n")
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
            GlibcHeapTracerCommand.heap_freed_list.pop(idx)

        # add it to alloc-ed list
        item = (GlibcHeapTracerCommand.heap_action_index, allocated, self.nmemb * self.size)
        GlibcHeapTracerCommand.heap_allocated_list.append(item)
        return

    def stop(self):
        # check if expected thread
        if Pid.get_tid() != self.tid:
            return False

        # invalidate
        self.enabled = False
        Cache.reset_gef_caches()

        # count up action index
        GlibcHeapTracerCommand.heap_action_index += 1

        # get returned address
        if self.name == "posix_memalign":
            allocated = read_int_from_memory(self.memptr)
        else:
            allocated = AddressUtil.parse_address(runtime.current_arch.return_register)
        allocated = ProcessMap.lookup_address(allocated)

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
        return

    def check_nested(self):
        tid = Pid.get_tid()
        for bp in gdb.breakpoints():
            try:
                if bp.__class__.__name__ in ["TraceMallocRetBreakpoint", "TraceReallocRetBreakpoint"]:
                    if tid == bp.tid:
                        if bp.enabled:
                            return True
            except Exception:
                pass
        return False

    def stop(self):
        Cache.reset_gef_caches()

        # fast return if nested break
        if self.check_nested():
            return False

        # set bp to return address
        _, old_loc = runtime.current_arch.get_ith_parameter(0)
        old_loc = ProcessMap.lookup_address(old_loc)
        if self.name == "realloc":
            nmemb = 1
            _, size = runtime.current_arch.get_ith_parameter(1)
        elif self.name == "reallocarray":
            _, nmemb = runtime.current_arch.get_ith_parameter(1)
            _, size = runtime.current_arch.get_ith_parameter(2)

        TraceReallocRetBreakpoint(self.name, old_loc, nmemb, size, self.output_filename)
        return False


class TraceReallocRetBreakpoint(gdb.Breakpoint):
    """Internal breakpoint to retrieve the return value of realloc() etc."""

    def __init__(self, name, old_loc, nmemb, size, output_filename):
        ret_addr = gdb.newest_frame().older().pc()
        super().__init__("*{:#x}".format(ret_addr), gdb.BP_BREAKPOINT, internal=True)
        self.silent = True
        self.name = name
        self.old_loc = old_loc
        self.nmemb = nmemb
        self.size = size
        self.tid = Pid.get_tid()
        self.output_filename = output_filename
        GlibcHeapTracerCommand.clear_disabled_breakpoints()
        return

    def search_allocated_index(self, addr):
        for idx, (_action_index, allocated, _size) in enumerate(GlibcHeapTracerCommand.heap_allocated_list):
            if allocated.value == addr.value:
                return idx
        return None

    def search_freed_index(self, addr):
        for idx, (_action_index, freed, _size) in enumerate(GlibcHeapTracerCommand.heap_freed_list):
            if freed.value == addr.value:
                return idx
        return None

    def show_information(self, new_loc):

        def get_offset_str(v):
            if v == 0:
                return ""
            arenas = GlibcHeap.get_all_arenas()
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
                Color.colorify("#{:d}".format(GlibcHeapTracerCommand.heap_action_index), "bold cyan"),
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
                action_index = GlibcHeapTracerCommand.heap_allocated_list[idx][0]
                action_index_s = "{:s}".format(Color.colorify("#{:d}".format(action_index), "bold cyan"))

            if self.name == "realloc":
                text2 = "{:s}({!s}{:s}{:s}, {:#x})".format(
                    self.name,
                    self.old_loc if self.old_loc.value != 0 else Color.boldify("NULL"),
                    action_index_s, get_offset_str(self.old_loc.value), self.size,
                )
            elif self.name == "reallocarray":
                text2 = "{:s}({!s}{:s}{:s}, {:#x}, {:#x})".format(
                    self.name,
                    self.old_loc if self.old_loc.value != 0 else Color.boldify("NULL"),
                    action_index_s, get_offset_str(self.old_loc.value), self.nmemb, self.size,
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
                caller = get_insn_prev().address
                caller = ProcessMap.lookup_address(caller)
                sym = Symbol.get_symbol_string(caller.value, nosymbol_string=" <NO_SYMBOL>")
                return "{!s}{:s}".format(caller, sym)
            except Exception:
                return ""

        # dump
        line = "{:s} - {:s} = {:s} @ {:s} // {:s}".format(
            Color.colorify("Heap-Analysis", "bold yellow"),
            get_result(),
            get_function_and_args(),
            get_caller(),
            get_result_type(),
        )
        gef_print(line)

        if self.output_filename:
            open(self.output_filename, "a").write(line + "\n")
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
                GlibcHeapTracerCommand.heap_freed_list.pop(idx)
        elif self.old_loc.value != new_loc.value:
            # pop from allocated list if it was in it
            idx = self.search_allocated_index(self.old_loc)
            if idx is not None:
                GlibcHeapTracerCommand.heap_allocated_list.pop(idx)
            # pop from freed list if it was in it
            idx = self.search_freed_index(new_loc)
            if idx is not None:
                GlibcHeapTracerCommand.heap_freed_list.pop(idx)
        else:
            # pop from allocated list if it was in it
            idx = self.search_allocated_index(self.old_loc)
            if idx is not None:
                GlibcHeapTracerCommand.heap_allocated_list.pop(idx)

        # add new item to alloc-ed list
        item = (GlibcHeapTracerCommand.heap_action_index, new_loc, self.nmemb * self.size)
        GlibcHeapTracerCommand.heap_allocated_list.append(item)
        return

    def stop(self):
        # check if expected thread
        if Pid.get_tid() != self.tid:
            return False

        # invalidate
        self.enabled = False
        Cache.reset_gef_caches()

        # count up action index
        GlibcHeapTracerCommand.heap_action_index += 1

        # get returned address
        new_loc = AddressUtil.parse_address(runtime.current_arch.return_register)
        new_loc = ProcessMap.lookup_address(new_loc)

        # show information
        self.show_information(new_loc)

        # fast return if NULL
        if new_loc.value == 0:
            return False

        # check double free
        ret = self.check_double_free(self.old_loc)
        if ret:
            return True # break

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
        return

    def search_allocated_index(self, addr):
        if addr.value == 0:
            return None

        for idx, (_action_index, allocated, _size) in enumerate(GlibcHeapTracerCommand.heap_allocated_list):
            if allocated.value == addr.value:
                return idx
        return None

    def search_freed_index(self, addr):
        for idx, (_action_index, freed, _size) in enumerate(GlibcHeapTracerCommand.heap_freed_list):
            if freed.value == addr.value:
                return idx
        return None

    def show_information(self, to_free):

        def get_offset_str(v):
            if v == 0:
                return ""
            arenas = GlibcHeap.get_all_arenas()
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
                action_index = GlibcHeapTracerCommand.heap_allocated_list[idx][0]
                action_index_s = "{:s}".format(Color.colorify("#{:d}".format(action_index), "bold cyan"))

            text2 = "free({!s}{:s}{:s})".format(
                to_free if to_free.value != 0 else Color.boldify("NULL"),
                action_index_s, get_offset_str(to_free.value),
            )
            return text2

        def get_caller():
            try:
                caller = gdb.selected_frame().older().pc()
                caller = get_insn_prev(caller).address
                caller = ProcessMap.lookup_address(caller)
                sym = Symbol.get_symbol_string(caller.value, nosymbol_string=" <NO_SYMBOL>")
                return "{!s}{:s}".format(caller, sym)
            except Exception:
                return ""

        # dump
        line = "{:s} - {:s} = {:s} @ {:s}".format(
            Color.colorify("Heap-Analysis", "bold yellow"),
            get_result(),
            get_function_and_args(),
            get_caller(),
        )
        gef_print(line)

        if self.output_filename:
            open(self.output_filename, "a").write(line + "\n")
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

    def update_list(self, to_free):
        # move from allocated list to freed list
        idx = self.search_allocated_index(to_free)
        item = GlibcHeapTracerCommand.heap_allocated_list.pop(idx)
        item = (GlibcHeapTracerCommand.heap_action_index, item[1], item[2])
        GlibcHeapTracerCommand.heap_freed_list.append(item)
        return

    def stop(self):
        Cache.reset_gef_caches()

        # count up action index
        GlibcHeapTracerCommand.heap_action_index += 1

        # get the address to free
        _, to_free = runtime.current_arch.get_ith_parameter(0)
        to_free = ProcessMap.lookup_address(to_free)

        # show information
        self.show_information(to_free)

        # fast return if free(NULL)
        if to_free.value == 0:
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

        return False

    def check_nested(self, to_free):
        tid = Pid.get_tid()
        for bp in gdb.breakpoints():
            if isinstance(bp, TraceFreeRetBreakpoint) and bp.enabled:
                if (bp.traced_inferior == self.traced_inferior
                        and bp.tid == tid and bp.to_free == to_free.value):
                    return True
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

    _note_ = [
        "Note that splits and consolidates (which are performed inside `malloc` and `free`) are not tracked.",
        "So this is not a strict trace.",
    ]
    _note_ = "\n".join(_note_)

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

    def setup(self):

        def setup_breakpoints(bp_class, name):
            try:
                address = AddressUtil.parse_address(name)
                address = ProcessMap.lookup(address)
            except gdb.error:
                warn("breakpoint setup failed: {:s}".format(name))
                return
            bp_class(name, address, self.output_filename)
            return

        self.clean(None)
        if not GlibcHeapTracerCommand.heap_states:
            EventHooking.gef_on_exit_hook(self.clean)
        inferior = gdb.selected_inferior()
        GlibcHeapTracerCommand.heap_states[inferior] = self.get_state(inferior)

        ok("Tracking malloc()")
        setup_breakpoints(TraceMallocBreakpoint, "malloc")

        ok("Tracking free()")
        setup_breakpoints(TraceFreeBreakpoint, "free")

        ok("Tracking realloc()")
        setup_breakpoints(TraceReallocBreakpoint, "realloc")
        ok("Tracking reallocarray()")
        setup_breakpoints(TraceReallocBreakpoint, "reallocarray")

        ok("Tracking calloc()")
        setup_breakpoints(TraceMallocBreakpoint, "calloc")

        ok("Tracking aligned_alloc()")
        setup_breakpoints(TraceMallocBreakpoint, "aligned_alloc")
        ok("Tracking memalign()")
        setup_breakpoints(TraceMallocBreakpoint, "memalign")
        ok("Tracking posix_memalign()")
        setup_breakpoints(TraceMallocBreakpoint, "posix_memalign")
        ok("Tracking valloc()")
        setup_breakpoints(TraceMallocBreakpoint, "valloc")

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
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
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
