"""Supermalloc, dlmalloc, and Scudo heap dump commands."""

import argparse
import bisect
import collections
import functools
import math
import re
import struct

import gdb

from gef.commands.base import (
    BufferingOutput,
    ContextManager,
    Decorator,
    GenericCommand,
    exclude_specific_arch,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_specific_arch,
    parse_args,
    register_command,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian
from gef.core.color import Color, err, titlify
from gef.core.config import Config
from gef.core.memory import (
    is_valid_addr,
    read_int16_from_memory,
    read_int32_from_memory,
    read_int64_from_memory,
    read_int8_from_memory,
    read_int_from_memory,
    read_memory,
    u64,
)
from gef.core.process import ProcessMap, get_pagesize, is_arm64, is_core_file, is_m68k, is_ppc64
from gef.core.utils import GefUtil, align, slice_unpack

@register_command
class SupermallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """SuperMalloc heap free-list viewer (x64 only)."""

    _cmdline_ = "supermalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--cache", type=AddressUtil.parse_address,
                        help="use specific address for cache_for_thread (-a is ignored).")
    parser.add_argument("-a", "--all", action="store_true", help="dump cache_for_thread of all threads.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="display also empty lists, stale lists of global_cache, and full and uncommitted folios.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified SuperMalloc structure:",
        "",
        "+-cache_for_thread (TLS)-+  +-cache_for_cpu[cpu]-+  +-global_cache.gb[bin]-+",
        "| cb[bin].co[2]          |  | cb[bin].co[2]      |  | n_nonempty_caches    |",
        "|   bytecount            |  |   bytecount        |  | co[8]                |",
        "|   head, tail           |  |   head, tail       |  |   bytecount          |",
        "+------------------------+  +--------------------+  |   head, tail         |",
        "                                                    +----------------------+",
        "   +-object-+   +-object-+",
        "-->| next   |-->| next   |-->NULL",
        "   +--------+   +--------+",
        "",
        "+-dsbi--------------------------+         +-per_folio (in chunk header)-+",
        "| lists.b[offset(bin) + nfree]  |-------->| next, prev                  |<->per_folio<->...",
        "| fullest_offset[bin]           |         | inuse_bitmap[32]            |",
        "+-------------------------------+         +-----------------------------+",
        "",
        "+-free_large_objects[bin - 40]-+         +-chunk (2MiB aligned)----------+",
        "| head                         |-------->| cell[] (next or footprint)    |",
        "+------------------------------+         | objects[]                     |",
        "                                         +-------------------------------+",
        "",
        "+-free_chunks[k]-+       +-chunk_infos[chunk number]-+",
        "| chunk number   |------>| next chunk number         |-->...",
        "+----------------+       +---------------------------+",
        "",
        "* Allocation pops cache_for_thread first, then cache_for_cpu of the current CPU, then global_cache.",
        "* When the caches are empty, small objects come from the fullest folio, and large ones from free_large_objects.",
        "* Frees fill the caches in the same order, and only the overflow returns to folios or free_large_objects.",
        "* The last list of dsbi holds empty folios released by madvise().",
        "* Objects larger than 0xff000 bytes use whole chunks. Free ones are linked to free_chunks[log2(chunks)].",
        "* malloc() of large and huge objects returns the object (or the chunk) + a random multiple of 0x40 within a page.",
        "* The official build uses LTO, so static variables are found from `lea` and GOT loads, not from DWARF.",
        "* Without symbols, they are found by scanning, and empty ones cannot be found. `--cache` overrides the scan.",
        "* Supported version is the latest commit (2017/10/25) on x86_64 only, as upstream.",
    ])

    # malloc_internal.h
    PAGE_SIZE = 0x1000
    CHUNK_SIZE = 0x200000
    N_CHUNK_INFOS = 1 << 27
    SIZEOF_PER_FOLIO = 0x140
    # generated_constants.h
    BIN_NUMBER_LIMIT = 74
    FIRST_LARGE_BIN = 40
    FIRST_HUGE_BIN = 47
    # cache.cc
    CPU_LIMIT = 128
    GLOBAL_CACHE_DEPTH = 8
    SIZEOF_CACHE_FOR_BIN = 0x40
    SIZEOF_CACHE_FOR_CPU = SIZEOF_CACHE_FOR_BIN * FIRST_HUGE_BIN
    SIZEOF_GLOBAL_CACHE_FOR_BIN = 0x140
    # huge_malloc.cc
    LOG_MAX_CHUNKNUMBER = 27
    # generated_constants.cc: object_size, folio_size, objects_per_folio, folios_per_chunk, overhead_pages_per_chunk
    static_bin_info = [
        (0x8, 0x1000, 512, 472, 40), (0xa, 0x5000, 2048, 100, 8), (0xc, 0x3000, 1024, 166, 14),
        (0xe, 0x7000, 2048, 72, 6), (0x10, 0x1000, 256, 472, 40), (0x14, 0x5000, 1024, 100, 8),
        (0x18, 0x3000, 512, 166, 14), (0x1c, 0x7000, 1024, 72, 6), (0x20, 0x1000, 128, 472, 40),
        (0x28, 0x5000, 512, 100, 8), (0x30, 0x3000, 256, 166, 14), (0x38, 0x7000, 512, 72, 6),
        (0x40, 0x1000, 64, 472, 40), (0x50, 0x5000, 256, 100, 8), (0x60, 0x3000, 128, 166, 14),
        (0x70, 0x7000, 256, 72, 6), (0x80, 0x1000, 32, 472, 40), (0xa0, 0x5000, 128, 100, 8),
        (0xc0, 0x3000, 64, 166, 14), (0xe0, 0x7000, 128, 72, 6), (0x100, 0x1000, 16, 472, 40),
        (0x140, 0x5000, 64, 100, 8), (0x1c0, 0x7000, 64, 72, 6), (0x200, 0x1000, 8, 472, 40),
        (0x240, 0x9000, 64, 56, 5), (0x2c0, 0xb000, 64, 46, 4), (0x3c0, 0xf000, 64, 33, 3),
        (0x400, 0x1000, 4, 472, 40), (0x4c0, 0x13000, 64, 26, 3), (0x5c0, 0x17000, 64, 22, 2),
        (0x7c0, 0x1f000, 64, 16, 2), (0x800, 0x1000, 2, 472, 40), (0xac0, 0x2b000, 64, 11, 1),
        (0xf40, 0x3d000, 64, 8, 1), (0x1000, 0x1000, 1, 472, 40), (0x14c0, 0x53000, 64, 6, 1),
        (0x1c40, 0x71000, 64, 4, 1), (0x2000, 0x2000, 1, 246, 20), (0x2740, 0x9d000, 64, 3, 1),
        (0x37c0, 0xdf000, 64, 2, 1), (0x4000, 0x4000, 1, 127, 1), (0x8000, 0x8000, 1, 63, 1),
        (0x10000, 0x10000, 1, 31, 1), (0x20000, 0x20000, 1, 15, 1), (0x3f000, 0x3f000, 1, 8, 1),
        (0x7f000, 0x7f000, 1, 4, 1), (0xff000, 0xff000, 1, 2, 1),
    ]

    def initialize(self):
        self.chunk_info_cache = {}
        self.static_candidates = None
        # dynamic_small_bin_offset(): lists.b[] has objects_per_folio + 2 slots for each small bin
        self.dsbi_offset = [0]
        for _, _, objects_per_folio, _, _ in self.static_bin_info[:self.FIRST_LARGE_BIN]:
            self.dsbi_offset.append(self.dsbi_offset[-1] + objects_per_folio + 2)
        return

    def get_bin_number(self, addr):
        # chunk_infos[chunk number] is (bin + 1) | flags | size << 8 for allocated chunks
        chunk_number = addr // self.CHUNK_SIZE % self.N_CHUNK_INFOS
        if chunk_number not in self.chunk_info_cache:
            addr = self.chunk_infos + chunk_number * 4
            self.chunk_info_cache[chunk_number] = read_int32_from_memory(addr, safe=True)
        bin_and_size = self.chunk_info_cache[chunk_number]
        if not bin_and_size or not bin_and_size & 0x7f:
            return None
        return (bin_and_size & 0x7f) - 1

    def is_object(self, addr, bin_number):
        # objects are placed folio by folio after the chunk header
        if bin_number >= self.FIRST_HUGE_BIN or self.get_bin_number(addr) != bin_number:
            return False
        object_size, folio_size, objects_per_folio, folios_per_chunk, overhead_pages = self.static_bin_info[bin_number]
        offset = addr % self.CHUNK_SIZE - overhead_pages * self.PAGE_SIZE
        if offset < 0 or offset // folio_size >= folios_per_chunk:
            return False
        offset %= folio_size
        return offset % object_size == 0 and offset // object_size < objects_per_folio

    def is_header_entry(self, bin_number, size, addr):
        # per_folio (small) and large_object_list_cell (large) are arrays at the head of the chunk
        if self.get_bin_number(addr) != bin_number:
            return False
        offset = addr % self.CHUNK_SIZE
        return offset % size == 0 and offset // size < self.static_bin_info[bin_number][3]

    def read_per_folio(self, addr):
        """
        struct per_folio {
            per_folio* next __attribute__((aligned(64)));
            per_folio* prev;
            uint64_t inuse_bitmap[32]; // the bit is set if the object is in use
        }; // total: 0x140 bytes
        """
        values = struct.unpack("<34Q", read_memory(addr, 34 * 8))
        bitmap = sum(word << (64 * i) for i, word in enumerate(values[2:]))
        return values[0], values[1], bitmap

    def read_caches(self, addr, count):
        """
        struct CacheForCpu {
            struct CacheForBin {
                struct cached_objects {
                    uint64_t bytecount __attribute__((aligned(32)));
                    linked_list* head;
                    linked_list* tail;
                } co[2];
            } cb[first_huge_bin_number] __attribute__((aligned(64)));
        } cache_for_cpu[cpulimit]; // 0xbc0 bytes each (cache_for_thread is a single CacheForCpu)
        """
        words = slice_unpack(read_memory(addr, self.SIZEOF_CACHE_FOR_CPU * count), 8)
        caches = []
        for cpu in range(count):
            cache = []
            for bin_number in range(self.FIRST_HUGE_BIN):
                i = (cpu * self.FIRST_HUGE_BIN + bin_number) * 8
                cache.append((words[i:i + 3], words[i + 4:i + 7]))
            caches.append(cache)
        return caches

    def read_global_cache(self, addr):
        """
        struct GlobalCache {
            struct GlobalCacheForBin {
                uint8_t n_nonempty_caches __attribute__((aligned(64)));
                cached_objects co[global_cache_depth];
            } gb[first_huge_bin_number];
        } global_cache; // 0x140 bytes each
        """
        data = read_memory(addr, self.SIZEOF_GLOBAL_CACHE_FOR_BIN * self.FIRST_HUGE_BIN)
        global_cache = []
        for bin_number in range(self.FIRST_HUGE_BIN):
            offset = self.SIZEOF_GLOBAL_CACHE_FOR_BIN * bin_number
            co = [struct.unpack_from("<3Q", data, offset + 0x20 + 0x20 * i) for i in range(self.GLOBAL_CACHE_DEPTH)]
            global_cache.append((data[offset], co))
        return global_cache

    def read_dsbi(self, addr):
        """
        static struct {
            struct dynamic_small_bin_info {
                per_folio* b[11920]; // b0[514], b1[2050], ... for each small bin
            } lists __attribute__((aligned(4096)));
            uint16_t fullest_offset[first_large_bin_number];
        } dsbi;
        """
        n = self.dsbi_offset[-1]
        data = read_memory(addr, n * 8 + self.FIRST_LARGE_BIN * 2)
        lists = struct.unpack_from("<{:d}Q".format(n), data)
        fullest_offset = struct.unpack_from("<{:d}H".format(self.FIRST_LARGE_BIN), data, n * 8)
        return lists, fullest_offset

    def read_free_large_objects(self, addr):
        # large_object_list_cell* free_large_objects[first_huge_bin_number - first_large_bin_number];
        n = self.FIRST_HUGE_BIN - self.FIRST_LARGE_BIN
        return struct.unpack("<{:d}Q".format(n), read_memory(addr, n * 8))

    def read_free_chunks(self, addr):
        # chunknumber_t free_chunks[log_max_chunknumber];
        n = self.LOG_MAX_CHUNKNUMBER
        return struct.unpack("<{:d}I".format(n), read_memory(addr, n * 4))

    def is_cached_objects(self, bin_number, bytecount, head, tail):
        # an empty list has no bytes, and a list of the bin holds its objects
        if head == 0:
            return bytecount == 0
        if bytecount % self.static_bin_info[bin_number][0]:
            return False
        return self.is_object(head, bin_number) and self.is_object(tail, bin_number)

    def is_caches(self, addr, count):
        try:
            caches = self.read_caches(addr, count)
        except gdb.MemoryError:
            return False
        found = False
        for cache in caches:
            for bin_number, co in enumerate(cache):
                for bytecount, head, tail in co:
                    if not self.is_cached_objects(bin_number, bytecount, head, tail):
                        return False
                    found |= head != 0
        return found

    def is_global_cache(self, addr):
        try:
            global_cache = self.read_global_cache(addr)
        except gdb.MemoryError:
            return False
        found = False
        for bin_number, (n, co) in enumerate(global_cache):
            if n > self.GLOBAL_CACHE_DEPTH:
                return False
            # lists after n_nonempty_caches are stale
            for bytecount, head, tail in co[:n]:
                if head == 0 or not self.is_cached_objects(bin_number, bytecount, head, tail):
                    return False
            found |= n != 0
        return found

    def is_dsbi(self, addr):
        if addr % self.PAGE_SIZE:
            return False
        try:
            lists, fullest_offset = self.read_dsbi(addr)
        except gdb.MemoryError:
            return False
        found = False
        for bin_number in range(self.FIRST_LARGE_BIN):
            objects_per_folio = self.static_bin_info[bin_number][2]
            if fullest_offset[bin_number] > objects_per_folio:
                return False
            offset = self.dsbi_offset[bin_number]
            # lists.b[offset(bin) + nfree] holds folios with nfree free objects, and the last one holds empty folios
            for nfree, head in enumerate(lists[offset:offset + objects_per_folio + 2]):
                if head == 0:
                    continue
                if not self.is_header_entry(bin_number, self.SIZEOF_PER_FOLIO, head):
                    return False
                _, prev, bitmap = self.read_per_folio(head)
                if prev or bin(bitmap).count("1") != objects_per_folio - min(nfree, objects_per_folio):
                    return False
                found = True
        return found

    def is_free_large_objects(self, addr):
        try:
            heads = self.read_free_large_objects(addr)
        except gdb.MemoryError:
            return False
        found = False
        for i, head in enumerate(heads):
            if head and not self.is_header_entry(self.FIRST_LARGE_BIN + i, 8, head):
                return False
            found |= head != 0
        return found

    def is_free_chunk(self, k, chunk_number):
        # free_chunks[k] holds blocks of 2^k chunks aligned to their size, which are left mapped
        if chunk_number % (1 << k):
            return False
        if is_core_file():
            # the maps of a core file have only the file mappings, so its writable load sections are used instead
            return ProcessMap.lookup_range(chunk_number * self.CHUNK_SIZE) is not None
        section = ProcessMap.process_lookup_address(chunk_number * self.CHUNK_SIZE)
        return section is not None and not section.path and section.is_writable()

    def is_free_chunks(self, addr):
        try:
            heads = self.read_free_chunks(addr)
        except gdb.MemoryError:
            return False
        for k, head in enumerate(heads):
            if head and not self.is_free_chunk(k, head):
                return False
        return any(heads)

    def get_data_regions(self):
        # .data and .bss of each module are a writable file mapping and the following anonymous mappings
        regions = []
        if is_core_file():
            # the maps of a core file have only the file mappings, so its writable load sections are used instead
            for start, end in ProcessMap.get_core_writable_ranges():
                section = ProcessMap.process_lookup_address(start)
                if section is not None and section.path.startswith("/"):
                    regions.append([section.path, start, end])
                elif section is None and regions and regions[-1][2] == start and end - start < 0x1000000:
                    regions[-1][2] = end
            return regions
        for m in ProcessMap.get_process_maps():
            if not m.is_writable():
                continue
            if m.path.startswith("/"):
                regions.append([m.path, m.page_start, m.page_end])
            elif m.path == "" and regions and regions[-1][2] == m.page_start and m.size < 0x1000000:
                regions[-1][2] = m.page_end
        return regions

    def is_chunk_infos(self, table):
        # chunk_infos points to the table of 512MiB, mapped as a 2MiB aligned block
        if is_core_file():
            # the maps of a core file have only the file mappings, so its writable load sections are used instead
            ranges = ProcessMap.get_core_writable_ranges()
        else:
            ranges = []
            for m in ProcessMap.get_process_maps():
                if m.path or not m.is_writable():
                    continue
                ranges.append((m.page_start, m.page_end))
        table_end = next((end for start, end in ranges if start <= table < end), None)
        if table_end is None or table_end - table < self.N_CHUNK_INFOS * 4:
            return False
        # chunks are mapped with the same flags as the table and often merged with it, so check what it records
        for start, end in ranges:
            for chunk in range(start + (-start) % self.CHUNK_SIZE, end, self.CHUNK_SIZE):
                if table <= chunk < table + self.N_CHUNK_INFOS * 4:
                    continue
                bin_and_size = read_int32_from_memory(table + chunk // self.CHUNK_SIZE % self.N_CHUNK_INFOS * 4, safe=True)
                # (bin + 1) | 0x80 (size in pages) | size << 8
                if bin_and_size and 1 <= bin_and_size & 0x7f <= self.BIN_NUMBER_LIMIT and bin_and_size & 0x80:
                    return True
        return False

    def get_chunk_infos(self):
        try:
            addr = AddressUtil.parse_address("&chunk_infos")
            return addr, read_int_from_memory(addr)
        except gdb.error:
            pass
        for _, start, end in self.get_data_regions():
            try:
                words = slice_unpack(read_memory(start, end - start), 8)
            except gdb.MemoryError:
                continue
            for i, value in enumerate(words):
                if value and value % self.CHUNK_SIZE == 0 and self.is_chunk_infos(value):
                    return start + i * 8, value
        return None

    def get_static_candidates(self):
        # operands of `lea reg64, [rip + disp32]` for static variables, and of `mov reg64, [rip + disp32]`
        # loading the GOT entries of exported ones, in the module holding chunk_infos
        regions = [x for x in self.get_data_regions() if x[1] <= self.chunk_infos_addr < x[2]]
        if regions:
            path, start, end = regions[0]
        else:
            path, start, end = (None, 0, 0)
        candidates = set()
        for m in ProcessMap.get_process_maps():
            if m.path != path:
                continue
            # the maps of a core file have no permissions (and no CODE section for the text of shared libraries),
            # so all the mappings of the module are scanned
            if not m.is_executable() and not is_core_file():
                continue
            code = read_memory(m.page_start, m.size)
            for match in re.finditer(rb"[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
                target = m.page_start + match.end() + 4 + struct.unpack_from("<i", code, match.end())[0]
                if code[match.start() + 1] == 0x8b:
                    section = ProcessMap.process_lookup_address(target)
                    if section is None or section.path != path:
                        continue
                    target = read_int_from_memory(target)
                if start <= target < end:
                    candidates.add(target)
        return sorted(candidates)

    def find_static(self, name, is_valid):
        try:
            return AddressUtil.parse_address("&" + name)
        except gdb.error:
            pass
        # the official build uses LTO and static variables are not resolved even with DWARF
        if self.static_candidates is None:
            self.static_candidates = self.get_static_candidates()
        for addr in self.static_candidates:
            if is_valid(addr):
                return addr
        return None

    def get_thread_cache_heuristic(self):
        tls = runtime.current_arch.get_tls()
        if not tls:
            return None
        # cache_for_thread is placed in the static TLS below the thread pointer. The window is not limited to the mapping
        # holding it, since a thread stack from huge_malloc() is split by madvise(), and unreadable pages are read as zero
        start = tls - 0x10000
        words = slice_unpack(GefUtil.read_memory_padded(start, tls - start), 8)
        for addr in sorted(range(start, tls, 8), key=lambda x: tls - x):
            value = words[(addr - start) // 8]
            # the slot is the head or the tail of cb[bin].co[0] or cb[bin].co[1]
            if value == 0 or addr % self.SIZEOF_CACHE_FOR_BIN not in (0x8, 0x10, 0x28, 0x30):
                continue
            bin_number = self.get_bin_number(value)
            if bin_number is None or not self.is_object(value, bin_number):
                continue
            cache = addr - addr % self.SIZEOF_CACHE_FOR_BIN - self.SIZEOF_CACHE_FOR_BIN * bin_number
            if self.is_caches(cache, 1):
                return cache
        return None

    def get_thread_cache(self):
        try:
            return AddressUtil.parse_address("&cache_for_thread")
        except gdb.error:
            pass
        return self.get_thread_cache_heuristic()

    def get_thread_cache_list(self):
        if self.args.cache is not None:
            return [(gdb.selected_thread().num, self.args.cache)]

        if self.args.all:
            threads = None
        else:
            threads = [gdb.selected_thread()]
        cache_list = []
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                cache = self.get_thread_cache()
                if cache is not None:
                    cache_list.append((thread.num, cache))
        return cache_list

    def get_list(self, head, is_valid):
        # the lists are linked by the first word (objects, per_folio and large_object_list_cell)
        nodes = []
        cur = head
        while cur:
            if cur in nodes:
                return nodes, "{:#x} (loop detected)".format(cur)
            next_cur = read_int_from_memory(cur, safe=True)
            if next_cur is None or not is_valid(cur):
                return nodes, "{:#x} (corrupted)".format(cur)
            nodes.append(cur)
            cur = next_cur
        return nodes, None

    def get_chunk_list(self, k, head):
        # free chunks are linked by chunk_infos[chunk number].next
        nodes = []
        cur = head
        while cur:
            if cur in nodes:
                return nodes, "{:#x} (loop detected)".format(cur * self.CHUNK_SIZE)
            next_cur = read_int32_from_memory(self.chunk_infos + cur * 4, safe=True)
            if next_cur is None or not self.is_free_chunk(k, cur):
                return nodes, "{:#x} (corrupted)".format(cur * self.CHUNK_SIZE)
            nodes.append(cur)
            cur = next_cur
        return nodes, None

    def dump_error(self, error):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        if error:
            self.out.append(" -> {:s}".format(Color.colorify(error, corrupted_msg_color)))
        return

    def dump_objects(self, title, head, bin_number, num, tail=None):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(title)
        nodes, error = self.get_list(head, functools.partial(self.is_object, bin_number=bin_number))
        for addr in nodes:
            self.out.append(" -> {:s}".format(Color.colorify_hex(addr, freed_address_color)))
        if error:
            self.dump_error(error)
        elif num == len(nodes):
            self.out.append(" -> 0x0 (num: {:#x})".format(len(nodes)))
        else:
            self.out.append(" -> 0x0 (num: {:#x}, expected: {:#x})".format(len(nodes), num))
        if error is None and head and tail is not None:
            last = nodes[-1]
            if tail != last:
                self.dump_error("{:#x} (corrupted: tail does not match {:#x})".format(tail, last))
        return

    def dump_cache(self, title, addr, cache):
        for bin_number, co in enumerate(cache):
            if not self.args.verbose and not any(head for _, head, _ in co):
                continue
            size = self.static_bin_info[bin_number][0]
            self.out.append(titlify("{:s}.cb[{:#x}] (size: {:#x}) @ {:#x}".format(
                title, bin_number, size, addr + self.SIZEOF_CACHE_FOR_BIN * bin_number,
            )))
            for i, (bytecount, head, tail) in enumerate(co):
                if head or self.args.verbose:
                    msg = "co[{:#x}] (bytecount: {:#x}):".format(i, bytecount)
                    self.dump_objects(msg, head, bin_number, bytecount // size, tail)
        return

    def dump_thread_cache(self, thread_num, addr):
        title = "cache_for_thread @ {:#x} (Thread Id:{:d})".format(addr, thread_num)
        self.out.append(titlify(title, color="bold", msg_color="bold"))
        self.dump_cache("cache_for_thread", addr, self.read_caches(addr, 1)[0])
        return

    def dump_cache_for_cpu(self, addr):
        self.out.append(titlify("cache_for_cpu @ {:#x}".format(addr), color="bold", msg_color="bold"))
        for cpu, cache in enumerate(self.read_caches(addr, self.CPU_LIMIT)):
            # -v displays empty lists of used CPUs only
            if any(head for co in cache for _, head, _ in co):
                self.dump_cache("cache_for_cpu[{:#x}]".format(cpu), addr + self.SIZEOF_CACHE_FOR_CPU * cpu, cache)
        return

    def dump_global_cache(self, addr):
        self.out.append(titlify("global_cache @ {:#x}".format(addr), color="bold", msg_color="bold"))
        for bin_number, (n, co) in enumerate(self.read_global_cache(addr)):
            if not n and not self.args.verbose:
                continue
            size = self.static_bin_info[bin_number][0]
            self.out.append(titlify("global_cache.gb[{:#x}] (size: {:#x}, n_nonempty_caches: {:#x}) @ {:#x}".format(
                bin_number, size, n, addr + self.SIZEOF_GLOBAL_CACHE_FOR_BIN * bin_number,
            )))
            for i, (bytecount, head, tail) in enumerate(co):
                title = "co[{:#x}] (bytecount: {:#x}):".format(i, bytecount)
                if i < n:
                    self.dump_objects(title, head, bin_number, bytecount // size, tail)
                elif self.args.verbose:
                    # the lists after n_nonempty_caches are stale, and their objects may have been allocated again
                    self.out.append("{:s} stale (head: {:#x}, tail: {:#x})".format(title, head, tail))
        return

    def dump_dsbi(self, addr):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(titlify("dsbi @ {:#x}".format(addr), color="bold", msg_color="bold"))
        lists, fullest_offset = self.read_dsbi(addr)
        for bin_number in range(self.FIRST_LARGE_BIN):
            object_size, folio_size, objects_per_folio, _, overhead_pages = self.static_bin_info[bin_number]
            offset = self.dsbi_offset[bin_number]
            heads = lists[offset:offset + objects_per_folio + 2]
            if not self.args.verbose and not any(heads):
                continue
            self.out.append(titlify("dsbi.lists.b{:d} (size: {:#x}, fullest_offset: {:#x}) @ {:#x}".format(
                bin_number, object_size, fullest_offset[bin_number], addr + offset * 8,
            )))
            is_valid = functools.partial(self.is_header_entry, bin_number, self.SIZEOF_PER_FOLIO)
            for nfree, head in enumerate(heads):
                if not head:
                    continue
                nodes, error = self.get_list(head, is_valid)
                if nfree == 0:
                    title = "full folios"
                elif nfree > objects_per_folio:
                    title = "uncommitted folios"
                else:
                    title = "folios with {:#x} free objects".format(nfree)
                # full and uncommitted folios have nothing to show but their number
                if not self.args.verbose and nfree in (0, objects_per_folio + 1):
                    self.out.append("{:s} (num: {:#x})".format(title, len(nodes)))
                    self.dump_error(error)
                    continue
                self.out.append(title + ":")
                for per_folio in nodes:
                    # per_folio[n] in the chunk header describes the n-th folio after the header pages
                    chunk = per_folio - per_folio % self.CHUNK_SIZE
                    index = (per_folio - chunk) // self.SIZEOF_PER_FOLIO
                    start = chunk + overhead_pages * self.PAGE_SIZE + folio_size * index
                    _, _, bitmap = self.read_per_folio(per_folio)
                    msg = "per_folio @{:#x} (objects: {:#x}-{:#x}, in use: {:#x}/{:#x}".format(
                        per_folio, start, start + object_size * objects_per_folio, bin(bitmap).count("1"), objects_per_folio,
                    )
                    # the lowest clear bit is the next object to allocate
                    free_index = (~bitmap & (bitmap + 1)).bit_length() - 1
                    if free_index < objects_per_folio:
                        msg += ", next: {:s}".format(Color.colorify_hex(start + object_size * free_index, freed_address_color))
                    self.out.append(" -> {:s})".format(msg))
                self.dump_error(error)
        return

    def dump_free_large_objects(self, addr):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(titlify("free_large_objects @ {:#x}".format(addr), color="bold", msg_color="bold"))
        for i, head in enumerate(self.read_free_large_objects(addr)):
            if not head and not self.args.verbose:
                continue
            bin_number = self.FIRST_LARGE_BIN + i
            size = self.static_bin_info[bin_number][0]
            self.out.append(titlify("free_large_objects[{:#x}] (size: {:#x}) @ {:#x}".format(i, size, addr + 8 * i)))
            nodes, error = self.get_list(head, functools.partial(self.is_header_entry, bin_number, 8))
            for cell in nodes:
                # the n-th cell of the chunk header describes the n-th object after the header page
                chunk = cell - cell % self.CHUNK_SIZE
                obj = chunk + self.PAGE_SIZE + (cell - chunk) // 8 * size
                self.out.append(" -> {:s} (cell: {:#x})".format(Color.colorify_hex(obj, freed_address_color), cell))
            self.dump_error(error)
            if not error:
                self.out.append(" -> 0x0 (num: {:#x})".format(len(nodes)))
        return

    def dump_free_chunks(self, addr):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(titlify("free_chunks @ {:#x}".format(addr), color="bold", msg_color="bold"))
        for k, head in enumerate(self.read_free_chunks(addr)):
            if not head and not self.args.verbose:
                continue
            self.out.append(titlify("free_chunks[{:#x}] (size: {:#x}) @ {:#x}".format(k, self.CHUNK_SIZE << k, addr + 4 * k)))
            nodes, error = self.get_chunk_list(k, head)
            for chunk_number in nodes:
                chunk = Color.colorify_hex(chunk_number * self.CHUNK_SIZE, freed_address_color)
                self.out.append(" -> {:s} (chunk number: {:#x})".format(chunk, chunk_number))
            self.dump_error(error)
            if not error:
                self.out.append(" -> 0x0 (num: {:#x})".format(len(nodes)))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_64",))
    def do_invoke(self, args):
        self.initialize()
        try:
            chunk_infos = self.get_chunk_infos()
        except gdb.error:
            err("Cannot read chunk_infos")
            return
        if chunk_infos is None:
            err("Could not find chunk_infos")
            return
        self.chunk_infos_addr, self.chunk_infos = chunk_infos

        self.out = []
        self.out.append("chunk_infos @ {:#x}: {:#x}".format(self.chunk_infos_addr, self.chunk_infos))
        try:
            cache_list = self.get_thread_cache_list()
        except gdb.error:
            cache_list = []
        if not cache_list:
            self.err_add_out("Could not find cache_for_thread")
        for thread_num, cache in cache_list:
            try:
                self.dump_thread_cache(thread_num, cache)
            except gdb.error:
                self.err_add_out("Cannot read cache_for_thread at {:#x}".format(cache))

        for name, is_valid, dump in [
            ("cache_for_cpu", functools.partial(self.is_caches, count=self.CPU_LIMIT), self.dump_cache_for_cpu),
            ("global_cache", self.is_global_cache, self.dump_global_cache),
            ("dsbi", self.is_dsbi, self.dump_dsbi),
            ("free_large_objects", self.is_free_large_objects, self.dump_free_large_objects),
            ("free_chunks", self.is_free_chunks, self.dump_free_chunks),
        ]:
            try:
                addr = self.find_static(name, is_valid)
                if addr is None:
                    self.err_add_out("Could not find {:s}".format(name))
                else:
                    dump(addr)
            except gdb.error as exception:
                self.err_add_out("Cannot read {:s}: {!s}".format(name, exception))
        self.print_output()
        return

@register_command
class MozjemallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """mozjemalloc (Firefox 58~) arena/bin/run/large/huge viewer."""

    _cmdline_ = "mozjemalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-a", "--arena", type=AddressUtil.parse_address, help="dump only the specified arena_t.")
    parser.add_argument("-b", "--bin-index", type=int, help="dump only the specified bin (small size class).")
    parser.add_argument("-x", "--address", type=AddressUtil.parse_address,
                        help="show the arena, run, region and state of this address.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet mode.")
    parser.add_argument("-v", "--verbose", action="store_true", help="also dump the state of each region and free runs.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}                    # dump the bins, large and huge allocations of all arenas",
        "{0:s} -b 3 -v            # dump bin[3] of all arenas with the state of each region",
        "{0:s} -x 0x7ffff7615480  # show which region the address belongs to",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified mozjemalloc structure:",
        "",
        "+-arena_t---------------------+       +-chunk (1MiB aligned)---------------------------+",
        "| mBins[]                     |<------| arena_chunk_t                                  |",
        "|  arena_bin_t                |       |  mArena                                        |",
        "|   mCurrentRun (~Firefox133) |---+   |  mPageMap[] (bits of each page)                |",
        "|   mNonFullRuns              |---+   |   small: run address | ALLOCATED               |",
        "|   mSizeClass                |   |   |   large: size | LARGE | ALLOCATED (1st page)   |",
        "|   mRunNumRegions            |   |   |   free : size (1st and last page)              |",
        "|   mRunFirstRegionOffset     |   |   | run                                            |",
        "| ...                         |   +-->|  arena_run_t                                   |",
        "+-----------------------------+       |   mRunListElem (Firefox134~)                   |",
        "                                      |   mBin, mNumFree, mRegionsMask[] (bit=1: free) |",
        "                                      |  region[0], region[1], ...                     |",
        "                                      | large allocation                               |",
        "                                      | free pages                                     |",
        "                                      +------------------------------------------------+",
        "",
        "+-huge (static)-+    +-extent_node_t-+",
        "| mRoot         |--->| mLinkByAddr   |--> extent_node_t, ...",
        "+---------------+    | mAddr         |--> huge allocation (chunks)",
        "                     | mSize         |",
        "                     | mArena        |",
        "                     +---------------+",
        "",
        "* Firefox 58~133: mNonFullRuns is a tree of mPageMap[] entries in address order, and mCurrentRun is used first.",
        "  Firefox 134~: mNonFullRuns is a list of arena_run_t, and its head is used first.",
        "* Full runs are not linked from the bin. GEF finds them in the page map and displays them as `full run`.",
        "* The region in a run is picked randomly since Firefox 78, so the next region is not predictable.",
        "* GEF finds the chunks by scanning memory, so debug symbols are not needed.",
        "  Arenas without chunks or huge allocations are not displayed.",
        "* The page map, the page size and the layouts of arena_run_t and arena_bin_t are derived from memory.",
        "* PHC may take its pages as a huge allocation; allocations of PHC in them are not displayed.",
        "* Firefox 57 and older use other structures, and are not supported.",
    ])

    CHUNK_SIZE = 0x100000
    RUN_MAGIC = 0x384adf93
    # arena_t including mBins[] is smaller than this
    ARENA_SCAN_SIZE = 0x2000

    def read_words(self, addr, size):
        data = read_memory(addr, size, safe=True)
        if data is None:
            return None
        return slice_unpack(data, self.ptrsize)

    @staticmethod
    def is_next_size_class(prev, size):
        # tiny (~Firefox 145), quantum (0x10), quantum-wide (0x100, Firefox 95~) and sub-page (power of 2) classes
        if prev < 0x10:
            return size == prev * 2
        if prev < 0x200:
            return size == prev + 0x10
        if prev < 0x1000:
            return size in (prev + 0x100, prev * 2)
        return size == prev * 2 and size <= 0x8000

    def find_bins(self, arena):
        """Return (address of mBins[], sizeof(arena_bin_t), offsetof(arena_bin_t, mRunNumRegions), [mSizeClass])
        of arena_t, or None if it is not an arena."""
        if arena in self.bins_cache:
            return self.bins_cache[arena]
        self.bins_cache[arena] = None
        section = ProcessMap.process_lookup_address(arena)
        if arena % self.ptrsize or section is None or not section.is_writable():
            return None
        # the base allocator may map arenas in adjacent mappings
        end = section.page_end
        for m in ProcessMap.get_process_maps():
            if m.page_start == end and m.is_readable():
                end = m.page_end
        data = read_memory(arena, min(self.ARENA_SCAN_SIZE, end - arena), safe=True)
        if data is None:
            return None
        words = slice_unpack(data, self.ptrsize)

        def is_bin(k, offset):
            # mSizeClass is words[k], and arena_bin_t starts 2 pointers before it
            pos = (k - 2) * self.ptrsize + offset
            if k < 2 or pos + 12 > len(data):
                return False
            nregs, nelms, reg0 = slice_unpack(data[pos:pos + 12], 4)
            return nregs and nelms == (nregs + 31) // 32 and (reg0 + nregs * words[k]) % 0x400 == 0

        for i, value in enumerate(words):
            if value != 0x10:
                continue
            for stride in range(2, 0x20):
                if [words[i + stride * k] for k in range(1, 4) if i + stride * k < len(words)] != [0x20, 0x30, 0x40]:
                    continue
                # mSizeClass follows mCurrentRun and mNonFullRuns (~Firefox 133), or mNonFullRuns (Firefox 134~).
                # mRunNumRegions, mRunNumRegionsMask and mRunFirstRegionOffset follow mSizeClass and mRunSize
                # (~Firefox 109), or mSizeClass (Firefox 110~).
                for offset in (self.ptrsize * 4, self.ptrsize * 3):
                    if not all(is_bin(i + stride * k, offset) for k in range(4)):
                        continue
                    # tiny classes (sizeof(void*) ~ 8, ~Firefox 145) precede the quantum classes
                    start = i
                    while start >= stride and self.ptrsize <= words[start - stride] < 0x10:
                        if not self.is_next_size_class(words[start - stride], words[start]):
                            break
                        if not is_bin(start - stride, offset):
                            break
                        start -= stride
                    sizes = [words[start]]
                    for k in range(start + stride, len(words), stride):
                        if not self.is_next_size_class(sizes[-1], words[k]) or not is_bin(k, offset):
                            break
                        sizes.append(words[k])
                    bins_addr = arena + (start - 2) * self.ptrsize
                    self.bins_cache[arena] = (bins_addr, stride * self.ptrsize, offset, sizes)
                    return self.bins_cache[arena]
        return None

    def read_bins(self, arena):
        bins_addr, stride, offset, sizes = self.find_bins(arena)
        data = read_memory(bins_addr, stride * len(sizes))
        bins = []
        for i, size in enumerate(sizes):
            base = stride * i
            first, second = slice_unpack(data[base:base + self.ptrsize * 2], self.ptrsize)
            nregs, nelms, reg0 = slice_unpack(data[base + offset:base + offset + 12], 4)
            bins.append({
                "addr": bins_addr + base, "size": size, "nregs": nregs, "nelms": nelms, "reg0": reg0,
                "run_size": reg0 + nregs * size, "first": first, "second": second
            })
        return bins

    def scan_chunks(self):
        chunks = []
        for m in ProcessMap.get_process_maps():
            # chunks are anonymous mappings, which may be named (e.g., [anon:...] or <explored> of the slow path)
            if not m.is_writable() or m.path.startswith("/"):
                continue
            for chunk in range(m.page_start + (-m.page_start) % self.CHUNK_SIZE, m.page_end, self.CHUNK_SIZE):
                arena = read_int_from_memory(chunk, safe=True)
                if arena and self.find_bins(arena):
                    chunks.append((chunk, arena))
        return chunks

    def decode_map(self, chunk, map_offset, page):
        """Return [(page index, number of pages, bits)] of mPageMap[], or None if it is inconsistent.
        arena_chunk_map_t is {link (2 pointers), bits}."""
        npages = self.CHUNK_SIZE // page
        words = self.read_words(chunk + map_offset, npages * self.ptrsize * 3)
        if words is None:
            return None
        mapbits = words[2::3]
        runs = []
        i = 0
        while i < npages:
            bits = mapbits[i]
            size = bits & ~(page - 1)
            if bits & 0x3 == 0x1: # small run: every page has the run address
                n = 1
                while i + n < npages and mapbits[i + n] == bits:
                    n += 1
                if size != chunk + i * page:
                    return None
            elif bits & 0x3 == 0x3: # large run: the first page has the size, and the others have only flags
                n = size // page
                if n == 0 or any(x != 0x3 for x in mapbits[i + 1:i + n]):
                    return None
            elif size: # free run: the first and the last pages have the size
                n = size // page
                if i + n > npages or mapbits[i + n - 1] & ~(page - 1) != size:
                    return None
            else: # header or guard page
                n = 1
            if i + n > npages:
                return None
            runs.append((i, n, bits))
            i += n
        return runs

    def find_map_layout(self):
        """Return (offsetof(arena_chunk_t, mPageMap), page size) decoding the most small runs."""
        # int, pointers and size_t are aligned to 2 bytes on m68k, so mPageMap follows the bools at +0x12 (134~)
        if is_m68k():
            step = 2
        else:
            step = self.ptrsize
        best, best_count = None, 0
        for page in (0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000):
            for map_offset in range(self.ptrsize * 2, self.ptrsize * 9, step):
                count = 0
                for chunk, _ in self.chunks[:8]:
                    runs = self.decode_map(chunk, map_offset, page)
                    if runs is not None:
                        count += sum(1 for _, _, bits in runs if bits & 0x3 == 0x1)
                if count > best_count:
                    best, best_count = (map_offset, page), count
        return best

    def make_run_layout(self, diag, has_list):
        # arena_run_t: [mMagic, mNumFree (MOZ_DIAGNOSTIC_ASSERT_ENABLED)], [mRunListElem (Firefox 134~)],
        #              mBin, mRegionsMinElement, [mNumFree], mRegionsMask[]
        if diag:
            offset = 8
        else:
            offset = 0
        layout = {"diag": diag, "list": None}
        if has_list:
            layout["list"] = offset
            offset += self.ptrsize * 2
        layout["bin"] = align(offset, self.ptrsize)
        minelm = layout["bin"] + self.ptrsize
        if diag:
            layout["nfree"] = 4
        else:
            layout["nfree"] = minelm + 4
        if diag:
            layout["mask"] = minelm + 4
        else:
            layout["mask"] = minelm + 8
        return layout

    def read_free_regions(self, addr, b):
        words = slice_unpack(read_memory(addr, b["nelms"] * 4), 4)
        return {i for i in range(b["nregs"]) if (words[i // 32] >> (i % 32)) & 1}

    def read_run(self, arena, run, npages, layout):
        """Return the record of the small run, or an error message."""
        bins = self.arena_bins[arena]
        if layout["diag"] and read_int32_from_memory(run, safe=True) != self.RUN_MAGIC:
            return "run @ {:#x}: invalid mMagic".format(run)
        bin_addr = read_int_from_memory(run + layout["bin"], safe=True)
        index, remainder = divmod((bin_addr or 0) - bins[0]["addr"], self.bin_stride)
        if remainder or not 0 <= index < len(bins):
            return "run @ {:#x}: invalid mBin {:#x}".format(run, bin_addr or 0)
        b = bins[index]
        if b["run_size"] != npages * self.page:
            return "run @ {:#x}: {:#x} pages for bin[{:d}]".format(run, npages, index)
        try:
            free = self.read_free_regions(run + layout["mask"], b)
        except gdb.MemoryError:
            return "run @ {:#x}: cannot read mRegionsMask".format(run)
        return {
            "run": run, "arena": arena, "index": index, "bin": b, "addr": run + b["reg0"],
            "nfree": read_int32_from_memory(run + layout["nfree"]), "free": free
        }

    def find_run_layout(self, small_runs):
        best, best_count = None, 0
        for diag in (False, True):
            for has_list in (False, True):
                layout = self.make_run_layout(diag, has_list)
                count = 0
                for arena, run, npages in small_runs[:0x40]:
                    record = self.read_run(arena, run, npages, layout)
                    if isinstance(record, dict) and record["nfree"] == len(record["free"]):
                        count += 1
                if count > best_count:
                    best, best_count = layout, count
        return best

    def map_element_to_run(self, node):
        # mNonFullRuns (~Firefox 133) links the page map entry of the first page of each run
        chunk = node & ~(self.CHUNK_SIZE - 1)
        index, remainder = divmod(node - chunk - self.map_offset, self.ptrsize * 3)
        if remainder or not 0 <= index < self.CHUNK_SIZE // self.page:
            return None
        return chunk + index * self.page

    def walk_tree(self, root, link, is_valid):
        """Return the nodes of RedBlackTree in order and an error message.
        RedBlackTreeNode {mLeft, mRightAndColor} is at `link` of each node. The lowest bit of mRightAndColor is a color."""
        nodes = []
        seen = set()
        stack = []
        cur = root
        while stack or cur:
            while cur:
                if cur in seen:
                    return nodes, "{:#x} (loop detected)".format(cur)
                seen.add(cur)
                left = read_int_from_memory(cur + link, safe=True)
                if left is None or not is_valid(cur):
                    return nodes, "{:#x} (corrupted)".format(cur)
                stack.append(cur)
                cur = left
            cur = stack.pop()
            nodes.append(cur)
            cur = read_int_from_memory(cur + link + self.ptrsize) & ~1
        return nodes, None

    def walk_list(self, head, is_valid):
        # DoublyLinkedListElement is {mNext, mPrev}
        nodes = []
        cur = head
        previous = 0
        while cur:
            if cur in nodes:
                return nodes, "{:#x} (loop detected)".format(cur)
            if not is_valid(cur):
                return nodes, "{:#x} (corrupted)".format(cur)
            if read_int_from_memory(cur + self.run_layout["list"] + self.ptrsize, safe=True) != previous:
                return nodes, "{:#x} (corrupted mPrev)".format(cur)
            nodes.append(cur)
            previous = cur
            cur = read_int_from_memory(cur + self.run_layout["list"])
        return nodes, None

    def link_runs(self, b, records):
        """Set the kind of the runs of the bin, and return them in the order of use and an error message."""
        by_run = {r["run"]: r for r in records}
        for r in records:
            if r["nfree"] == 0:
                r["kind"] = "full run"
            else:
                r["kind"] = "unlinked run"
        if self.run_layout["list"] is None:
            def is_valid(node):
                return self.map_element_to_run(node) in by_run

            current = by_run.get(b["first"])
            if current:
                current["kind"] = "current run"
            nodes, error = self.walk_tree(b["second"], 0, is_valid)
            if b["first"] and current is None:
                error = "mCurrentRun {:#x} (corrupted)".format(b["first"])
            linked = [by_run[self.map_element_to_run(x)] for x in nodes]
            if current:
                linked = ([current]) + [r for r in linked if r is not current]
            else:
                linked = ([]) + [r for r in linked if r is not current]
        else:
            nodes, error = self.walk_list(b["first"], by_run.__contains__)
            linked = [by_run[x] for x in nodes]
        for r in linked:
            if r["kind"] != "current run":
                r["kind"] = "run"
        others = sorted((r for r in records if r not in linked), key=lambda r: r["run"])
        return linked + others, error

    def is_extent_node(self, node):
        # extent_node_t: mLinkBySize or mArenaId, mLinkByAddr, mAddr, mSize, mArena
        if node % self.ptrsize == 0:
            words = self.read_words(node, self.ptrsize * 7)
        else:
            words = None
        if words is None:
            return False
        addr, size, arena = words[4:7]
        return addr and addr % self.CHUNK_SIZE == 0 and size and size % self.page == 0 and self.find_bins(arena)

    def find_huge(self):
        """Return the address of `huge` and its extent_node_t, or (None, [])."""
        maps = ProcessMap.get_process_maps()
        anon = sorted((m.page_start, m.page_end) for m in maps if m.is_writable() and not m.path.startswith("/"))
        starts = [start for start, _ in anon]
        # .data and .bss of each module are the writable file mappings and the mappings that follow the module
        # (.bss may have no file mapping before it, may hold the static TLS, may be named [anon:.bss] on Android,
        # or may be merged with [heap] while ASLR is off)
        regions = []
        module_end = None
        for m in maps:
            # a mapping without a file belongs to the module only if it follows the module and is not too large
            if not m.path.startswith("/") and m.page_start != module_end:
                continue
            if not m.path.startswith("/") and m.size >= 0x1000000:
                continue
            module_end = m.page_end
            if not m.is_writable():
                continue
            if regions and regions[-1][1] == m.page_start:
                regions[-1][1] = m.page_end
            else:
                regions.append([m.page_start, m.page_end])
        best, best_distance = (None, []), None
        for start, end in regions:
            words = self.read_words(start, end - start)
            if words is None:
                continue
            for k, value in enumerate(words):
                index = bisect.bisect_right(starts, value) - 1
                if index < 0 or value >= anon[index][1] or not self.is_extent_node(value):
                    continue
                # mLinkByAddr
                nodes, error = self.walk_tree(value, self.ptrsize * 2, self.is_extent_node)
                if error:
                    continue
                values = [self.read_words(node + self.ptrsize * 4, self.ptrsize * 3) for node in nodes]
                if any(x[0] >= y[0] for x, y in zip(values, values[1:])):
                    continue
                # huge_allocated in the same module is the total of mSize. It rejects the free list of extent_node_t,
                # whose stale links may still form a tree.
                total = sum(x[1] for x in values)
                distance = min((abs(i - k) for i, x in enumerate(words) if x == total), default=None)
                if distance is not None and (best_distance is None or distance < best_distance):
                    best = start + k * self.ptrsize, [(node,) + tuple(x) for node, x in zip(nodes, values)]
                    best_distance = distance
        return best

    def initialize(self):
        self.ptrsize = runtime.current_arch.ptrsize
        self.bins_cache = {}
        self.chunks = self.scan_chunks()
        if not self.chunks:
            err("Could not find any arena chunk")
            return False
        layout = self.find_map_layout()
        if layout is None:
            err("Could not decode the page map of the chunks")
            return False
        self.map_offset, self.page = layout

        arena = self.chunks[0][1]
        bins_addr, self.bin_stride, self.nregs_offset, _ = self.find_bins(arena)
        self.bins_addr_offset = bins_addr - arena

        self.arena_bins = {}
        self.decoded = {}
        small_runs = []
        for chunk, arena in self.chunks:
            if arena not in self.arena_bins:
                self.arena_bins[arena] = self.read_bins(arena)
            self.decoded[chunk] = self.decode_map(chunk, self.map_offset, self.page)
            for i, n, bits in self.decoded[chunk] or []:
                if bits & 0x3 == 0x1:
                    small_runs.append((arena, chunk + i * self.page, n))
        self.run_layout = self.find_run_layout(small_runs)
        if self.run_layout is None:
            err("Could not find the layout of arena_run_t")
            return False
        self.huge_addr, self.huge = self.find_huge()

        if self.args.meta:
            self.quiet_info("offsetof(arena_chunk_t, mPageMap): {:#x}".format(self.map_offset))
            self.quiet_info("sizeof(arena_chunk_map_t): {:#x}".format(self.ptrsize * 3))
            self.quiet_info("page size: {:#x}".format(self.page))
            self.quiet_info("offsetof(arena_t, mBins): {:#x}".format(self.bins_addr_offset))
            self.quiet_info("sizeof(arena_bin_t): {:#x}".format(self.bin_stride))
            self.quiet_info("offsetof(arena_bin_t, mRunNumRegions): {:#x}".format(self.nregs_offset))
            if self.run_layout["list"] is not None:
                self.quiet_info("offsetof(arena_run_t, mRunListElem): {:#x}".format(self.run_layout["list"]))
            for name, key in (("mBin", "bin"), ("mNumFree", "nfree"), ("mRegionsMask", "mask")):
                self.quiet_info("offsetof(arena_run_t, {:s}): {:#x}".format(name, self.run_layout[key]))
            if self.huge_addr is not None:
                self.quiet_info("huge: {:#x}".format(self.huge_addr))
        return True

    def collect(self):
        """Classify the runs of each arena by the page map."""
        self.records = collections.defaultdict(lambda: collections.defaultdict(list))
        self.large = collections.defaultdict(list)
        self.free_runs = collections.defaultdict(list)
        self.errors = collections.defaultdict(list)
        for chunk, arena in self.chunks:
            # the first word of a huge allocation may happen to point to an arena
            if any(addr <= chunk < addr + size for _, addr, size, _ in self.huge):
                continue
            if self.decoded[chunk] is None:
                self.errors[arena].append("Cannot decode the page map of the chunk {:#x}".format(chunk))
                continue
            for i, n, bits in self.decoded[chunk]:
                addr = chunk + i * self.page
                if bits & 0x3 == 0x1:
                    record = self.read_run(arena, addr, n, self.run_layout)
                    if isinstance(record, dict):
                        self.records[arena][record["index"]].append(record)
                    else:
                        self.errors[arena].append(record)
                elif bits & 0x3 == 0x3:
                    self.large[arena].append((addr, n * self.page))
                elif bits & ~(self.page - 1):
                    self.free_runs[arena].append((addr, n * self.page))
        self.ordered = collections.defaultdict(dict)
        for arena, records in self.records.items():
            for index, runs in records.items():
                self.ordered[arena][index] = self.link_runs(self.arena_bins[arena][index], runs)
        return

    def region_state(self, record, i):
        if i in record["free"]:
            return "free"
        return "used"

    def dump_run(self, record):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        used_address_color = Config.get("theme.heap_chunk_address_used")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        b = record["bin"]
        msg = "    {:s} @ {:#x}: regions={:#x}-{:#x} nfree={:d}/{:d}".format(
            record["kind"], record["run"], record["addr"], record["addr"] + b["nregs"] * b["size"],
            len(record["free"]), b["nregs"],
        )
        if record["nfree"] != len(record["free"]):
            msg += Color.colorify(" (mNumFree={:d} does not match the bitmap)".format(record["nfree"]), corrupted_msg_color)
        if record["kind"] == "unlinked run":
            msg += Color.colorify(" (not linked from the bin)", corrupted_msg_color)
        self.out.append(msg)
        if self.args.verbose:
            for i in range(b["nregs"]):
                addr = record["addr"] + b["size"] * i
                state = self.region_state(record, i)
                if state == "free":
                    color = freed_address_color
                else:
                    color = used_address_color
                self.out.append("        region[{:d}] {:s} {:s}".format(i, Color.colorify_hex(addr, color), state))
        return

    def dump_arena(self, arena):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        used_address_color = Config.get("theme.heap_chunk_address_used")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        self.out.append(titlify("arena @ {:#x}".format(arena), color="bold", msg_color="bold"))
        if self.args.verbose:
            chunks = [chunk for chunk, x in self.chunks if x == arena]
            self.out.append("chunks: {:s}".format(", ".join("{:#x}".format(x) for x in chunks)))
        for msg in self.errors[arena]:
            self.err_add_out(msg)
        for index, (runs, error) in sorted(self.ordered[arena].items()):
            if self.args.bin_index is not None and index != self.args.bin_index:
                continue
            b = self.arena_bins[arena][index]
            self.out.append("bin[{:d}] @ {:#x} (size={:s}, run_size={:#x}, nregs={:d}):".format(
                index, b["addr"], Color.colorify_hex(b["size"], chunk_size_color), b["run_size"], b["nregs"],
            ))
            for record in runs:
                self.dump_run(record)
            if error:
                self.out.append("    -> {:s}".format(Color.colorify(error, corrupted_msg_color)))
        if self.args.bin_index is not None:
            return
        for addr, size in sorted(self.large[arena]):
            self.out.append("large @ {:s}: size={:s}".format(
                Color.colorify_hex(addr, used_address_color), Color.colorify_hex(size, chunk_size_color),
            ))
        for node, addr, size, owner in self.huge:
            if owner == arena:
                self.out.append("huge @ {:s}: size={:s} (extent_node_t @ {:#x})".format(
                    Color.colorify_hex(addr, used_address_color), Color.colorify_hex(size, chunk_size_color), node,
                ))
        if self.args.verbose:
            for addr, size in sorted(self.free_runs[arena]):
                self.out.append("free run @ {:s}: size={:s}".format(
                    Color.colorify_hex(addr, freed_address_color), Color.colorify_hex(size, chunk_size_color),
                ))
        return

    def locate_address(self, target):
        for arena, ordered in sorted(self.ordered.items()):
            for index, (runs, _) in sorted(ordered.items()):
                for record in runs:
                    b = record["bin"]
                    if not record["run"] <= target < record["run"] + b["run_size"]:
                        continue
                    self.out.append("address:    {:#x}".format(target))
                    self.out.append("arena:      {:#x}".format(arena))
                    self.out.append("size class: bin[{:d}] (size={:#x})".format(index, b["size"]))
                    self.out.append("run:        {:#x}-{:#x} ({:s})".format(
                        record["run"], record["run"] + b["run_size"], record["kind"],
                    ))
                    region, offset = divmod(target - record["addr"], b["size"])
                    if target < record["addr"]:
                        self.out.append("region:     none (run header)")
                        return
                    self.out.append("region:     region[{:d}/{:d}] @ {:#x} (+{:#x})".format(
                        region, b["nregs"], record["addr"] + b["size"] * region, offset,
                    ))
                    self.out.append("state:      {:s}".format(self.region_state(record, region)))
                    return
        for kind, table in (("large", self.large), ("free run", self.free_runs)):
            for arena, entries in sorted(table.items()):
                for addr, size in entries:
                    if addr <= target < addr + size:
                        self.out.append("address:    {:#x}".format(target))
                        self.out.append("arena:      {:#x}".format(arena))
                        self.out.append("{:11s} {:#x}-{:#x} (+{:#x})".format(kind + ":", addr, addr + size, target - addr))
                        return
        for node, addr, size, arena in self.huge:
            if addr <= target < addr + size:
                self.out.append("address:    {:#x}".format(target))
                self.out.append("arena:      {:#x}".format(arena))
                self.out.append("huge:       {:#x}-{:#x} (extent_node_t @ {:#x}, +{:#x})".format(
                    addr, addr + size, node, target - addr,
                ))
                return
        self.out.append("{:#x} is not found in any run, large or huge allocation".format(target))
        return

    @Decorator.parse_args
    @Decorator.only_if_gdb_running
    @Decorator.exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @Decorator.exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if not self.initialize():
            return
        if args.meta:
            return
        if args.arena is not None and self.find_bins(args.arena) is None:
            err("Not an arena_t: {:#x}".format(args.arena))
            return
        nbins = len(self.find_bins(self.chunks[0][1])[3])
        if args.bin_index is not None and not 0 <= args.bin_index < nbins:
            err("bin index must be 0 to {:d}".format(nbins - 1))
            return

        self.collect()
        self.out = []
        if args.address is not None:
            self.locate_address(args.address)
            self.print_output()
            return

        arenas = {arena for _, arena in self.chunks} | {arena for _, _, _, arena in self.huge}
        self.quiet_info_add_out("found {:d} arena(s) and {:d} chunk(s), page size: {:#x}".format(
            len(arenas), len(self.chunks), self.page,
        ))
        if self.huge_addr is None:
            self.quiet_info_add_out("huge allocations are not found")
        for arena in sorted(arenas):
            if args.arena is not None and arena != args.arena:
                continue
            self.dump_arena(arena)
        self.print_output()
        return

@register_command
class BmallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """bmalloc (the old WebKit allocator, before it was replaced by mimalloc) heap viewer."""

    _cmdline_ = "bmalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-c", "--cache", type=AddressUtil.parse_address, help="use this address as the per-thread Cache.")
    parser.add_argument("-a", "--all", action="store_true", help="dump the Cache of all threads.")
    parser.add_argument("-l", "--log", action="store_true", help="also dump the deallocation log of each Cache.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="also dump empty free lists and the free line cache.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}         # dump the free lists of the heaps and the Cache of the current thread",
        "{0:s} -a -l   # dump the Cache and deallocation log of all threads",
        "{0:s} -v       # also dump empty lists and the per-size-class free line cache",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified bmalloc structure:",
        "",
        "+-Cache (per thread, per HeapKind)-+       +-Heap (per HeapKind)------------------+",
        "| Deallocator                      |       | m_lineCache[sizeClass]               |-> SmallPage <-> ... (free lines)",
        "|  m_heap                          |-----> | m_freePages[pageClass]               |-> Chunk <-> ... (free page spans)",
        "|  m_objectLog[] (pending frees)   |       | m_chunkCache[pageClass]              |-> Chunk <-> ...",
        "|  m_lineCache[sizeClass]          |       | m_largeAllocated (Map ptr->size)     |-> live large objects",
        "| Allocator                        |       | m_largeFree (Vector<LargeRange>)     |-> free large ranges",
        "|  m_bumpAllocators[sizeClass]     |       +--------------------------------------+",
        "|   m_ptr, m_remaining, m_size     |",
        "|  m_bumpRangeCaches[sizeClass]    |       +-Chunk (1MiB aligned)-----------------+",
        "|   {begin, objectCount}           |       | m_refCount, m_freePages              |",
        "|  m_heap                          |       | m_lines[chunkSize/256]               |",
        "+----------------------------------+       | m_pages[chunkSize/4096] (SmallPage)  |",
        "                                           +--------------------------------------+",
        "",
        "* Small objects (<=32KiB) are carved from the lines of chunks, and large ones from the large heap.",
        "* Allocation takes m_remaining objects from m_ptr, then refills from m_bumpRangeCaches and the Heap.",
        "* GEF finds the Cache by scanning the TLS, so debug symbols are not needed. Use -c when the scan fails.",
        "* The offset of the Heap free lists depends on the C++ runtime, so it is derived from memory.",
        "* bmalloc was replaced by mimalloc in 2026/01 (305908@main); this targets the layout before that.",
        "* No architecture is excluded, as upstream. libpas is not covered.",
    ])

    CHUNK_SIZE = 0x100000
    SMALL_PAGE_SIZE = 0x1000
    SMALL_LINE_SIZE = 0x100 # noqa: F841
    SIZE_CLASS_COUNT = 112
    PAGE_CLASS_COUNT = 16
    MASK_SIZE_CLASS_COUNT = 64
    DEALLOCATOR_LOG_CAPACITY = 512
    BUMP_RANGE_CACHE_CAPACITY = 3
    NUM_HEAPS_MAX = 8
    LIST_LOOP_MAX = 0x10000
    HEAP_TABLE_SCAN = 0x2000
    LINE_CACHE_MAX_OFFSET = 0x400

    @classmethod
    def object_size(cls, sc):
        # Sizes.h: objectSize(sizeClass)
        if sc < cls.MASK_SIZE_CLASS_COUNT:
            return (sc + 1) * 8
        base, offset = divmod(sc - cls.MASK_SIZE_CLASS_COUNT, 8)
        return (512 << base) + (offset + 1) * (64 << base)

    def read_words(self, addr, size):
        data = read_memory(addr, size, safe=True)
        if data is None:
            return None
        return slice_unpack(data, self.ptrsize)

    def is_heap(self, heap):
        if heap % self.ptrsize:
            return False
        if is_core_file():
            # the maps of a core file are read-only, so its writable load sections are used instead
            if ProcessMap.lookup_range(heap) is None:
                return False
        else:
            section = ProcessMap.process_lookup_address(heap)
            if section is None or not section.is_writable():
                return False
        kind = read_int32_from_memory(heap, safe=True)
        return kind is not None and 0 <= kind < self.NUM_HEAPS_MAX

    def is_cache(self, cache):
        """A Cache begins with the Heap pointer (Deallocator::m_heap), repeats it in the Allocator, and ends
        the Allocator with a pointer back to the Cache (Allocator::m_deallocator)."""
        if cache <= 0 or cache % self.ptrsize:
            return False
        if read_int_from_memory(cache + self.c_alloc_dealloc, safe=True) != cache:
            return False
        heap = read_int_from_memory(cache, safe=True)
        return heap is not None and heap == read_int_from_memory(cache + self.c_alloc_heap, safe=True) and self.is_heap(heap)

    def find_cache_base(self, tls):
        # the Cache is pthread_getspecific() data placed in the struct pthread, above (x86) or below (others) the TLS
        lower = ProcessMap.lookup_range(tls - 1)
        upper = ProcessMap.lookup_range(tls)
        if lower:
            lower_start, _ = lower
            start = max(lower_start, tls - self.LIST_LOOP_MAX)
        else:
            start = tls
        if upper:
            _, upper_end = upper
            end = min(upper_end, tls + self.LIST_LOOP_MAX)
        else:
            end = tls
        # the window may hold the guard pages of an adjacent thread stack (MADV_GUARD_INSTALL), which are read as zero
        words = slice_unpack(GefUtil.read_memory_padded(start, end - start), self.ptrsize)
        candidates = []
        for addr in sorted(range(start, end, self.ptrsize), key=lambda x: abs(x - tls)):
            candidates.append(words[(addr - start) // self.ptrsize])
        # glibc places the data of keys from 32 in the arrays pointed by struct pthread.specific[1:32],
        # where specific[0] points to specific_1stblock[32] ({seq, data}) just before specific[]
        for i, value in enumerate(words):
            if value != start + self.ptrsize * (i - 64):
                continue
            for second in words[i + 1:i + 32]:
                if not second:
                    continue
                data = read_memory(second, self.ptrsize * 64, safe=True)
                if data is not None:
                    candidates.extend(slice_unpack(data, self.ptrsize)[1::2])
            break
        for value in candidates:
            if value and self.is_cache(value):
                return value
        return None

    def get_cache_list(self):
        if self.args.cache is not None:
            base = self.args.cache
            if not self.is_cache(base):
                return None, "Not a Cache: {:#x}".format(base)
            return [(gdb.selected_thread().num, base)], None
        if self.args.all:
            threads = None
        else:
            threads = [gdb.selected_thread()]
        result = []
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                tls = runtime.current_arch.get_tls()
                if tls:
                    base = self.find_cache_base(tls)
                else:
                    base = None
                if base is not None:
                    result.append((thread.num, base))
        if not result:
            return None, "Could not find any Cache in the TLS"
        return result, None

    def locate_heap_tables(self, heap):
        """Find offsetof(Heap, m_lineCache) as the start of the block of List sentinels, then the tables that
        follow it. An empty List points its m_root (prev, next) to itself."""
        total = self.SIZE_CLASS_COUNT + 2 * self.PAGE_CLASS_COUNT
        words = self.read_words(heap, self.HEAP_TABLE_SCAN)
        if words is None:
            return None
        # m_lineCache follows the condition_variable, so it is near the start; a later equal block would be
        # the empty lineCache of the next Heap, so the search stops before it.
        best_offs, best_count = [], 0
        for off in range(2 * self.ptrsize, self.LINE_CACHE_MAX_OFFSET, self.ptrsize):
            count = 0
            for i in range(total):
                node = heap + off + i * self.list_node
                index = off // self.ptrsize + i * 2
                if words[index] == node and words[index + 1] == node:
                    count += 1
            if count > best_count:
                best_offs, best_count = [off], count
            elif count == best_count:
                best_offs.append(off)
        if best_count < self.SIZE_CLASS_COUNT // 2:
            return None
        # a non-empty List at either end ties with the block shifted by a List, so m_largeAllocated just after the block
        # tells the right one: m_tableMask + 1 is m_table.m_size, or both are 0 before the first rehash()
        line = best_offs[0]
        for off in best_offs:
            base = heap + off + total * self.list_node
            key_count = read_int32_from_memory(base, safe=True)
            table_mask = read_int32_from_memory(base + 4, safe=True)
            header = self.read_words(base + 8, 3 * self.ptrsize)
            if key_count is None or table_mask is None or header is None:
                continue
            _, size, capacity = header
            if size > capacity or key_count > size:
                continue
            if table_mask + 1 == size or table_mask == size == 0:
                line = off
                break
        free_pages = line + self.SIZE_CLASS_COUNT * self.list_node
        chunk_cache = free_pages + self.PAGE_CLASS_COUNT * self.list_node
        large_allocated = chunk_cache + self.PAGE_CLASS_COUNT * self.list_node
        large_free = large_allocated + self.map_size
        return {
            "line": line, "free_pages": free_pages, "chunk_cache": chunk_cache,
            "large_allocated": large_allocated, "large_free": large_free
        }

    def walk_list(self, sentinel):
        """Return the nodes of a circular List (its m_root is at `sentinel`) and an error message.
        ListNode is {prev, next}; the list is empty when next points back to the sentinel."""
        nodes = []
        node = read_int_from_memory(sentinel + self.ptrsize, safe=True)
        while node is not None and node != sentinel:
            if node in nodes:
                return nodes, "{:#x} (loop detected)".format(node)
            if len(nodes) >= self.LIST_LOOP_MAX or not is_valid_addr(node):
                return nodes, "{:#x} (corrupted)".format(node)
            nodes.append(node)
            node = read_int_from_memory(node + self.ptrsize, safe=True)
        return nodes, None

    def read_large_free(self, heap, tables):
        header = self.read_words(heap + tables["large_free"], 3 * self.ptrsize)
        ranges = []
        if header is None:
            return ranges
        buf, size, capacity = header
        # LargeRange has m_physicalEnd since 2021/07 (2.34~). Vector::reallocateBuffer() fills the pages of the buffer,
        # so m_capacity * sizeof(LargeRange) is just below a multiple of the page size
        large_range = self.large_range
        for x in (self.large_range, self.old_large_range):
            if align(capacity * x, get_pagesize()) < (capacity + 1) * x:
                large_range = x
                break
        for i in range(min(size, self.LIST_LOOP_MAX)):
            words = self.read_words(buf + i * large_range, 4 * self.ptrsize)
            if words is None:
                break
            ranges.append((words[0], words[1], words[2], words[3]))
        return ranges

    def read_large_allocated(self, heap, tables):
        # m_largeAllocated is {m_keyCount (4), m_tableMask (4), m_table (Vector of {key, value} buckets)}
        base = heap + tables["large_allocated"]
        key_count = read_int32_from_memory(base, safe=True) or 0
        header = self.read_words(base + 8, 3 * self.ptrsize)
        entries = []
        if header is None:
            return key_count, entries
        buf, size, _ = header
        for i in range(min(size, self.LIST_LOOP_MAX)):
            pair = self.read_words(buf + i * 2 * self.ptrsize, 2 * self.ptrsize)
            if pair and pair[0]:
                entries.append((pair[0], pair[1]))
        return key_count, entries

    def read_bump_allocators(self, cache):
        result = []
        for i in range(self.SIZE_CLASS_COUNT):
            base = cache + self.c_bumpallocs + i * self.bump_alloc
            ptr = read_int_from_memory(base, safe=True)
            size = read_int32_from_memory(base + self.ptrsize, safe=True) or 0
            remaining = read_int32_from_memory(base + self.ptrsize + 4, safe=True) or 0
            result.append((ptr, size, remaining))
        return result

    def read_bump_ranges(self, cache, index):
        base = cache + self.c_bumpranges + index * self.bump_range_cache
        size = read_int_from_memory(base)
        ranges = []
        for i in range(min(size, self.BUMP_RANGE_CACHE_CAPACITY)):
            entry = base + self.ptrsize + i * self.bump_range
            begin = read_int_from_memory(entry, safe=True)
            count = read_int16_from_memory(entry + self.ptrsize)
            ranges.append((begin, count))
        return ranges

    def dump_heap(self, heap, tables):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        used_address_color = Config.get("theme.heap_chunk_address_used")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        kind = read_int32_from_memory(heap)
        self.out.append(titlify("Heap @ {:#x} (kind {:d})".format(heap, kind), color="bold", msg_color="bold"))

        key_count, allocated = self.read_large_allocated(heap, tables)
        self.out.append("large allocated (m_largeAllocated, count={:#x}):".format(key_count))
        for addr, size in sorted(allocated):
            self.out.append("    {:s}: size={:s}".format(
                Color.colorify_hex(addr, used_address_color), Color.colorify_hex(size, chunk_size_color),
            ))

        ranges = self.read_large_free(heap, tables)
        self.out.append("large free (m_largeFree, count={:#x}):".format(len(ranges)))
        for begin, size, start_phys, total_phys in sorted(ranges):
            self.out.append("    {:s}-{:#x}: size={:s} (physical start={:#x}, total={:#x})".format(
                Color.colorify_hex(begin, freed_address_color), begin + size,
                Color.colorify_hex(size, chunk_size_color), start_phys, total_phys,
            ))

        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        for name, key in (
            ("free page spans (m_freePages)", "free_pages"),
            ("cached chunks (m_chunkCache)", "chunk_cache")
        ):
            lines = []
            for pc in range(self.PAGE_CLASS_COUNT):
                sentinel = heap + tables[key] + pc * self.list_node
                nodes, error = self.walk_list(sentinel)
                if not nodes and not error and not self.args.verbose:
                    continue
                page_size = (pc + 1) * self.SMALL_PAGE_SIZE
                chunks = " ".join(Color.colorify_hex(x, freed_address_color) for x in nodes)
                lines.append("    pageClass[{:#x}] (pageSize={:#x}): {:s}".format(pc, page_size, chunks or "(empty)"))
                if error:
                    lines.append("        -> {:s}".format(Color.colorify(error, corrupted_msg_color)))
            if lines:
                self.out.append("{:s}:".format(name))
                self.out.extend(lines)

        if self.args.verbose:
            self.out.append("free line cache (m_lineCache):")
            for sc in range(self.SIZE_CLASS_COUNT):
                sentinel = heap + tables["line"] + sc * self.list_node
                nodes, error = self.walk_list(sentinel)
                if not nodes and not error:
                    continue
                pages = " ".join(Color.colorify_hex(x, freed_address_color) for x in nodes)
                self.out.append("    sizeClass[{:#x}] (size={:#x}): {:s}".format(sc, self.object_size(sc), pages))
                if error:
                    self.out.append("        -> {:s}".format(Color.colorify(error, Config.get("theme.heap_corrupted_msg"))))
        return

    def dump_cache(self, thread_num, cache):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        used_address_color = Config.get("theme.heap_chunk_address_used")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        heap = read_int_from_memory(cache, safe=True)
        self.out.append(titlify(
            "Cache @ {:#x} (Thread Id {:d}, Heap {:#x})".format(cache, thread_num, heap), color="bold", msg_color="bold"
        ))
        bumps = self.read_bump_allocators(cache)
        for sc, (ptr, size, remaining) in enumerate(bumps):
            ranges = self.read_bump_ranges(cache, sc)
            if not ptr and not ranges:
                continue
            msg = "    sizeClass[{:#x}] (size={:s}):".format(sc, Color.colorify_hex(size, chunk_size_color))
            if ptr and remaining:
                msg += " bump {:s} x{:#x}".format(Color.colorify_hex(ptr, used_address_color), remaining)
            for begin, count in ranges:
                msg += ", range {{{:s}, {:#x}}}".format(Color.colorify_hex(begin, used_address_color), count)
            self.out.append(msg)

        if self.args.verbose:
            # the lines freed by Heap::deallocateSmallLine() are cached here until the Deallocator is scavenged
            for sc in range(self.SIZE_CLASS_COUNT):
                sentinel = cache + self.c_linecache + sc * self.list_node
                nodes, error = self.walk_list(sentinel)
                if not nodes and not error:
                    continue
                pages = " ".join(Color.colorify_hex(x, freed_address_color) for x in nodes)
                size = self.object_size(sc)
                self.out.append("    free line cache sizeClass[{:#x}] (size={:#x}): {:s}".format(sc, size, pages))
                if error:
                    self.out.append("        -> {:s}".format(Color.colorify(error, Config.get("theme.heap_corrupted_msg"))))

        if self.args.log:
            log_size = read_int_from_memory(cache + self.c_objlog_size)
            self.out.append("    deallocation log (count={:#x}):".format(log_size))
            entries = self.read_words(cache + self.c_objlog_buf, min(log_size, self.DEALLOCATOR_LOG_CAPACITY) * self.ptrsize)
            for addr in entries or []:
                self.out.append("        {:s}".format(Color.colorify_hex(addr, freed_address_color)))
        return

    def initialize(self):
        self.ptrsize = runtime.current_arch.ptrsize
        # pointers are aligned to 2 bytes on m68k, so BumpRange and LargeRange are not padded to 4 bytes
        if is_m68k():
            self.pointer_align = 2
        else:
            self.pointer_align = self.ptrsize
        self.list_node = 2 * self.ptrsize
        self.bump_alloc = self.ptrsize + 8
        # BumpRange is {char* begin, unsigned short objectCount}
        self.bump_range = align(self.ptrsize + 2, self.pointer_align)
        self.bump_range_cache = self.ptrsize + self.BUMP_RANGE_CACHE_CAPACITY * self.bump_range
        # LargeRange is {begin, size, startPhysicalSize, totalPhysicalSize, physicalEnd (2.34~), unsigned bitfields}
        self.large_range = align(5 * self.ptrsize + 1, self.pointer_align)
        self.old_large_range = align(4 * self.ptrsize + 1, self.pointer_align)
        self.map_size = 8 + 3 * self.ptrsize
        self.c_objlog_size = self.ptrsize
        self.c_objlog_buf = 2 * self.ptrsize
        self.c_linecache = (2 + self.DEALLOCATOR_LOG_CAPACITY) * self.ptrsize
        dealloc_size = self.c_linecache + self.SIZE_CLASS_COUNT * self.list_node
        self.c_bumpallocs = dealloc_size
        self.c_bumpranges = dealloc_size + self.SIZE_CLASS_COUNT * self.bump_alloc
        self.c_alloc_heap = self.c_bumpranges + self.SIZE_CLASS_COUNT * self.bump_range_cache
        self.c_alloc_dealloc = self.c_alloc_heap + self.ptrsize
        self.cache_size = self.c_alloc_dealloc + self.ptrsize
        return True

    @Decorator.parse_args
    @Decorator.only_if_gdb_running
    @Decorator.exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @Decorator.exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        self.initialize()
        if args.meta:
            self.quiet_info("sizeof(Cache): {:#x}".format(self.cache_size))
            self.quiet_info("offsetof(Cache, m_bumpAllocators): {:#x}".format(self.c_bumpallocs))
            self.quiet_info("offsetof(Cache, m_bumpRangeCaches): {:#x}".format(self.c_bumpranges))
            self.quiet_info("sizeof(LargeRange): {:#x}".format(self.large_range))
            return

        cache_list, error = self.get_cache_list()
        if cache_list is None:
            err(error)
            return

        self.out = []
        self.heaps = {}
        self.caches = []
        for thread_num, base in cache_list:
            kinds = []
            for k in range(self.NUM_HEAPS_MAX):
                cache = base + k * self.cache_size
                if not self.is_cache(cache):
                    break
                kinds.append(cache)
                heap = read_int_from_memory(cache, safe=True)
                if heap not in self.heaps:
                    self.heaps[heap] = self.locate_heap_tables(heap)
                    if self.heaps[heap] is None:
                        self.err_add_out("Could not locate the free lists of the Heap at {:#x}".format(heap))
            self.caches.append((thread_num, kinds))

        for heap, tables in sorted(self.heaps.items()):
            if tables is not None:
                self.dump_heap(heap, tables)
        for thread_num, kinds in self.caches:
            for cache in kinds:
                self.dump_cache(thread_num, cache)
        self.print_output()
        return

@register_command
class LibpasHeapDumpCommand(GenericCommand, BufferingOutput):
    """libpas (the WebKit allocator, a.k.a. bmalloc/fastMalloc since 2.38) heap viewer."""

    _cmdline_ = "libpas-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-c", "--cache", type=AddressUtil.parse_address, help="use this address as the thread_local_cache.")
    parser.add_argument("-a", "--all", action="store_true", help="dump the thread_local_cache of all threads.")
    parser.add_argument("-l", "--log", action="store_true", help="also dump the deallocation log of each cache.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="also dump empty size classes and fully used pages.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}        # dump the heaps and the thread_local_cache of the current thread",
        "{0:s} -a -l  # dump the cache and deallocation log of all threads",
        "{0:s} -v     # also dump empty size classes and fully allocated pages",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified libpas structure:",
        "",
        "+-thread_local_cache (per thread)--+     +-pas_heap (per heap)-----------------+",
        "| deallocation_log[] (pending free)|     | segregated_heap                     |",
        "| local_allocators[] (by index)    |     |   basic_size_directory_and_head     |--+",
        "|   payload_end, remaining (bump)  |     | large_heap                          |  |",
        "|   object_size, page_ish          |     |   free_heap (cartesian tree)        |--|-> free large ranges",
        "+----------------------------------+     +-------------------------------------+  |",
        "                                                                                  v",
        "+-pas_segregated_page--------------+  +-pas_segregated_size_directory (size class)-+",
        "| object_size                      |  | data.views[] -> exclusive_view -> page     |",
        "| alloc_bits[] (1: used)           |<-| data.full_alloc_bits (1: valid object)     |",
        "+----------------------------------+  | next_for_heap                              |--> ...",
        "                                      +--------------------------------------------+",
        "",
        "* A free object of a size class is a bit set in full_alloc_bits but clear in the page alloc_bits.",
        "* Large objects live in the large heap; its free ranges are kept in a cartesian tree.",
        "* The local allocator bump region (payload_end-remaining .. payload_end) is memory not yet handed out.",
        "* GEF finds the cache by scanning the TLS, so debug symbols are not needed. Use -c when the scan fails.",
        "* The compact-pointer base and scale are derived from memory, so 2.50-2.54 and main all work.",
        "* Only small segregated pages (header at the page boundary) are enumerated; medium and marge", # codespell:ignore
        "  segregated pages, whose header lives in a page-header table, and bitfit pages are not.",
        "* Supported on x86_64 and ARM64 only, as upstream (64-bit Linux uses libpas only on these).",
    ])

    PAGE_SIZE_SMALL = 0x4000
    PAGE_SIZE_MEDIUM = 0x20000
    VIEW_KIND_MASK = 7
    WORD_BITS = 32
    LIST_LIMIT = 0x40000
    TLS_SEARCH_RANGE = 0x10000

    def read_words(self, addr, size):
        data = read_memory(addr, size, safe=True)
        if data is None:
            return None
        return slice_unpack(data, 4)

    def compact(self, value, overaligned=False):
        value &= (1 << (self.ptrsize * 8)) - 1
        if not value:
            return 0
        if overaligned:
            return self.base + value * self.over
        else:
            return self.base + value * 8

    def tagged(self, value):
        # a tagged compact pointer stores the raw offset with the kind in the low 3 bits
        offset = value & ~self.VIEW_KIND_MASK
        if offset:
            return self.base + offset
        else:
            return 0

    def is_tlc(self, tlc):
        """A thread_local_cache points to a node whose cache field points back to it."""
        if tlc <= 0 or tlc % self.ptrsize:
            return False
        node = read_int_from_memory(tlc + self.c_node, safe=True)
        if not node or not is_valid_addr(node):
            return False
        return read_int_from_memory(node + 24, safe=True) == tlc

    def is_size_directory(self, d, index):
        if not d or d % 4 or not is_valid_addr(d):
            return False
        heap = read_int_from_memory(d + 16, safe=True)
        return read_int32_from_memory(d + 36, safe=True) == index and heap is not None and is_valid_addr(heap)

    def find_tlc(self, tls):
        lower = ProcessMap.lookup_range(tls - 1)
        upper = ProcessMap.lookup_range(tls)
        if lower:
            lower_start, _ = lower
            start = max(lower_start, tls - self.TLS_SEARCH_RANGE)
        else:
            start = tls
        if upper:
            _, upper_end = upper
            end = min(upper_end, tls + self.TLS_SEARCH_RANGE)
        else:
            end = tls
        # the window may hold the guard pages of an adjacent thread stack (MADV_GUARD_INSTALL), which are read as zero
        words = slice_unpack(GefUtil.read_memory_padded(start, end - start), self.ptrsize)
        for addr in sorted(range(start, end, self.ptrsize), key=lambda x: abs(x - tls)):
            value = words[(addr - start) // self.ptrsize]
            if value and self.is_tlc(value):
                return value
        return None

    def each_allocator(self, tlc):
        """Yield (index, allocator, size_directory) for each live local allocator of the cache."""
        upper_bound = read_int32_from_memory(tlc + self.c_upper_bound, safe=True) or 0
        for i in range(min(upper_bound, self.LIST_LIMIT)):
            allocator = tlc + self.c_allocators + i * self.ptrsize
            view = read_int_from_memory(allocator + self.a_view, safe=True)
            if view is None:
                continue
            directory = view & ~self.VIEW_KIND_MASK
            if self.is_size_directory(directory, i):
                yield i, allocator, directory

    def derive_layout(self, tlc):
        """Derive the compact-heap base and the overaligned scale from the live local allocators."""
        directories = [directory for _, _, directory in self.each_allocator(tlc)]
        self.base = 0
        self.over = 8
        # the size index of a directory has its compact pointer in index_to_small_size_directory, and its allocator index
        # in index_to_small_allocator_index, but the latter may be missing (a heap using only the cached index has no
        # table, and the directories over 500 bytes are not in it), so all the directories are tried
        for directory in directories:
            heap = read_int_from_memory(directory + 16, safe=True)
            alloc_table = read_int_from_memory(heap + 16, safe=True)
            dir_table = read_int_from_memory(heap + 24, safe=True)
            bound = read_int32_from_memory(heap + 44, safe=True) or 0
            allocator_index = read_int32_from_memory(directory + 36, safe=True)
            for i in range(min(bound, self.LIST_LIMIT)):
                if read_int32_from_memory(alloc_table + i * 4, safe=True) == allocator_index:
                    self.base = directory - (read_int32_from_memory(dir_table + i * 4, safe=True) or 0) * 8
                    break
            if self.base:
                break
        if not self.base:
            return False
        # an exclusive view of a directory points its 3-byte directory field back at it
        for directory in directories:
            for value in self.directory_views(directory):
                view = self.tagged(value)
                if not view or value & self.VIEW_KIND_MASK > 1:
                    continue
                back = (read_int_from_memory(view + 8, safe=True) or 0) & ((1 << 24) - 1)
                for scale in (8, 16):
                    if self.base + back * scale == directory:
                        self.over = scale
                        return True
                break
        return True

    def directory_free_layout(self, directory, object_size):
        """Return (full_alloc_bits, minalign_shift, word_count) of a size class, or None."""
        data = self.compact(read_int32_from_memory(directory + self.sd_data, safe=True) or 0)
        if not data:
            return None
        offset = (read_int32_from_memory(data + 9, safe=True) or 0) & ((1 << 32) - 1)
        if offset < 8:
            return None
        full = self.base + offset
        head = self.read_words(full, 16)
        if head is None:
            return None
        value = 0
        for i, word in enumerate(head):
            value |= word << (self.WORD_BITS * i)
        first = []
        while value and len(first) < 2:
            low = value & -value
            first.append(low.bit_length() - 1)
            value ^= low
        shift = 4
        if len(first) >= 2 and first[1] > first[0]:
            align = object_size // (first[1] - first[0])
            shift = max(align.bit_length() - 1, 4)
        # only small pages keep their header (and alloc_bits) at the page boundary; medium and marge # codespell:ignore
        # pages store it in a page-header table that cannot be located without symbols
        if shift != 4:
            return None
        word_count = (self.PAGE_SIZE_SMALL >> shift) // self.WORD_BITS
        return full, shift, word_count

    def page_free_objects(self, boundary, full, shift, word_count):
        valid = self.read_words(full, 4 * word_count)
        used = self.read_words(boundary + self.p_alloc_bits, 4 * word_count)
        if valid is None or used is None:
            return None
        frees = []
        for wi in range(word_count):
            free = valid[wi] & ~used[wi] & ((1 << self.WORD_BITS) - 1)
            while free:
                low = free & -free
                bit = wi * self.WORD_BITS + low.bit_length() - 1
                frees.append(boundary + (bit << shift))
                free ^= low
        return frees

    def directory_views(self, directory):
        """The first view is stored inline in the directory; the rest go into the data.views vector."""
        views = []
        first = read_int32_from_memory(directory, safe=True) or 0
        if first:
            views.append(first)
        data = self.compact(read_int32_from_memory(directory + self.d_data, safe=True) or 0)
        if data:
            arr = self.compact(read_int32_from_memory(data + self.dd_views, safe=True) or 0)
            size = read_int32_from_memory(data + self.dd_views + 4, safe=True) or 0
            for k in range(min(size, self.LIST_LIMIT)):
                value = read_int32_from_memory(arr + k * 4, safe=True)
                if value is None:
                    break
                views.append(value)
        return views

    def dump_segregated_directory(self, directory):
        freed_color = Config.get("theme.heap_chunk_address_freed")
        size_color = Config.get("theme.heap_chunk_size")

        object_size = (read_int32_from_memory(directory + 24, safe=True) or 0) & ((1 << 27) - 1)
        layout = self.directory_free_layout(directory, object_size)
        if layout is None:
            return
        full, shift, word_count = layout
        lines = []
        for k, value in enumerate(self.directory_views(directory)):
            if value & self.VIEW_KIND_MASK > 1:  # only exclusive views (kind 0 or 1) own a page
                continue
            boundary = read_int_from_memory(self.tagged(value), safe=True)
            if not boundary or not is_valid_addr(boundary) or boundary in self.active_pages:
                continue
            # the scavenger decommits the page of an empty view, which keeps page_boundary but clears is_owned
            if not read_int8_from_memory(self.tagged(value) + 11, safe=True):
                if self.args.verbose:
                    colored_boundary = Color.colorify_hex(boundary, size_color)
                    lines.append("    view[{:#x}] page @ {:s} (decommitted)".format(k, colored_boundary))
                continue
            frees = self.page_free_objects(boundary, full, shift, word_count)
            if frees is None or (not frees and not self.args.verbose):
                continue
            lines.append("    view[{:#x}] page @ {:s} ({:d} free):".format(
                k, Color.colorify_hex(boundary, size_color), len(frees)))
            for addr in frees:
                lines.append("        {:s}".format(Color.colorify_hex(addr, freed_color)))
        if lines:
            self.out.append(titlify("size class {:#x} (directory @ {:#x})".format(object_size, directory)))
            self.out.extend(lines)
        return

    def walk_large_tree(self, root, ranges, seen, depth=0):
        if not root or depth > 128 or root in seen:
            return
        seen.add(root)
        left = self.compact((read_int_from_memory(root + 3, safe=True) or 0) & ((1 << 24) - 1), overaligned=True)
        right = self.compact((read_int_from_memory(root + 6, safe=True) or 0) & ((1 << 24) - 1), overaligned=True)
        self.walk_large_tree(left, ranges, seen, depth + 1)
        begin = (read_int_from_memory(root + 16, safe=True) or 0) & ((1 << 48) - 1)
        end = (read_int_from_memory(root + 24, safe=True) or 0) & ((1 << 48) - 1)
        if begin and end > begin:
            ranges.append((begin, end))
        self.walk_large_tree(right, ranges, seen, depth + 1)
        return

    def dump_large_heap(self, heap):
        freed_color = Config.get("theme.heap_chunk_address_freed")
        size_color = Config.get("theme.heap_chunk_size")

        if self.over == 16:
            large = heap + 48
        else:
            large = heap + 72
        root = self.compact((read_int_from_memory(large, safe=True) or 0) & ((1 << 24) - 1), overaligned=True)
        ranges = []
        self.walk_large_tree(root, ranges, set())
        if not ranges:
            return
        self.out.append(titlify("large free ranges (heap @ {:#x})".format(heap)))
        for begin, end in sorted(ranges):
            self.out.append("    {:s}-{:#x} (size={:s})".format(
                Color.colorify_hex(begin, freed_color), end, Color.colorify_hex(end - begin, size_color)))
        return

    def dump_heap(self, heap):
        head = self.compact(read_int32_from_memory(heap + 32, safe=True) or 0)
        seen = set()
        directory = head
        while directory and directory not in seen and len(seen) < self.LIST_LIMIT:
            seen.add(directory)
            self.dump_segregated_directory(directory)
            directory = self.compact(read_int32_from_memory(directory + self.d_next, safe=True) or 0)
        self.dump_large_heap(heap)
        return

    def page_boundary(self, page_ish, shift):
        if shift <= 4:
            page_size = self.PAGE_SIZE_SMALL
        else:
            page_size = self.PAGE_SIZE_MEDIUM
        return page_ish & ~(page_size - 1)

    def active_page_set(self, cache_list):
        """The pages a local allocator is bump/free-bits allocating from are owned, not in a view vector."""
        pages = {}
        for _, tlc in cache_list:
            for _, allocator, directory in self.each_allocator(tlc):
                page_ish = read_int_from_memory(allocator + self.a_page_ish, safe=True) or 0
                if not page_ish:
                    continue
                object_size = (read_int32_from_memory(directory + 24, safe=True) or 0) & ((1 << 27) - 1)
                layout = self.directory_free_layout(directory, object_size)
                if layout is None:
                    continue
                pages[self.page_boundary(page_ish, layout[1])] = (directory, layout)
        return pages

    def dump_cache(self, thread_num, tlc):
        used_color = Config.get("theme.heap_chunk_address_used")
        freed_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(titlify(
            "thread_local_cache @ {:#x} (Thread Id {:d})".format(tlc, thread_num), color="bold", msg_color="bold"
        ))
        for i, allocator, directory in self.each_allocator(tlc):
            object_size = read_int32_from_memory(allocator + self.a_object_size, safe=True) or 0
            remaining = read_int32_from_memory(allocator + self.a_remaining, safe=True) or 0
            payload_end = read_int_from_memory(allocator + self.a_payload_end, safe=True) or 0
            page_ish = read_int_from_memory(allocator + self.a_page_ish, safe=True) or 0
            msg = "    size class {:#x} (index {:#x}):".format(object_size, i)
            if remaining and object_size:
                begin = payload_end - remaining
                msg += " bump {:s}-{:#x} ({:#x} objects)".format(
                    Color.colorify_hex(begin, used_color), payload_end, remaining // object_size)
            frees = None
            if page_ish:
                layout = self.directory_free_layout(directory, object_size)
                if layout is not None:
                    full, shift, word_count = layout
                    boundary = self.page_boundary(page_ish, shift)
                    frees = self.page_free_objects(boundary, full, shift, word_count) or []
                    # the free bits mode moves the free objects of the page to bits[] and current_word of the allocator,
                    # and fills alloc_bits of the page (see record_page_objects() of pas_enumerate_segregated_heaps.c)
                    current_offset = read_int32_from_memory(allocator + self.a_current_offset, safe=True) or 0
                    end_offset = read_int32_from_memory(allocator + self.a_end_offset, safe=True) or 0
                    valid = self.read_words(full, 4 * word_count)
                    flags = read_int8_from_memory(allocator + 5, safe=True) or 0
                    for wi in range(current_offset, min(end_offset, word_count // 2)):
                        if wi == current_offset and flags & 0x40: # current_word_is_valid
                            word = read_int64_from_memory(allocator + self.a_current_word, safe=True) or 0
                            # use_reversed_current_word on ARM64
                            if is_arm64():
                                word = int("{:064b}".format(word)[::-1], 2)
                        else:
                            word = read_int64_from_memory(allocator + self.a_bits + wi * 8, safe=True) or 0
                        if valid is not None:
                            word &= valid[wi * 2] | valid[wi * 2 + 1] << self.WORD_BITS
                        while word:
                            low = word & -word
                            bit = wi * 64 + low.bit_length() - 1
                            frees.append(boundary + (bit << shift))
                            word ^= low
            if not remaining and not frees and not self.args.verbose:
                continue
            self.out.append(msg)
            for addr in frees or []:
                self.out.append("        {:s}".format(Color.colorify_hex(addr, freed_color)))

        if self.args.log:
            index = read_int32_from_memory(tlc + self.c_log_index, safe=True) or 0
            self.out.append("    deallocation log (count={:#x}):".format(index))
            data = read_memory(tlc, index * self.ptrsize, safe=True)
            if data is not None:
                for entry in slice_unpack(data, self.ptrsize):
                    obj = entry & ((1 << 48) - 1)
                    # an entry is cleared while the log is flushed
                    if not obj:
                        continue
                    self.out.append("        {:s}".format(Color.colorify_hex(obj, freed_color)))
        return

    def collect_heaps(self, tlc):
        heaps = []
        for _, _, directory in self.each_allocator(tlc):
            segregated = read_int_from_memory(directory + 16, safe=True)
            if segregated:
                parent = read_int_from_memory(segregated + 8, safe=True)
            else:
                parent = None
            if parent and parent not in heaps and is_valid_addr(parent):
                heaps.append(parent)
        return heaps

    def initialize(self):
        self.ptrsize = runtime.current_arch.ptrsize
        self.c_log_index = 800
        self.c_node = 816
        self.c_upper_bound = 852
        self.c_allocators = 864
        self.a_payload_end = 8
        self.a_remaining = 16
        self.a_object_size = 20
        self.a_page_ish = 24
        self.a_current_offset = 32
        self.a_end_offset = 36
        self.a_current_word = 40
        self.a_view = 48
        self.a_bits = 56
        self.d_data = 4
        self.d_next = 44
        self.dd_views = 44
        self.sd_data = 40
        self.p_alloc_bits = 44
        return True

    def get_cache_list(self):
        if self.args.cache is not None:
            if not self.is_tlc(self.args.cache):
                return None, "Not a thread_local_cache: {:#x}".format(self.args.cache)
            return [(gdb.selected_thread().num, self.args.cache)], None
        if self.args.all:
            threads = None
        else:
            threads = [gdb.selected_thread()]
        result = []
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                tls = runtime.current_arch.get_tls()
                if tls:
                    tlc = self.find_tlc(tls)
                else:
                    tlc = None
                if tlc is not None:
                    result.append((thread.num, tlc))
        if not result:
            return None, "Could not find any thread_local_cache in the TLS"
        return result, None

    @Decorator.parse_args
    @Decorator.only_if_gdb_running
    @Decorator.exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @Decorator.only_if_specific_arch(arch=("x86_64", "ARM64"))
    def do_invoke(self, args):
        self.initialize()
        cache_list, error = self.get_cache_list()
        if cache_list is None:
            err(error)
            return

        if not self.derive_layout(cache_list[0][1]):
            err("Could not derive the compact-heap base from the local allocators of the cache")
            return

        if args.meta:
            self.quiet_info("base: {:#x}".format(self.base))
            self.quiet_info("overaligned compact-pointer scale: {:d}".format(self.over))
            return

        self.out = []
        self.active_pages = set(self.active_page_set(cache_list))
        heaps = []
        for _, tlc in cache_list:
            for heap in self.collect_heaps(tlc):
                if heap not in heaps:
                    heaps.append(heap)
        for heap in heaps:
            self.dump_heap(heap)
        for thread_num, tlc in cache_list:
            self.dump_cache(thread_num, tlc)
        self.print_output()
        return
@register_command
class DlmallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """dlmalloc heap free-list viewer."""

    _cmdline_ = "dlmalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--mstate", type=AddressUtil.parse_address,
                        help="use specific address for malloc_state (e.g. the return value of create_mspace()).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="display also empty bins, trim_check and release_checks.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified dlmalloc structure:",
        "",
        "+-malloc_state (_gm_ or mspace)-+         +-chunk-----+   +-chunk-----+",
        "| smallmap, treemap             |         | prev_foot |   | prev_foot |",
        "| dvsize, topsize               |         | head      |   | head      |",
        "| least_addr, dv, top           |    +--->| fd        |-->| fd        |-->smallbins[i]",
        "| magic                         |    |    | bk        |<--| bk        |",
        "| smallbins[i] (fd, bk)         |----+    +-----------+   +-----------+",
        "| treebins[i]                   |----+",
        "| footprint, max_footprint      |    |    +-tree chunk-+   +-tree chunk-+",
        "| mflags                        |    +--->| prev_foot  |   | prev_foot  |",
        "| seg                           |         | head       |   | head       |",
        "|   base, size, next, sflags    |         | fd, bk     |<->| fd, bk     |<->... (same size)",
        "+-------------------------------+         | child[0]   |-->tree chunk (next bit is 0)",
        "                                          | child[1]   |-->tree chunk (next bit is 1)",
        "                                          | parent     |",
        "                                          | index      |",
        "                                          +------------+",
        "",
        "* Free chunks smaller than 0x100 bytes are in smallbins by exact size, and the others are in treebins.",
        "* An emptied smallbin keeps stale fd and bk, so smallbins are listed by smallmap.",
        "* dv is the remainder of the last chunk split for a small request, and is used before top.",
        "* Chunks larger than the mmap threshold (0x40000 by default) are mmapped directly and are not listed.",
        "* Addresses are of chunks. malloc() returns the chunk + sizeof(size_t) * 2.",
        "* Without symbols, `_gm_` is found by smallbins[0] and [1], which are never used and point to themselves.",
        "* Use `--mstate` for mspaces, or when the scan rejects a corrupted malloc_state.",
        "* Supported versions are 2.8.0 to 2.8.6 (the latest). 2.7.x and older use a different structure.",
    ])

    NSMALLBINS = 32
    NTREEBINS = 32
    TREEBIN_SHIFT = 8
    # the lock between mflags and seg is up to pthread_mutex_t (0x30 bytes on ARM64)
    SEG_SEARCH_RANGE = 0x40

    def get_segments(self, addr):
        """
        struct malloc_segment {
            char* base;
            size_t size;
            struct malloc_segment* next;
            flag_t sflags;                                  // unsigned int
        };
        """
        ptrsize = runtime.current_arch.ptrsize
        segments = []
        while addr:
            if addr in [x[0] for x in segments]:
                return segments, "{:#x} (loop detected)".format(addr)
            try:
                base, size, next_seg = slice_unpack(read_memory(addr, ptrsize * 3), ptrsize)
                sflags = read_int32_from_memory(addr + ptrsize * 3)
            except gdb.MemoryError:
                return segments, "{:#x} (corrupted)".format(addr)
            segments.append((addr, base, size, sflags))
            addr = next_seg
        return segments, None

    def read_mstate(self, addr):
        """
        struct malloc_state {
            binmap_t smallmap;                              // unsigned int
            binmap_t treemap;
            size_t dvsize;
            size_t topsize;
            char* least_addr;
            mchunkptr dv;
            mchunkptr top;
            size_t trim_check;
            size_t release_checks;                          // 2.8.4~
            size_t magic;
            mchunkptr smallbins[(NSMALLBINS + 1) * 2];
            tbinptr treebins[NTREEBINS];
            size_t footprint;
            size_t max_footprint;
            size_t footprint_limit;                         // 2.8.5~
            flag_t mflags;                                  // unsigned int
            MLOCK_T mutex;                                  // USE_LOCKS only
            msegment seg;
            void* extp;                                     // 2.8.4~
            size_t exts;                                    // 2.8.4~
        };
        """
        ptrsize = runtime.current_arch.ptrsize
        # up to max_footprint; seg is read while searching
        nwords = 8 + (self.NSMALLBINS + 1) * 2 + self.NTREEBINS + 2
        data = read_memory(addr, 8 + nwords * ptrsize)
        smallmap, treemap = slice_unpack(data[:8], 4)
        words = slice_unpack(data[8:], ptrsize)
        # smallbins[0] and [1] are never used, so their fd and bk point to themselves
        for sb in (8, 7):
            bin0 = addr + 8 + ptrsize * sb
            if words[sb + 2] == words[sb + 3] == bin0 and words[sb + 4] == words[sb + 5] == bin0 + ptrsize * 2:
                break
        else:
            return None
        tb = sb + (self.NSMALLBINS + 1) * 2
        ms = {
            "address": addr,
            "smallmap": smallmap,
            "treemap": treemap,
            "dvsize": words[0],
            "topsize": words[1],
            "least_addr": words[2],
            "dv": words[3],
            "top": words[4],
            "trim_check": words[5],
            "release_checks": None,
            "magic": words[sb - 1],
            "smallbins": [(bin0 + ptrsize * 2 * i, words[sb + 2 + i * 2]) for i in range(self.NSMALLBINS)],
            "treebins": [(addr + 8 + ptrsize * (tb + i), words[tb + i]) for i in range(self.NTREEBINS)],
            "footprint": words[tb + self.NTREEBINS],
            "max_footprint": words[tb + self.NTREEBINS + 1],
            "seg": None,
        }
        if sb == 8:
            ms["release_checks"] = words[6]
        # footprint_limit (2.8.5~) and the lock (USE_LOCKS) may precede seg, so search it by the segment holding top.
        # 2.8.3~ pushes a new segment to the head, and 2.8.0~2.8.2 insert it next to the head
        start = tb + self.NTREEBINS + 3
        for i in range(start, start + self.SEG_SEARCH_RANGE // ptrsize + 1):
            seg = addr + 8 + ptrsize * i
            segments, _ = self.get_segments(seg)
            for _, base, size, sflags in segments:
                # least_addr is the lowest base of segments, and sflags has USE_MMAP_BIT and EXTERN_BIT only
                if sflags & ~9 or not ms["least_addr"] <= base < base + size <= 1 << (ptrsize * 8):
                    break
                if base <= ms["top"] < base + size:
                    ms["seg"] = seg
                    return ms
        return ms

    def is_mstate(self, ms):
        # magic has 0b1000 in the low bits, and the heads of top and dv have their sizes with PINUSE_BIT
        if ms is None or ms["seg"] is None or ms["magic"] & 0xf != 8:
            return False
        if ms["dv"] == 0:
            if ms["dvsize"]:
                return False
        elif read_int_from_memory(ms["dv"] + runtime.current_arch.ptrsize, safe=True) != ms["dvsize"] | 1:
            return False
        return read_int_from_memory(ms["top"] + runtime.current_arch.ptrsize, safe=True) == ms["topsize"] | 1

    def find_mstate(self):
        ptrsize = runtime.current_arch.ptrsize
        # .data and .bss of each module are the writable file mappings and the mappings that follow the module
        # (.bss may have no file mapping before it, may hold the static TLS, may be named [anon:.bss] on Android,
        # or may be merged with [heap] while ASLR is off)
        regions = []
        module_end = None
        for m in ProcessMap.get_process_maps():
            # a mapping without a file belongs to the module only if it follows the module and is not too large
            if not m.path.startswith("/") and m.page_start != module_end:
                continue
            if not m.path.startswith("/") and m.size >= 0x1000000:
                continue
            module_end = m.page_end
            if not m.is_writable():
                continue
            if regions and regions[-1][1] == m.page_start:
                regions[-1][1] = m.page_end
            else:
                regions.append([m.page_start, m.page_end])
        for start, end in regions:
            try:
                words = slice_unpack(read_memory(start, end - start), ptrsize)
            except gdb.MemoryError:
                continue
            for i in range(len(words) - 5):
                bin0 = start + ptrsize * i
                if not words[i + 2] == words[i + 3] == bin0 or not words[i + 4] == words[i + 5] == bin0 + ptrsize * 2:
                    continue
                # smallbins follow 7 fields (2.8.0~2.8.3) or 8 fields with release_checks (2.8.4~)
                for nfields in (7, 8):
                    try:
                        ms = self.read_mstate(bin0 - 8 - ptrsize * nfields)
                    except gdb.MemoryError:
                        continue
                    if self.is_mstate(ms):
                        return ms
        return None

    def read_chunk(self, ms, addr, nwords):
        """
        struct malloc_tree_chunk {
            size_t prev_foot;
            size_t head;
            struct malloc_tree_chunk* fd;
            struct malloc_tree_chunk* bk;
            struct malloc_tree_chunk* child[2];             // tree chunks only
            struct malloc_tree_chunk* parent;
            bindex_t index;
        };
        """
        # ok_address() of dlmalloc checks least_addr
        if addr % 8 or addr < ms["least_addr"]:
            return None
        try:
            return slice_unpack(read_memory(addr, runtime.current_arch.ptrsize * nwords), runtime.current_arch.ptrsize)
        except gdb.MemoryError:
            return None

    def chunk_to_str(self, addr, chunk):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        chunk_size_color = Config.get("theme.heap_chunk_size")
        size = Color.colorify_hex(chunk[1] & ~7, chunk_size_color)
        return "{:s} (size: {:s})".format(Color.colorify_hex(addr, freed_address_color), size)

    def dump_mstate(self, ms):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        self.out.append(titlify("malloc_state @ {:#x}".format(ms["address"]), color="bold", msg_color="bold"))
        for name in ("top", "dv"):
            size = Color.colorify_hex(ms[name + "size"], chunk_size_color)
            self.out.append("{:s}: {:#x} (size: {:s})".format(name, ms[name], size))
        self.out.append("smallmap: {:#x}, treemap: {:#x}".format(ms["smallmap"], ms["treemap"]))
        self.out.append("least_addr: {:#x}, footprint: {:#x}, max_footprint: {:#x}, magic: {:#x}".format(
            ms["least_addr"], ms["footprint"], ms["max_footprint"], ms["magic"],
        ))
        msg = "trim_check: {:#x}".format(ms["trim_check"])
        if ms["release_checks"] is not None:
            msg += ", release_checks: {:#x}".format(ms["release_checks"])
        self.verbose_add_out(msg)
        if ms["seg"] is None:
            self.err_add_out("Could not find seg holding top")
            return
        self.out.append("segments:")
        segments, error = self.get_segments(ms["seg"])
        for addr, base, size, sflags in segments:
            msg = "{:#x}-{:#x} (size: {:#x}, sflags: {:#x}".format(base, base + size, size, sflags)
            flags = [name for bit, name in ((1, "USE_MMAP_BIT"), (8, "EXTERN_BIT")) if sflags & bit]
            if flags:
                msg += " ({:s})".format("|".join(flags))
            self.out.append(" -> {:s}) @ {:#x}".format(msg, addr))
        if error:
            self.out.append(" -> {:s}".format(Color.colorify(error, corrupted_msg_color)))
        return

    def dump_smallbins(self, ms):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        for i, (bin_addr, fd) in enumerate(ms["smallbins"]):
            # an emptied bin keeps stale fd and bk, and only smallmap tells it
            marked = ms["smallmap"] >> i & 1
            if not marked and not self.args.verbose:
                continue
            lines = []
            seen = set()
            previous = bin_addr
            cur = bin_addr
            if marked:
                cur = fd
            while cur != bin_addr:
                if cur in seen:
                    lines.append(" -> {:s}".format(Color.colorify("{:#x} (loop detected)".format(cur), corrupted_msg_color)))
                    break
                chunk = self.read_chunk(ms, cur, 4)
                if chunk is None or chunk[1] & ~7 != i << 3 or chunk[3] != previous:
                    lines.append(" -> {:s}".format(Color.colorify("{:#x} (corrupted)".format(cur), corrupted_msg_color)))
                    break
                seen.add(cur)
                lines.append(" -> {:s}".format(self.chunk_to_str(cur, chunk)))
                previous = cur
                cur = chunk[2]
            if marked and cur == bin_addr and read_int_from_memory(bin_addr + runtime.current_arch.ptrsize * 3, safe=True) != previous:
                lines.append(" -> {:s}".format(Color.colorify("{:#x} (corrupted bk)".format(bin_addr), corrupted_msg_color)))
            self.out.append(titlify("smallbins[{:#x}] (size: {:#x}, num: {:#x}) @ {:#x}".format(
                i, i << 3, len(seen), bin_addr,
            )))
            self.out.extend(lines)
        return

    def dump_treebins(self, ms):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        for i, (bin_addr, root) in enumerate(ms["treebins"]):
            if not root and not self.args.verbose:
                continue
            # minsize_for_tree_index()
            sizes = [(1 << (j // 2 + self.TREEBIN_SHIFT)) | (j % 2 << (j // 2 + self.TREEBIN_SHIFT - 1)) for j in (i, i + 1)]
            lines = []
            seen = set()
            # depth-first, where each node of the trie is followed by the chunks of the same size
            stack = []
            if root:
                stack.append((root, 0, None))
            while stack:
                addr, depth, child = stack.pop()
                if child is None:
                    prefix = " -> "
                else:
                    prefix = "    " * depth + "child[{:d}] -> ".format(child)
                if addr in seen:
                    lines.append(prefix + Color.colorify("{:#x} (loop detected)".format(addr), corrupted_msg_color))
                    continue
                chunk = self.read_chunk(ms, addr, 7)
                if chunk is None or chunk[1] & ~7 < sizes[0] or (i + 1 < self.NTREEBINS and chunk[1] & ~7 >= sizes[1]):
                    lines.append(prefix + Color.colorify("{:#x} (corrupted)".format(addr), corrupted_msg_color))
                    continue
                seen.add(addr)
                lines.append(prefix + self.chunk_to_str(addr, chunk))
                prefix = "    " * (depth + 1) + "+ "
                cur = chunk[2]
                while cur != addr:
                    if cur in seen:
                        lines.append(prefix + Color.colorify("{:#x} (loop detected)".format(cur), corrupted_msg_color))
                        break
                    member = self.read_chunk(ms, cur, 4)
                    if member is None or member[1] & ~7 != chunk[1] & ~7:
                        lines.append(prefix + Color.colorify("{:#x} (corrupted)".format(cur), corrupted_msg_color))
                        break
                    seen.add(cur)
                    lines.append(prefix + self.chunk_to_str(cur, member))
                    cur = member[2]
                for j in (1, 0):
                    if chunk[4 + j]:
                        stack.append((chunk[4 + j], depth + 1, j))
            if i + 1 < self.NTREEBINS:
                upper = "{:#x}".format(sizes[1])
            else:
                upper = ""
            self.out.append(titlify("treebins[{:#x}] (size: {:#x}-{:s}, num: {:#x}) @ {:#x}".format(
                i, sizes[0], upper, len(seen), bin_addr,
            )))
            self.out.extend(lines)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        addr = args.mstate
        if addr is None:
            try:
                addr = AddressUtil.parse_address("&_gm_")
            except gdb.error:
                pass
        if addr is None:
            ms = self.find_mstate()
            if ms is None:
                err("Could not find malloc_state")
                return
        else:
            try:
                ms = self.read_mstate(addr)
            except gdb.MemoryError:
                err("Cannot read malloc_state at {:#x}".format(addr))
                return
            if ms is None:
                err("Failed to parse malloc_state at {:#x}".format(addr))
                return

        self.out = []
        self.dump_mstate(ms)
        self.dump_smallbins(ms)
        self.dump_treebins(ms)
        self.print_output()
        return
@register_command
class ScudoHeapDumpCommand(GenericCommand, BufferingOutput):
    """Scudo (the standalone allocator of LLVM) heap free-list viewer."""

    _cmdline_ = "scudo-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-a", "--all", action="store_true", help="dump the local caches of all threads.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display also empty lists.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified Scudo structure (64-bit):",
        "",
        "+-TSD (thread_local or shared)-+",
        "| Cache                        |",
        "|   PerClassArray[ClassId]     |",
        "|     Count, MaxCount          |",
        "|     ClassSize                |",
        "|     Chunks[Count]            |---> free block (the last one is used first)",
        "|   Stats                      |",
        "|   Allocator                  |--+",
        "+------------------------------+  |",
        "                                  |",
        "+-Allocator (static)------------+ |",
        "| Cookie                        | |",
        "| Stats                         | |",
        "| Primary                       |<+",
        "|   RegionInfoArray[ClassId]    |   +-BatchGroup----------+   +-Batch---------+",
        "|     RegionBeg                 |   | Next                |   | Next          |---> Batch ...",
        "|     FreeList (BlockList)      |-->| CompactPtrGroupBase |   | Count         |",
        "|     MappedUser, AllocatedUser |   | Batches             |-->| Blocks[Count] |---> free block",
        "| Secondary                     |   +---------------------+   +---------------+",
        "|   Cache.Entries[]             |---> cached large block (CommitBase, CommitSize, BlockBegin)",
        "| Quarantine                    |",
        "| TSDRegistry                   |",
        "+-------------------------------+",
        "",
        "* The blocks of each size class are carved from its region (64-bit), or from PossibleRegions (32-bit).",
        "* When Count reaches MaxCount, a half of Chunks are moved to the free list of the primary as a batch.",
        "  Before LLVM 16, the free list is a list of TransferBatch.",
        "* On 64-bit, a block in Chunks and Blocks is (block - RegionBeg) >> CompactPtrScale since LLVM 17,",
        "  or since LLVM 13 with u32 CompactPtrT (e.g., AndroidConfig).",
        "* malloc() returns the block + 0x10 (64-bit) or + 0x8 (32-bit), just after the chunk header.",
        "* The quarantine (disabled by default) is not displayed.",
        "* Symbols are not used. The exclusive TSD is found by scanning the TLS for the pointer to Primary,",
        "  and the shared TSD (e.g., Android) by the TLS slot pointing to TSDs[] of the registry.",
        "  -a also dumps TSDs[] that no thread uses now.",
        "* Supported versions are LLVM 11 to 23 and main (2026/10). Officially, Scudo supports x86 and x86_64,",
        "  ARM32, ARM64, MIPS32, MIPS64 and PPC64 (LLVM 13~), LoongArch64 (LLVM 16~), RISC-V64 (LLVM 17~)",
        "  and S390X (LLVM 22~).",
    ])

    # LocalStats *Next, *Prev; atomic_uptr StatsArray[3];
    LOCAL_STATS_WORDS = 5
    # MaxNumCachedHint of the size class map is u16, but larger ones are unlikely
    MAX_NUM_CACHED_HINT = 0x80
    TSD_SEARCH_RANGE = 0x10000
    # MapAllocatorCache with 256 entries (AndroidConfig)
    SECONDARY_SEARCH_RANGE = 0x4040
    MAX_REGION_INFO_SIZE = 0x200
    # RegionSizeLog of the 64-bit configs is 27~32
    MIN_REGION_SIZE = 1 << 18
    PRIMARY64_LAYOUTS = [
        # LLVM version, offsetof(RegionBeg), offsetof(FreeList), offsetof(MappedUser), offsetof(AllocatedUser)
        ("24~", 0x10, 0x18, 0x50, 0x58),
        ("18~23", 0x10, 0x20, 0x58, 0x60),
        ("17", 0x8, 0x18, 0x60, 0x68),
        ("13~16", 0x20, 0x8, 0x40, 0x48),
        ("11~12", 0x38, 0x8, 0x40, 0x48),
    ]
    PRIMARY32_LAYOUTS = [
        # LLVM version, has Options, offsetof(FreeList), offsetof(CurrentRegion), offsetof(AllocatedUser), sizeof(ByteMapMutex)
        ("17~", True, 0x4, 0x18, 0x24, 4),
        ("12~16", True, 0x4, 0x10, 0x24, 0),
        ("11", False, 0x4, 0x10, 0x28, 0),
    ]
    # the first one is the latest
    BATCH_LAYOUTS = ["21~", "20", "16~19", "11~15"]

    def cache_line_size(self):
        # SCUDO_CACHE_LINE_SIZE
        if is_ppc64():
            return 128
        return 64

    def read_cache(self, field, data, start):
        """
        class SizeClassAllocatorLocalCache<SizeClassAllocator> {
            struct alignas(SCUDO_CACHE_LINE_SIZE) PerClass { // not aligned (-15)
                u16 Count; // u32 (-15)
                u16 MaxCount; // u32 (-15)
                uptr ClassSize; // 0 for BatchClassId (13-)
                CompactPtrT Chunks[2 * SizeClassMap::MaxNumCachedHint]; // void * (-12)
            } PerClassArray[NumClasses];
            LocalStats Stats; // LocalStats *Next, *Prev; atomic_uptr StatsArray[3];
            SizeClassAllocator *Allocator;
        };
        """
        ptrsize = runtime.current_arch.ptrsize
        cl = self.cache_line_size()
        # data is the memory from start, which has the local cache ending with the field
        stats = field - ptrsize * self.LOCAL_STATS_WORDS
        for fmt in ("H", "I"):
            if fmt == "H":
                header = ptrsize * 2
            else:
                header = 8 + ptrsize
            strides = set()
            for esize in {4, ptrsize}:
                for hint in range(1, self.MAX_NUM_CACHED_HINT + 1):
                    if fmt == "H":
                        strides.add(align(header + hint * 2 * esize, cl))
                    else:
                        strides.add(align(header + hint * 2 * esize, ptrsize))
            for stride in sorted(strides):
                # walk back from the largest class until the class 0 (BatchClassId)
                entries = []
                capacity = (stride - header) // 4
                while True:
                    offset = stats - start - (len(entries) + 1) * stride
                    if offset < 0:
                        entries = None
                        break
                    count, max_count = struct.unpack_from(Endian.arrow_str() + fmt * 2, data, offset)
                    class_size = slice_unpack(data[offset + header - ptrsize:offset + header], ptrsize)[0]
                    if entries and not 0 < class_size < entries[-1][3]:
                        break
                    if not 0 < max_count <= capacity or max_count % 2 or count > max_count or class_size == 0:
                        entries = None
                        break
                    entries.append((start + offset, count, max_count, class_size))
                if not entries or len(entries) < 2 or not 0 < max_count <= capacity or count > max_count:
                    continue
                if fmt == "H" and (start + offset) % cl:
                    continue
                entries.append((start + offset, count, max_count, class_size))
                dic = {}
                dic["addr"] = start + offset
                dic["header"] = header
                dic["entries"] = entries[::-1]
                dic["num_classes"] = len(entries)
                # the class sizes of BatchClassId and the others
                dic["class_sizes"] = [x[3] for x in dic["entries"]]
                dic["stats"] = stats
                dic["primary"] = slice_unpack(data[field - start:field - start + ptrsize], ptrsize)[0]
                cache = GefUtil.dict_to_namedtuple("LocalCache", dic)
                return cache
        return None

    def read_primary64(self, cache):
        """
        class SizeClassAllocator64<Config> {
            ...
            alignas(SCUDO_CACHE_LINE_SIZE) RegionInfo RegionInfoArray[NumClasses];
        };

        struct RegionInfo { // 24~
            HybridMutex FLLock;
            ConditionVariableT FLLockCV;
            HybridMutex MMLock;
            uptr RegionBeg;
            BlocksInfo FreeListInfo; // SinglyLinkedList<BatchGroupT> BlockList; uptr PoppedBlocks, PushedBlocks;
            PagesInfo MemMapInfo; // MemMapT MemMap; uptr MappedUser; uptr AllocatedUser;
            ReleaseToOsInfo ReleaseInfo;
            bool Exhausted;
            ...
            char Padding[...]; // up to the cache line
        };
        """
        cl = self.cache_line_size()
        n = cache.num_classes
        array = cache.primary + cl
        array_range = ProcessMap.lookup_range(array)
        if array_range is None:
            return None
        _, array_end = array_range
        data = read_memory(array, min(array_end - array, n * self.MAX_REGION_INFO_SIZE))
        for layout, rb_offset, fl_offset, mu_offset, au_offset in self.PRIMARY64_LAYOUTS:
            for stride in range(cl, self.MAX_REGION_INFO_SIZE + 1, cl):
                if stride < au_offset + 8 or stride * n > len(data):
                    continue
                region_beg = [u64(data[stride * i + rb_offset:stride * i + rb_offset + 8]) for i in range(n)]
                # each region starts at a random offset of 1~16 pages, and RegionInfoArray is shuffled (17-)
                bases = sorted(region_beg)
                diff = bases[1] - bases[0]
                if diff <= 0:
                    continue
                region_size = 1 << round(math.log2(diff))
                if region_size < self.MIN_REGION_SIZE:
                    continue
                if not all(abs(x - bases[0] - region_size * i) < region_size // 4 for i, x in enumerate(bases)):
                    continue
                classes = []
                for i in range(n):
                    free_list = struct.unpack_from(Endian.arrow_str() + "3Q", data, stride * i + fl_offset)
                    mapped_user, allocated_user = struct.unpack_from(
                        Endian.arrow_str() + "2Q", data, stride * i + mu_offset,
                    )
                    classes.append(GefUtil.dict_to_namedtuple("RegionInfo", {
                        "addr": array + stride * i, "region_beg": region_beg[i], "mapped_user": mapped_user,
                        "allocated_user": allocated_user, "free_list": free_list,
                    }))
                valid = True
                for x in classes:
                    if not x.allocated_user <= x.mapped_user <= region_size:
                        valid = False
                        break
                    if (x.free_list[0] == 0) != (x.free_list[1] == 0):
                        valid = False
                        break
                if not valid:
                    continue
                if not all(is_valid_addr(x.region_beg) for x in classes if x.mapped_user):
                    continue
                # batches are blocks of the class 0
                region0 = classes[0]
                region_start = region0.region_beg
                region_end = region_start + region0.allocated_user
                if not all(region_start <= x.free_list[1] < region_end for x in classes if x.free_list[1]):
                    continue
                dic = {}
                dic["addr"] = cache.primary
                dic["ptrsize"] = 8
                dic["layout"] = layout
                dic["num_classes"] = n
                dic["region_size"] = region_size
                dic["secondary"] = array + stride * n
                dic["classes"] = classes
                dic["class_sizes"] = cache.class_sizes
                primary = GefUtil.dict_to_namedtuple("Primary", dic)
                return primary
        return None

    def read_primary32(self, cache):
        """
        class SizeClassAllocator32<Config> {
            AtomicOptions Options; // (12-)
            SizeClassInfo SizeClassInfoArray[NumClasses];
            HybridMutex ByteMapMutex; // (17-)
            ByteMap PossibleRegions; // u8 Map[1 << (32 - RegionSizeLog)]; (ClassId + 1 of each region)
            ...
        };

        struct alignas(SCUDO_CACHE_LINE_SIZE) SizeClassInfo { // 17~
            HybridMutex Mutex;
            BlocksInfo FreeListInfo; // SinglyLinkedList<BatchGroupT> BlockList; uptr PoppedBlocks, PushedBlocks;
            uptr CurrentRegion;
            uptr CurrentRegionAllocated;
            u32 RandState;
            uptr AllocatedUser;
            ...
        };
        """
        cl = self.cache_line_size()
        n = cache.num_classes
        for layout, has_options, fl_offset, cr_offset, au_offset, mutex_size in self.PRIMARY32_LAYOUTS:
            if has_options:
                array = cache.primary + cl
            else:
                array = cache.primary
            for stride in range(cl, self.MAX_REGION_INFO_SIZE + 1, cl):
                try:
                    data = read_memory(array, stride * n + mutex_size)
                except gdb.MemoryError:
                    continue
                classes = []
                for i in range(n):
                    free_list = struct.unpack_from(Endian.arrow_str() + "3I", data, stride * i + fl_offset)
                    current_region, current_region_allocated = struct.unpack_from(
                        Endian.arrow_str() + "2I", data, stride * i + cr_offset,
                    )
                    allocated_user = struct.unpack_from(Endian.arrow_str() + "I", data, stride * i + au_offset)[0]
                    classes.append((array + stride * i, current_region, current_region_allocated, allocated_user, free_list))
                if not any(x[1] for x in classes):
                    continue
                for region_size_log in range(16, 25):
                    region_size = 1 << region_size_log
                    try:
                        byte_map = read_memory(array + stride * n + mutex_size, 1 << (32 - region_size_log))
                    except gdb.MemoryError:
                        continue
                    if max(byte_map) > n:
                        continue
                    # each region is recorded with its ClassId + 1, and batches are blocks of the class 0
                    if not all(
                        x[1] % region_size == 0 and x[2] <= region_size
                        and (x[1] == 0 or byte_map[x[1] >> region_size_log] == i + 1)
                        and (x[4][0] == 0) == (x[4][1] == 0) and (x[4][1] == 0 or byte_map[x[4][1] >> region_size_log] == 1)
                        for i, x in enumerate(classes)
                    ):
                        continue
                    regions = [[] for _ in range(n)]
                    for i, class_id in enumerate(byte_map):
                        if class_id:
                            regions[class_id - 1].append(i << region_size_log)
                    dic = {}
                    dic["addr"] = cache.primary
                    dic["ptrsize"] = 4
                    dic["layout"] = layout
                    dic["num_classes"] = n
                    dic["region_size"] = region_size
                    dic["byte_map"] = byte_map
                    # MinRegionIndex and MaxRegionIndex (-11), ReleaseToOsIntervalMs, RegionsStashMutex,
                    # NumberOfStashedRegions, RegionsStash[4]
                    if layout == "11":
                        tail = 4 * 9
                    else:
                        tail = 4 * 7
                    dic["secondary"] = align(array + stride * n + mutex_size + len(byte_map) + tail, cl)
                    dic["classes"] = []
                    for i, x in enumerate(classes):
                        dic["classes"].append(GefUtil.dict_to_namedtuple("SizeClassInfo", {
                            "addr": x[0], "current_region": x[1], "current_region_allocated": x[2], "allocated_user": x[3],
                            "free_list": x[4], "regions": regions[i],
                        }))
                    dic["class_sizes"] = cache.class_sizes
                    primary = GefUtil.dict_to_namedtuple("Primary", dic)
                    return primary
        return None

    def read_primary(self, cache):
        try:
            if runtime.current_arch.ptrsize == 8:
                return self.read_primary64(cache)
            return self.read_primary32(cache)
        except gdb.MemoryError:
            return None

    def is_block(self, primary, class_id, block):
        if primary.ptrsize == 8:
            region_info = primary.classes[class_id]
            offset = block - region_info.region_beg
            if not 0 <= offset < region_info.allocated_user:
                return False
        else:
            if not 0 <= block < 1 << 32 or primary.byte_map[block // primary.region_size] != class_id + 1:
                return False
            offset = block % primary.region_size
        # the class size of BatchClassId is 0 (13-)
        size = primary.class_sizes[class_id]
        return size == 0 or offset % size == 0

    def decode(self, primary, mode, class_id, value):
        _, scale = mode
        if scale is None:
            return value
        return primary.classes[class_id].region_beg + (value << scale)

    def read_chunks(self, cache, mode):
        esize, _ = mode
        chunks = []
        for addr, count, _, _ in cache.entries:
            chunks.append(slice_unpack(read_memory(addr + cache.header, count * esize), esize))
        return chunks

    def read_batch(self, primary, mode, layout, addr, num_cached):
        """
        struct Batch<SizeClassAllocator> { // 21~
            Batch *Next;
            u16 Count;
            CompactPtrT Blocks[];
        };

        struct TransferBatch<SizeClassAllocator> { // 16~20
            TransferBatch *Next;
            CompactPtrT Batch[MaxNumCachedHint];
            u16 Count;
        };

        struct TransferBatch { // -15
            TransferBatch *Next;
            u32 Count;
            CompactPtrT Batch[MaxNumCachedHint]; // void * (-12)
        };
        """
        ptrsize = primary.ptrsize
        esize, _ = mode
        next_batch = read_int_from_memory(addr)
        if layout in ("16~19", "20"):
            blocks = addr + ptrsize
            count = read_int16_from_memory(blocks + num_cached * esize)
        elif layout == "21~":
            count = read_int16_from_memory(addr + ptrsize)
            blocks = align(addr + ptrsize + 2, esize)
        else:
            count = read_int32_from_memory(addr + ptrsize)
            blocks = align(addr + ptrsize + 4, esize)
        if not 0 < count <= num_cached:
            return next_batch, count, None
        return next_batch, count, slice_unpack(read_memory(blocks, count * esize), esize)

    def read_free_list(self, primary, mode, layout, class_id, num_cached):
        """
        struct BatchGroup<SizeClassAllocator> { // 20~
            BatchGroup *Next;
            uptr CompactPtrGroupBase;
            uptr BytesInBGAtLastCheckpoint;
            SinglyLinkedList<Batch<SizeClassAllocator>> Batches; // uptr Size; Batch *First, *Last;
            u16 MaxCachedPerBatch;
        };

        struct BatchGroup { // 16~19
            BatchGroup *Next;
            uptr CompactPtrGroupBase; // GroupId (16)
            u16 MaxCachedPerBatch;
            uptr PushedBlocks;
            uptr BytesInBGAtLastCheckpoint; // PushedBlocksAtLastCheckpoint (16)
            SinglyLinkedList<TransferBatch> Batches;
        };
        """
        ptrsize = primary.ptrsize
        size, first, _ = primary.classes[class_id].free_list
        if layout == "11~15":
            groups = [(None, None, size, first)]
        else:
            groups = []
            seen = set()
            cur = first
            while cur and len(groups) <= size:
                if cur in seen or not self.is_block(primary, 0, cur):
                    groups.append((cur, None, 0, 0))
                    break
                seen.add(cur)
                next_group, group_base = slice_unpack(read_memory(cur, ptrsize * 2), ptrsize)
                if layout == "16~19":
                    offset = ptrsize * 5
                else:
                    offset = ptrsize * 3
                batches_size, batches_first = slice_unpack(read_memory(cur + offset, ptrsize * 2), ptrsize)
                groups.append((cur, group_base, batches_size, batches_first))
                cur = next_group
        result = []
        for group, group_base, batches_size, batches_first in groups:
            batches = []
            if group_base is not None or group is None:
                seen = set()
                cur = batches_first
                while cur and len(batches) <= batches_size:
                    if cur in seen or not self.is_block(primary, 0, cur):
                        batches.append((cur, 0, None))
                        break
                    seen.add(cur)
                    next_batch, count, values = self.read_batch(primary, mode, layout, cur, num_cached)
                    if values is not None:
                        blocks = [self.decode(primary, mode, class_id, x) for x in values]
                    else:
                        blocks = None
                    batches.append((cur, count, blocks))
                    cur = next_batch
            result.append((group, group_base, batches_size, batches))
        return result

    def get_layout(self, primary, caches, num_cached):
        # CompactPtrT (the size of each block) and CompactPtrScale (None for raw pointers), and the layout of batches
        if primary.ptrsize == 8:
            modes = [(8, None), (8, 0), (4, 4), (8, 4)]
        else:
            modes = [(4, None)]
        candidates = []
        for mode in modes:
            blocks = []
            for cache in caches:
                for class_id, values in enumerate(self.read_chunks(cache, mode)):
                    blocks += [(class_id, self.decode(primary, mode, class_id, x)) for x in values]
            for layout in self.BATCH_LAYOUTS:
                invalid = 0
                free_list_blocks = []
                for class_id in range(primary.num_classes):
                    try:
                        result = self.read_free_list(primary, mode, layout, class_id, num_cached)
                    except gdb.MemoryError:
                        invalid += 1
                        continue
                    for group, group_base, batches_size, batches in result:
                        if (group is not None and group_base is None) or len(batches) != batches_size:
                            invalid += 1
                        for _, _, x in batches:
                            if x is None:
                                invalid += 1
                            else:
                                free_list_blocks += [(class_id, y) for y in x]
                valid = sum(self.is_block(primary, class_id, x) for class_id, x in blocks + free_list_blocks)
                invalid += len(blocks + free_list_blocks) - valid
                candidates.append((invalid, -valid, mode, layout))
        _, _, mode, layout = min(candidates, key=lambda x: x[:2])
        return mode, layout

    def read_cookie(self, primary, cache):
        # Cookie and QuarantineMaxChunkSize are followed by Stats (GlobalStats), and then Primary (12-)
        ptrsize = primary.ptrsize
        cl = self.cache_line_size()
        global_stats_size = ptrsize * (self.LOCAL_STATS_WORDS + 4)
        allocator = primary.addr - align(8 + global_stats_size, cl)
        try:
            # the list of LocalStats has the stats of the local cache
            stats_list = allocator + 8 + ptrsize * (self.LOCAL_STATS_WORDS + 1)
            size, first = slice_unpack(read_memory(stats_list, ptrsize * 2), ptrsize)
            cur = first
            for _ in range(min(size, 0x1000)):
                if cur == cache.stats:
                    return read_int32_from_memory(allocator)
                cur = read_int_from_memory(cur)
        except gdb.MemoryError:
            pass
        return None

    def read_secondary_cache(self, primary):
        """
        class MapAllocatorCache<Config> { // 13~
            ...
            CachedBlock Entries[EntriesArraySize]; // uptr CommitBase, CommitSize, (MapBase, MapSize (-16),) BlockBegin; ...
            CachedBlock Quarantine[QuarantineSize];
            ...
        };

        class MapAllocatorCache<...> { // -12
            ...
            CachedBlock Entries[EntriesArraySize]; // uptr Block, BlockEnd, MapBase, MapSize; ...
            ...
        };
        """
        ptrsize = primary.ptrsize
        start = primary.secondary
        secondary_range = ProcessMap.lookup_range(start)
        if secondary_range is None:
            return []
        _, secondary_end = secondary_range
        end = min(secondary_end, start + self.SECONDARY_SEARCH_RANGE)
        words = slice_unpack(read_memory(start, end - start), ptrsize)
        if is_arm64():
            # BlockBegin has the tag of the header (LargeBlock::addHeaderTag) even without MTE (13-)
            words = [x & ((1 << 56) - 1) for x in words]
        # the layout of the cache varies, so valid entries are searched by the relations of the fields
        page_size = get_pagesize()
        entries = []
        i = 0
        while i < len(words) - 5:
            a, b, c, d, e = words[i:i + 5]
            entry = None
            if a and b and a % page_size == 0 and b % page_size == 0:
                if c <= a and a + b <= c + d and a < e < a + b and c % page_size == 0:
                    # CommitBase, CommitSize, MapBase, MapSize, BlockBegin (13-16)
                    entry = (start + i * ptrsize, a, b, e, ("CommitSize", "BlockBegin"))
                elif a < c < a + b:
                    # CommitBase, CommitSize, BlockBegin (17-)
                    entry = (start + i * ptrsize, a, b, c, ("CommitSize", "BlockBegin"))
            if entry is None and c and d and c % page_size == 0 and d % page_size == 0 and c <= a < b <= c + d:
                # Block (the header), BlockEnd, MapBase, MapSize (-12)
                entry = (start + i * ptrsize, c, d, a, ("MapSize", "Block"))
            if entry and (not is_valid_addr(entry[1]) or not is_valid_addr(entry[1] + entry[2] - 1)):
                entry = None
            if entry is None and a and b and b % page_size == 0:
                # MapBase/MapSize and BlockBegin identify entries even when CommitBase is corrupted.
                if (
                    c and d and c % page_size == 0 and d % page_size == 0 and b <= d and c < e < c + d
                    and is_valid_addr(c) and is_valid_addr(e)
                ):
                    entry = (start + i * ptrsize, a, b, e, ("CommitSize", "BlockBegin"))
                elif (
                    d and e and d % page_size == 0 and e % page_size == 0 and b <= e and d < c < d + e
                    and is_valid_addr(d) and is_valid_addr(c)
                ):
                    entry = (start + i * ptrsize, a, b, c, ("CommitSize", "BlockBegin"))
            if entry:
                entries.append(entry)
                i += 4
            else:
                i += 1
        return entries

    def is_cache_head(self, data):
        # Count and MaxCount of PerClassArray[0] are u16 (16-) or u32
        for fmt in ("H", "I"):
            count, max_count = struct.unpack_from(Endian.arrow_str() + fmt * 2, data)
            if 0 < max_count <= self.MAX_NUM_CACHED_HINT * 2 and count <= max_count:
                return True
        return False

    def find_caches(self, start, data):
        # the local cache ends with the pointer to Primary, which is aligned to the cache line
        ptrsize = runtime.current_arch.ptrsize
        cl = self.cache_line_size()
        caches = []
        for i, value in enumerate(slice_unpack(data, ptrsize)):
            if not value or value % cl or not is_valid_addr(value):
                continue
            cache = self.read_cache(start + i * ptrsize, data, start)
            if cache:
                caches.append(cache)
        return caches

    def get_thread_cache(self):
        """Return the local cache of the thread, its Primary, and the local caches of the other TSDs in the same registry."""
        try:
            tp = runtime.current_arch.get_tls()
        except gdb.error:
            # e.g., ExecAsm cannot run on a core file
            tp = None
        if not tp:
            return None, None, []
        # the static TLS is placed below (x86 and S390X) or above (others) the thread pointer
        lower = ProcessMap.lookup_range(tp - 1)
        upper = ProcessMap.lookup_range(tp)
        if lower:
            lower_start, _ = lower
            start = max(lower_start, tp - 0x10000)
        else:
            start = tp
        if upper:
            _, upper_end = upper
            end = min(upper_end, tp + 0x10000)
        else:
            end = tp
        # the window may hold the guard pages of an adjacent thread stack (MADV_GUARD_INSTALL), which are read as zero
        data = GefUtil.read_memory_padded(start, end - start)
        ptrsize = runtime.current_arch.ptrsize
        cl = self.cache_line_size()
        # the exclusive TSD is in the TLS. A block in Chunks (-16) may look like the end of a smaller cache at the same
        # address, so larger ones are preferred
        caches = self.find_caches(start, data)
        candidates = [(abs(x.addr - tp), -x.num_classes, x, []) for x in caches]
        # the shared TSD is in the registry, and the TLS has the pointer to it with flags in the lower bits.
        # The window may include the registry, when the TLS follows .bss (static binaries)
        tsd_caches = {}
        for i, value in enumerate(slice_unpack(data, ptrsize)):
            addr = start + i * ptrsize
            tsd = value & ~(cl - 1)
            if not tsd or value - tsd >= 4 or any(x.addr <= addr < x.stats for x in caches):
                continue
            if tsd not in tsd_caches:
                tsd_caches[tsd] = []
                if is_core_file():
                    # the maps of a core file are read-only, so its writable load sections are used instead
                    tsd_range = ProcessMap.lookup_range(tsd)
                else:
                    section = ProcessMap.process_lookup_address(tsd)
                    if section and section.is_writable():
                        tsd_range = (section.page_start, section.page_end)
                    else:
                        tsd_range = None
                if start <= tsd < end:
                    tsd_caches[tsd] = caches
                elif tsd_range and tsd + cl * 2 <= tsd_range[1]:
                    _, tsd_end = tsd_range
                    try:
                        # PerClassArray[0] (BatchClassId) is at the head (-16) or after the mutex and the precedence (17-)
                        head = read_memory(tsd, cl * 2)
                        if any(self.is_cache_head(head[x:x + cl]) for x in (0, cl)):
                            tsd_data = read_memory(tsd, min(tsd_end, tsd + self.TSD_SEARCH_RANGE) - tsd)
                            tsd_caches[tsd] = self.find_caches(tsd, tsd_data)
                    except gdb.MemoryError:
                        pass
            # TSD has the local cache at the head (-16) or after the mutex and the precedence (17-)
            for cache in tsd_caches[tsd]:
                if cache.addr in (tsd, tsd + cl):
                    candidates.append((abs(addr - tp), -cache.num_classes, cache, tsd_caches[tsd]))
        for _, _, cache, others in sorted(candidates, key=lambda x: x[:2]):
            primary = self.read_primary(cache)
            if primary:
                # TSDs[] of the registry follow the shared TSD, and have the local caches of the same Primary
                tsds = []
                for x in others:
                    if x.primary == cache.primary and x.num_classes == cache.num_classes:
                        tsds.append(x)
                return cache, primary, tsds
        return None, None, []

    def get_cache_list(self):
        if self.args.all:
            threads = None
        else:
            threads = [gdb.selected_thread()]
        caches = {}
        tsds = []
        primary = None
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                try:
                    cache, p, others = self.get_thread_cache()
                except gdb.MemoryError:
                    continue
                if cache is None:
                    continue
                if primary is None:
                    primary = p
                if cache.primary != primary.addr:
                    continue
                # threads share a TSD of the shared registry
                if cache.addr not in caches:
                    caches[cache.addr] = ([], cache)
                caches[cache.addr][0].append(thread.num)
                tsds += others
        # the shared TSDs that no thread uses now (e.g., used by exited threads) also have cached blocks
        if self.args.all:
            for cache in tsds:
                if cache.addr not in caches:
                    caches[cache.addr] = ([], cache)
        return list(caches.values()), primary

    def block_to_str(self, block, valid):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        if valid:
            return Color.colorify_hex(block, freed_address_color)
        return Color.colorify("{:#x} (corrupted)".format(block), corrupted_msg_color)

    def dump_cache(self, thread_nums, cache, primary, mode):
        if thread_nums:
            title = "Local cache @ {:#x} (Thread Id:{:s})".format(cache.addr, ",".join(str(x) for x in thread_nums))
        else:
            title = "Local cache @ {:#x} (no thread)".format(cache.addr)
        self.out.append(titlify(title, color="bold", msg_color="bold"))
        for class_id, ((addr, count, max_count, _), values) in enumerate(zip(cache.entries, self.read_chunks(cache, mode))):
            if count == 0 and not self.args.verbose:
                continue
            size = primary.class_sizes[class_id]
            if class_id == 0:
                size_str = "BatchClass"
            else:
                size_str = "size: {:#x}".format(size)
            self.out.append("PerClassArray[{:#x}] ({:s}, Count: {:#x}, MaxCount: {:#x}) @ {:#x}".format(
                class_id, size_str, count, max_count, addr,
            ))
            # Chunks are popped from the last one
            for value in values[::-1]:
                block = self.decode(primary, mode, class_id, value)
                self.out.append(" -> {:s}".format(self.block_to_str(block, self.is_block(primary, class_id, block))))
        return

    def dump_free_list(self, primary, mode, layout, class_id, num_cached):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        if layout == "21~":
            batch_name = "Batch"
        else:
            batch_name = "TransferBatch"

        result = self.read_free_list(primary, mode, layout, class_id, num_cached)
        lines = []
        num_blocks = 0
        for group, group_base, batches_size, batches in result:
            prefix = " -> "
            if group is not None:
                if group_base is None:
                    lines.append(prefix + Color.colorify("{:#x} (corrupted)".format(group), corrupted_msg_color))
                    continue
                lines.append("{:s}BatchGroup @ {:#x} (CompactPtrGroupBase: {:#x}, Batches.Size: {:#x})".format(
                    prefix, group, group_base, batches_size,
                ))
                prefix = "     -> "
            for batch, count, blocks in batches:
                if blocks is None:
                    if count:
                        msg = "{:#x} (Count: {:#x}, corrupted)".format(batch, count)
                    else:
                        msg = "{:#x} (corrupted)".format(batch)
                    lines.append(prefix + Color.colorify(msg, corrupted_msg_color))
                    continue
                lines.append("{:s}{:s} @ {:#x} (Count: {:#x})".format(prefix, batch_name, batch, count))
                for block in blocks:
                    valid = self.is_block(primary, class_id, block)
                    lines.append(" " * len(prefix) + "    -> " + self.block_to_str(block, valid))
                num_blocks += len(blocks)
        return lines, num_blocks

    def dump_primary(self, primary, mode, layout, num_cached):
        for class_id, info in enumerate(primary.classes):
            if not info.free_list[0] and not self.args.verbose:
                continue
            size = primary.class_sizes[class_id]
            if class_id == 0:
                size_str = "BatchClass"
            else:
                size_str = "size: {:#x}".format(size)
            if primary.ptrsize == 8:
                title = "RegionInfoArray[{:#x}] ({:s}) @ {:#x}".format(class_id, size_str, info.addr)
                self.out.append(titlify(title))
                self.out.append("RegionBeg: {:#x}, MappedUser: {:#x}, AllocatedUser: {:#x}".format(
                    info.region_beg, info.mapped_user, info.allocated_user,
                ))
            else:
                title = "SizeClassInfoArray[{:#x}] ({:s}) @ {:#x}".format(class_id, size_str, info.addr)
                self.out.append(titlify(title))
                self.out.append("CurrentRegion: {:#x}, CurrentRegionAllocated: {:#x}, AllocatedUser: {:#x}".format(
                    info.current_region, info.current_region_allocated, info.allocated_user,
                ))
                self.out.append("regions: {:s}".format(", ".join("{:#x}".format(x) for x in info.regions)))
            try:
                lines, num_blocks = self.dump_free_list(primary, mode, layout, class_id, num_cached)
            except gdb.MemoryError:
                self.err_add_out("Cannot read the free list")
                continue
            self.out.append("FreeList (Size: {:#x}, num: {:#x}):".format(info.free_list[0], num_blocks))
            self.out.extend(lines)
        return

    def dump_secondary(self, primary):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        entries = self.read_secondary_cache(primary)
        if not entries and not self.args.verbose:
            return
        self.out.append(titlify("Secondary @ {:#x}".format(primary.secondary)))
        self.out.append("Cache (num: {:#x}):".format(len(entries)))
        for addr, base, size, block, (size_name, block_name) in entries:
            if (
                base % get_pagesize() or size % get_pagesize() or not base <= block < base + size
                or not is_valid_addr(base) or not is_valid_addr(base + size - 1)
            ):
                corrupted = Color.colorify(" (corrupted)", Config.get("theme.heap_corrupted_msg"))
            else:
                corrupted = ""
            self.out.append(" -> {:s}-{:#x} ({:s}: {:#x}, {:s}: {:#x}) @ {:#x}{:s}".format(
                Color.colorify_hex(base, freed_address_color), base + size, size_name, size, block_name, block, addr, corrupted,
            ))
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "MIPS32", "MIPS64", "PPC64", "LOONGARCH64", "RISCV64", "S390X",
    ))
    def do_invoke(self, args):
        cache_list, primary = self.get_cache_list()
        if primary is None:
            err("Could not find the local cache")
            return

        # MaxNumCachedHint is the size of a batch, and MaxCount of small classes is twice it
        num_cached = max(x[2] for x in cache_list[0][1].entries[1:]) // 2
        mode, layout = self.get_layout(primary, [cache for _, cache in cache_list], num_cached)

        self.out = []
        title = "Primary @ {:#x} (SizeClassAllocator{:d})".format(primary.addr, primary.ptrsize * 8)
        self.out.append(titlify(title, color="bold", msg_color="bold"))
        msg = "NumClasses: {:#x}, RegionSize: {:#x}, layout: LLVM {:s} (Batch: {:s})".format(
            primary.num_classes, primary.region_size, primary.layout, layout,
        )
        self.out.append(msg)
        cookie = self.read_cookie(primary, cache_list[0][1])
        if cookie is not None:
            self.out.append("Cookie: {:#010x}".format(cookie))
        for thread_nums, cache in cache_list:
            try:
                self.dump_cache(thread_nums, cache, primary, mode)
            except gdb.MemoryError:
                self.err_add_out("Cannot read the local cache at {:#x}".format(cache.addr))
        self.dump_primary(primary, mode, layout, num_cached)
        try:
            self.dump_secondary(primary)
        except gdb.MemoryError:
            self.err_add_out("Cannot read the secondary at {:#x}".format(primary.secondary))
        self.print_output()
        return
