"""Supermalloc, dlmalloc, and Scudo heap dump commands."""

import argparse
import functools
import math
import re
import struct

import gdb

from gef.commands.base import (
    BufferingOutput,
    ContextManager,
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
    read_int_from_memory,
    read_memory,
    u64,
)
from gef.core.process import ProcessMap, get_pagesize, is_arm64, is_core_file, is_ppc64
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
