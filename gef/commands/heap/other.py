"""GEF heap commands (category 05-c) extracted from the monolithic gef.py.

Other allocator heap dump commands (tcmalloc, go, tlsf, hoard, mimalloc,
snmalloc, scalloc, ssmalloc, musl, uclibc-ng).

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import collections
import itertools
import math
import os
import re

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
    switch_to_intel_syntax,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, titlify, warn
from gef.core.config import Config
from gef.core.display import ProgressBar
from gef.core.elf import Elf
from gef.core.heap import uClibcNgHeap
from gef.core.memory import (
    is_double_link_list,
    hexdump,
    is_single_link_list,
    is_valid_addr,
    p16,
    p32,
    p64,
    read_cstring_from_memory,
    read_int16_from_memory,
    read_int32_from_memory,
    read_int64_from_memory,
    read_int8_from_memory,
    read_int_from_memory,
    read_memory,
    u32,
    u64,
)
from gef.core.process import (
    ARCH_CHECKERS,
    Path,
    ProcessMap,
    get_pagesize,
    get_pagesize_mask_high,
    get_pagesize_mask_low,
    is_32bit,
    is_64bit,
    is_arc32,
    is_arm32,
    is_arm64,
    is_core_file,
    is_m68k,
    is_mips,
    is_nios2,
    is_or1k,
    is_qemu_user,
    is_riscv32,
    is_s390x,
    is_sh4,
    is_sparc,
    is_x86,
    is_x86_32,
    is_x86_64,
)
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil, align, align_to_ptrsize, ror, slice_unpack, slicer

@register_command
class TcmallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """tcmalloc (google-perftools/gperftools) free-list viewer."""

    _cmdline_ = "tcmalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    ThreadCacheLayout = collections.namedtuple(
        "ThreadCacheLayout",
        "offset_list offset_size offset_next length_size sizeof_FreeList has_max_length has_object_size",
    )

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-c", "--central", action="store_true",
                        help="show central cache instead of thread caches.")
    parser.add_argument("-f", "--force-heuristic", action="store_true",
                        help="use heuristic address detection.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}            # print freelist of thread cache for all threads",
        "{0:s} --central  # print freelist of central cache",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Debug types are optional; without them, known gperftools layouts are validated against target memory.",
        "Without symbols, SizeMap and cache addresses are detected from writable memory and TLS.",
        "Google's separate google/tcmalloc allocator is not supported.",
        "--central shows transfer-cache chains, not all free objects in spans.",
        "Versions up to 0.5 have no transfer cache.",
        "Versions up to 0.99.2 name these TCMalloc_ThreadCache, central_cache, thread_heaps and class_to_size.",
        "",
        "Simplified tcmalloc/gperftools heap structure:",
        "",
        "Static Area (Central Cache)",
        "+------------------------------+",
        "| Static::sizemap_             |",
        "|  class_to_size_[class]       |",
        "+------------------------------+",
        "| Static::central_cache_[N]    |",
        "|  CentralFreeList[class]      |",
        "|   empty_ / nonempty_         |",
        "|   tc_slots_[slot].head       |---> free obj -> free obj -> NULL",
        "|   used_slots_                |",
        "+------------------------------+",
        "| Static::pageheap_            |",
        "+------------------------------+",
        "",
        "Thread cache list",
        "+----------------------------+  +-->+-ThreadCache---------+       +-ThreadCache---------+",
        "| ThreadCache::thread_heaps_ |--+   | list_[N]            |    +->| list_[N]            |    +-> ...",
        "+----------------------------+      |  FreeList::list_    |--+ |  |  FreeList::list_    |--+ |",
        "                                    |  FreeList::length_  |  | |  |  FreeList::length_  |  | |",
        "                                    |  FreeList::size_    |  | |  |  FreeList::size_    |  | |",
        "                                    | next_               |----+  | next_               |----+",
        "                                    | prev_               |  |    | prev_               |  |",
        "                                    +---------------------+  |    +---------------------+  |",
        "                                                             v                             v",
        "                                                         free obj -> free obj -> NULL     ...",
    ])

    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def initialize(self):
        self.has_debug_layout = True
        # 0.99.2 and earlier have no namespace
        self.has_old_names = GefUtil.member_offset("TCMalloc_ThreadCache", "next_") is not None
        if self.has_old_names:
            thread_cache = "TCMalloc_ThreadCache"
            freelist = "TCMalloc_ThreadCache_FreeList"
            central_freelist = "TCMalloc_Central_FreeList"
            span = "Span"
            tc_entry = "TCEntry"
            central_cache = "central_cache"
        else:
            thread_cache = "tcmalloc::ThreadCache"
            freelist = "tcmalloc::ThreadCache::FreeList"
            central_freelist = "tcmalloc::CentralFreeList"
            span = "tcmalloc::Span"
            tc_entry = "tcmalloc::CentralFreeList::TCEntry"
            central_cache = "'tcmalloc::Static::central_cache_'"
        fields = (
            ("ThreadCache_offset_next", thread_cache, "next_"),
            ("ThreadCache_offset_prev", thread_cache, "prev_"),
            ("ThreadCache_offset_freelist_array", thread_cache, "list_"),
            ("FreeList_offset_list", freelist, "list_"),
            ("FreeList_offset_length", freelist, "length_"),
            ("CentralCache_offset_size_class_", central_freelist, "size_class_"),
            ("CentralCache_offset_empty", central_freelist, "empty_"),
            ("CentralCache_offset_nonempty", central_freelist, "nonempty_"),
            ("Span_offset_next", span, "next"),
            ("Span_offset_prev", span, "prev"),
        )
        for attribute, type_name, member in fields:
            offset = GefUtil.member_offset(type_name, member)
            if offset is None:
                self.has_debug_layout = False
                return self.initialize_heuristic()
            setattr(self, attribute, offset)

        freelists = GefUtil.lookup_field(thread_cache, "list_").type.strip_typedefs()
        try:
            central = gdb.parse_and_eval(central_cache).type.strip_typedefs()
        except gdb.error:
            central = None
        if central is None or central.code != gdb.TYPE_CODE_ARRAY:
            self.has_debug_layout = False
            return self.initialize_heuristic()
        self.sizeof_FreeList = int(freelists.target().sizeof)
        self.ThreadCache_freelist_slot_count = int(freelists.sizeof) // self.sizeof_FreeList
        self.sizeof_CentralCache = int(central.target().sizeof)
        self.CentralCache_array_count = int(central.sizeof) // self.sizeof_CentralCache
        self.CentralCache_offset_tc_slots_ = GefUtil.member_offset(central_freelist, "tc_slots_")
        self.CentralCache_offset_used_slots_ = GefUtil.member_offset(central_freelist, "used_slots_")
        self.CentralCache_freelist_slot_count = 0
        if self.CentralCache_offset_tc_slots_ is not None:
            slots = GefUtil.lookup_field(central_freelist, "tc_slots_").type.strip_typedefs()
            self.sizeof_TCEntry = int(slots.target().sizeof)
            self.TCEntry_offset_head = GefUtil.member_offset(tc_entry, "head")
            # GDB may interpret a zero-length array's upper bound as UINT32_MAX.
            if self.CentralCache_offset_tc_slots_ != self.CentralCache_offset_used_slots_:
                self.CentralCache_freelist_slot_count = int(slots.sizeof) // self.sizeof_TCEntry
        length_size = GefUtil.member_type_size(freelist, "length_")
        if length_size not in (2, 4):
            err("Unsupported gperftools FreeList.length_ type")
            return None
        self.read_freelist_length = {2: read_int16_from_memory, 4: read_int32_from_memory}[length_size]
        has_object_size = GefUtil.member_offset(freelist, "size_") is not None
        if has_object_size:
            offset_size = None
        else:
            offset_size = GefUtil.member_offset(thread_cache, "size_")
        self.ThreadCache_layouts = [self.ThreadCacheLayout(
            self.ThreadCache_offset_freelist_array,
            offset_size,
            self.ThreadCache_offset_next,
            length_size,
            self.sizeof_FreeList,
            GefUtil.member_offset(freelist, "max_length_") is not None,
            has_object_size,
        )]
        return True

    def initialize_heuristic(self):
        if not self.get_size_classes_heuristic():
            err("Could not find gperftools SizeMap")
            return None
        ptrsize = runtime.current_arch.ptrsize
        self.FreeList_offset_list = self.TCEntry_offset_head = 0
        self.FreeList_offset_length = ptrsize
        count = len(self.class_to_size_dic)
        self.ThreadCache_freelist_slot_count = self.CentralCache_array_count = count
        self.ThreadCache_layouts = self.get_thread_cache_layouts(count)
        self.set_thread_cache_layout(self.ThreadCache_layouts[0])
        self.Span_offset_next = 2 * ptrsize
        self.Span_offset_prev = 3 * ptrsize
        self.sizeof_TCEntry = 2 * ptrsize
        return True

    def get_thread_cache_layouts(self, count):
        ptrsize = runtime.current_arch.ptrsize
        layout = self.ThreadCacheLayout
        if ptrsize == 8:
            length_size = 4
        else:
            length_size = 2
        wide = align(ptrsize + 4 * length_size, ptrsize)
        narrow = align(ptrsize + 2 * length_size, ptrsize)
        if not self.legacy_layout:
            if is_x86_32():
                sampler_size = 16
            else:
                sampler_size = 24
            sizeof_FreeList = align(ptrsize + 4 * length_size + 4, ptrsize)
            offset = count * sizeof_FreeList + 8 + sampler_size
            # 2.6-2.15 have tid_ and in_setspecific_ before next_
            next_offsets = (offset, offset + 2 * ptrsize)
            return [layout(0, None, next_, length_size, sizeof_FreeList, True, True) for next_ in next_offsets]
        if is_x86_32():
            sampler_size = 12
        else:
            sampler_size = 16
        # 1.6-2.5
        layouts = [layout(4 * ptrsize + sampler_size, 2 * ptrsize, 0, length_size, wide, True, False)]
        if self.kMaxSize == 262144:
            return layouts
        if count == 61:
            # 1.1-1.5 and 1.0
            layouts.append(layout(5 * ptrsize, 2 * ptrsize, 0, length_size, wide, True, False))
            layouts.append(layout(6 * ptrsize, 4 * ptrsize, 0, length_size, narrow, False, False))
            return layouts
        layouts = []
        if count == 68:
            # 0.95-0.99.2
            offset = 4 * ptrsize + count * narrow + ptrsize
            layouts.append(layout(4 * ptrsize, 2 * ptrsize, offset, length_size, narrow, False, False))
        # 0.94.1 and earlier have uint16_t lengths on all architectures
        sizeof_FreeList = align(ptrsize + 4, ptrsize)
        offset = 3 * ptrsize + count * sizeof_FreeList + align(4, ptrsize) + ptrsize
        layouts.append(layout(3 * ptrsize, 0, offset, 2, sizeof_FreeList, False, False))
        return layouts

    def set_thread_cache_layout(self, layout):
        self.ThreadCache_offset_freelist_array = layout.offset_list
        self.ThreadCache_offset_next = layout.offset_next
        self.ThreadCache_offset_prev = layout.offset_next + runtime.current_arch.ptrsize
        self.sizeof_FreeList = layout.sizeof_FreeList
        self.read_freelist_length = {2: read_int16_from_memory, 4: read_int32_from_memory}[layout.length_size]
        return

    def get_central_cache_layouts(self):
        ptrsize = runtime.current_arch.ptrsize
        count = self.CentralCache_array_count
        if self.kMaxSize == 32768:
            layouts = [(ptrsize, 15 * ptrsize, count, 8, 64)]
            if count == 170:
                # 0.5 and earlier have no transfer cache; 0.3 and earlier use pthread_mutex_t on x86_64
                layouts.append((ptrsize, 15 * ptrsize, None, 0, 64))
                layouts.append((5 * ptrsize, 19 * ptrsize, None, 0, 64))
            return layouts
        # 2.15 and earlier pad CentralFreeList to 64 bytes on all architectures
        if self.legacy_layout:
            cache_aligns = (64,)
        else:
            cache_aligns = dict.fromkeys(({"PPC": 16, "MIPS": 128, "S390X": 256}.get(runtime.current_arch.arch, 64), 64))
        layouts = itertools.product((64, 0), cache_aligns)
        return [(ptrsize, 16 * ptrsize, slots, 12, cache_align) for slots, cache_align in layouts]

    def get_central_cache_validated(self):
        ptrsize = runtime.current_arch.ptrsize
        central = self.get_central_cache_()
        if central is None:
            self.quiet_info("Use heuristic search for central_cache_")
        for offset_size_class, offset_slots, slots, trailer_size, cache_align in self.get_central_cache_layouts():
            self.CentralCache_offset_size_class_ = offset_size_class
            self.CentralCache_offset_empty = offset_size_class + ptrsize
            self.CentralCache_offset_nonempty = offset_size_class + 7 * ptrsize
            self.CentralCache_offset_tc_slots_ = offset_slots
            if slots is None:
                self.CentralCache_freelist_slot_count = 0
                self.CentralCache_offset_used_slots_ = None
                self.sizeof_CentralCache = align(offset_slots, cache_align)
            else:
                self.CentralCache_freelist_slot_count = slots
                self.CentralCache_offset_used_slots_ = offset_slots + slots * self.sizeof_TCEntry
                self.sizeof_CentralCache = align(self.CentralCache_offset_used_slots_ + trailer_size, cache_align)
            address = central
            if address is None:
                address = self.get_central_cache_heuristic()
            if address is None:
                continue
            for i in range(self.CentralCache_initialized_count):
                if read_int_from_memory(address + i * self.sizeof_CentralCache + offset_size_class, safe=True) != i:
                    break
            else:
                return address
        return None

    def get_writable_regions(self, skip_heap):
        # the maps of a core file are all read-only, so its writable load sections are used instead
        if is_core_file():
            return ProcessMap.get_core_writable_ranges()
        regions = []
        for m in ProcessMap.get_process_maps():
            if m.permission != Permission.READ | Permission.WRITE:
                continue
            if skip_heap and "[heap]" in m.path:
                continue
            regions.append((m.page_start, m.page_end))
        return regions

    def get_size_classes_heuristic(self):
        ptrsize = runtime.current_arch.ptrsize
        address = Symbol.resolve_address("'tcmalloc::Static::sizemap_'")
        if address is None:
            address = Symbol.resolve_address("class_to_size")
        if address is not None:
            page = address & ~(get_pagesize() - 1)
            regions = [(page, page + 3 * get_pagesize())]
        else:
            regions = self.get_writable_regions(skip_heap=True)
        for start, end in regions:
            tail = b""
            for page in range(start, end, get_pagesize()):
                origin = page - len(tail)
                data = read_memory(page, min(get_pagesize(), end - page), safe=True)
                if data is None:
                    tail = b""
                    continue
                data = tail + data
                tail = data[-2 * ptrsize:]
                for width in sorted({4, ptrsize}):
                    unpack = GefUtil.get_unpack(width)
                    if width == 4:
                        pack = p32
                    else:
                        pack = p64
                    pattern = pack(0) + pack(8) + pack(16)
                    for match in re.finditer(re.escape(pattern), data):
                        table = origin + match.start()
                        sizes = [0]
                        try:
                            for i in range(1, 170):
                                raw = read_memory(table + i * width, width, safe=True)
                                if raw is None:
                                    break
                                size = unpack(raw)
                                if size <= sizes[-1] or size > 262144:
                                    break
                                sizes.append(size)
                                if size == 262144:
                                    break
                            if sizes[-1] != 262144 and 32768 in sizes:
                                # 1.7 and earlier
                                sizes = sizes[:sizes.index(32768) + 1]
                                if width != ptrsize or len(sizes) not in (61, 68, 169):
                                    continue
                                if len(sizes) == 61:
                                    classes = read_memory(table - (align(377 + 4 * 61, ptrsize) - 4 * 61), 377)
                                    if classes[1:3] != b"\1\2" or classes[-1] != 60:
                                        continue
                                self.legacy_layout = True
                                self.kMaxSize = 32768
                                self.CentralCache_initialized_count = len(sizes)
                                self.class_to_size_dic = sizes
                                if len(sizes) == 169:
                                    # 0.8 and earlier leave a slot of kNumClasses unused
                                    self.class_to_size_dic = sizes + [0]
                                return True
                            if sizes[-1] != 262144 or len(sizes) < 40:
                                continue
                            for legacy, count in ((True, len(sizes)), (False, 128), (False, 96)):
                                if legacy:
                                    expected_width = ptrsize
                                else:
                                    expected_width = 4
                                if width != expected_width:
                                    continue
                                if legacy:
                                    prefix = align(2169 + 4 * count, ptrsize) - 4 * count
                                else:
                                    prefix = 2172 + 4 * count
                                classes = read_memory(table - prefix, 2169)
                                if classes[1:3] != b"\1\2" or classes[-1] != len(sizes) - 1:
                                    continue
                                self.legacy_layout = legacy
                                self.kMaxSize = 262144
                                self.CentralCache_initialized_count = len(sizes)
                                self.class_to_size_dic = sizes + [0] * (count - len(sizes))
                                return True
                        except gdb.MemoryError:
                            continue
        return None

    def get_size_classes(self):
        if not self.has_debug_layout:
            return True
        try:
            if self.has_old_names:
                sizes = gdb.parse_and_eval("class_to_size")
            else:
                sizes = gdb.parse_and_eval("'tcmalloc::Static::sizemap_'")["class_to_size_"]
            size_type = sizes.type.strip_typedefs()
            count = int(size_type.sizeof) // int(size_type.target().sizeof)
            self.class_to_size_dic = [int(sizes[i]) for i in range(count)]
        except (gdb.error, KeyError):
            if not self.get_size_classes_heuristic():
                err("Could not read gperftools SizeMap")
                return None
        if len(self.class_to_size_dic) < max(self.ThreadCache_freelist_slot_count, self.CentralCache_array_count):
            err("SizeMap is smaller than the cache arrays")
            return None
        active_classes = [i for i, size in enumerate(self.class_to_size_dic) if size > 0]
        if not active_classes:
            err("gperftools SizeMap is not initialized")
            return None
        self.CentralCache_initialized_count = max(active_classes) + 1
        return True

    def get_heap_key(self):
        # for future use
        return 0

    def get_central_cache_(self):
        if self.args.force_heuristic:
            return None
        address = Symbol.resolve_address("'tcmalloc::Static::central_cache_'")
        if address is None:
            address = Symbol.resolve_address("central_cache")
        return address

    def get_central_cache_heuristic(self):
        offset_next1 = self.CentralCache_offset_empty + self.Span_offset_next
        offset_prev1 = self.CentralCache_offset_empty + self.Span_offset_prev
        offset_next2 = self.CentralCache_offset_nonempty + self.Span_offset_next
        offset_prev2 = self.CentralCache_offset_nonempty + self.Span_offset_prev
        pagesize = get_pagesize()

        for start, end in self.get_writable_regions(skip_heap=True):
            for current_page in range(start, end, pagesize):
                # fast check
                if not is_valid_addr(current_page):
                    continue
                x = read_memory(current_page, pagesize)
                if set(x) == {0}:
                    continue

                # exact check
                for current in range(current_page, current_page + pagesize, runtime.current_arch.ptrsize):
                    offset = current - current_page
                    if offset + offset_prev2 + runtime.current_arch.ptrsize <= len(x):
                        unpack = GefUtil.get_unpack()
                        links = (
                            (offset_next1, self.CentralCache_offset_empty),
                            (offset_prev1, self.CentralCache_offset_empty),
                            (offset_next2, self.CentralCache_offset_nonempty),
                            (offset_prev2, self.CentralCache_offset_nonempty)
                        )
                        valid = True
                        for link, sentinel in links:
                            link_offset = offset + link
                            if unpack(x[link_offset:link_offset + runtime.current_arch.ptrsize]) != current + sentinel:
                                valid = False
                                break
                        if not valid:
                            continue
                    error = False
                    for i in range(self.CentralCache_initialized_count):
                        base = current + self.sizeof_CentralCache * i
                        try:
                            n1 = read_int_from_memory(base + offset_next1)
                            p1 = read_int_from_memory(base + offset_prev1)
                            n2 = read_int_from_memory(base + offset_next2)
                            p2 = read_int_from_memory(base + offset_prev2)
                        except gdb.MemoryError:
                            error = True
                            break
                        if not is_valid_addr(n1):
                            break
                        if not is_valid_addr(p1):
                            break
                        if not is_valid_addr(n2):
                            break
                        if not is_valid_addr(p2):
                            break
                        if read_int_from_memory(base + self.CentralCache_offset_size_class_) != i:
                            break
                        if i == self.CentralCache_initialized_count - 1:
                            return current
                    if error:
                        break
        return None

    def get_thread_heaps_(self):
        if self.args.force_heuristic:
            return None
        address = Symbol.resolve_address("'tcmalloc::ThreadCache::thread_heaps_'")
        if address is None:
            address = Symbol.resolve_address("thread_heaps")
        return address

    def get_thread_heap_list_heuristic(self):
        """thread_heaps_ itself cannot be found, so it returns the detected list."""
        from gef.commands.process.base_address import TlsCommand

        self.quiet_info("Use heuristic search for thread_heaps_")
        if runtime.current_arch.arch == "MIPS":
            return self.get_thread_heap_list_memory_heuristic()

        ptrsize = runtime.current_arch.ptrsize
        direction = TlsCommand.get_direction()
        # The first TLS module starts at TP on variant I (e.g., PPC, RISC-V and LoongArch), so i=0 is also seen.
        # The TCB of x86 and the dtv of AArch64 there are rejected by the links.
        for i in range(65):
            candidate_thread_heaps = []
            with ContextManager.threads() as threads:
                for _thread in threads:
                    tls = runtime.current_arch.get_tls()
                    if tls is None:
                        continue
                    val = read_int_from_memory(tls + ptrsize * i * direction, safe=True)
                    if not val:
                        continue
                    if not is_valid_addr(val):
                        break
                    candidate_thread_heaps.append(val)
                else:
                    for offset in dict.fromkeys(layout.offset_next for layout in self.ThreadCache_layouts):
                        links = set()
                        for heap in candidate_thread_heaps:
                            links.update(read_int_from_memory(heap + offset + j, safe=True) for j in (0, ptrsize))
                        if len(candidate_thread_heaps) == 1 and links == {0}:
                            # a single ThreadCache is linked to nothing, so its free-list array must be consistent
                            heap = candidate_thread_heaps[0]
                            for layout in self.ThreadCache_layouts:
                                if layout.offset_next != offset:
                                    continue
                                array_size = self.ThreadCache_freelist_slot_count * layout.sizeof_FreeList
                                lists = read_memory(heap + layout.offset_list, array_size, safe=True)
                                if lists is None:
                                    continue
                                cached_size = self.get_cached_size(layout, lists)
                                if cached_size is None:
                                    continue
                                # ThreadCache::size_ (2.5 and earlier)
                                if layout.offset_size is not None:
                                    if read_int_from_memory(heap + layout.offset_size, safe=True) != cached_size:
                                        continue
                                links.add(heap)
                                break
                        if candidate_thread_heaps and links == set(candidate_thread_heaps) | {0}:
                            heaps = self.get_linked_thread_heaps(candidate_thread_heaps[0])
                            if heaps:
                                return heaps
        return self.get_thread_heap_list_memory_heuristic()

    def get_thread_heap_list_memory_heuristic(self):
        ptrsize = runtime.current_arch.ptrsize
        count = self.ThreadCache_freelist_slot_count
        window = max(layout.offset_list + count * layout.sizeof_FreeList for layout in self.ThreadCache_layouts)
        seen = set()
        for region_start, region_end in self.get_writable_regions(skip_heap=False):
            tail = b""
            for page in range(region_start, region_end, 65536):
                origin = page - len(tail)
                data = read_memory(page, min(65536, region_end - page), safe=True)
                if data is None:
                    tail = b""
                    continue
                data = tail + data
                tail = data[-window:]
                for layout in self.ThreadCache_layouts:
                    array_size = count * layout.sizeof_FreeList
                    for start in self.get_freelist_array_candidates(layout, data):
                        base = origin + start - layout.offset_list
                        if base < region_start or base % ptrsize or (base, layout) in seen:
                            continue
                        if start < 0 or start + array_size > len(data):
                            continue
                        seen.add((base, layout))
                        cached_size = self.get_cached_size(layout, data[start:start + array_size])
                        if cached_size is None:
                            continue
                        if layout.offset_size is not None:
                            if read_int_from_memory(base + layout.offset_size, safe=True) != cached_size:
                                continue
                            if not layout.has_max_length:
                                if not cached_size:
                                    continue
                            elif layout.offset_list:
                                # ThreadCache::max_size_
                                if not read_int_from_memory(base + 3 * ptrsize, safe=True):
                                    continue
                        heaps = self.get_linked_thread_heaps(base, [layout])
                        if heaps:
                            return heaps
        return None

    def get_freelist_array_candidates(self, layout, data):
        ptrsize = runtime.current_arch.ptrsize
        length_size = layout.length_size
        stride = layout.sizeof_FreeList
        if layout.has_object_size:
            # FreeList::object_size_ of class 1
            size_offset = ptrsize + 4 * length_size
            return [match.start() - size_offset - stride for match in re.finditer(re.escape(p32(8)), data)]
        if layout.has_max_length:
            # FreeList::max_length_ of an empty list is 1
            if length_size == 4:
                length_pack = p32
            else:
                length_pack = p16
            pattern = (bytes(ptrsize + 2 * length_size) + length_pack(1) + bytes(length_size)) * 3
            matches = re.finditer(re.escape(pattern), data)
            slots = range(self.ThreadCache_freelist_slot_count - 2)
            return [match.start() - i * stride for match in matches for i in slots]
        # list_[0] is never used, and zero bytes of tid_ or in_setspecific_ may precede it
        starts = (align(match.start(), ptrsize) for match in re.finditer(b"\\x00{%d,}" % stride, data))
        return [start + i * ptrsize for start in starts for i in range(2)]

    def get_cached_size(self, layout, lists):
        """Return the bytes held by a free-list array, or None if the array is inconsistent."""
        ptrsize = runtime.current_arch.ptrsize
        length_size = layout.length_size
        stride = layout.sizeof_FreeList
        unpack = GefUtil.get_unpack(ptrsize)
        length_unpack = GefUtil.get_unpack(length_size)
        size_offset = ptrsize + 4 * length_size
        cached_size = 0
        for i, size in enumerate(self.class_to_size_dic[:self.CentralCache_initialized_count]):
            entry = lists[i * stride:(i + 1) * stride]
            head = unpack(entry[:ptrsize])
            length = length_unpack(entry[ptrsize:ptrsize + length_size])
            if bool(head) != bool(length):
                return None
            if layout.has_max_length and not length_unpack(entry[ptrsize + 2 * length_size:ptrsize + 3 * length_size]):
                return None
            if layout.has_object_size and u32(entry[size_offset:size_offset + 4]) != size:
                return None
            cached_size += length * size
        return cached_size

    def get_linked_thread_heaps(self, base, layouts=None):
        if layouts is None:
            layouts = self.ThreadCache_layouts
        fallback = None
        for layout in layouts:
            self.set_thread_cache_layout(layout)
            heaps = []
            pending = [base]
            has_head = has_tail = False
            while pending:
                current = pending.pop()
                if current in heaps:
                    continue
                next_heap = read_int_from_memory(current + self.ThreadCache_offset_next, safe=True)
                prev_heap = read_int_from_memory(current + self.ThreadCache_offset_prev, safe=True)
                if next_heap is None or prev_heap is None:
                    break
                if next_heap and read_int_from_memory(next_heap + self.ThreadCache_offset_prev, safe=True) != current:
                    break
                if prev_heap and read_int_from_memory(prev_heap + self.ThreadCache_offset_next, safe=True) != current:
                    break
                heaps.append(current)
                has_head |= prev_heap == 0
                has_tail |= next_heap == 0
                pending.extend(heap for heap in (next_heap, prev_heap) if heap)
            else:
                if has_head and has_tail:
                    if layout.offset_size is None or any(self.has_cached_size(heap, layout) for heap in heaps):
                        return heaps
                    if fallback is None:
                        fallback = (layout, heaps)
        if fallback is not None:
            layout, heaps = fallback
            self.set_thread_cache_layout(layout)
            return heaps
        self.set_thread_cache_layout(layouts[0])
        return None

    def has_cached_size(self, heap, layout):
        array_size = self.ThreadCache_freelist_slot_count * layout.sizeof_FreeList
        lists = read_memory(heap + layout.offset_list, array_size, safe=True)
        if lists is None:
            return False
        size = read_int_from_memory(heap + layout.offset_size, safe=True)
        return bool(size) and size == self.get_cached_size(layout, lists)

    def dump_thread_heap_freelist_single(self, freelist, idx):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        chunk_size_color = Config.get("theme.heap_chunk_size")

        chunk = read_int_from_memory(freelist + self.FreeList_offset_list)
        length = self.read_freelist_length(freelist + self.FreeList_offset_length)
        real_length = 0
        error = False
        if chunk != 0 or length: # freelist exists or its length is corrupted
            seen = set()
            out = []
            while chunk != 0:
                real_length += 1
                seen.add(chunk)
                # corrupted memory check
                try:
                    new_chunk = read_int_from_memory(chunk)
                    out.append(" -> " + Color.colorify_hex(chunk, freed_address_color))
                    chunk = new_chunk
                except gdb.MemoryError:
                    out.append(Color.colorify(" -> {:#x} (corrupted)".format(chunk), corrupted_msg_color))
                    error = True
                    break
                # heap key decode
                chunk ^= self.get_heap_key()
                # loop check
                if chunk in seen:
                    out.append(Color.colorify(" -> {:#x} (loop)".format(chunk), corrupted_msg_color))
                    error = True
                    break
            # corrupted length check
            if length != real_length and error is False:
                out.append(Color.colorify("    (length corrupted; len != {:d})".format(length), corrupted_msg_color))
                error = True

            chunksize = self.class_to_size_dic[idx]

            # print
            self.out.append("freelist[idx={:d}, size={:s}, len={:d}] @ {!s}".format(
                idx,
                Color.colorify_hex(chunksize, chunk_size_color),
                length,
                ProcessMap.lookup(freelist),
            ))
            self.out.extend(out)
        return

    def dump_thread_heaps(self):
        # exact way
        thread_heap_head = self.get_thread_heaps_()
        if thread_heap_head:
            self.out.append(titlify("thread_heaps_ (head) @ {:#x}".format(thread_heap_head)))

            thread_heap = read_int_from_memory(thread_heap_head)
            if thread_heap:
                self.get_linked_thread_heaps(thread_heap)
            thread_heaps = []
            seen = set()
            while thread_heap:
                if thread_heap in seen:
                    self.out.append("ThreadCache loop @ {:#x}".format(thread_heap))
                    break
                seen.add(thread_heap)
                thread_heaps.append(thread_heap)
                next_heap = read_int_from_memory(thread_heap + self.ThreadCache_offset_next, safe=True)
                if next_heap is None:
                    self.out.append("Corrupted ThreadCache link @ {:#x}".format(thread_heap))
                    thread_heaps.pop()
                    break
                thread_heap = next_heap
        else:
            # heuristic way
            thread_heaps = self.get_thread_heap_list_heuristic()
            if thread_heaps is None:
                err("Could not find tcmalloc::ThreadCache::thread_heaps_")
                return

        heap_key = self.get_heap_key()
        if heap_key != 0:
            self.out.append("heap_key: {:#x} (xor chunk->fd)".format(heap_key))

        for thread_heap in thread_heaps:
            self.out.append(titlify("thread cache @ {:#x}".format(thread_heap)))
            freelist = thread_heap + self.ThreadCache_offset_freelist_array
            for i in range(self.ThreadCache_freelist_slot_count):
                self.dump_thread_heap_freelist_single(freelist, i)
                freelist += self.sizeof_FreeList
        return

    def dump_central_cache_freelist_single(self, freelist, i, j):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        chunk = read_int_from_memory(freelist + self.TCEntry_offset_head)

        if chunk != 0: # freelist exists
            seen = set()
            out = []
            while chunk != 0:
                seen.add(chunk)
                # corrupted memory check
                try:
                    new_chunk = read_int_from_memory(chunk)
                    out.append(" -> " + Color.colorify_hex(chunk, freed_address_color))
                    chunk = new_chunk
                except gdb.MemoryError:
                    out.append(Color.colorify(" -> {:#x} (corrupted)".format(chunk), corrupted_msg_color))
                    break
                # heap key decode
                chunk ^= self.get_heap_key()
                # loop check
                if chunk in seen:
                    out.append(Color.colorify(" -> {:#x} (loop)".format(chunk), corrupted_msg_color))
                    break
            # print
            self.out.append("central_cache_[{:d}].tc_slot[{:d}] @ {!s}".format(
                i, j, ProcessMap.lookup(freelist),
            ))
            self.out.extend(out)
        return

    def dump_central_cache(self):
        if self.has_debug_layout:
            central_cache_ = self.get_central_cache_()
            if central_cache_ is None:
                self.quiet_info("Use heuristic search for central_cache_")
                central_cache_ = self.get_central_cache_heuristic()
        else:
            central_cache_ = self.get_central_cache_validated()
        if central_cache_ is None:
            err("Could not find tcmalloc::Static::central_cache_")
            return
        self.out.append(titlify("central_cache_ @ {:#x}".format(central_cache_)))
        if self.CentralCache_offset_used_slots_ is None:
            self.out.append("This version has no transfer cache")
            return

        heap_key = self.get_heap_key()
        if heap_key != 0:
            self.out.append("heap_key: {:#x} (xor chunk->fd)".format(heap_key))

        for i in range(self.CentralCache_array_count):
            central_cache_i = central_cache_ + i * self.sizeof_CentralCache # &central_cache[i]

            # check slot count
            used_slots = read_int32_from_memory(central_cache_i + self.CentralCache_offset_used_slots_)
            max_slots = self.CentralCache_freelist_slot_count
            if used_slots > max_slots:
                self.out.append("Invalid used_slots_={:d} in central_cache_[{:d}]".format(used_slots, i))
                continue
            if used_slots == 0:
                continue

            # calc class -> size
            size_class = read_int_from_memory(central_cache_i + self.CentralCache_offset_size_class_)
            if size_class >= len(self.class_to_size_dic):
                self.out.append("Invalid size_class_={:d} in central_cache_[{:d}]".format(size_class, i))
                continue
            size_byte = self.class_to_size_dic[size_class]

            # dump
            self.out.append(titlify(
                "central_cache_[{:d}] @ {:#x} (used_slots:{:d}/{:d}, size_class:{:#x}, chunk_size:{:#x})".format(
                    i, central_cache_i, used_slots, max_slots, size_class, size_byte,
                ),
            ))
            tc_slots = central_cache_i + self.CentralCache_offset_tc_slots_ # &central_cache[i].tc_slots_
            for j in range(min(used_slots, self.CentralCache_freelist_slot_count)):
                addr = tc_slots + j * self.sizeof_TCEntry # &central_cache[i].tc_slots_[j]
                self.dump_central_cache_freelist_single(addr, i, j)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        self.out = []
        if not self.initialize() or not self.get_size_classes():
            return
        if args.central:
            self.dump_central_cache()
        else:
            self.dump_thread_heaps()
        self.print_output()
        return
@register_command
class GoHeapDumpCommand(GenericCommand, BufferingOutput):
    """Go mheap dumper."""

    _cmdline_ = "go-heap-dump"
    _category_ = "05-d. Heap - Other"

    # TODO: arena, central, mspan.next

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--mheap", type=AddressUtil.parse_address, help="the address of runtime.mheap_.")
    parser.add_argument("--mspan", type=AddressUtil.parse_address, help="the address of the target mspan.")
    parser.add_argument("-d", "--dump", action="store_true", help="with hexdump.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display also spans not in use (dead, stack, etc.).")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified Go heap structure:",
        "",
        "+-runtime.mheap_-+",
        "| ...            |",
        "| allspans       |",
        "|  array         |--->+-mspan*[]--+",
        "|  len           |    | [0]       |----+",
        "|  cap           |    | [1]       |----|----+",
        "| ...            |    | ...       |    |    |",
        "| arenas         |    +-----------+    |    |",
        "| ...            |                     |    |",
        "| central        |                     |    |",
        "| ...            |                     |    |",
        "+----------------+                     |    |",
        "                                       |    v",
        " +-------------------------------------+   ...",
        " |",
        " v",
        "+-mspan-------+         +-mspan-------+",
        "| next        |-------->| next        |-------->...",
        "| prev        |<--------| prev        |<--------...",
        "| startAddr   |---+     | startAddr   |---+",
        "| npages      |   |     | npages      |   |",
        "| nelems      |   |     | nelems      |   |",
        "| allocBits   |---|--+  | allocBits   |---|--+",
        "| elemsize    |   |  |  | elemsize    |   |  |",
        "+-------------+   |  |  +-------------+   |  |",
        "                  |  v                    |  v",
        "                  | +-gcBits------+       | +-gcBits------+",
        "                  | | bit[0]      |       | | bit[0]      |",
        "                  | | bit[1]      |       | | bit[1]      |",
        "                  | | ...         |       | | ...         |",
        "                  | +-------------+       | +-------------+",
        "                  v                       v",
        "                +-object-+ +-object-+   +-object-+ +-object-+",
        "                | chunk  | | chunk  |   | chunk  | | chunk  |",
        "                +--------+ +--------+   +--------+ +--------+",
        "",
        "* `allspans` is used as the entry point for this command.",
        "* `elemsize` is used as the chunk size.",
        "* `freeindex` and `allocBits` distinguish allocated/free objects in an in-use span.",
        "* Non-heap spans are shown only with `--verbose`, without object data.",
        "* Go 1.7 or later is supported. Go 1.6 or earlier uses free-lists instead of `allocBits`.",
        "* Without debug types, the layout is chosen by the Go version in `runtime.buildVersion` or `.go.buildinfo`.",
        "  Fully stripped binaries of Go 1.12 or earlier have neither, so they are assumed to be the latest layout.",
        "* If the runtime.mheap_ symbol is stripped, specify its address with `--mheap`.",
        "* `arenas`, `central`, and walking from `mspan.next` are currently unsupported.",
    ])

    def initialize(self):
        self.PageShift = 13
        self.PageSize = 1 << self.PageShift
        ptrsize = runtime.current_arch.ptrsize
        version = self.get_go_version()
        if version is not None and version < 7:
            err("Go 1.{:d} is not supported (it uses free-lists instead of allocBits)".format(version))
            return None

        # assume 1.22.2 (Ubuntu 24.04)
        """
        struct runtime.mheap {
            /* offset | size   */
            ...
            /* 0x10148 | 0x0018 */    []*runtime.mspan allspans;
            ...
            /* 0x101d8 | 0x0008 */    [1]*[4194304]*runtime.heapArena arenas;
            ...
            /* 0x10288 | 0x6600 */    [136]struct { runtime.mcentral runtime.mcentral; runtime.pad [24]uint8 } central;
            ...
        } // total: 0x16ab8 bytes
        """

        # the members before allspans changed in most versions up to 1.21
        allspans_dic = {
            7: {4: 0x814, 8: 0x1028},
            8: {4: 0x81c, 8: 0x1030},
            9: {4: 0x81c, 8: 0x1030},
            10: {4: 0x81c, 8: 0x1030},
            11: {4: 0x81c, 8: 0x1030},
            12: {4: 0x18, 8: 0x28},
            13: {4: 0x18, 8: 0x28},
            14: {4: 0x74, 8: 0x100f0},
            15: {4: 0x98, 8: 0x10138},
            16: {4: 0x98, 8: 0x10138},
            17: {4: 0x98, 8: 0x10138},
            18: {4: 0x94, 8: 0x10138},
            19: {4: 0xa4, 8: 0x10140},
            20: {4: 0x9c, 8: 0x10120},
        }
        allspans = allspans_dic.get(version, {4: 0xb4, 8: 0x10148})[ptrsize]
        self.offset_allspans = GefUtil.member_offset("runtime.mheap", "allspans") or allspans

        # in 1.7, allspans is a pointer with a separate count, and mSpanInUse is 0
        self.offset_nspan = None
        self.state_in_use = 1
        if version == 7:
            self.offset_nspan = GefUtil.member_offset("runtime.mheap", "nspan") or self.offset_allspans + ptrsize * 2
            self.state_in_use = 0

        """
        struct runtime.mspan {
            /* offset | size   */
            ...
            /* 0x0000 | 0x0008 */    runtime.mspan * next;
            /* 0x0008 | 0x0008 */    runtime.mspan * prev;
            ...
            /* 0x0018 | 0x0008 */    uintptr startAddr;
            /* 0x0020 | 0x0008 */    uintptr npages;
            ...
            /* 0x0032 | 0x0002 */    uint16 nelems;
            ...
            /* 0x0040 | 0x0008 */    runtime.gcBits * allocBits;
            ...
            /* 0x0058 | 0x0004 */    uint32 sweepgen;
            ...
            /* 0x0063 | 0x0001 */    runtime.mSpanStateBox state;
            ...
            /* 0x0068 | 0x0008 */    uintptr elemsize;
            ...
        } // total: 0xa0 bytes
        """
        # freeindex and nelems are uintptr in 1.21 and earlier, and pinnerBits was added in 1.21
        if version is None or version >= 22:
            index_size, nelems, allocBits, sweepgen = 2, ptrsize * 6 + 2, ptrsize * 6 + 0x10, ptrsize * 9 + 0x10
        elif version == 21:
            index_size, nelems, allocBits, sweepgen = ptrsize, ptrsize * 7, ptrsize * 8 + 8, ptrsize * 11 + 8
        else:
            index_size, nelems, allocBits, sweepgen = ptrsize, ptrsize * 7, ptrsize * 8 + 8, ptrsize * 10 + 8
        # mspan.incache before state was removed in 1.12
        state = sweepgen + 11
        if version is not None and version < 12:
            state = sweepgen + 12
        self.offset_next = GefUtil.member_offset("runtime.mspan", "next") or 0x0
        self.offset_prev = GefUtil.member_offset("runtime.mspan", "prev") or ptrsize
        self.offset_startAddr = GefUtil.member_offset("runtime.mspan", "startAddr") or ptrsize * 3
        self.offset_npages = GefUtil.member_offset("runtime.mspan", "npages") or ptrsize * 4
        self.offset_freeindex = GefUtil.member_offset("runtime.mspan", "freeindex") or ptrsize * 6
        self.offset_nelems = GefUtil.member_offset("runtime.mspan", "nelems") or nelems
        self.offset_allocBits = GefUtil.member_offset("runtime.mspan", "allocBits") or allocBits
        self.offset_state = GefUtil.member_offset("runtime.mspan", "state") or state
        self.offset_elemsize = GefUtil.member_offset("runtime.mspan", "elemsize") or sweepgen + 0x10
        index_size = GefUtil.member_type_size("runtime.mspan", "nelems") or index_size
        self.read_index = {2: read_int16_from_memory, 4: read_int32_from_memory, 8: read_int64_from_memory}[index_size]

        return True

    # A PIE is not relocated yet before ld.so (e.g., `starti`, and gdbserver or qemu-user just after the attach),
    # so the version cannot be read then. None is not cached, and the layout is chosen again next time.
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def get_go_version(self):
        address = Symbol.resolve_address("'runtime.buildVersion'")
        if address is None:
            filepath = Path.get_filepath()
            if filepath is None:
                return None
            elf = Elf.get_elf(filepath)
            if elf is None or not elf.is_valid():
                return None
            buildinfo = elf.read_shdr(".go.buildinfo")
            if buildinfo is None:
                return None
            # 1.18 and later store the version string inline
            m = re.search(rb"go1\.(\d+)", buildinfo)
            if m:
                return int(m.group(1))
            # 1.13-1.17 store a pointer to runtime.buildVersion after the 16-byte header
            address = elf.get_shdr(".go.buildinfo").sh_addr + 16
            if elf.is_pie():
                # internally linked PIEs are linked at 0x400000, not 0
                load_segments = [phdr for phdr in elf.phdrs if phdr.p_type == Elf.Phdr.PT_LOAD]
                address += ProcessMap.get_codebase() - min(phdr.p_vaddr - phdr.p_offset for phdr in load_segments)
            address = read_int_from_memory(address, safe=True)
            if address is None:
                return None
        try:
            # runtime.buildVersion is a string header
            data = read_int_from_memory(address)
            length = read_int_from_memory(address + runtime.current_arch.ptrsize)
            m = re.match(rb"go1\.(\d+)", read_memory(data, min(length, 0x20)))
        except gdb.MemoryError:
            return None
        if m is None:
            return None
        return int(m.group(1))

    def get_mheap_(self):
        return Symbol.resolve_address("'runtime.mheap_'")

    def parse_mheap(self, mheap):
        self.out.append(titlify("runtime.mheap_ @ {:#x}".format(mheap)))

        allspans = mheap + self.offset_allspans
        current = read_int_from_memory(allspans)
        if self.offset_nspan is None:
            length = read_int_from_memory(allspans + runtime.current_arch.ptrsize)
            capacity = read_int_from_memory(allspans + runtime.current_arch.ptrsize * 2)
        else:
            length = capacity = read_int32_from_memory(mheap + self.offset_nspan)
        if length > capacity or (length and not current):
            self.out.append("Invalid allspans slice")
            return []

        mspans = []
        for i in range(length):
            mspan_addr = read_int_from_memory(current + i * runtime.current_arch.ptrsize, safe=True)
            if mspan_addr is None:
                self.out.append("Memory read error")
                break
            if not mspan_addr:
                self.out.append("Invalid mspan pointer in allspans[{:d}]".format(i))
                continue
            mspan = self.parse_mspan(mspan_addr)
            if mspan:
                mspans.append(mspan)

        mspans = sorted(mspans, key=lambda m: (m.chunk_size, m.address))
        return mspans

    def parse_mspan(self, mspan, show_all=False):
        show_all |= self.args.verbose

        # read member
        start_addr = read_int_from_memory(mspan + self.offset_startAddr, safe=True)
        if start_addr is None:
            self.out.append("Cannot read mspan at {:#x}".format(mspan))
            return None
        if not show_all and start_addr == 0:
            return None

        state = read_int8_from_memory(mspan + self.offset_state)
        if not show_all and state != self.state_in_use:
            return None

        chunk_size = 0
        nelems = 0
        allocBits_array = []
        if state == self.state_in_use:
            chunk_size = read_int_from_memory(mspan + self.offset_elemsize)
            if chunk_size == 0:
                self.out.append("Invalid elemsize in mspan @ {:#x}".format(mspan))
                return None
            nelems = self.read_index(mspan + self.offset_nelems)
            freeindex = self.read_index(mspan + self.offset_freeindex)
            if freeindex > nelems:
                self.out.append("Invalid freeindex in mspan @ {:#x}".format(mspan))
                return None
            if nelems:
                allocBits_addr = read_int_from_memory(mspan + self.offset_allocBits)
                allocBits_data = read_memory(allocBits_addr, (nelems + 7) // 8, safe=True)
                if allocBits_data is None:
                    self.out.append("Unreadable allocation bitmap in mspan @ {:#x}".format(mspan))
                    return None
                allocBits_array = [int(i < freeindex or (allocBits_data[i // 8] >> (i % 8)) & 1) for i in range(nelems)]

        next_ = read_int_from_memory(mspan + self.offset_next)
        prev_ = read_int_from_memory(mspan + self.offset_prev)
        npages = read_int_from_memory(mspan + self.offset_npages)
        end_addr = start_addr + npages * self.PageSize

        Mspan = collections.namedtuple("Mspan", [
            "address", "next", "prev", "start_addr", "end_addr", "npages", "chunk_size", "nelems", "alloc_bits", "state",
        ])
        mspan = Mspan(mspan, next_, prev_, start_addr, end_addr, npages, chunk_size, nelems, allocBits_array, state)
        return mspan

    def dump_mspan_data(self, mspan):
        if not mspan.chunk_size:
            # `--verbose` does not filter out the span of chunk_size == 0
            return
        section = ProcessMap.process_lookup_address(mspan.start_addr)
        if section is not None and (not section.permission & Permission.READ or mspan.end_addr > section.page_end):
            self.out.append("Unreadable mspan data @ {:#x}".format(mspan.start_addr))
            return
        chunk_data = read_memory(mspan.start_addr, mspan.end_addr - mspan.start_addr, safe=True)
        if chunk_data is None:
            self.out.append("Unreadable mspan data @ {:#x}".format(mspan.start_addr))
            return
        ptrsize = runtime.current_arch.ptrsize
        chunk_hexdump = hexdump(chunk_data, base=mspan.start_addr, color=False, show_symbol=False, unit=ptrsize)
        lines = chunk_hexdump.splitlines()
        column_start = AddressUtil.get_format_address_width() + 5
        word_width = ptrsize * 2 + 2
        words_per_line = 0x10 // ptrsize

        color_dic = {
            # (b, idx % 2): color name
            (0, 0): "bright_yellow",
            (0, 1): "yellow",
            (1, 0): "graphite",
            (1, 1): "bright_black",
        }

        # coloring
        for i, line in enumerate(lines):
            words = []
            for j in range(words_per_line):
                idx = (i * 0x10 + j * ptrsize) // mspan.chunk_size
                if idx < mspan.nelems:
                    color = color_dic[mspan.alloc_bits[idx], idx % 2]
                else:
                    color = ""
                start = column_start + j * (word_width + 1)
                words.append(Color.colorify(line[start:start + word_width], color))
            end = column_start + words_per_line * (word_width + 1) - 1
            lines[i] = line[:column_start] + " ".join(words) + line[end:]

        self.out.extend(lines)
        return

    def dump_mspans(self, mspans):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        page_address_color = Config.get("theme.heap_page_address")

        for mspan in mspans:
            # meta data
            chunk_size_str = Color.colorify_hex(mspan.chunk_size, chunk_size_color)
            range_addr_str = Color.colorify_hex(mspan.start_addr, page_address_color)
            range_addr_str += "-"
            range_addr_str += Color.colorify_hex(mspan.end_addr, page_address_color)
            range_size = mspan.end_addr - mspan.start_addr
            msg = "mspan @ {!s} [{:s} sz={:#x} chunk_size={:s} next={!s} prev={!s} state={:d}]".format(
                ProcessMap.lookup(mspan.address),
                range_addr_str, range_size, chunk_size_str,
                ProcessMap.lookup(mspan.next),
                ProcessMap.lookup(mspan.prev),
                mspan.state,
            )
            self.out.append(msg)
            if self.args.dump:
                self.dump_mspan_data(mspan)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.mheap is not None and not is_valid_addr(args.mheap):
            err("Cannot read mheap at {:#x}".format(args.mheap))
            return
        self.out = []
        if not self.initialize():
            return

        if args.mspan is not None:
            try:
                # the specified mspan is shown even if not in use (e.g., a stack span)
                mspans = [self.parse_mspan(args.mspan, show_all=True)]
            except gdb.MemoryError as error:
                self.out.append("Cannot read mspan at {:#x}: {!s}".format(args.mspan, error))
                mspans = []
        elif args.mheap is not None:
            try:
                mspans = self.parse_mheap(args.mheap)
            except gdb.MemoryError:
                err("Cannot read mheap at {:#x}".format(args.mheap))
                return
        else:
            mheap = self.get_mheap_()
            if mheap is None:
                err("Could not find runtime.mheap_; specify its address with --mheap")
                return
            mspans = self.parse_mheap(mheap)

        mspans = [x for x in mspans if x is not None]
        self.dump_mspans(mspans)
        self.print_output()
        return



@register_command
class TlsfHeapDumpCommand(GenericCommand, BufferingOutput):
    """TLSF (Two-Level Segregated Fit) v2.2.0 (2006/06/30) ~ v2.4.6 (2009/09/10) free-list viewer."""

    _cmdline_ = "tlsf-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--pool", type=AddressUtil.parse_address, help="the address of memory pool.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display also empty slots.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified TLSF structure:",
        "",
        "+-TLSF_struct------+",
        "| tlsf_signature   |",
        "| lock             |",
        "| used_size        |",
        "| max_size         |     +-area_info_t-+    +-area_info_t-+",
        "| area_head        |---->| end         | +->| end         |",
        "| fl_bitmap        |     | next        |-+  | next        |->...",
        "| sl_bitmap[]      |     +-------------+    +-------------+",
        "| matrix[][]       |---+",
        "+------------------+   |",
        "                       | matrix[fl][sl]",
        "                       |",
        "                       +--->+-bhdr_t------+    +-bhdr_t------+",
        "                            | prev_hdr    |    | prev_hdr    |",
        "                            | size        |    | size        |",
        "                       ...<-| prev        |<---| prev        |",
        "                            | next        |--->| next        |->...",
        "                            +-------------+    +-------------+",
        "",
        "* `mp` is used as the default pool pointer.",
        "* `--pool` can be used to specify a TLSF pool (tlsf_t) manually.",
        "* `fl_bitmap` and `sl_bitmap[]` show which free-list classes are non-empty.",
        "* `matrix[fl][sl]` points to a doubly linked free-list of `bhdr_t` chunks.",
        "* Allocated chunks are not linked from `matrix[][]`, so this command dumps free chunks only.",
        "* `lock` (v2.3~) and `used_size`/`max_size` (v2.4.2~) are build options. v2.3.x always has `used_size` only.",
        "* `area_head` exists since v2.4. v2.2.x is 32-bit only and aligns chunks to 4 bytes.",
    ])

    REAL_FLI = 24
    MAX_SLI = 32

    def initialize(self, block_align):
        self.block_align = block_align

        self.size_dic = {}
        for size in range(self.block_align, 0x80, self.block_align):
            self.size_dic[0, size // 4] = (size, size + self.block_align)
        for fl in range(1, self.REAL_FLI):
            base = 1 << (fl + 6)
            step = max(self.block_align, base // self.MAX_SLI)
            for size in range(base, base * 2, step):
                self.size_dic[fl, (size - base) * self.MAX_SLI // base] = (size, size + step)
        return

    def get_pool(self):
        # `mp` is a common name, so it is not looked up from the current frame, which may have a local `mp`
        for name in ("'tlsf.c'::mp", "::mp"):
            mp = Symbol.resolve_address(name)
            if mp is None or not is_valid_addr(mp):
                continue

            pool = read_int_from_memory(mp)
            if not is_valid_addr(pool):
                continue

            if read_int32_from_memory(pool) == 0x2A59FA59: # TLSF_SIGNATURE
                return pool
        return None

    def parse_pool(self, pool):
        """
        typedef struct TLSF_struct {
            u32_t tlsf_signature;

        #if TLSF_USE_LOCKS // v2.3~
            pthread_mutex_t lock;
        #endif

        #if TLSF_STATISTIC // v2.4.2~
            size_t used_size;
            size_t max_size;
        #endif

            size_t used_size; // v2.3.x
            area_info_t *area_head; // v2.4~
            u32_t fl_bitmap;
            u32_t sl_bitmap[REAL_FLI];
            bhdr_t *matrix[REAL_FLI][MAX_SLI];
        } tlsf_t;
        """
        sig = read_int32_from_memory(pool)
        if sig != 0x2A59FA59:
            return None

        ptrsize = runtime.current_arch.ptrsize
        offset_fl_bitmap = GefUtil.offsetof("tlsf_t", "fl_bitmap")
        offsets = [offset_fl_bitmap]
        if offset_fl_bitmap is None:
            lock_size = GefUtil.type_size("pthread_mutex_t")
            if lock_size is None:
                if is_arm64():
                    lock_size = 48
                elif is_riscv32():
                    lock_size = 32
                else:
                    lock_size = {4: 24, 8: 40}[ptrsize]
            lock_end = align_to_ptrsize(ptrsize + lock_size)
            offsets = [ptrsize * 2, ptrsize * 4, lock_end + ptrsize, lock_end + ptrsize * 3]
            if ptrsize == 4:
                offsets.append(4) # v2.2.x
            # The size and the alignment of the lock depend on the libc (e.g., 48 bytes aligned to 16 on hppa),
            # and TLSF_MLOCK_T may be replaced (e.g., for an RTOS), so any offset is tried after the usual ones.
            offsets = list(dict.fromkeys(offsets + list(range(ptrsize, 0x100, 4))))

        # pick the layout whose bitmaps agree with the most matrix entries
        best = None
        for offset_fl_bitmap in offsets:
            fl_bitmap = read_int32_from_memory(pool + offset_fl_bitmap)

            sl_bitmap = read_memory(pool + offset_fl_bitmap + 4, 4 * self.REAL_FLI)
            sl_bitmap = slice_unpack(sl_bitmap, 4)

            offset_matrix = align_to_ptrsize(offset_fl_bitmap + 4 + 4 * self.REAL_FLI)
            matrix = read_memory(pool + offset_matrix, ptrsize * self.REAL_FLI * self.MAX_SLI)
            matrix = slice_unpack(matrix, ptrsize)
            matrix = slicer(matrix, self.MAX_SLI)

            errors = int(fl_bitmap >> self.REAL_FLI != 0)
            for fl in range(self.REAL_FLI):
                errors += bool(fl_bitmap >> fl & 1) != bool(sl_bitmap[fl])
                for sl in range(self.MAX_SLI):
                    errors += bool(sl_bitmap[fl] >> sl & 1) != bool(matrix[fl][sl])
            if best is None or errors < best[0]:
                best = (errors, offset_fl_bitmap, fl_bitmap, sl_bitmap, offset_matrix, matrix)
        errors, offset_fl_bitmap, fl_bitmap, sl_bitmap, offset_matrix, matrix = best
        if errors:
            warn("The bitmaps disagree with {:d} matrix entries; the pool may be corrupted or misparsed".format(errors))

        # v2.4~: area_head points to the buffer of a used block whose size is 2 pointers
        area_head = None
        if offset_fl_bitmap > 4:
            x = read_int_from_memory(pool + offset_fl_bitmap - ptrsize)
            if GefUtil.cached_lookup_type("tlsf_t") is not None:
                if GefUtil.offsetof("tlsf_t", "area_head") is not None:
                    area_head = x
            elif x % ptrsize == 0 and is_valid_addr(x - ptrsize) and read_int_from_memory(x - ptrsize) == ptrsize * 2:
                area_head = x

        block_align = ptrsize * 2
        if offset_fl_bitmap == 4: # v2.2.x
            block_align = 4

        matrix_addr = [pool + offset_matrix + ptrsize * i for i in range(self.REAL_FLI * self.MAX_SLI)]
        matrix_addr = slicer(matrix_addr, self.MAX_SLI)

        Pool = collections.namedtuple("Pool", [
            "addr", "sig", "area_head", "fl_bitmap", "sl_bitmap", "matrix", "matrix_addr", "block_align",
        ])
        return Pool(pool, sig, area_head, fl_bitmap, sl_bitmap, matrix, matrix_addr, block_align)

    def dump_pool(self, pool):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        chunk_size_color = Config.get("theme.heap_chunk_size")

        self.out.append("pool: {:#x}".format(pool.addr))
        if pool.area_head is not None:
            self.out.append("pool->area_head: {:#x}".format(pool.area_head))
        for i, j in itertools.product(range(self.REAL_FLI), range(self.MAX_SLI)):
            if self.args.verbose or pool.matrix[i][j]:
                matrix_addr = pool.matrix_addr[i][j]
                min_size, max_size = self.size_dic.get((i, j), (0, 0))
                if min_size == max_size == 0:
                    title = "pool->matrix[{:2d}][{:2d}] @{:#x} (chunk_size=???-???)".format(i, j, matrix_addr)
                elif min_size + self.block_align == max_size:
                    title = "pool->matrix[{:2d}][{:2d}] @{:#x} (chunk_size={:#x})".format(i, j, matrix_addr, min_size)
                else:
                    title = "pool->matrix[{:2d}][{:2d}] @{:#x} (chunk_size={:#x}-{:#x})".format(
                        i, j, matrix_addr, min_size, max_size,
                    )
                self.out.append(titlify(title))

                current = pool.matrix[i][j]
                seen = set()
                while True:
                    # 0 is checked first, since it is valid on some targets (e.g., the gateway page of qemu-hppa)
                    if current == 0:
                        msg = " -> {:s}".format(Color.colorify_hex(current, freed_address_color))
                        self.out.append(msg)
                        break

                    if not is_valid_addr(current):
                        msg = " -> {:s} (corrupted)".format(Color.colorify_hex(current, corrupted_msg_color))
                        self.out.append(msg)
                        break

                    if current in seen:
                        msg = " -> {:s} (loop detected)".format(Color.colorify_hex(current, corrupted_msg_color))
                        self.out.append(msg)
                        break

                    seen.add(current)

                    try:
                        prev_hdr = read_int_from_memory(current + runtime.current_arch.ptrsize * 0)
                        if pool.area_head is None: # ~v2.3.x: u32_t size
                            size = read_int32_from_memory(current + runtime.current_arch.ptrsize * 1)
                        else:
                            size = read_int_from_memory(current + runtime.current_arch.ptrsize * 1)
                        prev_ = read_int_from_memory(current + runtime.current_arch.ptrsize * 2)
                        next_ = read_int_from_memory(current + runtime.current_arch.ptrsize * 3)
                    except gdb.MemoryError:
                        msg = " -> {:s} (corrupted)".format(Color.colorify_hex(current, corrupted_msg_color))
                        self.out.append(msg)
                        break

                    msg = " -> {:s} (prev_hdr={:#x}, size={:s}, prev={!s}, next={!s})".format(
                        Color.colorify_hex(current, freed_address_color),
                        prev_hdr,
                        Color.colorify_hex(size & ~(runtime.current_arch.ptrsize - 1), chunk_size_color),
                        ProcessMap.lookup(prev_),
                        ProcessMap.lookup(next_),
                    )
                    self.out.append(msg)
                    current = next_
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.pool is not None:
            pool_addr = args.pool
            if not is_valid_addr(pool_addr):
                err("Cannot read pool at {:#x}".format(pool_addr))
                return
        else:
            pool_addr = self.get_pool()
            if pool_addr is None:
                err("Could not find pool")
                return

        try:
            pool = self.parse_pool(pool_addr)
        except gdb.MemoryError:
            err("Cannot read pool at {:#x}".format(pool_addr))
            return
        if pool is None:
            err("Failed to parse pool")
            return

        self.initialize(pool.block_align)
        self.out = []
        self.dump_pool(pool)
        self.print_output()
        return


@register_command
class HoardHeapDumpCommand(GenericCommand, BufferingOutput):
    """Hoard v3.10 (2013/10/18) ~ v3.2 (2025/12/31) heap free-list viewer."""

    _cmdline_ = "hoard-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-b", "--superblock", type=AddressUtil.parse_address, action="append",
                        help="the address of superblock.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified Hoard structure:",
        "",
        "                       +-SmallHeap-+",
        "                       | ...       |",
        "                       +-----------+",
        "                             ^",
        "      +-superblock-------+   |",
        "      | vtable           |   |",
        "      | magic            |   |",
        "      | objectSize       |   |      +-superblock--+   +-superblock--+",
        "      | totalObjects     |   |      |             |   |             |",
        "      | owner            |---+      | ...         |   | ...         |",
        "...<--| prev             |<---------| prev        |<--| prev        |<--...",
        "...-->| next             |--------->| next        |-->| next        |-->...",
        "      | reapableObjects  |          | ...         |   | ...         |",
        "      | objectsFree      |          |             |   |             |",
        "      | start            |--+       +-------------+   +-------------+",
        "      | position         |--|--+",
        "      | freeList         |--|--|--+   [free object freelist]",
        "      | delayedFreeList  |  |  |  |   +-object--+   +-object--+",
        "      +------------------+  |  |  +-->| next    |-->| next    |-->NULL",
        "                            |  |      +---------+   +---------+",
        "                            |  |",
        "                            |  |      [used or freed objects]",
        "                            +-------->+---------+",
        "                               |      | ...     |",
        "                               |      +---------+",
        "                               |      [unused objects]",
        "                               +----->+---------+",
        "                                      | ...     |",
        "                                      +---------+",
        "",
        "      +-TLS---------+   +-ThreadLocalAllocationBuffer-+",
        "      | theTLAB     |-->| _pad[] (v3.11~)             |",
        "      | ...         |   | _parentHeap                 |",
        "      +-------------+   | _localHeapBytes             |   +-object--+   +-object--+",
        "                        | _localHeap[i]               |-->| next    |-->| next    |-->NULL",
        "                        +-----------------------------+   +---------+   +---------+",
        "",
        "* This command scans anonymous writable mappings and detects superblocks by vtable and magic.",
        "* `--superblock` can be used to specify superblocks manually.",
        "* A freed object goes to `_localHeap[]` of the TLAB of the thread first, which is found from TLS.",
        "* The TLAB passes the frees over its limit, and all of them at the thread exit, to `_freeList`.",
        "* `_delayedFreeList` (v3.2 only) holds the frees that do not go to the TLAB, from any thread.",
        "* Before allocating from the freelist, Hoard consumes unused objects from `position`.",
        "* `reapableObjects` is displayed as the number of unused objects left.",
    ])

    def initialize(self):
        """
        struct Hoard::HoardSuperblockHeaderHelper<...> {
            /* offset (64-bit | 32-bit | m68k) */
            /* 0x00 | 0x00 | 0x00 */ void **_vptr;
            /* 0x08 | 0x04 | 0x04 */ const size_t _magicNumber;
            /* 0x10 | 0x08 | 0x08 */ const size_t _objectSize;
            /* 0x18 | 0x0c | 0x0c */ const bool _objectSizeIsPowerOfTwo;
            /* 0x1c | 0x10 | 0x0e */ const unsigned int _totalObjects;
            /* 0x20 | 0x14 | 0x12 */ HL::SpinLockType _theLock;
            /* 0x28 | 0x18 | 0x14 */ std::atomic<HeapType *> _owner;
            /* 0x30 | 0x1c | 0x18 */ BlockType *_prev;
            /* 0x38 | 0x20 | 0x1c */ BlockType *_next;
            /* 0x40 | 0x24 | 0x20 */ unsigned int _reapableObjects;
            /* 0x44 | 0x28 | 0x24 */ unsigned int _objectsFree;
            /* 0x48 | 0x2c | 0x28 */ const char *_start;
            /* 0x50 | 0x30 | 0x2c */ char *_position;
            /* 0x58 | 0x34 | 0x30 */ FreeSLList _freeList;
            /* 0x60 | 0x38 | 0x34 */ AtomicFreeList _delayedFreeList; // v3.2 only, zero padding before v3.2
        } // padded header: 0x70 bytes (64-bit), 0x40 bytes (32-bit)

        struct FreeSLList::Entry {
            FreeSLList::Entry *next;
        }
        """
        ptrsize = runtime.current_arch.ptrsize
        self.offset_objectSize = ptrsize * 2
        if is_m68k():
            # int and pointers are aligned to 2 bytes, and HL::SpinLockType is 2 bytes
            self.offset_totalObjects = ptrsize * 3 + 2
            self.offset_reapableObjects = ptrsize * 7 + 4
        else:
            self.offset_totalObjects = ptrsize * 3 + 4
            self.offset_reapableObjects = ptrsize * 7 + 8
        self.offset_objectsFree = self.offset_reapableObjects + 4
        self.offset_start = self.offset_reapableObjects + 8
        self.offset_position = self.offset_start + ptrsize
        self.offset_freeList = self.offset_position + ptrsize
        self.offset_delayedFreeList = self.offset_freeList + ptrsize
        return

    def get_super_blocks(self):
        # the maps of a core file are all read-only, so its writable load sections are scanned instead
        if is_core_file():
            regions = ProcessMap.get_core_writable_ranges()
        else:
            regions = []
            for m in ProcessMap.get_process_maps():
                if m.path.startswith(("/", "[")):
                    continue
                if not m.permission & Permission.READ or not m.permission & Permission.WRITE:
                    continue
                regions.append((m.page_start, m.page_end))

        super_blocks = []
        for start, end in regions:
            for p in range(start, end, get_pagesize()):
                if not is_valid_addr(p):
                    continue
                v = read_int_from_memory(p)
                # vtable check
                if not is_valid_addr(v):
                    continue
                # magic check
                m = read_int_from_memory(p + runtime.current_arch.ptrsize)
                if p ^ m != 0xcafe_d00d:
                    continue
                super_blocks.append(p)
        return super_blocks

    def get_super_block_of(self, ptr):
        # Hoard finds the superblock by aligning down to SUPERBLOCK_SIZE (e.g., 256KB of v3.2, 2MB of v3.13)
        for shift in range(16, 23):
            sb = ptr & ~((1 << shift) - 1)
            m = read_int_from_memory(sb + runtime.current_arch.ptrsize, safe=True)
            if m is not None and sb ^ m == 0xcafe_d00d:
                return sb
        return None

    def get_tlab(self, tlab):
        """Return (offset of _localHeap[], _localHeapBytes) if `tlab` is a ThreadLocalAllocationBuffer, otherwise None."""
        ptrsize = runtime.current_arch.ptrsize
        # _pad[128 / sizeof(double)] precedes _parentHeap since v3.11
        for pad in (128, 0):
            parent = read_int_from_memory(tlab + pad, safe=True)
            if not parent or not is_valid_addr(parent):
                continue
            # _localHeapBytes is up to LocalHeapThreshold (e.g., 16MB of v3.2, 2MB of v3.13)
            local_heap_bytes = read_int_from_memory(tlab + pad + ptrsize, safe=True)
            if local_heap_bytes is None or local_heap_bytes >= 0x1000_0000:
                continue
            # each list of _localHeap[] is empty or starts with an object of a superblock
            head = read_int_from_memory(tlab + pad + ptrsize * 2, safe=True)
            if head is None:
                continue
            if head and self.get_super_block_of(head) is None:
                continue
            return pad + ptrsize * 2, local_heap_bytes
        return None

    @Cache.cache_until_next
    def get_tlabs(self):
        """Return [(thread number, TLAB address, offset of _localHeap[], _localHeapBytes), ...]."""
        from gef.commands.process.base_address import TlsCommand

        threads = gdb.selected_inferior().threads()
        if not threads:
            return []

        direction = TlsCommand.get_direction()
        ptrsize = runtime.current_arch.ptrsize

        # The TLS block of Hoard comes after the one of the executable, so the TLS size of the executable is added
        window = 0x800
        filepath = Path.get_filepath()
        if filepath is not None:
            elf = Elf.get_elf(filepath)
            if elf is not None and elf.is_valid():
                for phdr in elf.phdrs:
                    if phdr.p_type == Elf.Phdr.PT_TLS:
                        window += align(phdr.p_memsz, max(phdr.p_align, 1))

        tlabs = []
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                # e.g., ExecAsm cannot run on a core file
                try:
                    tls = runtime.current_arch.get_tls()
                except gdb.error:
                    tls = None
                if tls is None:
                    continue

                # `theTLAB` points to `tlabBuffer` next to it (before it with LTO, after it without)
                for i in range(window // ptrsize):
                    addr = tls + ptrsize * i * direction
                    tlab = read_int_from_memory(addr, safe=True)
                    if not tlab or tlab == addr:
                        continue
                    if tlab % ptrsize or abs(tlab - addr) > 0x400:
                        continue
                    layout = self.get_tlab(tlab)
                    if layout is None:
                        continue
                    tlabs.append((thread.num, tlab, *layout))
                    break
        return tlabs

    def dump_freelist(self, name, current):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        self.out.append("{:s} @{:#x}:".format(name, current))
        seen = set()
        while True:
            if current in seen:
                self.out.append(Color.colorify(" -> {:#x} (loop) ".format(current), corrupted_msg_color))
                break
            seen.add(current)
            if current and not is_valid_addr(current):
                self.out.append(Color.colorify(" -> {:#x} (corrupted) ".format(current), corrupted_msg_color))
                break
            if current == 0:
                self.out.append(" -> {:s}".format(Color.colorify_hex(current, freed_address_color)))
                break
            next_chunk = read_int_from_memory(current, safe=True)
            if next_chunk is None:
                self.out.append(Color.colorify(" -> {:#x} (corrupted) ".format(current), corrupted_msg_color))
                break
            self.out.append(" -> {:s}".format(Color.colorify_hex(current, freed_address_color)))
            current = next_chunk
        return len(seen) - 1

    def dump_super_block(self, sb):
        sz = read_int_from_memory(sb + self.offset_objectSize)
        self.out.append(titlify("superblock @{:#x} (chunk_size={:#x})".format(sb, sz)))
        reap_count = read_int32_from_memory(sb + self.offset_reapableObjects)
        free_count = read_int32_from_memory(sb + self.offset_objectsFree)
        total_count = read_int32_from_memory(sb + self.offset_totalObjects)

        if total_count == reap_count == free_count == 0:
            self.out.append("Uninitialized")
            return

        self.out.append("Before allocating from freelist, you must use up all unused blocks")
        self.out.append("There are {:s} unused blocks left".format(Color.colorify_hex(reap_count, "bold")))

        # the TLAB of each thread holds its own lists, which are dumped separately
        freelist = read_int_from_memory(sb + self.offset_freeList)
        if freelist:
            self.dump_freelist("freelist", freelist)
        delayed = read_int_from_memory(sb + self.offset_delayedFreeList)
        if delayed:
            self.dump_freelist("delayed freelist", delayed)
        return

    def dump_tlab(self, thread_num, tlab, offset_local_heap, local_heap_bytes):
        self.out.append(titlify("ThreadLocalAllocationBuffer @{:#x} (thread {:d}, _localHeapBytes={:#x})".format(
            tlab, thread_num, local_heap_bytes,
        )))
        # _localHeap[NumBins] ends where the class sizes of the objects add up to _localHeapBytes
        remaining = local_heap_bytes
        for i in range(0x40):
            if remaining <= 0:
                break
            head = read_int_from_memory(tlab + offset_local_heap + runtime.current_arch.ptrsize * i, safe=True)
            if head is None:
                break
            if not head:
                continue
            sb = self.get_super_block_of(head)
            if sb is None:
                self.out.append("Invalid _localHeap[{:d}] @{:#x}".format(i, head))
                break
            sz = read_int_from_memory(sb + self.offset_objectSize)
            count = self.dump_freelist("_localHeap[{:d}] (chunk_size={:#x})".format(i, sz), head)
            remaining -= sz * count
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        self.initialize()
        if args.superblock:
            super_blocks = args.superblock
        else:
            super_blocks = self.get_super_blocks()
            if not super_blocks:
                err("Could not find superblock; specify it with -b")
                return

        self.out = []
        for super_block in super_blocks:
            if not is_valid_addr(super_block):
                self.err_add_out("Cannot read superblock at {:#x}".format(super_block))
                continue
            try:
                self.dump_super_block(super_block)
            except gdb.MemoryError:
                self.err_add_out("Cannot read superblock at {:#x}".format(super_block))
        for tlab in self.get_tlabs():
            self.dump_tlab(*tlab)
        self.print_output()
        return


@register_command
class MimallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """mimalloc heap free-list viewer."""

    _cmdline_ = "mimalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-m", "--mi-heap-main", type=AddressUtil.parse_address,
                        help="address of a mi_heap_t (default: the default heap of the thread, or the main heap).")
    parser.add_argument("-f", "--force-heuristic", action="store_true", help="use heuristic detection.")
    parser.add_argument("-D", "--dump-chunk", action="store_true", help="dump each block.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified mimalloc structure:",
        "",
        "+-mi_heap_t(_mi_heap_main / heap_main)-+",
        "| ...                                  |",
        "| next                                 |----> mi_heap_t --> ...",
        "| pages_free_direct[] (v2.x/v3.0/v3.1) |------+",
        "| pages[]                              |------+",
        "| theap / theaps (v3.2.x~)             |---+  |",
        "+--------------------------------------+   |  |",
        "                                           |  |",
        "  +----------------------------------------+  |",
        "  |                                           |",
        "  v                                           |",
        "+-mi_theap_t(v3.2.x~)------------------+      |",
        "| heap                                 |      |",
        "| ...                                  |      |",
        "| tnext / hnext                        |      |",
        "| pages_free_direct[]                  |------+",
        "| pages[]                              |      |",
        "+--------------------------------------+      |",
        "                                              |",
        "  +-------------------------------------------+",
        "  |",
        "  v",
        "+-mi_page_t-------------+               +-block-+  +-block-+",
        "| capacity              |       +------>| next  |->| next  |->...",
        "| used                  |       |       +-------+  +-------+",
        "| block_size/xblock_size|       |",
        "| page_start (*)        |---+   |       [page blocks]",
        "| keys[0]               |   |   |       +-block-+  +-block-+",
        "| keys[1]               |   +---------->|       |  |       | ...",
        "| free                  |-------+       +-------+  +-------+",
        "| local_free            |-------+",
        "| xthread_free          |       |       +-block-+  +-block-+",
        "| xheap / theap / heap  |       +------>| next  |->| next  |->...",
        "| next                  |               +-------+  +-------+",
        "| prev                  |",
        "+-----------------------+",
        "",
        "* In mimalloc, the member offsets of important structures vary depending on the version.",
        "* You should be able to check the version with a command like `strings libmimalloc.so | grep git`.",
        "",
        "* `page_start` exists since v1.8.4 and v2.1.4.",
        "* GEF starts from `_mi_heap_default` of the selected thread (v1.x/v2.x/v3.0/v3.1, whose heaps belong to a thread),",
        "  or from the main heap (`_mi_heap_main`, `heap_main`, `mi_process_heap_main` or `_mi_process`) when available.",
        "* All heaps of the list are dumped from its head, since mi_heap_new() pushes a heap to the head.",
        "* If symbols are not available, GEF scans the TLS area for automatic detection.",
        "* Use -m with stripped binaries when automatic TLS detection is unavailable.",
        "* All size-class queues, including huge and full pages, are visited once per page owner.",
        "* --meta reports whether the layout comes from debug information or memory heuristics.",
    ])

    def read_page_field(self, addr, size):
        if not is_valid_addr(addr):
            return None
        if size == 1:
            return read_int8_from_memory(addr)
        if size == 2:
            return read_int16_from_memory(addr)
        if size == 4:
            return read_int32_from_memory(addr)
        if size == 8:
            return read_int64_from_memory(addr)
        return read_int_from_memory(addr)

    def owner_matches(self, value, owner):
        if value == owner:
            return True
        if (value & ~0x7) == owner:
            return True
        return False

    def is_plausible_block_size(self, value):
        if value is None:
            return False
        if value <= 0:
            return False
        if value > 0x40000000:
            return False
        if value & (runtime.current_arch.ptrsize - 1):
            return False
        return True

    def is_plausible_counts(self, used, capacity):
        if used is None or used > 0x10_0000:
            return False
        if capacity is None or capacity == 0 or capacity > 0x10_0000:
            return False
        if used > capacity + 1:
            return False
        return True

    def find_page_owner_offsets(self, mi_page, page_owner):
        ptr = runtime.current_arch.ptrsize
        offsets = []
        for offset in range(ptr * 2, 0x100, ptr):
            if not is_valid_addr(mi_page + offset):
                continue
            value = read_int_from_memory(mi_page + offset)
            if self.owner_matches(value, page_owner):
                offsets.append(offset)
                # the following ones are of the next mi_page_t, which may be contiguous (e.g., v3.4.5 debug)
                break
        return offsets

    def find_page_heap_offset(self, mi_page, heap, owner_offset):
        ptr = runtime.current_arch.ptrsize
        for offset in range(owner_offset, min(owner_offset + ptr * 4, 0x100), ptr):
            if not is_valid_addr(mi_page + offset):
                continue
            value = read_int_from_memory(mi_page + offset)
            if self.owner_matches(value, heap):
                return offset
        return None

    def is_pointer_field(self, mi_page, offset):
        if not is_valid_addr(mi_page + offset):
            return False
        value = read_int_from_memory(mi_page + offset)
        if value == 0 or is_valid_addr(value):
            return True
        return False

    def read_page_counts(self, mi_page, free_offset, local_free_offset, legacy=False):
        ptr = runtime.current_arch.ptrsize

        if not legacy and local_free_offset == free_offset + ptr + 8:
            if Endian.is_big_endian():
                used_offset = free_offset + ptr + (ptr - 2)
            else:
                used_offset = free_offset + ptr
            used = read_int16_from_memory(mi_page + used_offset)
            capacity = read_int16_from_memory(mi_page + local_free_offset + ptr * 3)
            block_size = read_int_from_memory(mi_page + local_free_offset + ptr)
            if self.is_plausible_counts(used, capacity) and self.is_plausible_block_size(block_size):
                return used_offset, 2, local_free_offset + ptr * 3, 2

        # v2.0.x: free, keys[2], used(uint32_t), xblock_size(uint32_t), local_free
        # Do this before the v3/v2.1.2-style check to avoid interpreting keys as counts.
        if legacy or local_free_offset - free_offset >= ptr * 3:
            used_offset = local_free_offset - 8
            capacity_offset = free_offset - 6
            block_size_offset = used_offset + 4
            if used_offset >= 0 and capacity_offset >= 0:
                if is_valid_addr(mi_page + used_offset) and \
                   is_valid_addr(mi_page + capacity_offset) and \
                   is_valid_addr(mi_page + block_size_offset):
                    used = read_int32_from_memory(mi_page + used_offset)
                    capacity = read_int16_from_memory(mi_page + capacity_offset)
                    block_size = read_int32_from_memory(mi_page + block_size_offset)
                    if self.is_plausible_counts(used, capacity) and \
                       self.is_plausible_block_size(block_size):
                        return used_offset, 4, capacity_offset, 2

        # v3.6~: free, local_free, block_size, xused, page_start, (capacity_size of v3.7.1 secure), capacity
        if self.uses_theap and local_free_offset == free_offset + ptr:
            if Endian.is_big_endian():
                used_offset = local_free_offset + ptr * 2 + (ptr - 2)
            else:
                used_offset = local_free_offset + ptr * 2
            used = read_int16_from_memory(mi_page + used_offset)
            block_size = read_int_from_memory(mi_page + local_free_offset + ptr)
            page_start = read_int_from_memory(mi_page + local_free_offset + ptr * 3)
            for capacity_offset in (local_free_offset + ptr * 4, local_free_offset + ptr * 5):
                capacity = read_int16_from_memory(mi_page + capacity_offset)
                # reserved follows capacity
                if read_int16_from_memory(mi_page + capacity_offset + 2) < capacity:
                    continue
                if self.is_plausible_counts(used, capacity) and self.is_plausible_block_size(block_size):
                    if is_valid_addr(page_start):
                        return used_offset, 2, capacity_offset, 2

        if local_free_offset == free_offset + ptr:
            used_offset = local_free_offset + ptr
            capacity_offset = free_offset - 6
            if capacity_offset < 0:
                return None
            if not is_valid_addr(mi_page + used_offset) or not is_valid_addr(mi_page + capacity_offset):
                return None
            used = read_int16_from_memory(mi_page + used_offset)
            capacity = read_int16_from_memory(mi_page + capacity_offset)
            if self.is_plausible_counts(used, capacity):
                return used_offset, 2, capacity_offset, 2
            return None

        # v3.x and v2.1.2-like layouts put counts right after `free`.
        used16_offset = free_offset + ptr
        capacity16_offset = free_offset + ptr + 2
        if is_valid_addr(mi_page + used16_offset) and is_valid_addr(mi_page + capacity16_offset):
            used16 = read_int16_from_memory(mi_page + used16_offset)
            capacity16 = read_int16_from_memory(mi_page + capacity16_offset)
            if self.is_plausible_counts(used16, capacity16):
                return used16_offset, 2, capacity16_offset, 2

        # v3.4.x: free, used (uint32_t), capacity
        used_offset = free_offset + ptr
        if self.uses_theap and is_valid_addr(mi_page + used_offset):
            used = read_int32_from_memory(mi_page + used_offset)
            capacity = read_int16_from_memory(mi_page + used_offset + 4)
            if self.is_plausible_counts(used, capacity):
                return used_offset, 4, used_offset + 4, 2

        capacity_offset = free_offset - 6
        if capacity_offset < 0:
            return None
        if not is_valid_addr(mi_page + used_offset) or not is_valid_addr(mi_page + capacity_offset):
            return None
        used = read_int32_from_memory(mi_page + used_offset)
        capacity = read_int16_from_memory(mi_page + capacity_offset)
        if self.is_plausible_counts(used, capacity):
            return used_offset, 4, capacity_offset, 2

        return None

    def find_block_size_offsets(self, mi_page, free_offset, local_free_offset, owner_offset, used_offset, used_size):
        ptr = runtime.current_arch.ptrsize

        # v2.0.x/v2.1.2 and older use a 32-bit xblock_size right after used(uint32_t).
        if used_size == 4:
            offset = used_offset + 4
            if offset < owner_offset and is_valid_addr(mi_page + offset):
                value = read_int32_from_memory(mi_page + offset)
                if self.is_plausible_block_size(value):
                    return offset, 4, None

        # v2.1.3+ and v3.x use a pointer-sized block_size after local_free/xthread_free.
        for offset in range(local_free_offset + ptr * 2, owner_offset, ptr):
            if not is_valid_addr(mi_page + offset):
                continue
            value = read_int_from_memory(mi_page + offset)
            if not self.is_plausible_block_size(value):
                continue

            page_start_offset = None
            next_offset = offset + ptr
            if next_offset < owner_offset and is_valid_addr(mi_page + next_offset):
                page_start = read_int_from_memory(mi_page + next_offset)
                if is_valid_addr(page_start):
                    page_start_offset = next_offset

            return offset, ptr, page_start_offset

        return None

    def guess_keys_offsets(self, free_offset, local_free_offset, used_offset, used_size, page_start_offset, owner_offset):
        ptr = runtime.current_arch.ptrsize
        if used_size == 4:
            if local_free_offset - free_offset == ptr * 3 + 8:
                offset = free_offset + ptr
            elif owner_offset == local_free_offset + ptr * 4:
                offset = local_free_offset + ptr
            else:
                return None, None
        elif page_start_offset is not None:
            offset = page_start_offset + ptr
            if self.uses_theap:
                tail = 0
            else:
                tail = ptr
            if not self.uses_theap and used_offset == free_offset + ptr:
                offset += ptr
                tail = 0
            if owner_offset != offset + ptr * 2 + tail:
                return None, None
        else:
            return None, None
        return offset, offset + ptr

    def find_page_next_prev_offsets(self, mi_page, owner_offset, heap_offset):
        ptr = runtime.current_arch.ptrsize
        if heap_offset is not None and heap_offset >= owner_offset:
            search_start = heap_offset + ptr
        else:
            search_start = owner_offset + ptr

        search_end = min(search_start + ptr * 4, 0x100)
        for next_offset in range(search_start, search_end - ptr + 1, ptr):
            prev_offset = next_offset + ptr
            if not self.is_pointer_field(mi_page, next_offset):
                continue
            if not self.is_pointer_field(mi_page, prev_offset):
                continue
            return next_offset, prev_offset
        return None, None

    def derive_page_layout(self, mi_page, page_owner, heap, owner_offset, free_offset, local_free_offset, legacy=False):
        if local_free_offset <= free_offset:
            return None
        if not self.is_pointer_field(mi_page, free_offset):
            return None
        if not self.is_pointer_field(mi_page, local_free_offset):
            return None

        counts = self.read_page_counts(mi_page, free_offset, local_free_offset, legacy)
        if counts is None:
            return None
        used_offset, used_size, capacity_offset, capacity_size = counts
        # v3.4.x: used, capacity, local_free, xthread_free, block_size, page_ma_offset, slice_pcommitted, reserved
        # v3.6~: local_free, block_size, xused, page_start, capacity
        is_v34 = is_v36 = False
        if self.uses_theap:
            is_v34 = used_size == 4 and capacity_offset == used_offset + 4
            # the secure build of v3.7.1 has capacity_size before capacity
            capacity_offsets = (local_free_offset + runtime.current_arch.ptrsize * 4, local_free_offset + runtime.current_arch.ptrsize * 5)
            is_v36 = capacity_offset in capacity_offsets
            if self.offset_pages_free_direct == 0:
                if not is_v36 and capacity_offset != local_free_offset + runtime.current_arch.ptrsize * 3:
                    return None
        capacity = self.read_page_field(mi_page + capacity_offset, capacity_size)
        if is_v34:
            reserved = read_int16_from_memory(mi_page + local_free_offset + runtime.current_arch.ptrsize * 3 + 6)
        else:
            reserved = read_int16_from_memory(mi_page + capacity_offset + capacity_size)
        if reserved < capacity:
            return None

        if capacity_offset == local_free_offset + runtime.current_arch.ptrsize * 3:
            if owner_offset != capacity_offset + 8 + runtime.current_arch.ptrsize:
                return None
            block = local_free_offset + runtime.current_arch.ptrsize, runtime.current_arch.ptrsize, None
        elif is_v36:
            if owner_offset != capacity_offset + 8 + runtime.current_arch.ptrsize:
                return None
            block = local_free_offset + runtime.current_arch.ptrsize, runtime.current_arch.ptrsize, local_free_offset + runtime.current_arch.ptrsize * 3
        elif is_v34:
            block = local_free_offset + runtime.current_arch.ptrsize * 2, runtime.current_arch.ptrsize, None
        else:
            block = self.find_block_size_offsets(
                mi_page, free_offset, local_free_offset, owner_offset, used_offset, used_size,
            )
        if block is None:
            return None
        block_size_offset, block_size_size, page_start_offset = block
        if used_size == 4:
            owners = (local_free_offset + runtime.current_arch.ptrsize * 2,)
            if local_free_offset - free_offset == runtime.current_arch.ptrsize + 8:
                owners += (local_free_offset + runtime.current_arch.ptrsize * 4,)
            if owner_offset not in owners:
                return None
        elif page_start_offset is not None and not is_v36:
            if self.uses_theap:
                tail = runtime.current_arch.ptrsize
            else:
                tail = runtime.current_arch.ptrsize * 2
            if owner_offset not in (page_start_offset + tail, page_start_offset + tail + runtime.current_arch.ptrsize * 2):
                return None
        page_start = None
        if page_start_offset is not None:
            page_start = read_int_from_memory(mi_page + page_start_offset)
        elif capacity_offset == local_free_offset + runtime.current_arch.ptrsize * 3:
            page_start = mi_page + read_int_from_memory(mi_page + local_free_offset + runtime.current_arch.ptrsize * 2)
        if page_start is not None:
            block_size = self.read_page_field(mi_page + block_size_offset, block_size_size)
            if not is_valid_addr(page_start):
                return None
            for offset in (free_offset, local_free_offset):
                value = read_int_from_memory(mi_page + offset)
                if value and not page_start <= value < page_start + capacity * block_size:
                    return None

        keys0_offset, keys1_offset = self.guess_keys_offsets(
            free_offset, local_free_offset, used_offset, used_size, page_start_offset, owner_offset,
        )
        heap_offset = self.find_page_heap_offset(mi_page, heap, owner_offset)
        if heap_offset is None and page_owner != heap and \
                read_int_from_memory(mi_page + owner_offset + runtime.current_arch.ptrsize, safe=True) == 0:
            heap_offset = owner_offset + runtime.current_arch.ptrsize
        next_offset, prev_offset = self.find_page_next_prev_offsets(mi_page, owner_offset, heap_offset)
        is_v35 = capacity_offset == local_free_offset + runtime.current_arch.ptrsize * 3
        if (is_v34 or is_v35 or is_v36) and prev_offset is not None:
            # v3.4~ put keys after memid, which is the next mi_page_t without keys (Release)
            keys0_offset = keys1_offset = None
            if runtime.current_arch.ptrsize == 8:
                keys_offset = prev_offset + (runtime.current_arch.ptrsize * 4)
            else:
                keys_offset = prev_offset + 24
            key0 = read_int_from_memory(mi_page + keys_offset, safe=True)
            key1 = read_int_from_memory(mi_page + keys_offset + runtime.current_arch.ptrsize, safe=True)
            # the next mi_page_t starts with `self` (v3.5~) or the same xthread_id (v3.4)
            if key0 == mi_page + keys_offset:
                key0 = None
            if key0 in (read_int_from_memory(mi_page), read_int_from_memory(mi_page + runtime.current_arch.ptrsize)):
                key0 = None
            # an encoded list ends with the encoded page instead of NULL, so a raw NULL next tells no keys
            for offset in (free_offset, local_free_offset):
                block = read_int_from_memory(mi_page + offset)
                if block and read_int_from_memory(block, safe=True) == 0:
                    key0 = None
            if page_start is None:
                limit = None
            else:
                limit = page_start - mi_page
            if key0 is not None and key0 > 0xffff:
                if limit is None or keys_offset + runtime.current_arch.ptrsize <= limit:
                    keys0_offset = keys_offset
                    if key1:
                        if limit is None or keys_offset + runtime.current_arch.ptrsize * 2 <= limit:
                            keys1_offset = keys_offset + runtime.current_arch.ptrsize

        return {
            "owner_offset": owner_offset,
            "heap_offset": heap_offset,
            "free_offset": free_offset,
            "local_free_offset": local_free_offset,
            "used_offset": used_offset,
            "used_size": used_size,
            "capacity_offset": capacity_offset,
            "capacity_size": capacity_size,
            "block_size_offset": block_size_offset,
            "block_size_size": block_size_size,
            "page_start_offset": page_start_offset,
            "keys0_offset": keys0_offset,
            "keys1_offset": keys1_offset,
            "next_offset": next_offset,
            "prev_offset": prev_offset,
        }

    def score_page_layout(self, layout):
        score = 0
        if layout["page_start_offset"] is not None:
            score += 8
        if layout["block_size_size"] == runtime.current_arch.ptrsize:
            score += 4
        if layout["keys0_offset"] is not None:
            score += 3
        if layout["heap_offset"] is not None:
            score += 2
        score -= layout["free_offset"] // runtime.current_arch.ptrsize
        score -= layout["local_free_offset"] // (runtime.current_arch.ptrsize * 4)
        return score

    def infer_page_layout(self, mi_page, page_owner, heap, legacy=False, sliced=False):
        if mi_page is None or not is_valid_addr(mi_page):
            return None

        ptr = runtime.current_arch.ptrsize
        best_layout = None
        best_score = -0x10_0000
        for owner_offset in self.find_page_owner_offsets(mi_page, page_owner):
            free_offsets = range(ptr, owner_offset, ptr)
            # free is at 8 in v1.x and v3.0, and 16 in v2.x
            if legacy or sliced:
                free_offsets = (8, 16)
            for free_offset in free_offsets:
                if not self.is_pointer_field(mi_page, free_offset):
                    continue
                for local_free_offset in range(free_offset + ptr, owner_offset, ptr):
                    if not self.is_pointer_field(mi_page, local_free_offset):
                        continue
                    layout = self.derive_page_layout(
                        mi_page, page_owner, heap, owner_offset, free_offset, local_free_offset, legacy,
                    )
                    if layout is None:
                        continue
                    score = self.score_page_layout(layout)
                    if score > best_score:
                        best_layout = layout
                        best_score = score
        return best_layout

    def get_owner_layout(self, type_name):
        direct = GefUtil.lookup_field(type_name, "pages_free_direct")
        queues = GefUtil.lookup_field(type_name, "pages")
        if direct is None or queues is None:
            return None
        direct_type = direct.type.strip_typedefs()
        queues_type = queues.type.strip_typedefs()
        if direct_type.code != gdb.TYPE_CODE_ARRAY or queues_type.code != gdb.TYPE_CODE_ARRAY:
            return None
        queue_size = int(queues_type.target().sizeof)
        queue_first = GefUtil.member_offset("mi_page_queue_t", "first")
        queue_last = GefUtil.member_offset("mi_page_queue_t", "last")
        if queue_first is None or queue_last is None:
            return None
        return {
            "direct_offset": GefUtil.member_offset(type_name, "pages_free_direct"),
            "direct_count": int(direct_type.sizeof) // runtime.current_arch.ptrsize,
            "pages_offset": GefUtil.member_offset(type_name, "pages"),
            "queue_count": int(queues_type.sizeof) // queue_size,
            "queue_size": queue_size,
            "queue_first": queue_first,
            "queue_last": queue_last,
        }

    def get_page_layout(self):
        layout = {}
        for name, members in (
            ("owner", ("theap", "xheap", "heap")),
            ("heap", ("xheap", "heap")),
            ("free", ("free",)), ("local_free", ("local_free",)),
            ("used", ("used", "xused")), ("capacity", ("capacity",)),
            ("block_size", ("block_size", "xblock_size")),
            ("page_start", ("page_start",)), ("next", ("next",)), ("prev", ("prev",)),
        ):
            layout[name + "_offset"] = None
            for member in members:
                offset = GefUtil.member_offset("mi_page_t", member)
                if offset is not None:
                    layout[name + "_offset"] = offset
                    if name in ("used", "capacity", "block_size"):
                        layout[name + "_size"] = GefUtil.member_type_size("mi_page_t", member)
                        if member == "xused":
                            if Endian.is_big_endian():
                                layout[name + "_offset"] += layout[name + "_size"] - 2
                            layout[name + "_size"] = 2
                    break
        keys = GefUtil.lookup_field("mi_page_t", "keys")
        layout["keys0_offset"] = GefUtil.member_offset("mi_page_t", "keys")
        layout["keys1_offset"] = None
        if keys is not None and int(keys.type.sizeof) >= runtime.current_arch.ptrsize * 2:
            layout["keys1_offset"] = layout["keys0_offset"] + runtime.current_arch.ptrsize
        required = ("owner", "free", "local_free", "used", "capacity", "block_size", "next", "prev")
        if any(layout[name + "_offset"] is None for name in required):
            return None
        return layout

    def search_page_queues(self, owner):
        ptr = runtime.current_arch.ptrsize
        sizes = [1] + list(range(1, 9))
        for shift in range(1, 17):
            sizes.extend(n << shift for n in (5, 6, 7, 8))
        values = []
        for offset in range(0, 0x3000, ptr):
            value = read_int_from_memory(owner + offset, safe=True)
            if value is None:
                break
            values.append(value)
        for width, block_offset in ((3, 2), (4, 3), (5, 3)):
            for first in range(block_offset, len(values) - 74 * width):
                if any(values[first + i * width] != size * ptr for i, size in enumerate(sizes)):
                    continue
                base = first - block_offset
                if values[first + 74 * width] != values[first + 73 * width] + ptr:
                    continue
                return {
                    "pages_offset": base * ptr, "queue_count": 75, "queue_size": width * ptr,
                    "queue_first": 0, "queue_last": ptr,
                }
        return None

    def get_owner_layout_heuristic(self, owner, heap):
        layout = self.search_page_queues(owner)
        if layout is None:
            return None
        ptr = runtime.current_arch.ptrsize
        candidates = [(layout["pages_offset"] - count * ptr, count) for count in (129, 129 + 8 // ptr)]
        candidates.extend((0, count) for count in (129, 129 + 8 // ptr))
        for offset, count in candidates:
            if offset < 0:
                continue
            sentinel = read_int_from_memory(owner + offset, safe=True)
            if not sentinel or not is_valid_addr(sentinel):
                continue
            if offset and read_int_from_memory(owner + offset - ptr, safe=True) == sentinel:
                continue
            flags = read_int_from_memory(sentinel, safe=True)
            if flags is None or flags & ~7:
                continue
            if any(read_int_from_memory(sentinel + i * ptr, safe=True) != 0 for i in range(1, 4)):
                continue
            if any(not is_valid_addr(read_int_from_memory(owner + offset + i * ptr, safe=True)) for i in range(count)):
                continue
            if offset == 0:
                following = read_int_from_memory(owner + count * ptr, safe=True)
                if following == sentinel or self.infer_page_layout(following, owner, heap) is not None:
                    continue
            layout.update(direct_offset=offset, direct_count=count)
            return layout
        return None

    def is_theap_of_heap(self, theap, heap):
        if not is_valid_addr(theap):
            return False
        value = read_int_from_memory(theap + self.offset_theap_heap, safe=True)
        return value is not None and self.owner_matches(value, heap)

    def search_theap_fields(self, heap):
        for field_offset in range(0, 64 * runtime.current_arch.ptrsize, runtime.current_arch.ptrsize):
            theap = read_int_from_memory(heap + field_offset, safe=True)
            if not theap or not is_valid_addr(theap):
                continue
            layout = self.get_owner_layout_heuristic(theap, heap)
            if layout is None:
                continue
            for offset in range(0, layout["pages_offset"], runtime.current_arch.ptrsize):
                if read_int_from_memory(theap + offset, safe=True) == heap:
                    return field_offset, theap, offset, layout
        return None

    def get_theap_hnext_offset(self, theap, layout):
        ptr = runtime.current_arch.ptrsize
        if layout["direct_offset"] == 0:
            return layout["pages_offset"] - ptr * 2
        for distance in (4, 8):
            hnext = layout["direct_offset"] - distance * ptr
            for offset, reverse in (
                (hnext - ptr * 2, hnext - ptr), (hnext - ptr, hnext - ptr * 2),
                (hnext, hnext + ptr), (hnext + ptr, hnext)
            ):
                linked = read_int_from_memory(theap + offset, safe=True)
                if not linked or not is_valid_addr(linked):
                    continue
                if read_int_from_memory(linked + reverse, safe=True) != theap:
                    continue
                if offset < hnext:
                    owner_offset = 0
                else:
                    owner_offset = self.offset_theap_heap
                if read_int_from_memory(linked + owner_offset, safe=True) == \
                        read_int_from_memory(theap + owner_offset, safe=True):
                    return hnext
        return layout["direct_offset"] - ptr * 4

    def get_page_list(self, owner):
        pages = []
        for i in range(self.pages_queue_count):
            queue = owner + self.offset_pages + i * self.sizeof_page_queue
            for offset in (self.offset_queue_first, self.offset_queue_last):
                page = read_int_from_memory(queue + offset, safe=True)
                if page and page not in pages:
                    pages.append(page)
        for i in range(self.pages_direct_count):
            page = read_int_from_memory(owner + self.offset_pages_free_direct + runtime.current_arch.ptrsize * i, safe=True)
            if page and page not in pages:
                pages.append(page)
        return pages

    def first_page_from_owner(self, owner, heap):
        for mi_page in self.get_page_list(owner):
            if not is_valid_addr(mi_page):
                continue
            legacy = not self.uses_theap and self.offset_pages_free_direct <= runtime.current_arch.ptrsize
            sliced = not self.uses_theap and self.sizeof_page_queue == runtime.current_arch.ptrsize * 3
            layout = self.infer_page_layout(mi_page, owner, heap, legacy, sliced)
            if layout is not None:
                return mi_page, layout
        return None, None

    def setup_page_offsets(self, mi_page, page_owner, heap, layout):
        self.offset_page_owner = layout["owner_offset"]
        self.offset_page_heap = layout["heap_offset"]
        self.offset_free = layout["free_offset"]
        self.offset_local_free = layout["local_free_offset"]
        self.offset_used = layout["used_offset"]
        self.offset_used_size = layout["used_size"]
        self.offset_capacity = layout["capacity_offset"]
        self.offset_capacity_size = layout["capacity_size"]
        self.offset_block_size = layout["block_size_offset"]
        self.offset_block_size_size = layout["block_size_size"]
        self.offset_page_start = layout["page_start_offset"]
        self.offset_keys0 = layout["keys0_offset"]
        self.offset_keys1 = layout["keys1_offset"]
        self.offset_page_next = layout["next_offset"]
        self.offset_page_prev = layout["prev_offset"]

        self.meta.append((self.quiet_info, "offsetof(mi_page_t, xheap/theap/heap): {:#x}".format(self.offset_page_owner)))
        self.meta.append((self.quiet_info, "offsetof(mi_page_t, free): {:#x}".format(self.offset_free)))
        self.meta.append((self.quiet_info, "offsetof(mi_page_t, local_free): {:#x}".format(self.offset_local_free)))
        self.meta.append((self.quiet_info, "offsetof(mi_page_t, used): {:#x}".format(self.offset_used)))
        self.meta.append((self.quiet_info, "offsetof(mi_page_t, capacity): {:#x}".format(self.offset_capacity)))
        if self.offset_block_size_size == 4 and self.offset_used_size == 4:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, xblock_size): {:#x}".format(self.offset_block_size)))
        else:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, block_size): {:#x}".format(self.offset_block_size)))
        if self.offset_page_start is None:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, page_start): Not found"))
        else:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, page_start): {:#x}".format(self.offset_page_start)))
        if self.offset_keys0 is None:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, keys0): Not found"))
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, keys1): Not found"))
        else:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, keys0): {:#x}".format(self.offset_keys0)))
            if self.offset_keys1 is not None:
                self.meta.append((self.quiet_info, "offsetof(mi_page_t, keys1): {:#x}".format(self.offset_keys1)))
        if self.offset_page_next is None:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, next): Not found"))
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, prev): Not found"))
        else:
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, next): {:#x}".format(self.offset_page_next)))
            self.meta.append((self.quiet_info, "offsetof(mi_page_t, prev): {:#x}".format(self.offset_page_prev)))
        return True

    def infer_old_heap_next_offset(self):
        base = self.offset_pages + self.pages_queue_count * self.sizeof_page_queue

        ptr = runtime.current_arch.ptrsize
        # ChaCha state is 132 bytes, or 136 bytes with the weak-seed flag.
        for random_size in (136, 132):
            random_size = (random_size + ptr - 1) // ptr * ptr
            for words in (9, 8):
                offset = base + random_size + words * ptr
                retired_min = read_int_from_memory(self.heap_main_for_offsets + offset - ptr * 2, safe=True)
                retired_max = read_int_from_memory(self.heap_main_for_offsets + offset - ptr, safe=True)
                linked = read_int_from_memory(self.heap_main_for_offsets + offset, safe=True)
                if retired_min is None or retired_max is None:
                    continue
                if not (
                    (retired_min == self.pages_queue_count - 1 and retired_max == 0) or
                    0 < retired_min <= retired_max < self.pages_queue_count - 1
                ):
                    continue
                if linked == 0 or (
                    is_valid_addr(linked) and read_int_from_memory(linked, safe=True) ==
                    read_int_from_memory(self.heap_main_for_offsets)
                ):
                    return offset
        return -1

    def setup_heap_next_offset(self):
        if self.uses_theap:
            self.offset_heap_next = runtime.current_arch.ptrsize * 2
            self.meta.append((self.quiet_info, "offsetof(mi_heap_t, next): {:#x}".format(self.offset_heap_next)))
            return True

        if self.offset_pages_free_direct <= runtime.current_arch.ptrsize:
            self.offset_heap_next = self.infer_old_heap_next_offset()
        elif self.sizeof_page_queue == runtime.current_arch.ptrsize * 4:
            self.offset_heap_next = ((136 + runtime.current_arch.ptrsize - 1) // runtime.current_arch.ptrsize + 9) * runtime.current_arch.ptrsize
        else:
            self.offset_heap_next = self.offset_pages_free_direct - runtime.current_arch.ptrsize * 2

        if self.offset_heap_next < 0:
            self.meta.append((err, "Not found valid mi_heap_t next"))
            return None
        self.meta.append((self.quiet_info, "offsetof(mi_heap_t, next): {:#x}".format(self.offset_heap_next)))
        return True

    def initialize(self, heap_main):
        self.meta = []
        self.meta.append((self.quiet_info, "mi_heap_t: {:#x}".format(heap_main)))
        if not is_valid_addr(heap_main):
            self.meta.append((err, "Invalid mi_heap_t address"))
            return None
        self.heap_main_for_offsets = heap_main
        self.uses_theap = False
        self.has_debug_layout = False
        self.offset_heap_theaps = None
        self.offset_theap_hnext = None
        self.offset_theap_heap = None
        page_owner = heap_main
        owner_layout = None
        page_layout = None

        if not self.args.force_heuristic:
            page_layout = self.get_page_layout()
            owner_layout = self.get_owner_layout("mi_heap_t")
            if owner_layout is None:
                owner_layout = self.get_owner_layout("mi_theap_t")
                self.offset_heap_theaps = GefUtil.member_offset("mi_heap_t", "theaps")
                self.offset_theap_heap = GefUtil.member_offset("mi_theap_t", "heap")
                self.offset_theap_hnext = GefUtil.member_offset("mi_theap_t", "hnext")
                if owner_layout is not None and None not in (
                    self.offset_heap_theaps, self.offset_theap_heap, self.offset_theap_hnext,
                ):
                    self.uses_theap = True
                    page_owner = read_int_from_memory(heap_main + self.offset_heap_theaps, safe=True)
                else:
                    owner_layout = None
            self.offset_heap_next = GefUtil.member_offset("mi_heap_t", "next")
            self.has_debug_layout = owner_layout is not None and page_layout is not None and \
                self.offset_heap_next is not None

        if not self.has_debug_layout:
            self.uses_theap = False
            owner_layout = self.get_owner_layout_heuristic(heap_main, heap_main)
            if owner_layout is None:
                found = self.search_theap_fields(heap_main)
                layout_heap = heap_main
                seen = {layout_heap}
                while found is None and len(seen) < 64:
                    next_heap = read_int_from_memory(layout_heap + runtime.current_arch.ptrsize * 2, safe=True)
                    if not next_heap or next_heap in seen:
                        break
                    if read_int_from_memory(next_heap + runtime.current_arch.ptrsize * 3, safe=True) != layout_heap:
                        break
                    seen.add(next_heap)
                    layout_heap = next_heap
                    found = self.search_theap_fields(layout_heap)
                if found is None:
                    self.meta.append((err, "Not found valid mi_heap_t or mi_theap_t page queues"))
                    return None
                self.uses_theap = True
                self.offset_heap_theaps, page_owner, self.offset_theap_heap, owner_layout = found
                self.offset_theap_hnext = self.get_theap_hnext_offset(page_owner, owner_layout)
                page_owner = read_int_from_memory(heap_main + self.offset_heap_theaps, safe=True)

        self.offset_pages_free_direct = owner_layout["direct_offset"]
        self.pages_direct_count = owner_layout["direct_count"]
        self.offset_pages = owner_layout["pages_offset"]
        self.pages_queue_count = owner_layout["queue_count"]
        self.sizeof_page_queue = owner_layout["queue_size"]
        self.offset_queue_first = owner_layout["queue_first"]
        self.offset_queue_last = owner_layout["queue_last"]
        if self.has_debug_layout:
            source = "debug information"
        else:
            source = "memory heuristic (validated page queues)"
        self.meta.append((self.quiet_info, "Layout source: " + source))
        if self.uses_theap:
            owner_type = "mi_theap_t"
        else:
            owner_type = "mi_heap_t"
        self.meta.append((self.quiet_info, "offsetof({:s}, pages_free_direct): {:#x}, count={:d}".format(
            owner_type, self.offset_pages_free_direct, self.pages_direct_count,
        )))
        self.meta.append((self.quiet_info, "offsetof({:s}, pages): {:#x}, count={:d}, queue_size={:#x}".format(
            owner_type, self.offset_pages, self.pages_queue_count, self.sizeof_page_queue,
        )))
        if self.uses_theap:
            self.meta.append((self.quiet_info, "offsetof(mi_heap_t, theaps): {:#x}".format(self.offset_heap_theaps)))
            for name, offset in (("heap", self.offset_theap_heap), ("hnext", self.offset_theap_hnext)):
                self.meta.append((self.quiet_info, "offsetof(mi_theap_t, {:s}): {:#x}".format(name, offset)))
        if self.has_debug_layout:
            self.setup_page_offsets(None, page_owner, heap_main, page_layout)
            self.meta.append((self.quiet_info, "offsetof(mi_heap_t, next): {:#x}".format(self.offset_heap_next)))
        else:
            if page_owner:
                mi_page, page_layout = self.first_page_from_owner(page_owner, heap_main)
            else:
                mi_page, page_layout = (None, None)
            self.page_layout_ready = page_layout is not None
            if page_layout is not None:
                self.setup_page_offsets(mi_page, page_owner, heap_main, page_layout)
            elif page_owner:
                for i in range(self.pages_queue_count):
                    queue = page_owner + self.offset_pages + i * self.sizeof_page_queue
                    if read_int_from_memory(queue + self.offset_queue_first, safe=True) != 0:
                        self.meta.append((err, "Not found initialized mi_page_t layout"))
                        return None
            if not self.setup_heap_next_offset():
                return None
        self.page_layout_ready = self.has_debug_layout or page_layout is not None
        return True

    def get_mi_heap_main(self):
        """Return the mi_heap_t to start from and what it is."""
        thread_num = gdb.selected_thread().num

        # The heaps of v1.x/v2.x/v3.0/v3.1 belong to a thread, so the default heap of the selected thread is used.
        # It is the empty heap, whose tld (at 0 in all versions) is NULL, until the thread allocates.
        try:
            heap = AddressUtil.parse_address("*(unsigned long *)&_mi_heap_default")
        except gdb.error:
            heap = None
        if heap and is_valid_addr(heap):
            if read_int_from_memory(heap, safe=True):
                return heap, "_mi_heap_default of thread {:d}".format(thread_num)

        # v3.6 moved the main heap into _mi_process, and v3.7 into the metadata allocated by _mi_process
        for name in (
            "heap_main", "_mi_heap_main", "mi_process_heap_main", "_mi_process.heap_main",
            "_mi_process.sealed_once.metadata->heap_main",
        ):
            try:
                address = AddressUtil.parse_address("&" + name)
            except gdb.error:
                continue
            if is_valid_addr(address):
                return address, "mi_heap_main"

        # e.g., the secure build of v3.7 puts the sealed data behind guard pages instead of _mi_process.sealed_once
        try:
            heap = AddressUtil.parse_address("__mi_theap_default->heap")
        except gdb.error:
            heap = None
        if heap and is_valid_addr(heap):
            return heap, "__mi_theap_default->heap of thread {:d}".format(thread_num)

        tls = runtime.current_arch.get_tls()
        if tls is None:
            return None, None
        ptrsize = runtime.current_arch.ptrsize
        for i in range(1, 10):
            offset = ptrsize * i
            candidate = read_int_from_memory(tls - offset, safe=True)
            if not candidate or not is_valid_addr(candidate):
                continue

            # v3.2~ TLS holds a mi_theap_t that points back to its heap. The heap is the second field until v3.4,
            # and follows tld behind pages_free_direct[MI_PAGES_DIRECT] (129, or 130 with MI_PADDING) since v3.5.
            # The tld also has a theap list, so the subproc after the heap must be the one of the heap (at 0 until v3.6,
            # and the second field since v3.7).
            owners = [read_int_from_memory(candidate + ptrsize, safe=True)]
            for offset in (ptrsize * 130, ptrsize * 131):
                owner = read_int_from_memory(candidate + offset, safe=True)
                if not owner or not is_valid_addr(owner):
                    continue
                subprocs = [read_int_from_memory(owner + x, safe=True) for x in (0, ptrsize)]
                if read_int_from_memory(candidate + offset + ptrsize, safe=True) in subprocs:
                    owners.append(owner)
            for mi_heap_main in (*owners, candidate):
                if not mi_heap_main or not is_valid_addr(mi_heap_main):
                    continue
                try:
                    if not self.initialize(mi_heap_main):
                        continue
                    # TLS of v3.2~ holds a theap instead of a heap
                    if mi_heap_main == candidate:
                        if self.uses_theap:
                            continue
                        return mi_heap_main, "mi_heap_t in TLS of thread {:d}".format(thread_num)
                    if not self.uses_theap or not self.is_theap_of_heap(candidate, mi_heap_main):
                        continue
                    # the theap must be linked from the heap, since the debug information always reads it back
                    theap = read_int_from_memory(mi_heap_main + self.offset_heap_theaps, safe=True)
                    for _ in range(0x100):
                        if not theap or theap == candidate:
                            break
                        theap = read_int_from_memory(theap + self.offset_theap_hnext, safe=True)
                    if theap != candidate:
                        continue
                except gdb.MemoryError:
                    continue
                return mi_heap_main, "mi_heap_t in TLS of thread {:d}".format(thread_num)
        return None, None

    def get_heap_list_head(self, heap):
        """Return the head of the list of the heaps that `heap` is linked to."""
        # mi_heap_new() pushes a heap to the head of tld->heaps (~v3.1) or subproc->heaps (v3.2~), so the first heap
        # (the main or backing one) is the last. The head is the one whose chain to `heap` is the longest.
        ptrsize = runtime.current_arch.ptrsize
        candidates = []
        if self.has_debug_layout:
            for owner_name, owner_type in (("tld", "mi_tld_t"), ("subproc", "mi_subproc_t")):
                offset_owner = GefUtil.member_offset("mi_heap_t", owner_name)
                offset_heaps = GefUtil.member_offset(owner_type, "heaps")
                if offset_owner is None or offset_heaps is None:
                    continue
                owner = read_int_from_memory(heap + offset_owner, safe=True)
                if owner:
                    candidates.append(read_int_from_memory(owner + offset_heaps, safe=True))
        else:
            # tld is at 0 (~v3.1), and subproc is at 0 (v3.2~v3.6) or the second field (v3.7~)
            for offset_owner in (0, ptrsize):
                owner = read_int_from_memory(heap + offset_owner, safe=True)
                if not owner or not is_valid_addr(owner):
                    continue
                data = read_memory(owner, 0x600, safe=True)
                if data is None:
                    continue
                for candidate in slice_unpack(data, ptrsize):
                    if not candidate or candidate % ptrsize:
                        continue
                    if not is_valid_addr(candidate):
                        continue
                    # the heaps of the list have the same tld or subproc
                    if read_int_from_memory(candidate + offset_owner, safe=True) == owner:
                        candidates.append(candidate)

        # The heuristic `next` is wrong if other members precede pages_free_direct (v3.0, v1.15 debug) or theap (v3.7),
        # so the other offsets are also tried without the debug information
        offsets = [self.offset_heap_next]
        if not self.has_debug_layout:
            offsets += [x for x in range(ptrsize, 0x200, ptrsize) if x != self.offset_heap_next]

        head, head_length = heap, 0
        for offset in offsets:
            for candidate in candidates:
                if not candidate or candidate == heap:
                    continue
                current = candidate
                length = 0
                for _ in range(0x100):
                    if current == heap:
                        break
                    if not current or current % ptrsize:
                        break
                    if not is_valid_addr(current):
                        break
                    current = read_int_from_memory(current + offset, safe=True)
                    length += 1
                if current == heap and length > head_length:
                    head, head_length = candidate, length
                    if offset != self.offset_heap_next:
                        self.offset_heap_next = offset
                        msg = "offsetof(mi_heap_t, next): {:#x} (by the heap list)".format(offset)
                        self.meta.append((self.quiet_info, msg))
            if head != heap:
                break
        return head

    def dump_list(self, head, current, key0, key1, bs, capacity, page_start):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        def ptr_decode(addr, key0, key1):
            bits = runtime.current_arch.ptrsize * 8
            addr = (addr - key0) & ((1 << bits) - 1)
            shift = key0 & (bits - 1)
            return ror(addr, shift, bits) ^ key1

        def ptr_decode_v37(addr, baddr, relative, fast):
            # v3.7 on 64-bit stores the offset of the next block in the low 32 bits, and a MAC of the offset and `baddr`
            # (the address of the link) in the others. v3.7.0 uses the offset from page_start, and v3.7.1 the offset
            # from `baddr` and the faster MAC if MI_ENCODE_FREELIST is 1 (MI_SECURE=1 without MI_DEBUG).
            mask64 = (1 << 64) - 1
            ofs_key = rol(key0, 32, 64)
            d = (addr ^ ofs_key) & 0xffff_ffff
            product = (d ^ key0) * (baddr ^ key1)
            if fast:
                mac = product & mask64
            else:
                mac = (product ^ (product >> 64)) & mask64
            if relative:
                valid = ((addr ^ ofs_key ^ mac) >> 32) == 0
            else:
                valid = ((addr ^ mac) >> 32) == 0
            if d == 0xffff_ffff:
                return 0, valid
            if relative:
                return (baddr + d - ((d & 0x8000_0000) << 1)) & mask64, valid
            return (page_start or 0) + d, valid

        encoded = None
        seen = set()
        while True:
            # loop check
            if current in seen:
                self.out.append(Color.colorify(" -> {:#x} (loop) ".format(current), corrupted_msg_color))
                break
            seen.add(current)

            # check wrong value
            if current != 0 and not is_valid_addr(current):
                self.out.append(Color.colorify(" -> {:#x} (corrupted) ".format(current), corrupted_msg_color))
                break

            # ok
            self.out.append(" -> {:s}".format(Color.colorify_hex(current, freed_address_color)))

            # check the end of the list
            if current == 0:
                break

            # dump
            if self.args.dump_chunk:
                data = read_memory(current, bs)
                out = hexdump(data, show_symbol=False, base=current, unit=runtime.current_arch.ptrsize)
                self.out.append(out)

            # get next
            next_block = read_int_from_memory(current)
            if encoded is None:
                plain = next_block == 0 or next_block == head or \
                    (is_valid_addr(next_block) and abs(next_block - current) < bs * capacity and
                     (next_block - current) % bs == 0)
                encoded = key0 is not None and key1 is not None and \
                    not plain
                # v3.7 is chosen by its MAC, which the other encodings fail
                if encoded and runtime.current_arch.ptrsize == 8:
                    for relative, fast in ((True, False), (False, False), (True, True)):
                        if ptr_decode_v37(next_block, current, relative, fast)[1]:
                            encoded = (relative, fast)
                            break
            if encoded is True:
                current = ptr_decode(next_block, key0, key1)
                # the end of an encoded list is the page itself instead of NULL
                if current == head:
                    current = 0
            elif encoded:
                current, valid = ptr_decode_v37(next_block, current, *encoded)
                if not valid:
                    self.out.append(Color.colorify(" -> {:#x} (corrupted) ".format(next_block), corrupted_msg_color))
                    break
            else:
                current = next_block
        return

    def dump_page(self, mi_page):
        bs = self.read_page_field(mi_page + self.offset_block_size, self.offset_block_size_size)
        cap = self.read_page_field(mi_page + self.offset_capacity, self.offset_capacity_size)
        used = self.read_page_field(mi_page + self.offset_used, self.offset_used_size)
        if self.offset_keys0 is not None:
            key0 = read_int_from_memory(mi_page + self.offset_keys0)
        else:
            key0 = None
        if self.offset_keys1 is not None:
            key1 = read_int_from_memory(mi_page + self.offset_keys1)
        elif key0 is not None:
            key1 = ror(key0, 13, runtime.current_arch.ptrsize * 8)
        else:
            key1 = None

        if self.offset_page_start is not None:
            page_start = read_int_from_memory(mi_page + self.offset_page_start)
        else:
            page_start = None

        if bs is None:
            bs = 0
        if cap is None:
            cap = 0
        if used is None:
            used = 0

        if key0 is not None and key1 is not None:
            self.out.append(titlify(
                "mi_page_t @{:#x} (block_size={:#x}, capacity={:#x}, used={:#x}, key0={:#x}, key1={:#x})".format(
                    mi_page, bs, cap, used, key0, key1,
                ),
            ))
        else:
            self.out.append(titlify(
                "mi_page_t @{:#x} (block_size={:#x}, capacity={:#x}, used={:#x})".format(
                    mi_page, bs, cap, used,
                ),
            ))

        # freelist
        freelist_addr = mi_page + self.offset_free
        self.out.append("freelist @{:#x}:".format(freelist_addr))
        current = read_int_from_memory(freelist_addr)
        self.dump_list(mi_page, current, key0, key1, bs, cap, page_start)

        # local freelist
        local_freelist_addr = mi_page + self.offset_local_free
        self.out.append("local_freelist @{:#x}:".format(local_freelist_addr))
        current = read_int_from_memory(local_freelist_addr)
        self.dump_list(mi_page, current, key0, key1, bs, cap, page_start)
        return

    def read_page_link(self, mi_page, offset):
        if offset is None:
            return 0
        if not is_valid_addr(mi_page + offset):
            return 0
        return read_int_from_memory(mi_page + offset)

    def is_page_of_owner(self, mi_page, page_owner, heap):
        if mi_page == 0 or not is_valid_addr(mi_page):
            return False
        value = read_int_from_memory(mi_page + self.offset_page_owner, safe=True)
        if value is None or not self.owner_matches(value, page_owner):
            return False
        if self.offset_page_heap is not None:
            value = read_int_from_memory(mi_page + self.offset_page_heap, safe=True)
            if value is None or (value != 0 and not self.owner_matches(value, heap)):
                return False
        capacity = self.read_page_field(mi_page + self.offset_capacity, self.offset_capacity_size)
        return capacity is not None and capacity > 0

    def find_page_chain_head(self, mi_page, page_owner, heap):
        current = mi_page
        seen = set()
        while True:
            if current in seen:
                break
            seen.add(current)
            prev_page = self.read_page_link(current, self.offset_page_prev)
            if prev_page == 0:
                break
            if not self.is_page_of_owner(prev_page, page_owner, heap):
                break
            current = prev_page
        return current

    def dump_page_chain(self, mi_page, page_owner, heap, seen):
        current = self.find_page_chain_head(mi_page, page_owner, heap)
        chain_seen = set()
        while True:
            if current == 0:
                break
            if current in chain_seen:
                self.out.append("Page chain loop @{:#x}".format(current))
                break
            chain_seen.add(current)
            if not self.is_page_of_owner(current, page_owner, heap):
                self.out.append("Invalid mi_page_t @{:#x}".format(current))
                break
            if current not in seen:
                self.dump_page(current)
                seen.add(current)
            next_page = self.read_page_link(current, self.offset_page_next)
            if next_page == 0:
                break
            current = next_page
        return

    def dump_page_owner(self, page_owner, heap):
        if not self.page_layout_ready:
            mi_page, layout = self.first_page_from_owner(page_owner, heap)
            if layout is not None:
                self.setup_page_offsets(mi_page, page_owner, heap, layout)
                self.page_layout_ready = True
            else:
                occupied = False
                for i in range(self.pages_queue_count):
                    queue = page_owner + self.offset_pages + i * self.sizeof_page_queue
                    if read_int_from_memory(queue + self.offset_queue_first, safe=True) != 0:
                        occupied = True
                        break
                if occupied:
                    self.out.append("Could not decode mi_page_t layout")
                else:
                    self.out.append("No pages")
                return None
        seen = set()
        for mi_page in self.get_page_list(page_owner):
            if mi_page in seen or not self.is_page_of_owner(mi_page, page_owner, heap):
                continue
            self.dump_page_chain(mi_page, page_owner, heap, seen)
        if not seen:
            self.out.append("No pages")
        return None

    def dump_heap(self, mi_heap):
        if not self.uses_theap:
            self.dump_page_owner(mi_heap, mi_heap)
            return None

        seen = set()
        theap = read_int_from_memory(mi_heap + self.offset_heap_theaps, safe=True)
        while is_valid_addr(theap) and theap not in seen:
            if not self.is_theap_of_heap(theap, mi_heap):
                break
            self.out.append("mi_theap_t: {:#x}".format(theap))
            self.dump_page_owner(theap, mi_heap)
            seen.add(theap)
            if not is_valid_addr(theap + self.offset_theap_hnext):
                break
            theap = read_int_from_memory(theap + self.offset_theap_hnext)

        if not seen:
            self.out.append("No pages")
        return None

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.mi_heap_main is not None:
            mi_heap_main, name = args.mi_heap_main, "mi_heap_t"
        else:
            mi_heap_main, name = self.get_mi_heap_main()
            if mi_heap_main is None:
                err("Could not find mi_heap_t; specify its address with -m")
                return

        ret = self.initialize(mi_heap_main)
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret:
            return

        if args.meta:
            return

        self.out = []

        self.out.append("{:s}: {:#x}".format(name, mi_heap_main))
        mi_heap = self.get_heap_list_head(mi_heap_main)
        seen = set()
        while is_valid_addr(mi_heap) and mi_heap not in seen:
            self.out.append("mi_heap_t: {:#x}".format(mi_heap))
            seen.add(mi_heap)
            self.dump_heap(mi_heap)
            if not is_valid_addr(mi_heap + self.offset_heap_next):
                break
            mi_heap = read_int_from_memory(mi_heap + self.offset_heap_next)

        self.print_output()
        return



@register_command
class SnmallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """snmalloc (as of June 2025) heap free-list viewer."""

    _cmdline_ = "snmalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-a", "--all", action="store_true", help="dump all thread_alloc.")
    parser.add_argument("-l", "--laden", action="store_true", help="dump laden (large or inactive slabs).")
    parser.add_argument("-r", "--remote", action="store_true", help="dump remote_alloc message queue.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display also empty freelists.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified snmalloc structure:",
        "",
        "+-Alloc (ThreadAlloc::alloc)-+",
        "| small_fast_free_lists[43]  |    +-free chunk-+   +-free chunk-+",
        "|  [0]                       |--->| next       |-->| next       |-->NULL",
        "|  [1]                       |    +------------+   +------------+",
        "|  ...                       |",
        "| ...                        |    +-SlabMetadataCache-+   +-SeqSet----+   +-BackendSlabMetadata-+",
        "| alloc_classes[43]          | +->| available         |-->| head.next |-->| node.next           |-->...",
        "|  [0]                       |-+  | unused            |   | head.prev |   | node.prev           |",
        "|  [1]                       |    | length            |   +-----------+   | free_queue.head     |-+  +-free chunk-+",
        "|  ...                       |    +-------------------+                   | free_queue.end      | +->| next       |-->NULL",
        "| laden                      |-+                                          | ...                 |    +------------+",
        "| ...                        | +->SeqSet (same structure as above)        +---------------------+",
        "| remote_alloc               |",
        "|   list                     |    +-RemoteMessage-+   +-RemoteMessage-+",
        "|     front                  |--->| next          |-->| next          |-->...",
        "| ...                        |    +---------------+   +---------------+",
        "+----------------------------+",
        "",
        "This command dumps the following four categories:",
        "- small_fast_free_lists: Free list per small size class (fast path).",
        "- alloc_classes: Per size class list of active slabs.",
        "- laden: The set of all slabs and large allocations from this allocator that are full or almost full.",
        "- remote_alloc: Message queue for allocations being returned to this allocator.",
        "    - Entries are message links; batched objects are not expanded. The queue retains its tail.",
    ])

    def get_current_thread_alloc(self):
        # fast path
        try:
            thread_alloc = AddressUtil.parse_address("&'snmalloc::ThreadAlloc::alloc'")
            return read_int_from_memory(thread_alloc)
        except gdb.error:
            pass

        # slow path
        tls = runtime.current_arch.get_tls()
        if tls is None:
            return None
        offset = self.get_thread_alloc_tls_offset()
        if offset is None:
            return None
        val = read_int_from_memory(tls + offset, safe=True)
        if not val or val & get_pagesize_mask_low():
            return None
        if self.get_alloc_classes_offset(val) is None:
            return None
        return val

    @Cache.cache_until_next(per_inferior=True)
    def get_alloc_classes_offset(self, thread_alloc):
        ptrsize = runtime.current_arch.ptrsize
        for offset in range(self.NUM_SMALL_SIZECLASSES * ptrsize, 0x4000, ptrsize):
            entry = thread_alloc + offset
            head = read_int_from_memory(entry, safe=True)
            if not head or read_int_from_memory(head + ptrsize, safe=True) != entry:
                continue
            for i in range(self.NUM_SMALL_SIZECLASSES):
                nodes, error = self.parse_double_link_list(entry + 3 * ptrsize * i)
                if error:
                    break
            else:
                return offset
        return None

    @Cache.cache_until_next(per_inferior=True)
    def get_thread_alloc_tls_offset(self):
        """
        gef> tls
        ------------------------ TLS-0x80 -----------------------
              ...
              0x7ffff7f3f758|+0x0058|+011: 0x00007fbff7800000  <- here
              0x7ffff7f3f760|+0x0060|+012: 0x0000000000000001
              0x7ffff7f3f768|+0x0068|+013: 0x0000000000000000
              0x7ffff7f3f770|+0x0070|+014: 0x0000000000000000
              0x7ffff7f3f778|+0x0078|+015: 0x0000000000000000
        -------------------------- TLS --------------------------
              0x7ffff7f3f780|+0x0000|+000: 0x00007ffff7f3f780
              0x7ffff7f3f788|+0x0008|+001: 0x00007ffff7f40120
        """
        # LD_PRELOAD places the TLS block of the shim beyond the one of the executable on both variants of TLS,
        # so the TLS size of the executable is added to the range
        window = 32
        filepath = Path.get_filepath()
        if filepath is not None:
            elf = Elf.get_elf(filepath)
            if elf is not None and elf.is_valid():
                for phdr in elf.phdrs:
                    if phdr.p_type == Elf.Phdr.PT_TLS:
                        window += align(phdr.p_memsz, max(phdr.p_align, 1)) // runtime.current_arch.ptrsize
        with ContextManager.threads() as threads:
            for _thread in threads:
                tls = runtime.current_arch.get_tls()
                if tls is None:
                    continue
                for i in sorted(range(-window, window + 1), key=abs):
                    offset = runtime.current_arch.ptrsize * i
                    val = read_int_from_memory(tls + offset, safe=True)
                    if not val or val & get_pagesize_mask_low():
                        continue
                    if self.get_alloc_classes_offset(val) is None:
                        continue
                    return offset
        return None

    def get_thread_alloc_list(self, all_thread=False):
        if all_thread:
            # traverse all threads
            thread_allocs = []
            with ContextManager.threads() as threads:
                for thread in threads:
                    thread_alloc = self.get_current_thread_alloc()
                    if thread_alloc:
                        thread_allocs.append((thread.num, thread_alloc))
            return thread_allocs
        else:
            thread_alloc = self.get_current_thread_alloc()
            if thread_alloc:
                return [(gdb.selected_thread().num, thread_alloc)]
        return None

    @Cache.cache_this_session(cache_None=False)
    def initialize(self):
        ptrsize = runtime.current_arch.ptrsize
        try:
            self.NUM_SMALL_SIZECLASSES = AddressUtil.parse_address('snmalloc::NUM_SMALL_SIZECLASSES')
        except gdb.error:
            self.NUM_SMALL_SIZECLASSES = 43
            if ptrsize == 4:
                self.NUM_SMALL_SIZECLASSES = 47

        try:
            self.INTERMEDIATE_BITS = AddressUtil.parse_address('snmalloc::INTERMEDIATE_BITS')
        except gdb.error:
            self.INTERMEDIATE_BITS = 2 # hardcoded value

        try:
            self.MIN_ALLOC_BITS = AddressUtil.parse_address('snmalloc::MIN_ALLOC_STEP_BITS')
        except gdb.error:
            self.MIN_ALLOC_BITS = ptrsize.bit_length()

        """
        gef> dt 'snmalloc::Alloc'
        struct snmalloc::Allocator<...> {
            /* offset | size   */
            /* 0x0000 | 0x0158 */    struct snmalloc::FastFreeLists snmalloc::FastFreeLists; // = 43 * 8 bytes
            /* 0x0158 | 0x0018 */    class snmalloc::Pooled<...> snmalloc::Pooled<...>;
            /* 0x0170 | 0x1a10 */    struct snmalloc::RemoteDeallocCache<...> remote_dealloc_cache;
            /* 0x1b80 | 0x0408 */    struct snmalloc::Allocator<...>::SlabMetadataCache [43] alloc_classes; // 43 * 0x18 bytes
            /* 0x1f88 | 0x0010 */    class snmalloc::SeqSet<...> laden;
            /* 0x1f98 | 0x0028 */    class snmalloc::LocalEntropy entropy;
            /* 0x2000 | 0x0100 */    std::conditional_t remote_alloc;
            /* 0x2100 | 0x0240 */    std::conditional_t backend_state;
            /* 0x2340 | 0x0018 */    class snmalloc::Ticker<...> ticker;
        } // total: 0x2400 bytes
        gef>
        """

        self.check_client = None
        try:
            self.offset_alloc_classes = AddressUtil.parse_address("&((('snmalloc::Alloc'*)0)->alloc_classes)")
        except gdb.error:
            thread_alloc = self.get_current_thread_alloc()
            if not thread_alloc:
                thread_allocs = self.get_thread_alloc_list(all_thread=True)
                if not thread_allocs:
                    return False
                thread_num, thread_alloc = thread_allocs[0]
            self.offset_alloc_classes = self.get_alloc_classes_offset(thread_alloc)
            if self.offset_alloc_classes is None:
                return False
            # 25b0d609 (2026-05-01, 0.7.5~) added a size class, so count the SlabMetadataCache entries
            # up to laden, which is also a SeqSet. The next one is LocalEntropy and fails.
            for count in range(0x100):
                entry = thread_alloc + self.offset_alloc_classes + 3 * ptrsize * count
                _, error = self.parse_double_link_list(entry)
                if error:
                    break
            self.NUM_SMALL_SIZECLASSES = count - 1
            # SNMALLOC_CHECK_CLIENT makes freelist::Iter {prev, curr, key_tweak}, whose prev is a signed value
            # that is neither 0 nor a pointer like the head of a plain list
            self.check_client = False
            for i in range(self.NUM_SMALL_SIZECLASSES):
                value = read_int_from_memory(thread_alloc + ptrsize * i, safe=True)
                if value and not is_valid_addr(value):
                    self.check_client = True
                    break

        try:
            self.offset_laden = AddressUtil.parse_address("&((('snmalloc::Alloc'*)0)->laden)")
        except gdb.error:
            self.offset_laden = self.offset_alloc_classes + 3 * ptrsize * self.NUM_SMALL_SIZECLASSES

        try:
            self.offset_remote_alloc = AddressUtil.parse_address("&((('snmalloc::Alloc'*)0)->remote_alloc)")
        except gdb.error:
            self.offset_remote_alloc = (self.offset_laden + 2 * ptrsize + 40 + 255) & ~255

        # SNMALLOC_CHECK_CLIENT encodes the free lists by `next ^ key.key_next ^ key_tweak`, and freelist::Builder
        # of a slab has two queues (random_preserve)
        if self.check_client is None:
            try:
                sizeof_fast_free_lists = AddressUtil.parse_address("sizeof('snmalloc::FastFreeLists')")
                self.check_client = sizeof_fast_free_lists == 3 * ptrsize * self.NUM_SMALL_SIZECLASSES
            except gdb.error:
                self.check_client = False
        self.key_root = self.get_key_next("'snmalloc::freelist::Object::key_root'")
        self.key_global = self.get_key_next("'snmalloc::RemoteAllocator::key_global'")
        if self.check_client and None in (self.key_root, self.key_global):
            self.quiet_err("Could not find the keys of SNMALLOC_CHECK_CLIENT (stripped?)")
            return False
        return True

    def get_key_next(self, name):
        # FreeListKey {key1, key2, key_next}
        address = Symbol.resolve_address(name)
        if address is None:
            return None
        return read_int_from_memory(address + runtime.current_arch.ptrsize * 2, safe=True)

    @Cache.cache_this_session
    def class_to_size(self, cl):

        def from_exp_mant(m_e, MANTISSA_BITS, LOW_BITS):
            if MANTISSA_BITS > 0:
                m_e = m_e + 1
                MANTISSA_MASK = (1 << MANTISSA_BITS) - 1
                m = m_e & MANTISSA_MASK
                e = m_e >> MANTISSA_BITS
                if e == 0:
                    b = 0
                else:
                    b = 1
                shifted_e = e - b
                extended_m = (m + (b << MANTISSA_BITS))
                return extended_m << (shifted_e + LOW_BITS)
            else:
                return 1 << (m_e + LOW_BITS)

        return from_exp_mant(cl, self.INTERMEDIATE_BITS, self.MIN_ALLOC_BITS)

    def parse_single_link_list(self, head, end=None, key=0):
        """Return the single linked list (including the head) and error message.
        `key` is XORed to decode each next (SNMALLOC_CHECK_CLIENT)."""
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        # traverse next
        cur = head
        seen = []
        seen_addresses = set()
        while True:
            if cur == 0:
                seen.append(cur)
                break
            if not is_valid_addr(cur):
                seen.append(cur)
                return seen, Color.colorify("(corrupted)", corrupted_msg_color)
            if cur in seen_addresses:
                seen.append(cur)
                return seen, Color.colorify("(loop detected)", corrupted_msg_color)
            seen.append(cur)
            seen_addresses.add(cur)
            if cur == end:
                seen.append(0)
                break
            next_cur = read_int_from_memory(cur, safe=True)
            if next_cur is None:
                return seen, Color.colorify("(corrupted)", corrupted_msg_color)
            cur = next_cur ^ key
        return seen, None

    def parse_double_link_list(self, head):
        """Return the double linked list (excluding the head) and error message."""
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        seen = []
        seen_addresses = set()
        cur = read_int_from_memory(head, safe=True)
        tail = read_int_from_memory(head + runtime.current_arch.ptrsize, safe=True)
        if cur is None or tail is None:
            return seen, Color.colorify("(corrupted @ {:#x})".format(head), corrupted_msg_color)

        prev = head
        while cur != head:
            if not cur or not is_valid_addr(cur):
                return seen, Color.colorify("(corrupted @ {:#x})".format(cur), corrupted_msg_color)
            if cur in seen_addresses:
                return seen, Color.colorify("(loop detected @ {:#x})".format(cur), corrupted_msg_color)
            next_cur = read_int_from_memory(cur, safe=True)
            p = read_int_from_memory(cur + runtime.current_arch.ptrsize, safe=True)
            if next_cur is None or p is None:
                return seen, Color.colorify("(corrupted @ {:#x})".format(cur), corrupted_msg_color)
            seen.append(cur)
            seen_addresses.add(cur)
            if p != prev:
                return seen, Color.colorify("(corrupted: invalid prev @ {:#x})".format(cur), corrupted_msg_color)
            prev = cur
            cur = next_cur

        if tail != prev:
            return seen, Color.colorify("(corrupted: invalid prev @ {:#x})".format(head), corrupted_msg_color)
        return seen, None

    def dump_small_fast(self, thread_alloc):
        """
        gef> dt snmalloc::FastFreeLists
        struct snmalloc::FastFreeLists {
            /* offset | size   */
            /* 0x0000 | 0x0158 */    class snmalloc::freelist::Iter<...> [43] small_fast_free_lists; // -> freed chunk
        } // total: 0x158 bytes
        gef>
        """

        self.out.append(titlify("FastFreeLists.small_fast_free_lists[{:d}] @ {:#x}".format(
            self.NUM_SMALL_SIZECLASSES,
            thread_alloc,
        )))

        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        # traverse small_fast_free_lists[0-N]
        printed_flag = False
        for i in range(self.NUM_SMALL_SIZECLASSES):
            if self.check_client:
                # Iter {prev, curr, key_tweak}
                free_list_i = thread_alloc + runtime.current_arch.ptrsize * 3 * i
                head = read_int_from_memory(free_list_i + runtime.current_arch.ptrsize)
                key = self.key_root ^ read_int_from_memory(free_list_i + runtime.current_arch.ptrsize * 2)
            else:
                free_list_i = thread_alloc + runtime.current_arch.ptrsize * i
                head = read_int_from_memory(free_list_i)
                key = 0
            free_list, error = self.parse_single_link_list(head, key=key)

            # skip if empty
            if not self.args.verbose:
                if len(free_list) == 1 and free_list[0] == 0:
                    continue

            # print
            self.out.append("small_fast_free_lists[{:d}, size={:s}] @ {!s}:".format(
                i,
                Color.colorify_hex(self.class_to_size(i), Config.get("theme.heap_chunk_size")),
                ProcessMap.lookup(free_list_i),
            ))
            for i, chunk in enumerate(free_list):
                chunk_str = Color.colorify_hex(chunk, freed_address_color)

                # skip if empty
                if not self.args.verbose:
                    if 4 <= i < len(free_list) - 5:
                        if i == 4:
                            self.out.append(" ...")
                        continue

                if i < len(free_list) - 1:
                    self.out.append(" -> {:s}".format(chunk_str))
                elif error:
                    self.out.append(" -> {:s} {:s}".format(chunk_str, error))
                else:
                    self.out.append(" -> {:s} (num: {:#x})".format(chunk_str, len(free_list) - 1))

            printed_flag = True

        if printed_flag is False:
            self.out.append("Nothing to dump")
        return

    def dump_slab_meta(self, slab_meta, cl):
        """
        gef> dt 'snmalloc::FrontendSlabMetadata<snmalloc::DefaultSlabMetadata<snmalloc::NoClientMetaDataProvider>, \\
        snmalloc::NoClientMetaDataProvider>'
        struct snmalloc::FrontendSlabMetadata<...> {
            /* offset | size   */
            /* 0x0000 | 0x0001 */    class snmalloc::FrontendSlabMetadata_Trait snmalloc::FrontendSlabMetadata_Trait;
            /* 0x0000 | 0x0010 */    class snmalloc::SeqSet<...>::Node node;
            /* 0x0010 | 0x0018 */    class snmalloc::freelist::Builder<...> free_queue; // -> freed chunk
            /* 0x0022 | 0x0002 */    uint16_t needed_;
            /* 0x0024 | 0x0001 */    bool sleeping_;
            /* 0x0025 | 0x0001 */    bool large_;
            /* 0x0000 | 0x0001 */    snmalloc::NoClientMetaDataProvider::StorageType client_meta_;
        } // total: 0x28 bytes
        gef>

        gef> dt 'snmalloc::freelist::Builder<false, false, snmalloc::capptr::bound<(snmalloc::capptr::dimension::Spatial)0, \\
        (snmalloc::capptr::dimension::AddressSpaceControl)0, (snmalloc::capptr::dimension::Wildness)1>, \\
        snmalloc::capptr::bound<(snmalloc::capptr::dimension::Spatial)0, (snmalloc::capptr::dimension::AddressSpaceControl)0, \\
        (snmalloc::capptr::dimension::Wildness)0> >'
        struct snmalloc::freelist::Builder<...> {
            /* offset | size   */
            /*        | 0x0008 */    const size_t LENGTH;
            /* 0x0000 | 0x0008 */    snmalloc::stl::Array head;
            /* 0x0008 | 0x0008 */    snmalloc::stl::Array end;
            /* 0x0010 | 0x0001 */    snmalloc::stl::Array length;
        } // total: 0x18 bytes
        gef>
        """

        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        ptrsize = runtime.current_arch.ptrsize
        if self.check_client:
            # Builder<true, true> has head[2], end[2] and length[2]
            queue_count = 2
            # FrontendSlabMetadata::as_key_tweak() is `this / alignof(FrontendSlabMetadata)`
            key = self.key_root ^ (slab_meta // ptrsize)
        else:
            queue_count = 1
            key = 0
        offset_free_queue = 2 * ptrsize
        offset_needed_ = offset_free_queue + queue_count * (2 * ptrsize + 2)
        offset_sleeping_ = offset_needed_ + 2
        offset_large_ = offset_needed_ + 3

        needed_ = read_int16_from_memory(slab_meta + offset_needed_)
        sleeping_ = read_int8_from_memory(slab_meta + offset_sleeping_)
        large_ = read_int8_from_memory(slab_meta + offset_large_)

        free_queue = slab_meta + offset_free_queue
        free_lists = []
        # The head of a large allocation is the allocation itself (initialise_large), not a free object
        if not large_:
            for i in range(queue_count):
                # the head is encoded as well as the next of each object
                head = read_int_from_memory(free_queue + ptrsize * i) ^ key
                end = read_int_from_memory(free_queue + ptrsize * (queue_count + i))
                # end points to the head when the queue is empty, and the stale head points to a used object
                if end == free_queue + ptrsize * i:
                    continue
                free_lists.append(self.parse_single_link_list(head, end, key))

        # skip if empty
        if not free_lists:
            if not self.args.verbose:
                return False
            free_lists.append(([0], None))

        if cl is None:
            cl_msg = "???"
        else:
            cl_msg = Color.colorify_hex(self.class_to_size(cl), Config.get("theme.heap_chunk_size"))
        is_laden = cl is None

        # print
        self.out.append("free_queue[size={:s}, needed_={:#x}, sleeping_={:#x}, large_={:#x}] @ {!s}:".format(
            cl_msg, needed_, sleeping_, large_, ProcessMap.lookup(free_queue),
        ))
        for free_list, error in free_lists:
            for i, chunk in enumerate(free_list):
                if is_laden:
                    chunk_str = hex(chunk)
                else:
                    chunk_str = Color.colorify_hex(chunk, freed_address_color)

                # skip if empty
                if not self.args.verbose:
                    if 4 <= i < len(free_list) - 5:
                        if i == 4:
                            self.out.append(" ...")
                        continue

                if i < len(free_list) - 1:
                    self.out.append(" -> {:s}".format(chunk_str))
                elif error:
                    self.out.append(" -> {:s} {:s}".format(chunk_str, error))
                else:
                    self.out.append(" -> {:s} (num: {:#x})".format(chunk_str, len(free_list) - 1))
        return True

    def dump_alloc_classes(self, thread_alloc):
        """
        gef> dt 'struct snmalloc::Allocator<snmalloc::StandardConfigClientMeta<snmalloc::NoClientMetaDataProvider> >\\
        ::SlabMetadataCache'
        struct snmalloc::Allocator<...>::SlabMetadataCache {
            /* offset | size   */
            /* 0x0000 | 0x0010 */    class snmalloc::SeqSet<...> available; // -> struct snmalloc::FrontendSlabMetadata<...>
            /* 0x0010 | 0x0002 */    uint16_t unused;
            /* 0x0012 | 0x0002 */    uint16_t length;
        } // total: 0x18 bytes
        """

        self.out.append(titlify("alloc_classes (SlabMetadataCache[{:d}]) @ {:#x}".format(
            self.NUM_SMALL_SIZECLASSES,
            thread_alloc + self.offset_alloc_classes,
        )))

        offset_length = 2 * runtime.current_arch.ptrsize + 2
        sizeof_slab_meta = 3 * runtime.current_arch.ptrsize

        # traverse SlabMetadataCache[0-N]
        printed_flag = False
        for i in range(self.NUM_SMALL_SIZECLASSES):
            entry = thread_alloc + self.offset_alloc_classes + (sizeof_slab_meta * i)

            slab_meta_list, error = self.parse_double_link_list(entry)
            length = read_int16_from_memory(entry + offset_length)

            if not self.args.verbose:
                if slab_meta_list == [] and error is None:
                    if length == 0:
                        continue  # unused

            self.out.append("SlabMetadataCache[{:d}, size={:s}] @ {!s}: {:#x} slab(s)".format(
                i,
                Color.colorify_hex(self.class_to_size(i), Config.get("theme.heap_chunk_size")),
                ProcessMap.lookup(entry),
                length,
            ))

            # traverse SlabMetadataCache[i].available
            for slab_meta in slab_meta_list:
                try:
                    self.dump_slab_meta(slab_meta, cl=i)
                except gdb.MemoryError:
                    self.err_add_out("Cannot read slab metadata @ {:#x}".format(slab_meta))
                    break
            if error:
                self.err_add_out(error)

            printed_flag = True

        if printed_flag is False:
            self.out.append("Nothing to dump")
        return

    def dump_laden(self, thread_alloc):
        self.out.append(titlify("laden (SeqSet<BackendSlabMetadata>) @ {:#x}".format(
            thread_alloc + self.offset_laden,
        )))

        slab_meta_list, error = self.parse_double_link_list(thread_alloc + self.offset_laden)

        if not self.args.verbose:
            if slab_meta_list == [] and error is None:
                self.out.append("Nothing to dump")
                return

        printed_flag = False
        for slab_meta in slab_meta_list:
            try:
                printed_flag |= self.dump_slab_meta(slab_meta, cl=None)
            except gdb.MemoryError:
                self.err_add_out("Cannot read slab metadata @ {:#x}".format(slab_meta))
                printed_flag = True
                break
        if error:
            self.err_add_out(error)

        if printed_flag is False and error is None:
            self.out.append("Nothing to dump")
        return

    def dump_remote_alloc(self, thread_alloc):
        """
        struct snmalloc::RemoteAllocator {
            /* offset | size   */
            /*        | 0x0018 */    struct snmalloc::FreeListKey key_global; // static
            /* 0x0000 | 0x0100 */    struct snmalloc::FreeListMPSCQ<snmalloc::RemoteAllocator::key_global, 0> list;
        } // total: 0x100 bytes
        gef>

        gef> dt 'snmalloc::FreeListMPSCQ<snmalloc::RemoteAllocator::key_global, 0>'
        struct snmalloc::FreeListMPSCQ<snmalloc::RemoteAllocator::key_global, 0> {
            /* offset | size   */
            /* 0x0000 | 0x0008 */    snmalloc::freelist::AtomicQueuePtr back;
            /* 0x0040 | 0x0008 */    snmalloc::freelist::AtomicQueuePtr front;
        } // total: 0x100 bytes
        gef>
        """

        self.out.append(titlify("remote_alloc (RemoteAllocator) @ {:#x}".format(
            thread_alloc + self.offset_remote_alloc,
        )))

        offset_front = 0x40
        remote_alloc = thread_alloc + self.offset_remote_alloc
        tail = read_int_from_memory(remote_alloc, safe=True)
        head = read_int_from_memory(remote_alloc + offset_front, safe=True)
        if head is None or tail is None:
            self.err_add_out("Cannot read remote queue @ {:#x}".format(remote_alloc))
            return
        if not head and not tail:
            self.out.append("Nothing to dump")
            return
        if not head or not tail:
            self.warn_add_out("Remote queue update in progress")
            return

        # FreeListMPSCQ<key_global, 0> has no key tweak
        if self.check_client:
            key = self.key_global
        else:
            key = 0
        obj_list, error = self.parse_single_link_list(head, end=tail, key=key)
        for obj in obj_list:
            if not obj:
                continue
            self.out.append(" -> Message link @ {:#x}".format(obj))
            if obj == tail:
                self.out[-1] += " (retained tail)"
        if error:
            self.err_add_out(error)
        elif tail not in obj_list:
            self.warn_add_out("Remote queue update in progress or truncated")
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        self.out = []
        if not self.initialize():
            self.quiet_err("Could not find snmalloc allocator layout")
            return

        # get thread_alloc
        self.thread_alloc_list = self.get_thread_alloc_list(args.all)
        if not self.thread_alloc_list:
            self.quiet_err("Could not find snmalloc::ThreadAlloc::alloc")
            return

        # dump
        for th_num, thread_alloc in self.thread_alloc_list:
            self.out.append(titlify("ThreadAlloc @ {:#x} (Thread Id:{:d})".format(
                thread_alloc, th_num,
            ), color="bold", msg_color="bold"))
            self.dump_small_fast(thread_alloc) # FastFreeLists
            self.dump_alloc_classes(thread_alloc) # SlabMetadataCache
            if self.args.laden:
                self.dump_laden(thread_alloc) # SeqSet<BackendSlabMetadata>
            if self.args.remote:
                self.dump_remote_alloc(thread_alloc) # RemoteAllocator

        # print
        self.print_output()
        return



@register_command
class ScallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """scalloc heap free-list viewer."""

    _cmdline_ = "scalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--object_space", type=AddressUtil.parse_address,
                        help="use specific address for object_space.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified scalloc structure:",
        "",
        "+-Arena(object_space)-+",
        '| name_               |--->"object"',
        "| start_              |------+",
        "| end_                |------|---->Span[N]",
        "| len_                |      |",
        "| current_            |------|---->Span[i]",
        "+---------------------+      |",
        "                             |",
        "  +--------------------------+",
        "  v",
        "+-Span[0]-------------+  (+0x200000)   +-Span[1]-------------+  (+0x200000) ...",
        "| span_link_          |                | span_link_          |",
        "| owner_              |                | owner_              |",
        "| epoch_              |                | epoch_              |",
        "| size_class_         |                | size_class_         |",
        "| local_free_list_    |-----+          | local_free_list_    |-----+",
        "| remote_free_list_   |--+  |          | remote_free_list_   |--+  |",
        "+---------------------+  |  |          +---------------------+  |  |",
        "                         |  |                                   |  |",
        "   +---------------------+  |             +---------------------+  |",
        "   |                        |             |                        |",
        "   |  +---------------------+             |  +---------------------+",
        "   |  |                                   |  |",
        "   |  |  +-object-+   +-object-+          |  |  +-object-+   +-object-+",
        "   |  +->| next   |-->| next   |-->...    |  +->| next   |-->| next   |-->...",
        "   |     +--------+   +--------+          |     +--------+   +--------+",
        "   |                                      |",
        "   |     +-object-+   +-object-+          |     +-object-+   +-object-+",
        "   +---->| next   |-->| next   |-->...    +---->| next   |-->| next   |-->...",
        "         +--------+   +--------+                +--------+   +--------+",
        "",
        "* `object_space` is used as the default arena pointer.",
        "* Spans are walked from `Arena.start_` to `Arena.current_` by `kVirtualSpanSize`, not by `span_link_`.",
        "* Spans in `span_pool` are shown without their stale free-lists.",
        "* `size_class_` is converted to object size and capacity by fixed tables.",
        "* `local_free_list_.list_` points to the local free-list.",
        "* `local_free_list_.bump_pointer_` points to the next unused object area (top).",
        "* `remote_free_list_.top_` is a tagged 64-bit value with a 48-bit pointer and a 16-bit tag.",
        "* Pointers must fit in 48 bits (with bit 47 sign-extended on 64-bit targets).",
        "* Upstream scalloc targets x86-64; other architectures require a compatible allocator port.",
        "* Layouts use debug types when available, otherwise the upstream field order and target pointer size.",
    ])

    def initialize(self):
        ptr = runtime.current_arch.ptrsize
        self.arena_offsets = {}
        for member, offset in (
            ("name_", 0), ("start_", ptr), ("end_", ptr * 2),
            ("len_", ptr * 3), ("current_", 0x40)
        ):
            actual = GefUtil.member_offset("scalloc::Arena", member)
            if actual is None:
                self.arena_offsets[member] = offset
            else:
                self.arena_offsets[member] = actual

        self.span_offsets = {}
        for member, offset in (
            ("span_link_", 0), ("owner_", ptr * 2), ("epoch_", ptr * 2 + 8),
            ("size_class_", ptr * 2 + 12), ("local_free_list_", ptr * 2 + 24),
            ("remote_free_list_", ptr * 4 + 32)
        ):
            actual = GefUtil.member_offset("scalloc::Span", member)
            if actual is None:
                self.span_offsets[member] = offset
            else:
                self.span_offsets[member] = actual

        self.freelist_offsets = {}
        for member, offset in (("list_", 0), ("bump_pointer_", ptr), ("len_", ptr * 2), ("increment_", ptr * 2 + 4)):
            actual = GefUtil.member_offset("scalloc::IncrementalFreeList", member)
            if actual is None:
                self.freelist_offsets[member] = offset
            else:
                self.freelist_offsets[member] = actual

        self.span_pool_offsets = {}
        for member, offset in (("limit_", 4), ("spans_", 0x40)):
            actual = GefUtil.member_offset("scalloc::SpanPool", member)
            if actual is None:
                self.span_pool_offsets[member] = offset
            else:
                self.span_pool_offsets[member] = actual
        return

    def class_to_objects(self, cl):
        # number of objects in each span
        class_to_objects_list = [
            0x0, 0x7f8, 0x3fc, 0x2a8, 0x1fe, 0x198, 0x154, 0x123,
            0xff, 0xe2, 0xcc, 0xb9, 0xaa, 0x9c, 0x91, 0x88,
            0x7f, 0x40, 0x40, 0x40, 0x20, 0x20, 0x10, 0x10,
            0x10, 0x8, 0x4, 0x2, 0x1,
        ]
        assert 0 <= cl < len(class_to_objects_list)
        return class_to_objects_list[cl]

    def class_to_size(self, cl):
        class_to_size_list = [
            0x0, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
            0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
            0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000,
            0x10000, 0x20000, 0x40000, 0x80000, 0x100000,
        ]
        assert 0 <= cl < len(class_to_size_list)
        return class_to_size_list[cl]

    def read_arena(self, addr, arena_name):
        if addr is None:
            return None
        """
        class Arena {
            const char* name_;
            uintptr_t start_;
            uintptr_t end_;
            uintptr_t len_;
            UNUSED uint8_t pad[64 - ((sizeof(name_) + sizeof(start_) + sizeof(end_) + sizeof(len_)) % 64)];
            std::atomic<uintptr_t> current_;
            UNUSED uint8_t pad2_[64  - ((sizeof(current_)) % 64)];
        }
        """
        dic = {}
        dic["addr"] = addr
        dic["name"] = arena_name
        dic["name_"] = read_cstring_from_memory(read_int_from_memory(addr + self.arena_offsets["name_"]))
        dic["start"] = read_int_from_memory(addr + self.arena_offsets["start_"])
        dic["end"] = read_int_from_memory(addr + self.arena_offsets["end_"])
        dic["len"] = read_int_from_memory(addr + self.arena_offsets["len_"])
        dic["current"] = read_int_from_memory(addr + self.arena_offsets["current_"])
        arena = GefUtil.dict_to_namedtuple("Arena", dic)
        return arena

    def get_object_space_heuristic(self):
        ptr = runtime.current_arch.ptrsize
        offsets = {name: offset // ptr for name, offset in self.arena_offsets.items()}
        maps = ProcessMap.get_process_maps()
        for m in maps:
            if not m.is_readable() or not m.is_writable():
                continue
            if m.size > 0x100_0000: # heuristic
                continue
            values = read_memory(m.page_start, m.size, safe=True)
            if values is None:
                continue
            values = slice_unpack(values, ptr)
            for i in range(len(values) - max(offsets.values())):
                start = values[i + offsets["start_"]]
                end = values[i + offsets["end_"]]
                len_ = values[i + offsets["len_"]]
                current = values[i + offsets["current_"]]
                if not start or end <= start or end - start != len_:
                    continue
                if not start <= current <= end or (current - start) % 0x20_0000:
                    continue
                v = values[i + offsets["name_"]]
                if not v or not is_valid_addr(v):
                    continue
                if read_cstring_from_memory(v, max_length=7, safe=True) != "object":
                    continue
                if not is_valid_addr(start) or not is_valid_addr(end - 1):
                    continue
                return m.page_start + i * ptr
        return None

    def get_object_space(self):
        object_space = None

        # use specific address
        if self.args.object_space is not None:
            object_space = self.args.object_space

        ## use symbol
        if object_space is None:
            object_space = Symbol.resolve_address("_ZN7scalloc12object_spaceE")

        # heuristic search
        if object_space is None:
            object_space = self.get_object_space_heuristic()

        object_space = self.read_arena(object_space, "object_space")
        return object_space

    def decode_top(self, raw):
        kValueBits = 48
        kValueMask = (1 << kValueBits) - 1
        kPointerMask = (1 << (runtime.current_arch.ptrsize * 8)) - 1
        kExtendMask = kPointerMask & ~kValueMask
        return ((raw & kValueMask) | (((raw >> (kValueBits - 1)) & 0x1) * kExtendMask)) & kPointerMask

    def read_span(self, addr):
        """
        class Span {
            DoubleListNode {
                DoubleListNode* next_;
                DoubleListNode* prev_;
            } span_link_;
            AtomicCoreID owner_;
            std::atomic<int32_t> epoch_;
            int32_t size_class_;
            UNUSED char padding_[8];
            IncrementalFreeList {
                void* list_;         // Incremental free list.
                intptr_t bump_pointer_;
                int32_t len_;        // Number of free objects.
                int32_t increment_;  // Size of an object.
            } local_free_list_;
            RemoteFreeList {
                AtomicTaggedValue<void*> top_;
                int8_t pad_[64 - (sizeof(top_) % 64)];
            } remote_free_list_;
        }
        """
        link = addr + self.span_offsets["span_link_"]
        local = addr + self.span_offsets["local_free_list_"]
        dic = {}
        dic["addr"] = addr
        dic["next"] = read_int_from_memory(link)
        dic["prev"] = read_int_from_memory(link + runtime.current_arch.ptrsize)
        dic["owner"] = read_int64_from_memory(addr + self.span_offsets["owner_"])
        dic["epoch"] = read_int32_from_memory(addr + self.span_offsets["epoch_"])
        dic["size_class"] = read_int32_from_memory(addr + self.span_offsets["size_class_"], signed=True)
        dic["object_num"] = self.class_to_objects(dic["size_class"]) # number of objects in each span
        dic["object_size"] = self.class_to_size(dic["size_class"])
        dic["freelist_addr"] = local + self.freelist_offsets["list_"]
        dic["freelist"] = read_int_from_memory(dic["freelist_addr"])
        dic["bump_pointer"] = read_int_from_memory(local + self.freelist_offsets["bump_pointer_"])
        dic["freelist_len"] = read_int32_from_memory(local + self.freelist_offsets["len_"])
        dic["freelist_increment"] = read_int32_from_memory(local + self.freelist_offsets["increment_"])
        dic["top_addr"] = addr + self.span_offsets["remote_free_list_"]
        dic["top"] = read_int64_from_memory(dic["top_addr"])
        dic["top_decoded"] = self.decode_top(dic["top"])
        span = GefUtil.dict_to_namedtuple("Span", dic)
        return span

    def dump_freelist(self, head):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        cur = head
        cnt = 0
        seen = set()
        while True:
            if cur in seen:
                self.out.append(" -> {:s}".format(Color.colorify("loop detected", corrupted_msg_color)))
                break
            seen.add(cur)
            if cur == 0 and cnt > 0:
                self.out.append(" -> {:s} (num: {:#x})".format(Color.colorify_hex(cur, freed_address_color), cnt))
            else:
                self.out.append(" -> {:s}".format(Color.colorify_hex(cur, freed_address_color)))
            if cur == 0:
                break
            try:
                cur = read_int_from_memory(cur)
            except gdb.MemoryError:
                self.out.append(" -> {:s}".format(Color.colorify("corrupted: invalid address", corrupted_msg_color)))
                break
            cnt += 1
        return cnt

    def dump_spans(self, arena):
        self.out.append(titlify("Arena ({:s}) @{:#x}".format(arena.name, arena.addr)))
        # the arena is zero until ScallocInit() runs
        if arena.start == 0:
            self.out.append("{:s} is not initialized.".format(arena.name))
            return None
        if arena.name_ != "object":
            self.err_add_out("Not object_space at {:#x} (name_: {!s})".format(arena.addr, arena.name_))
            return None
        if (
            not arena.start <= arena.current <= arena.end or arena.end - arena.start != arena.len
            or (arena.current - arena.start) % 0x20_0000
        ):
            self.err_add_out("Corrupted Arena at {:#x}".format(arena.addr))
            return None

        # A span whose objects are all freed is pushed to a stack of span_pool, which links the spans by the first word.
        # The header keeps the old lists (and the pages after it may be released), so they are not walked.
        # The Full bit of epoch_ cannot tell such spans, since it is also left on the reused hot spans.
        pooled = set()
        span_pool = Symbol.resolve_address("_ZN7scalloc9span_poolE")
        if span_pool is not None:
            try:
                limit = read_int32_from_memory(span_pool + self.span_pool_offsets["limit_"])
                for slot in range(13): # kSizeClassSlots
                    backends = read_int_from_memory(span_pool + self.span_pool_offsets["spans_"] + slot * runtime.current_arch.ptrsize)
                    for i in range(limit):
                        current = self.decode_top(read_int64_from_memory(backends + i * 0x40)) # sizeof(Stack<64>)
                        while arena.start <= current < arena.current and current not in pooled:
                            pooled.add(current)
                            current = read_int_from_memory(current)
            except gdb.MemoryError:
                self.err_add_out("Cannot read span_pool at {:#x}".format(span_pool))

        current = arena.start
        span = None
        while current < arena.current:
            try:
                span = self.read_span(current)
            except (gdb.MemoryError, AssertionError):
                self.err_add_out("Corrupted span at {:#x}".format(current))
                break
            if span.addr in pooled:
                self.out.append(titlify("Span @{:#x} (size: {:#x}, in span_pool)".format(span.addr, span.object_size)))
            elif span.object_size != 0:
                self.out.append(titlify("Span @{:#x} (size: {:#x}, capacity: {:#x}, available: {:#x})".format(
                    span.addr, span.object_size, span.object_num, span.freelist_len,
                )))
                self.out.append("freelist @ {!s}:".format(ProcessMap.lookup(span.freelist_addr)))
                cnt = self.dump_freelist(span.freelist)
                self.out.append("bump_pointer: {!s} (num: {:#x})".format(
                    ProcessMap.lookup(span.bump_pointer),
                    span.freelist_len - cnt,
                ))
                self.out.append("remote freelist @ {!s}:".format(ProcessMap.lookup(span.top_addr)))
                self.dump_freelist(span.top_decoded)
            current += 0x20_0000 # kVirtualSpanSize
        return span

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_64",))
    def do_invoke(self, args):
        if args.object_space is not None and not is_valid_addr(args.object_space):
            err("Cannot read object_space at {:#x}".format(args.object_space))
            return
        self.initialize()
        try:
            object_space = self.get_object_space()
        except gdb.MemoryError:
            if args.object_space is None:
                err("Cannot read object_space")
            else:
                err("Cannot read object_space at {:#x}".format(args.object_space))
            return
        if object_space is None:
            err("Could not find object_space")
            return

        self.out = []
        self.dump_spans(object_space)
        self.print_output()
        return



@register_command
class SsmallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """SSMalloc heap free-list viewer (x64 only)."""

    _cmdline_ = "ssmalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--local_heap", type=AddressUtil.parse_address,
                        help="use specific address for local_heap.")
    parser.add_argument("--global_pool", type=AddressUtil.parse_address,
                        help="use specific address for global_pool.")
    parser.add_argument("-a", "--all", action="store_true", help="dump all local_heap.")
    parser.add_argument("-g", "--global", dest="global_pool_queue", action="store_true",
                        help="dump global_pool queues.")
    parser.add_argument("--global-only", action="store_true", help="dump only global_pool queues without inspecting TLS.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display also empty freelists.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified SSMalloc structure:",
        "",
        "+-lheap_t(local heap)------------------+",
        "| free_head (completely free dchunks)  |------> dchunk_t --> dchunk_t --> ...",
        "| foreground[] (active dchunk)         |---+",
        "| background[] (non-full dchunks)      |<--|--> dchunk_t <-> dchunk_t <-> ...",
        "| block_bufs[] (remote-free buffer)    |   |",
        "| need_gc[] (remote-free dchunks)      |   |",
        "+--------------------------------------+   |",
        "                                           |",
        "  +----------------------------------------+",
        "  |",
        "  v                                    [local free objects]",
        "+-dchunk_t-------------+               +-object-+  +-object-+",
        "| ...                  |       +------>| next   |->| next   |->...",
        "| size_cls             |       |       +--------+  +--------+",
        "| ...                  |       |",
        "| free_head            |-------+       [unused / bump area]",
        "| block_size           |               +-object-+  +-object-+",
        "| free_mem             |-------------->|        |  |        |...",
        "| remote_free_head     |-------+       +--------+  +--------+",
        "+----------------------+       |",
        "                               |       [remote free objects]",
        "                               |       +-object-+  +-object-+",
        "                               +------>| next   |->| next   |->...",
        "                                       +--------+  +--------+",
        "",
        "* `local_heap` is the per-thread entry point.",
        "* `lheap_t.free_head` is completely free chunks kept by the local heap.",
        "* `lheap_t.foreground[size_cls]` points to the active `dchunk_t` for that size class.",
        "* `lheap_t.background[size_cls]` is a doubly linked list of non-full dchunks.",
        "* `dchunk_t.free_head` is locally freed objects.",
        "* Allocation from a `dchunk_t` pops `free_head` first; if it is empty, allocation advances `free_mem`.",
    ])

    # SSMalloc/include-x86_64/cpu.h
    PAGE_SIZE = 0x1000
    CHUNK_DATA_SIZE = 0x10 * PAGE_SIZE
    DEFAULT_BLOCK_CLASS = 100
    MAX_CORE_ID = 8
    BLOCK_BUF_CNT = 16
    #LARGE_CLASS = 100
    DUMMY_CLASS = 101
    #LARGE_OWNER = 0xdead
    ABA_ADDR_BIT = 48
    ABA_ADDR_MASK = (1 << ABA_ADDR_BIT) - 1

    # queue.h / double-list.h derived sizes on x86_64
    #sizeof_linked_list_elem = 0x18
    sizeof_linked_list = 0x10
    #sizeof_seq_queue = 0x8
    sizeof_queue = 0x40
    sizeof_obj_buf = 0x20
    sizeof_dchunk = 0x100
    CHUNK_SIZE = CHUNK_DATA_SIZE + sizeof_dchunk
    MAX_FREE_CHUNK = (4 * 0x100000) // CHUNK_SIZE

    # dchunk_t offsets
    offset_dchunk_next = 0x8
    offset_dchunk_prev = 0x10
    offset_dchunk_numa_node = 0x18
    offset_dchunk_owner = 0x40
    offset_dchunk_size_cls = 0x48
    offset_dchunk_state = 0x80
    offset_dchunk_free_blk_cnt = 0x84
    offset_dchunk_blk_cnt = 0x88
    offset_dchunk_free_head = 0x90
    offset_dchunk_block_size = 0x98
    offset_dchunk_free_mem = 0xa0
    offset_dchunk_remote_free_head = 0xc0

    # lheap_t offsets
    offset_lheap_numa_node = 0x18
    offset_lheap_free_head = 0x20
    offset_lheap_free_cnt = 0x28
    offset_lheap_foreground = 0x30
    offset_lheap_background = 0x350
    offset_lheap_dummy_chunk = 0x9c0
    offset_lheap_block_bufs = 0xac0
    offset_lheap_need_gc = 0xcc0

    # obj_buf_t offsets
    offset_obj_buf_dc = 0x0
    offset_obj_buf_first = 0x8
    offset_obj_buf_free_head = 0x10
    offset_obj_buf_count = 0x18

    # gpool_t offsets, pthread_mutex_t is 0x28 bytes on Linux/x86_64 glibc
    offset_gpool_pool_start = 0x28
    offset_gpool_pool_end = 0x30
    offset_gpool_free_start = 0x38
    offset_gpool_free_dc_head = 0x40
    offset_gpool_free_lh_head = 0x240
    offset_gpool_released_dc_head = 0x440

    state_names = {
        0: "FOREGROUND",
        1: "BACKGROUND",
        2: "FULL",
    }

    def initialize(self, global_only=False):
        for name, value in vars(type(self)).items():
            if name.startswith(("offset_", "sizeof_")) or name in ("DEFAULT_BLOCK_CLASS", "MAX_CORE_ID", "BLOCK_BUF_CNT"):
                setattr(self, name, value)

        # The typedef names such as LinkedList and Queue may be found in another objfile (e.g., the main executable),
        # so the sizes come from the structs and the element types of the arrays.
        if global_only:
            structures = {"gpool": "gpool_s"}
            sizes = {}
        else:
            structures = {"dchunk": "dchunk_s", "lheap": "lheap_s", "obj_buf": "obj_buf_s"}
            sizes = {"sizeof_dchunk": "dchunk_s"}
        if global_only:
            queue_size = "sizeof_queue"
        else:
            queue_size = None
        arrays = [("MAX_CORE_ID", "gpool_s", "free_dc_head", queue_size)]
        if global_only:
            arrays += [
                ("MAX_CORE_ID", "gpool_s", "free_lh_head", "sizeof_queue"),
                ("MAX_CORE_ID", "gpool_s", "released_dc_head", "sizeof_queue"),
            ]
        else:
            arrays += [
                ("DEFAULT_BLOCK_CLASS", "lheap_s", "foreground", None),
                ("DEFAULT_BLOCK_CLASS", "lheap_s", "background", "sizeof_linked_list"),
                ("DEFAULT_BLOCK_CLASS", "lheap_s", "need_gc", "sizeof_queue"),
                ("BLOCK_BUF_CNT", "lheap_s", "block_bufs", "sizeof_obj_buf"),
            ]

        sources = []
        for prefix, type_name in structures.items():
            if GefUtil.cached_lookup_type("struct " + type_name) is None:
                sources.append(prefix + "=default")
                continue
            sources.append(prefix + "=DWARF")
            for name in vars(type(self)):
                if not name.startswith("offset_" + prefix + "_"):
                    continue
                member = name[len("offset_" + prefix + "_"):]
                if prefix == "dchunk" and member in ("next", "prev"):
                    member = "active_link." + member
                offset = GefUtil.offsetof(type_name, member)
                if offset is None:
                    self.err_add_out("Unsupported SSMalloc layout: {:s}.{:s}".format(type_name, member))
                    return False
                setattr(self, name, offset)

        for name, type_name in sizes.items():
            size = GefUtil.type_size("struct " + type_name)
            if size:
                setattr(self, name, size)
            if size:
                sources.append("{:s}={:s}".format(type_name, "DWARF"))
            else:
                sources.append("{:s}={:s}".format(type_name, "default"))
        resolved = {}
        for name, type_name, member, stride in arrays:
            field = GefUtil.lookup_field("struct " + type_name, member)
            if field is None:
                continue
            array_type = field.type.strip_typedefs()
            if array_type.code != gdb.TYPE_CODE_ARRAY:
                self.err_add_out("Unsupported SSMalloc array: {:s}.{:s}".format(type_name, member))
                return False
            first, last = array_type.range()
            if first != 0 or last < first:
                self.err_add_out("Unsupported SSMalloc array bounds: {:s}.{:s}".format(type_name, member))
                return False
            if name in resolved and resolved[name] != last + 1:
                self.err_add_out("Inconsistent SSMalloc array lengths: {:s}.{:s}".format(type_name, member))
                return False
            resolved[name] = last + 1
            if stride:
                resolved[stride] = array_type.target().sizeof
        for name, value in resolved.items():
            setattr(self, name, value)
        for name in dict.fromkeys(array[0] for array in arrays):
            if name in resolved:
                sources.append("{:s}={:s}".format(name, "DWARF"))
            else:
                sources.append("{:s}={:s}".format(name, "default"))

        self.CHUNK_SIZE = self.CHUNK_DATA_SIZE + self.sizeof_dchunk
        self.MAX_FREE_CHUNK = (4 * 0x100000) // self.CHUNK_SIZE
        if global_only:
            self.out.append(titlify("SSMalloc configuration ({:s})".format("global")))
        else:
            self.out.append(titlify("SSMalloc configuration ({:s})".format("local")))
        self.out.append("layout: " + ", ".join(sources))
        self.out.append("MAX_CORE_ID: {:d}, queue size: {:#x}".format(self.MAX_CORE_ID, self.sizeof_queue))
        if not global_only:
            self.out.append("DEFAULT_BLOCK_CLASS: {:d}, BLOCK_BUF_CNT: {:d}, dchunk size: {:#x}, chunk size: {:#x}".format(
                self.DEFAULT_BLOCK_CLASS, self.BLOCK_BUF_CNT, self.sizeof_dchunk, self.CHUNK_SIZE,
            ))
            self.out.append("Assumes PAGE_SIZE=0x1000, CHUNK_DATA_SIZE=0x10000, MAX_FREE_SIZE=0x400000, DUMMY_CLASS=101.")
        self.out.append("Assumes SSMalloc x86_64 queues with ABA_ADDR_BIT=48.")
        if any(source.endswith("=default") for source in sources):
            self.out.append("Default layout requires the original build: 8 cores, 100 classes, 16 buffers, glibc mutex=0x28.")
        if self.args.verbose:
            for name in vars(type(self)):
                if any(name.startswith("offset_" + prefix + "_") for prefix in structures):
                    self.out.append("{:s}: {:#x}".format(name, getattr(self, name)))
        return True

    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True, cache_None=False)
    def build_class_to_size_list(self):
        try:
            cls2size = Symbol.resolve_address("cls2size")
            class_to_size_list = []
            if cls2size is not None:
                for size_cls in range(self.DEFAULT_BLOCK_CLASS):
                    size = read_int32_from_memory(cls2size + (size_cls * 4))
                    class_to_size_list.append(size)
            if any(class_to_size_list):
                return class_to_size_list
        except gdb.error:
            pass
        except gdb.MemoryError:
            pass

        class_to_size_list = []
        for size in range(8, 64 + 1, 4):
            class_to_size_list.append(size)
        for size in range(64 + 16, 128 + 1, 16):
            class_to_size_list.append(size)
        for size in range(128 + 32, 256 + 1, 32):
            class_to_size_list.append(size)
        size = 256
        while size < 65536:
            class_to_size_list.append(size + (size >> 1))
            class_to_size_list.append(size << 1)
            size <<= 1
        while len(class_to_size_list) < self.DEFAULT_BLOCK_CLASS:
            class_to_size_list.append(0)
        return class_to_size_list

    def class_to_size(self, size_cls):
        class_to_size_list = self.build_class_to_size_list()
        if size_cls < 0 or size_cls >= len(class_to_size_list):
            return 0
        return class_to_size_list[size_cls]

    def is_chunk_aligned(self, addr):
        if addr == 0:
            return False
        return (addr % self.CHUNK_SIZE) == 0

    def is_lheap_candidate(self, addr):
        if addr == 0:
            return False
        if not is_valid_addr(addr):
            return False
        if not self.is_chunk_aligned(addr):
            return False
        try:
            numa_node = read_int32_from_memory(addr + self.offset_lheap_numa_node)
            free_cnt = read_int32_from_memory(addr + self.offset_lheap_free_cnt)
            foreground = read_int_from_memory(addr + self.offset_lheap_foreground)
        except gdb.MemoryError:
            return False
        if numa_node >= self.MAX_CORE_ID:
            return False
        if free_cnt > self.MAX_FREE_CHUNK:
            return False
        dummy_chunk = addr + self.offset_lheap_dummy_chunk
        if foreground == dummy_chunk:
            return True
        if is_valid_addr(foreground) and self.is_chunk_aligned(foreground):
            return True
        return False

    def get_current_local_heap_heuristic(self):
        tls = runtime.current_arch.get_tls()
        if tls is None:
            return None
        # local_heap (initial-exec TLS model) is placed in the static TLS below the thread pointer (x86_64),
        # after the TLS block of the main executable when preloaded, so the window is as large as its mapping allows
        tls_range = ProcessMap.lookup_range(tls - 1)
        if tls_range is None:
            return None
        start, _ = tls_range
        start = max(start, tls - 0x10000)
        values = slice_unpack(read_memory(start, tls - start), runtime.current_arch.ptrsize)
        for val in reversed(values):
            if self.is_lheap_candidate(val):
                return val
        return None

    def get_current_local_heap(self):
        try:
            local_heap_ptr = AddressUtil.parse_address("&local_heap")
            local_heap = read_int_from_memory(local_heap_ptr)
            if self.is_lheap_candidate(local_heap):
                return local_heap
        except gdb.error:
            pass
        except gdb.MemoryError:
            pass
        return self.get_current_local_heap_heuristic()

    def get_local_heap_list(self, all_thread=False):
        if self.args.local_heap is not None:
            return [(gdb.selected_thread().num, self.args.local_heap)]

        if all_thread:
            local_heaps = []
            with ContextManager.threads() as threads:
                for thread in threads:
                    local_heap = self.get_current_local_heap()
                    if local_heap:
                        local_heaps.append((thread.num, local_heap))
            return local_heaps

        local_heap = self.get_current_local_heap()
        if local_heap:
            return [(gdb.selected_thread().num, local_heap)]
        return None

    def get_global_pool(self):
        if self.args.global_pool is not None:
            return self.args.global_pool
        return Symbol.resolve_address("global_pool")

    def read_dchunk(self, addr):
        dic = {}
        dic["addr"] = addr
        dic["next"] = read_int_from_memory(addr + self.offset_dchunk_next)
        dic["prev"] = read_int_from_memory(addr + self.offset_dchunk_prev)
        dic["numa_node"] = read_int32_from_memory(addr + self.offset_dchunk_numa_node)
        dic["owner"] = read_int_from_memory(addr + self.offset_dchunk_owner)
        dic["size_cls"] = read_int32_from_memory(addr + self.offset_dchunk_size_cls)
        dic["state"] = read_int32_from_memory(addr + self.offset_dchunk_state)
        dic["free_blk_cnt"] = read_int32_from_memory(addr + self.offset_dchunk_free_blk_cnt)
        dic["blk_cnt"] = read_int32_from_memory(addr + self.offset_dchunk_blk_cnt)
        dic["free_head"] = read_int_from_memory(addr + self.offset_dchunk_free_head)
        dic["block_size"] = read_int32_from_memory(addr + self.offset_dchunk_block_size)
        dic["free_mem"] = read_int_from_memory(addr + self.offset_dchunk_free_mem)
        dic["remote_head_raw"] = read_int_from_memory(addr + self.offset_dchunk_remote_free_head)
        dic["remote_head"] = dic["remote_head_raw"] & self.ABA_ADDR_MASK
        dic["remote_count"] = dic["remote_head_raw"] >> self.ABA_ADDR_BIT
        dchunk = GefUtil.dict_to_namedtuple("Dchunk", dic)
        return dchunk

    def read_lheap(self, addr):
        dic = {}
        dic["addr"] = addr
        dic["numa_node"] = read_int32_from_memory(addr + self.offset_lheap_numa_node)
        dic["free_head"] = read_int_from_memory(addr + self.offset_lheap_free_head)
        dic["free_cnt"] = read_int32_from_memory(addr + self.offset_lheap_free_cnt)
        lheap = GefUtil.dict_to_namedtuple("Lheap", dic)
        return lheap

    def read_obj_buf(self, addr):
        dic = {}
        dic["addr"] = addr
        dic["dc"] = read_int_from_memory(addr + self.offset_obj_buf_dc)
        dic["first"] = read_int_from_memory(addr + self.offset_obj_buf_first)
        dic["free_head"] = read_int_from_memory(addr + self.offset_obj_buf_free_head)
        dic["count"] = read_int32_from_memory(addr + self.offset_obj_buf_count)
        obj_buf = GefUtil.dict_to_namedtuple("ObjBuf", dic)
        return obj_buf

    def read_gpool(self, addr):
        dic = {}
        dic["addr"] = addr
        dic["pool_start"] = read_int_from_memory(addr + self.offset_gpool_pool_start)
        dic["pool_end"] = read_int_from_memory(addr + self.offset_gpool_pool_end)
        dic["free_start"] = read_int_from_memory(addr + self.offset_gpool_free_start)
        gpool = GefUtil.dict_to_namedtuple("Gpool", dic)
        return gpool

    def parse_single_link_list(self, head, next_offset=0, decode_head=False, dchunk=None):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        if decode_head:
            cur = head & self.ABA_ADDR_MASK
        else:
            cur = head
        seen = []
        seen_addresses = set()
        while True:
            if cur == 0:
                seen.append(cur)
                break
            if not is_valid_addr(cur):
                seen.append(cur)
                return seen, Color.colorify("(corrupted)", corrupted_msg_color)
            if cur in seen_addresses:
                seen.append(cur)
                return seen, Color.colorify("(loop detected)", corrupted_msg_color)
            if dchunk:
                if cur < dchunk.addr + self.sizeof_dchunk or dchunk.addr + self.CHUNK_SIZE <= cur:
                    seen.append(cur)
                    return seen, Color.colorify("(corrupted: out of range)", corrupted_msg_color)
                if dchunk.block_size and ((cur - (dchunk.addr + self.sizeof_dchunk)) % dchunk.block_size) != 0:
                    seen.append(cur)
                    return seen, Color.colorify("(corrupted: not aligned)", corrupted_msg_color)
            seen.append(cur)
            seen_addresses.add(cur)
            next_cur = read_int_from_memory(cur + next_offset, safe=True)
            if next_cur is None:
                seen.append(0)
                return seen, Color.colorify("(corrupted: invalid next)", corrupted_msg_color)
            cur = next_cur
        return seen, None

    def parse_double_link_list(self, head):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        cur = head
        seen = []
        seen_addresses = set()
        while cur != 0:
            if not is_valid_addr(cur):
                return seen, Color.colorify("{:#x} (corrupted)".format(cur), corrupted_msg_color)
            if cur in seen_addresses:
                return seen, Color.colorify("(loop detected)", corrupted_msg_color)
            next_cur = read_int_from_memory(cur + self.offset_dchunk_next, safe=True)
            prev = read_int_from_memory(cur + self.offset_dchunk_prev, safe=True)
            if next_cur is None or prev is None:
                return seen, Color.colorify("{:#x} (corrupted)".format(cur), corrupted_msg_color)
            if seen:
                expected_prev = seen[-1]
            else:
                expected_prev = 0
            if prev != expected_prev:
                return seen, Color.colorify("{:#x} (corrupted: invalid prev)".format(cur), corrupted_msg_color)
            seen.append(cur)
            seen_addresses.add(cur)
            cur = next_cur
        return seen, None

    def append_freelist(self, title, addr, free_list, error=None, expected_count=None):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        if not self.args.verbose:
            if free_list == [0] and error is None:
                return 0

        count = sum(1 for obj in free_list if obj != 0)

        if addr is None:
            self.out.append("{:s}:".format(title))
        else:
            self.out.append("{:s} @ {!s}:".format(title, ProcessMap.lookup(addr)))

        for i, obj in enumerate(free_list):
            obj_str = Color.colorify_hex(obj, freed_address_color)

            if not self.args.verbose:
                if 4 <= i < len(free_list) - 5:
                    if i == 4:
                        self.out.append(" ...")
                    continue

            if obj == 0:
                if error:
                    self.out.append(" -> {:s} {:s}".format(obj_str, error))
                elif expected_count is None:
                    self.out.append(" -> {:s} (num: {:#x})".format(obj_str, count))
                else:
                    self.out.append(" -> {:s} (num: {:#x}, expected: {:#x})".format(
                        obj_str, count, expected_count,
                    ))
                continue

            if i == len(free_list) - 1 and error:
                self.out.append(" -> {:s} {:s}".format(obj_str, error))
            else:
                self.out.append(" -> {:s}".format(obj_str))
        return count

    def dump_dchunk(self, dchunk_addr, title=None, dump_remote=True):
        if dchunk_addr == 0:
            return False
        if dchunk_addr % runtime.current_arch.ptrsize or not is_valid_addr(dchunk_addr):
            self.out.append("{:#x} (corrupted)".format(dchunk_addr))
            return False
        try:
            dchunk = self.read_dchunk(dchunk_addr)
        except gdb.MemoryError:
            self.out.append("{:#x} (corrupted)".format(dchunk_addr))
            return False
        if dchunk.size_cls == self.DUMMY_CLASS:
            if self.args.verbose:
                self.out.append("{:s} @ {:#x}: dummy_chunk".format(title or "dchunk", dchunk_addr))
            return False

        size = self.class_to_size(dchunk.size_cls)

        free_list, error = self.parse_single_link_list(dchunk.free_head, dchunk=dchunk)
        remote_list, remote_error = self.parse_single_link_list(dchunk.remote_head, dchunk=dchunk)
        has_local = free_list != [0] or error is not None
        has_remote = remote_list != [0] or remote_error is not None
        has_bump = dchunk.free_blk_cnt > 0
        if not self.args.verbose and not has_local and not has_remote and not has_bump:
            return False

        self.out.append(titlify("{:s} @ {:#x}".format(title or "dchunk", dchunk.addr)))
        self.out.append("owner: {!s}, state: {:s}, numa_node: {:#x}".format(
            ProcessMap.lookup(dchunk.owner),
            self.state_names.get(dchunk.state, "Unknown"),
            dchunk.numa_node,
        ))
        self.out.append("size_cls: {:#x}, size: {:#x}, block_size: {:#x}, free_blk_cnt: {:#x}, blk_cnt: {:#x}".format(
            dchunk.size_cls,
            size,
            dchunk.block_size,
            dchunk.free_blk_cnt,
            dchunk.blk_cnt,
        ))
        self.out.append("free_mem: {!s}".format(ProcessMap.lookup(dchunk.free_mem)))

        local_count = self.append_freelist(
            "free_head",
            dchunk.addr + self.offset_dchunk_free_head,
            free_list,
            error,
        )
        if dchunk.free_blk_cnt >= local_count:
            bump_count = dchunk.free_blk_cnt - local_count
            self.out.append("bump/free_mem available estimate: {:#x}".format(bump_count))

        if dump_remote:
            self.append_freelist(
                "remote_free_head raw={:#x}, count={:#x}".format(dchunk.remote_head_raw, dchunk.remote_count),
                dchunk.addr + self.offset_dchunk_remote_free_head,
                remote_list,
                remote_error,
                expected_count=dchunk.remote_count,
            )
        return True

    def dump_lheap_free_chunks(self, lheap):
        self.out.append(titlify("local_heap.free_head @ {:#x}".format(
            lheap.addr + self.offset_lheap_free_head,
        )))
        free_chunks, error = self.parse_single_link_list(lheap.free_head)
        self.append_freelist("free chunks", lheap.addr + self.offset_lheap_free_head, free_chunks, error, lheap.free_cnt)
        return

    def dump_foreground(self, lheap):
        self.out.append(titlify("local_heap.foreground[{:d}] @ {:#x}".format(
            self.DEFAULT_BLOCK_CLASS,
            lheap.addr + self.offset_lheap_foreground,
        )))

        printed_flag = False
        for size_cls in range(self.DEFAULT_BLOCK_CLASS):
            size = self.class_to_size(size_cls)
            if not self.args.verbose and size == 0:
                continue
            entry = lheap.addr + self.offset_lheap_foreground + (runtime.current_arch.ptrsize * size_cls)
            dchunk_addr = read_int_from_memory(entry)
            if dchunk_addr == lheap.addr + self.offset_lheap_dummy_chunk:
                if self.args.verbose:
                    self.out.append("foreground[{:#x}, size={:#x}] @ {!s}: dummy_chunk".format(
                        size_cls, size, ProcessMap.lookup(entry),
                    ))
                    printed_flag = True
                continue
            if dchunk_addr == 0:
                if self.args.verbose:
                    self.out.append("foreground[{:#x}, size={:#x}] @ {!s}: 0x0".format(
                        size_cls, size, ProcessMap.lookup(entry),
                    ))
                    printed_flag = True
                continue
            printed_flag |= self.dump_dchunk(
                dchunk_addr,
                title="foreground[{:#x}, size={:#x}]".format(size_cls, size),
            )

        if printed_flag is False:
            self.out.append("Nothing to dump")
        return

    def dump_background(self, lheap):
        self.out.append(titlify("local_heap.background[{:d}] @ {:#x}".format(
            self.DEFAULT_BLOCK_CLASS,
            lheap.addr + self.offset_lheap_background,
        )))

        printed_flag = False
        for size_cls in range(self.DEFAULT_BLOCK_CLASS):
            size = self.class_to_size(size_cls)
            if not self.args.verbose and size == 0:
                continue
            entry = lheap.addr + self.offset_lheap_background + (self.sizeof_linked_list * size_cls)
            head = read_int_from_memory(entry)
            dchunk_list, error = self.parse_double_link_list(head)
            if not self.args.verbose and dchunk_list == [] and error is None:
                continue

            self.out.append("background[{:#x}, size={:#x}] @ {!s}:".format(
                size_cls, size, ProcessMap.lookup(entry),
            ))
            if error:
                self.out.append(" {:s}".format(error))
            if dchunk_list == []:
                self.out.append(" -> 0x0")
            for dchunk_addr in dchunk_list:
                self.dump_dchunk(
                    dchunk_addr,
                    title="background[{:#x}, size={:#x}]".format(size_cls, size),
                )
            printed_flag = True

        if printed_flag is False:
            self.out.append("Nothing to dump")
        return

    def dump_need_gc(self, lheap):
        self.out.append(titlify("local_heap.need_gc[{:d}] @ {:#x}".format(
            self.DEFAULT_BLOCK_CLASS,
            lheap.addr + self.offset_lheap_need_gc,
        )))

        printed_flag = False
        for size_cls in range(self.DEFAULT_BLOCK_CLASS):
            size = self.class_to_size(size_cls)
            if not self.args.verbose and size == 0:
                continue
            entry = lheap.addr + self.offset_lheap_need_gc + (self.sizeof_queue * size_cls)
            head = read_int_from_memory(entry)
            dchunk_list, error = self.parse_single_link_list(head)
            if not self.args.verbose and dchunk_list == [0] and error is None:
                continue

            self.out.append("need_gc[{:#x}, size={:#x}] @ {!s}:".format(
                size_cls, size, ProcessMap.lookup(entry),
            ))
            if error:
                self.out.append(" {:s}".format(error))
            for dchunk_addr in dchunk_list:
                if dchunk_addr == 0:
                    self.out.append(" -> 0x0")
                    continue
                self.dump_dchunk(
                    dchunk_addr,
                    title="need_gc[{:#x}, size={:#x}]".format(size_cls, size),
                )
            printed_flag = True

        if printed_flag is False:
            self.out.append("Nothing to dump")
        return

    def dump_block_bufs(self, lheap):
        self.out.append(titlify("local_heap.block_bufs[{:d}] @ {:#x}".format(
            self.BLOCK_BUF_CNT,
            lheap.addr + self.offset_lheap_block_bufs,
        )))

        printed_flag = False
        for index in range(self.BLOCK_BUF_CNT):
            entry = lheap.addr + self.offset_lheap_block_bufs + (self.sizeof_obj_buf * index)
            obj_buf = self.read_obj_buf(entry)
            if not self.args.verbose and obj_buf.count == 0:
                continue

            self.out.append("block_bufs[{:#x}] @ {!s}: dc={!s}, first={!s}, count={:#x}".format(
                index,
                ProcessMap.lookup(entry),
                ProcessMap.lookup(obj_buf.dc),
                ProcessMap.lookup(obj_buf.first),
                obj_buf.count,
            ))

            dchunk = None
            if obj_buf.dc and is_valid_addr(obj_buf.dc):
                try:
                    dchunk = self.read_dchunk(obj_buf.dc)
                except gdb.MemoryError:
                    dchunk = None
            free_list, error = self.parse_single_link_list(obj_buf.free_head, dchunk=dchunk)
            self.append_freelist(
                "free_head",
                obj_buf.addr + self.offset_obj_buf_free_head,
                free_list,
                error,
                expected_count=obj_buf.count,
            )
            printed_flag = True

        if printed_flag is False:
            self.out.append("Nothing to dump")
        return

    def dump_lheap(self, local_heap, thread_num):
        lheap = self.read_lheap(local_heap)
        self.out.append(titlify("local_heap @ {:#x} (Thread Id:{:d})".format(
            lheap.addr,
            thread_num,
        ), color="bold", msg_color="bold"))
        self.out.append("numa_node: {:#x}, free_cnt: {:#x}".format(lheap.numa_node, lheap.free_cnt))
        self.dump_lheap_free_chunks(lheap)
        self.dump_foreground(lheap)
        self.dump_background(lheap)
        self.dump_need_gc(lheap)
        self.dump_block_bufs(lheap)
        return

    def dump_global_queue(self, title, queue_addr, decode_head=True):
        head = read_int_from_memory(queue_addr)
        free_list, error = self.parse_single_link_list(head, decode_head=decode_head)
        self.append_freelist(title, queue_addr, free_list, error)
        return

    def dump_global_pool(self, global_pool):
        gpool = self.read_gpool(global_pool)
        self.out.append(titlify("global_pool @ {:#x}".format(global_pool), color="bold", msg_color="bold"))
        self.out.append("pool_start: {!s}".format(ProcessMap.lookup(gpool.pool_start)))
        self.out.append("pool_end: {!s}".format(ProcessMap.lookup(gpool.pool_end)))
        self.out.append("free_start: {!s}".format(ProcessMap.lookup(gpool.free_start)))

        for index in range(self.MAX_CORE_ID):
            queue_addr = global_pool + self.offset_gpool_free_dc_head + (self.sizeof_queue * index)
            self.dump_global_queue("free_dc_head[{:#x}]".format(index), queue_addr)
        for index in range(self.MAX_CORE_ID):
            queue_addr = global_pool + self.offset_gpool_free_lh_head + (self.sizeof_queue * index)
            self.dump_global_queue("free_lh_head[{:#x}]".format(index), queue_addr)
        for index in range(self.MAX_CORE_ID):
            queue_addr = global_pool + self.offset_gpool_released_dc_head + (self.sizeof_queue * index)
            self.dump_global_queue("released_dc_head[{:#x}]".format(index), queue_addr)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_64",))
    def do_invoke(self, args):
        self.out = []

        if not args.global_only and self.initialize():
            try:
                local_heap_list = self.get_local_heap_list(args.all)
                if not local_heap_list:
                    self.err_add_out("Could not find local_heap; specify --local_heap")
                for thread_num, local_heap in local_heap_list or []:
                    if not self.is_lheap_candidate(local_heap):
                        self.err_add_out("Invalid local_heap: {:#x}".format(local_heap))
                        continue
                    self.dump_lheap(local_heap, thread_num)
            except gdb.error as exception:
                self.err_add_out("Could not read local_heap: {!s}".format(exception))

        if (args.global_pool_queue or args.global_only) and self.initialize(global_only=True):
            global_pool = self.get_global_pool()
            if global_pool is None:
                self.err_add_out("Could not find global_pool")
            else:
                try:
                    self.dump_global_pool(global_pool)
                except gdb.error as exception:
                    self.err_add_out("Could not read global_pool: {!s}".format(exception))

        self.print_output()
        return



class JemallocBase:
    """Common helpers of the jemalloc heap parsers.
    Each parser resolves the structures of its version and returns them in a common form:
      arenas:  {arena index: arena_t address}
      bins:    {arena index: {bin index: [record]}}, record is a dict of a slab (v5) or a run (v3/v4)
      large:   {arena index: [record]}, record holds the header, address, size and size class index
      tcaches: [(thread number, arena index or None, bins address, [(stack, [objects])])]"""

    def __init__(self, version):
        self.version = version
        self.messages = []
        self.writable_maps = None
        self.writable_pages = None
        self.arenas = {}
        self.large = collections.defaultdict(list)
        self.ptrsize = runtime.current_arch.ptrsize
        self.sz_index2size = self.symbol_address("sz_index2size_tab") or self.symbol_address("index2size_tab")
        self.u64_align = gdb.lookup_type("unsigned long long").alignof
        # gdb returns 8 on m68k, whose ABI aligns uint64_t to 2 bytes
        if is_m68k():
            self.u64_align = 2
        if is_arm64():
            self.layout = "ARM64"
        elif self.ptrsize == 8:
            self.layout = "x86_64"
        elif self.u64_align == 4:
            self.layout = "x86_32"
        else:
            self.layout = "ARM32"
        # LG_QUANTUM of quantum.h is 3 on these architectures and 4 on the others, but --with-lg-quantum changes it
        # (e.g., Redis and Valkey use 3 on all architectures)
        # (n32 and n64 of MIPS are 4 since v5.3.0 only if __mips_n32 or __mips_n64 is defined, which GCC does not)
        if is_arm32() or is_mips() or is_m68k() or is_nios2() or is_or1k() or is_arc32():
            self.quantum = 8
        else:
            self.quantum = 16
        self.set_size_classes(self.SMALL_LIMIT)
        return

    def set_size_classes(self, limit):
        # Small size classes of the default build.
        # They are spaced by the larger of the quantum and a quarter of the power of 2 below.
        if self.sz_index2size is not None:
            quantum = read_int_from_memory(self.sz_index2size + self.ptrsize * 2)
            quantum -= read_int_from_memory(self.sz_index2size + self.ptrsize)
        else:
            quantum = self.quantum
        self.small_sizes = []
        size = 8
        while size < limit:
            self.small_sizes.append(size)
            if size < quantum:
                size *= 2
            else:
                size += max(quantum, (1 << (size.bit_length() - 1)) >> 2)
        self.nbins = len(self.small_sizes)
        self.nclasses = self.nbins + (self.ptrsize * 8 - limit.bit_length()) * 4
        return

    @staticmethod
    def symbol_address(name):
        # v3.0~v3.4 do not have the `je_` prefix
        for sym in ("je_" + name, name):
            address = Symbol.resolve_address(sym)
            if address is not None:
                return address
        return None

    @staticmethod
    def symbol_value(name):
        for sym in ("je_" + name, name):
            try:
                value = gdb.parse_and_eval(sym)
            except gdb.error:
                continue
            if value.type.strip_typedefs().code == gdb.TYPE_CODE_STRUCT: # atomic_*_t
                value = value["repr"]
            return int(value)
        return None

    def free_regions(self, bitmap, nregs):
        # bitmap_t is unsigned long, so the bits are numbered within each word of the target endianness.
        bits = self.ptrsize * 8
        words = slice_unpack(bitmap[:(nregs + bits - 1) // bits * self.ptrsize], self.ptrsize)
        return {i for i in range(min(nregs, len(words) * bits)) if (words[i // bits] >> (i % bits)) & 1}

    def read_free_regions(self, bitmap_addr, nregs):
        return self.free_regions(read_memory(bitmap_addr, ((nregs + 63) // 64) * 8), nregs)

    def bitmap_groups(self, nbits, tree=True):
        """Return the number of bitmap_t in a bitmap of nbits.
        The tree bitmap has the groups of each level up to the level of one group."""
        group_bits = self.ptrsize * 8
        groups = (nbits + group_bits - 1) // group_bits
        if not tree:
            return groups
        ngroups = 1
        while groups > 1:
            ngroups += groups
            groups = (groups + group_bits - 1) // group_bits
        return ngroups

    def read_writable_maps(self):
        if self.writable_maps is not None:
            return self.writable_maps
        pagesize = get_pagesize()
        self.writable_maps = []
        self.writable_pages = {}
        for m in ProcessMap.get_process_maps_exclude_special_regions():
            if not m.is_writable() or m.path.startswith("[stack"):
                continue
            data = read_memory(m.page_start, m.size, safe=True)
            if data is None:
                continue
            self.writable_maps.append((m.page_start, data))
            for offset in range(0, len(data), pagesize):
                self.writable_pages[m.page_start + offset] = data[offset:offset + pagesize]
        return self.writable_maps

    def read_writable_pages(self):
        self.read_writable_maps()
        return self.writable_pages

    def word_at(self, pages, addr, size=None):
        size = size or self.ptrsize
        pagesize = get_pagesize()
        page = pages.get(addr & ~(pagesize - 1))
        offset = addr & (pagesize - 1)
        if page is None or offset + size > len(page):
            return None
        return slice_unpack(page[offset:offset + size], size)[0]

    def table_entry(self, table):
        # the entry of the newest version that is not newer than the target
        return table[max((x for x in table if x <= self.version), default=min(table))]

    def read_bin_info(self, fields):
        """Return [(reg_interval, fields...)] of arena_bin_info[] (v3/v4) if debug types are available, or None."""
        info = self.symbol_address("arena_bin_info")
        size = GefUtil.sizeof("struct arena_bin_info_s")
        offsets = [GefUtil.offsetof("struct arena_bin_info_s", x) for x in ("reg_interval",) + fields]
        if info is None or size is None or None in offsets:
            return None
        bin_info = []
        for i in range(self.nbins):
            base = info + size * i
            bin_info.append(
                (read_int_from_memory(base + offsets[0]),) + tuple(read_int32_from_memory(base + x) for x in offsets[1:])
            )
        return bin_info

    @staticmethod
    def page_candidates():
        # LG_PAGE of the build (--with-lg-page) is not smaller than the page size of the system
        return [1 << x for x in range(max(get_pagesize(), 0x1000).bit_length() - 1, 17)]

    def set_page(self, page):
        # v3/v4 only: the chunk and the small size classes depend on the page size
        self.page = page
        self.chunk_npages = self.chunksize // page
        self.set_size_classes(self.SMALL_LIMIT // 0x1000 * page)
        return

    def calc_map_bias(self, map_offset, map_elem_size):
        # The chunk header holds the page map of the pages except itself (see arena_boot()).
        map_bias = 0
        for _ in range(3):
            header_size = map_offset + map_elem_size * (self.chunk_npages - map_bias)
            map_bias = (header_size + self.page - 1) // self.page
        return map_bias

    def size_from_szind(self, szind):
        if self.sz_index2size is not None:
            size = read_int_from_memory(self.sz_index2size + self.ptrsize * szind)
            if size:
                return size
        if szind < self.nbins:
            return self.small_sizes[szind]
        if self.version[0] == 3:
            return (szind - self.nbins + 1) * self.page
        group, delta = divmod(szind - self.nbins, 4)
        return (self.small_sizes[-1] // 7 * 8 << group) * (4 + delta) // 4

    def large_record(self, header, addr, size, run_size=None):
        if self.version[0] == 3:
            szind = self.nbins + size // self.page - 1
        else:
            base = 1 << (size.bit_length() - 1)
            limit = self.small_sizes[-1] // 7 * 8
            szind = self.nbins + (base.bit_length() - limit.bit_length()) * 4 + (size - base) // (base // 4)
        return {
            "kind": "large", "header": header, "addr": addr, "size": size,
            "run_size": run_size or size, "szind": szind
        }

    def cache_bin_address(self, bins, index):
        return bins + self.cache_bin_size * index

    def read_cache_bins(self, bins):
        count = self.symbol_value("nhbins")
        if count is None:
            # Uninitialized bins have no stack. v3/v4 allocate only nhbins entries.
            count = self.nclasses
        count = max(count, self.nbins)
        cache_bins = []
        for i in range(count):
            cache_bin = self.cache_bin_address(bins, i)
            if i >= self.nbins:
                if self.version >= (5, 3):
                    top = read_int_from_memory(cache_bin, safe=True)
                    full = read_int16_from_memory(cache_bin + self.cb_low_bits + 2, safe=True)
                    empty = read_int16_from_memory(cache_bin + self.cb_low_bits + 4, safe=True)
                    if top is None or full is None or empty is None or not (empty - full) & 0xffff:
                        break
                    if (empty - top) & 0xffff > (empty - full) & 0xffff:
                        break
                else:
                    if self.version[0] < 5:
                        top = read_int_from_memory(cache_bin + 0x10 + self.ptrsize, safe=True)
                    else:
                        top = read_int_from_memory(cache_bin + 0x10, safe=True)
                if not top or top % self.ptrsize or not is_valid_addr(top - self.ptrsize):
                    break
            cache_bins.append(self.read_cache_bin(cache_bin))
        return cache_bins

    def get_tcaches(self):
        arenas = {arena: index for index, arena in self.arenas.items()}
        tcaches = []
        # MIPS and m68k read the TLS by running an instruction in each thread, and gdb on qemu-user aborts
        # (skip_inline_frames assertion) if another thread is in a syscall, so only the selected thread is used
        if is_qemu_user() and (is_mips() or is_m68k()):
            threads = [gdb.selected_thread()]
        else:
            threads = None
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                tls = runtime.current_arch.get_tls()
                if not tls:
                    continue
                # tsd (v4~) or tcache_tls (v3) is placed in the static TLS,
                # which is below the thread pointer on x86, S390X and SPARC (TLS_TCB_AT_TP), and above it on the others.
                below = is_x86() or is_s390x() or is_sparc()
                if below:
                    tls_range = ProcessMap.lookup_range(tls - 1)
                else:
                    tls_range = ProcessMap.lookup_range(tls)
                if tls_range is None:
                    continue
                range_start, range_end = tls_range
                if below:
                    start, end = max(range_start, tls - 0x10000), tls
                else:
                    start, end = tls, min(range_end, tls + 0x10000)
                # the window may hold the guard pages of an adjacent thread stack (MADV_GUARD_INSTALL), which are read as zero
                found = self.find_tcache(start, GefUtil.read_memory_padded(start, end - start), arenas)
                if found is not None:
                    bins, arena_index = found
                    cache_bins = self.read_cache_bins(bins)
                    tcaches.append((thread.num, arena_index, bins, cache_bins))
        return tcaches

    def is_tbins(self, tbins):
        # tcache_bin_t[] of v3/v4: tstats, low_water, lg_fill_div, ncached, avail
        unpack = GefUtil.get_unpack()
        data = read_memory(tbins, self.cache_bin_size * self.nbins)
        found = 0
        for i in range(self.nbins):
            pos = self.cache_bin_size * i + 0x10
            ncached = u32(data[pos:pos + 4])
            avail = unpack(data[pos + self.ptrsize:pos + self.ptrsize * 2])
            if ncached == 0 and avail == 0:
                continue
            if ncached > 0x2000 or avail % self.ptrsize or not is_valid_addr(avail):
                return False
            found += 1
        return found >= 3

    def find_tcache_pointer(self, start, data):
        # tsd.tcache (v4) or tcache_tls (v3) points to tcache_t, which holds tcache_bin_t[].
        # Search from the thread pointer, since the stack next to the TLS may hold copies of it.
        words = slice_unpack(data, self.ptrsize)
        if is_x86():
            order = range(len(words) - 1, -1, -1)
        else:
            order = range(len(words))
        for k in order:
            value = words[k]
            if value % self.ptrsize or not is_valid_addr(value) or not is_valid_addr(value + self.tbins_offset):
                continue
            try:
                if self.is_tbins(value + self.tbins_offset):
                    return start + k * self.ptrsize, value
            except gdb.MemoryError:
                continue
        return None

    def read_tbin(self, tbin, grows_down):
        ncached = read_int32_from_memory(tbin + 0x10)
        avail = read_int_from_memory(tbin + 0x10 + self.ptrsize)
        if ncached == 0 or ncached > 0x2000 or not is_valid_addr(avail):
            return avail, []
        size = ncached * self.ptrsize
        # the first entry is returned by the next malloc
        if grows_down: # avail points past the end
            return avail, list(slice_unpack(read_memory(avail - size, size), self.ptrsize))
        return avail, list(reversed(slice_unpack(read_memory(avail, size), self.ptrsize)))

    def chunk_arena(self, chunk):
        """Return (arena_t address, arena index) that owns the chunk, or (None, None).
        The chunk header starts with the arena pointer, and arena_t starts with `unsigned ind`."""
        arena = read_int_from_memory(chunk, safe=True)
        if not arena or arena & 0x7 or not is_valid_addr(arena):
            return None, None
        index = read_int32_from_memory(arena, safe=True)
        if index is None or index >= 0x1000:
            return None, None
        return arena, index

    def scan_chunks(self, chunksize):
        for start, data in self.read_writable_maps():
            base = (start + chunksize - 1) & ~(chunksize - 1)
            for chunk in range(base, start + len(data), chunksize):
                arena, index = self.chunk_arena(chunk)
                if arena is not None:
                    yield chunk, arena, index


class JemallocV3(JemallocBase):
    """jemalloc v3.x heap parser: chunk (4MB) -> page map -> run (header + bitmap + regions)."""

    SMALL_LIMIT = 0x1000 # small size classes are smaller than a page; updated after the page size is known
    SLAB_NAME = "run"
    NFREE_NAME = "run.nfree"
    RUN_MAXREGS = 0x800 # 1 << LG_RUN_MAXREGS

    # sizeof(pthread_mutex_t), which is offsetof(arena_bin_t, runcur)
    MUTEX_SIZE = {"x86_64": 0x28, "x86_32": 0x18, "ARM64": 0x30, "ARM32": 0x18}

    def parse(self, arenas_addr=None): # je_arenas is not used
        ptr = self.ptrsize
        self.cache_bin_size = 0x10 + ptr * 2 # sizeof(tcache_bin_t)
        # tcache_t: link, prof_accumbytes, arena, ev_cnt, next_gc_bin, tbins[]
        self.tcache_arena_offset = ptr * 2 + 8
        self.tbins_offset = align(ptr * 3 + 0x10, self.u64_align)
        self.chunksize = self.symbol_value("chunksize") or 0x400000
        # arena_chunk_t: arena, dirty link, [dirtied (~v3.1)], ndirty, [nruns_avail, nruns_adjac (v3.2~)], map[]
        self.map_offset = GefUtil.offsetof("struct arena_chunk_s", "map")
        if not self.map_offset:
            if self.version < (3, 2):
                self.map_offset = ptr * 5
            else:
                self.map_offset = ptr * 6
        self.runcur_offset = GefUtil.offsetof("struct arena_bin_s", "runcur") or self.MUTEX_SIZE[self.layout]

        # arena_chunk_map_t is {rb/ql link, [prof_ctx if --enable-prof], bits}.
        elem_size = GefUtil.sizeof("struct arena_chunk_map_s")
        map_bias = self.symbol_value("map_bias")
        npages = self.symbol_value("chunk_npages")
        if elem_size and map_bias and npages:
            self.set_page(self.chunksize // npages)
            self.map_layout = (elem_size, elem_size - ptr, map_bias)
        else:
            self.map_layout = self.guess_map_layout()
        self.nclasses = self.nbins + self.chunk_npages - 1
        if self.page != 0x1000:
            self.messages.append("page size: {:#x}".format(self.page))

        # (reg_interval, nregs, bitmap_offset, reg0_offset) per bin, or computed from the run size if unknown
        self.bin_info = self.read_bin_info(("nregs", "bitmap_offset", "reg0_offset"))
        self.bins = self.collect_runs()
        self.messages.append("found {:d} arena(s) by scanning chunks".format(len(self.arenas)))
        return None

    def run_info(self, binind, run_size):
        """Return (reg_size, nregs, bitmap_offset, reg0_offset) as bin_info_run_size_calc() does for the run size.
        The run starts with arena_run_t and the bitmap, and the regions are placed at the end of the run."""
        reg_size = self.small_sizes[binind]
        bitmap_offset = self.ptrsize + 8 # sizeof(arena_run_t): bin, nextind, nfree
        nregs = min((run_size - bitmap_offset) // reg_size, self.RUN_MAXREGS)
        while nregs > 0:
            if bitmap_offset + self.bitmap_groups(nregs) * self.ptrsize <= run_size - nregs * reg_size:
                break
            nregs -= 1
        return reg_size, nregs, bitmap_offset, run_size - nregs * reg_size

    def guess_map_layout(self):
        # Try the page sizes and the layouts without and with --enable-prof,
        # and keep the one whose runs point to their arena.
        best, best_count = None, None
        for page in self.page_candidates():
            self.set_page(page)
            for elem_size in (self.ptrsize * 3, self.ptrsize * 4):
                layout = (elem_size, elem_size - self.ptrsize, self.calc_map_bias(self.map_offset, elem_size))
                count = 0
                for chunk, arena, _ in self.scan_chunks(self.chunksize):
                    for pageind, binind, _ in self.run_starts(chunk, layout):
                        if binind is None:
                            continue
                        bin_addr = read_int_from_memory(chunk + pageind * page, safe=True)
                        if bin_addr and 0 < bin_addr - arena < 0x4000:
                            count += 1
                        else:
                            count += -1
                    break
                if best_count is None or count > best_count:
                    best, best_count = (page, layout), count
        self.set_page(best[0])
        return best[1]

    def run_starts(self, chunk, layout):
        elem_size, bits_offset, map_bias = layout
        data = read_memory(chunk + self.map_offset, elem_size * (self.chunk_npages - map_bias), safe=True)
        if data is None:
            return
        mapbits = slice_unpack(data, self.ptrsize)[bits_offset // self.ptrsize::elem_size // self.ptrsize]
        shift = self.page.bit_length() - 1 # LG_PAGE
        for k, bits in enumerate(mapbits):
            if bits & 0x3 == 0x3 and bits >> shift:
                yield k + map_bias, None, bits >> shift
                continue
            # small run: allocated, not large, run page offset (bits >> LG_PAGE) is 0 at the head
            if bits & 0x3 != 0x1 or bits >> shift != 0:
                continue
            binind = (bits >> 4) & 0xff
            if binind >= self.nbins:
                continue
            npages = 1
            while k + npages < len(mapbits) and mapbits[k + npages] & 0x3 == 0x1 and mapbits[k + npages] >> shift == npages:
                npages += 1
            yield k + map_bias, binind, npages

    def collect_runs(self):
        bins = collections.defaultdict(lambda: collections.defaultdict(list))
        for chunk, arena, index in self.scan_chunks(self.chunksize):
            self.arenas[index] = arena
            for pageind, binind, npages in self.run_starts(chunk, self.map_layout):
                run = chunk + pageind * self.page
                if binind is None:
                    if pageind + npages <= self.chunk_npages:
                        self.large[index].append(self.large_record(run, run, npages * self.page))
                    continue
                if self.bin_info:
                    reg_size, nregs, bitmap_offset, reg0 = self.bin_info[binind]
                else:
                    reg_size, nregs, bitmap_offset, reg0 = self.run_info(binind, npages * self.page)
                bin_addr = read_int_from_memory(run) # arena_run_t.bin
                runcur = read_int_from_memory(bin_addr + self.runcur_offset, safe=True)
                if runcur == run:
                    kind = "runcur"
                else:
                    kind = "run"
                bins[index][binind].append({
                    "kind": kind,
                    "header": run,
                    "bin": bin_addr,
                    "addr": run + reg0,
                    "size": nregs * reg_size,
                    "reg_size": reg_size,
                    "nregs": nregs,
                    "nfree": read_int32_from_memory(run + self.ptrsize + 4),
                    "free": self.read_free_regions(run + bitmap_offset, nregs),
                })
        return bins

    def find_tcache(self, start, data, arenas):
        found = self.find_tcache_pointer(start, data)
        if found is None:
            return None
        _, tcache = found
        arena = read_int_from_memory(tcache + self.tcache_arena_offset)
        return tcache + self.tbins_offset, arenas.get(arena)

    def read_cache_bin(self, tbin):
        return self.read_tbin(tbin, grows_down=False)

    def offsets(self):
        elem_size, bits_offset, map_bias = self.map_layout
        return [
            ("chunksize", self.chunksize),
            ("offsetof(arena_chunk_t, map)", self.map_offset),
            ("sizeof(arena_chunk_map_t)", elem_size),
            ("offsetof(arena_chunk_map_t, bits)", bits_offset),
            ("map_bias", map_bias),
            ("offsetof(arena_bin_t, runcur)", self.runcur_offset),
            ("offsetof(tcache_t, tbins)", self.tbins_offset),
        ]


class JemallocV4(JemallocBase):
    """jemalloc v4.x heap parser: chunk (2MB) -> page map -> run header in map_misc -> run pages."""

    SMALL_LIMIT = 0x4000 # small size classes are smaller than 4 pages; updated after the page size is known
    SLAB_NAME = "run"
    NFREE_NAME = "run.nfree"

    # Offsets of the default build. The entry of the newest version not newer than the target is used.
    # (offsetof(arena_t, bins), sizeof(arena_bin_t), offsetof(arena_bin_t, runcur)) per architecture
    ARENA_TABLE = {
        "x86_64": {
            (4, 0): (0x450, 0xe0, 0x28), (4, 1): (0x8c0, 0x80, 0x28), (4, 2): (0x978, 0xa8, 0x50),
            (4, 3): (0x970, 0xa8, 0x50), (4, 4): (0x980, 0xa8, 0x50)
        },
        "x86_32": {
            (4, 0): (0x288, 0xb4, 0x18), (4, 1): (0x4ac, 0x60, 0x18), (4, 2): (0x508, 0x74, 0x2c),
            (4, 3): (0x500, 0x74, 0x2c), (4, 4): (0x508, 0x74, 0x2c)
        },
        "ARM64": {
            (4, 0): (0x470, 0xe8, 0x30), (4, 1): (0x8e0, 0x88, 0x30), (4, 2): (0x998, 0xb0, 0x58),
            (4, 3): (0x990, 0xb0, 0x58), (4, 4): (0x9a0, 0xb0, 0x58)
        },
        "ARM32": {
            (4, 0): (0x298, 0xc0, 0x18), (4, 1): (0x4c0, 0x68, 0x18), (4, 2): (0x518, 0x80, 0x2c),
            (4, 4): (0x520, 0x80, 0x2c)
        },
    }
    # (sizeof(arena_chunk_map_misc_t), offsetof(arena_chunk_map_misc_t, run), offsetof(arena_chunk_t, map_bits),
    #  offsetof(tsd_t, arena) - offsetof(tsd_t, tcache)) per pointer size
    CHUNK_TABLE = {
        8: {(4, 0): (0x60, 0x10, 0x68, 0x20), (4, 1): (0x58, 0x10, 0x68, 0x20), (4, 2): (0x60, 0x18, 0x68, 0x28),
            (4, 4): (0x60, 0x18, 0x78, 0x28)},
        4: {(4, 0): (0x54, 0x8, 0x34, 0x18), (4, 2): (0x58, 0xc, 0x34, 0x1c), (4, 4): (0x58, 0xc, 0x3c, 0x1c)},
    }

    def parse(self, arenas_addr=None): # je_arenas is not used
        ptr = self.ptrsize
        self.cache_bin_size = 0x10 + ptr * 2 # sizeof(tcache_bin_t)
        # tcache_t: link, prof_accumbytes, ev_cnt (v4.0) / gc_ticker (v4.1~), next_gc_bin, tbins[]
        if self.version < (4, 1):
            self.tbins_offset = align(ptr * 2 + 0x10, self.u64_align)
        else:
            self.tbins_offset = align(ptr * 2 + 0x14, self.u64_align)

        self.off = {
            "bins": GefUtil.offsetof("struct arena_s", "bins"),
            "bin": GefUtil.sizeof("struct arena_bin_s"),
            "runcur": GefUtil.offsetof("struct arena_bin_s", "runcur"),
            "misc": GefUtil.sizeof("struct arena_chunk_map_misc_s"),
            "run": GefUtil.offsetof("struct arena_chunk_map_misc_s", "run"),
            "mapbits": GefUtil.offsetof("struct arena_chunk_s", "map_bits"),
            "tsd_arena": None,
        }
        table = dict(zip(("bins", "bin", "runcur"), self.table_entry(self.ARENA_TABLE[self.layout])))
        table.update(zip(("misc", "run", "mapbits", "tsd_arena"), self.table_entry(self.CHUNK_TABLE[ptr])))
        # the table holds sizeof(arena_chunk_map_misc_t) for 4KB pages
        if self.off["misc"] is not None:
            self.misc_4k = None
        else:
            self.misc_4k = table["misc"]
        for key, value in table.items():
            if self.off[key] is None:
                self.off[key] = value
        self.chunksize = self.symbol_value("chunksize") or 0x200000
        npages = self.symbol_value("chunk_npages")
        if npages:
            self.set_page(self.chunksize // npages)
        else:
            self.guess_page()
        if self.page != 0x1000:
            self.messages.append("page size: {:#x}".format(self.page))

        # (reg_interval, nregs, reg0_offset) per bin.
        # The default build has no redzone, and the run size is the smallest multiple of the page and reg_size.
        self.bin_info = self.read_bin_info(("nregs", "reg0_offset"))
        if self.bin_info is None:
            self.bin_info = [(x, self.page // math.gcd(self.page, x), 0) for x in self.small_sizes]

        self.bins = self.collect_runs()
        self.messages.append("found {:d} arena(s) by scanning chunks".format(len(self.arenas)))
        return None

    def set_page(self, page):
        super().set_page(page)
        ptr = self.ptrsize
        if self.misc_4k is not None:
            # arena_run_t in arena_chunk_map_misc_t has the bitmap of RUN_MAXREGS (page / 8) bits
            self.off["misc"] = self.misc_4k + (self.run_bitmap_groups(page) - self.run_bitmap_groups(0x1000)) * ptr
        # the page map is map_bits[] and map_misc[]
        map_bias = self.symbol_value("map_bias") or self.calc_map_bias(self.off["mapbits"], ptr + self.off["misc"])
        self.off["map_bias"] = map_bias
        map_misc_offset = self.symbol_value("map_misc_offset")
        self.off["map_misc_offset"] = map_misc_offset or self.off["mapbits"] + ptr * (self.chunk_npages - map_bias)
        return

    def run_bitmap_groups(self, page):
        # BITMAP_GROUPS_MAX; v4.1~ use the tree only if a linear search needs more than 8 groups
        nbits = page // 8
        return self.bitmap_groups(nbits, tree=self.version < (4, 1) or nbits > self.ptrsize * 8 * 8)

    def guess_page(self):
        # Try the page sizes and keep the one whose run headers in map_misc[] have the bin index of the page map.
        best, best_count = None, None
        for page in self.page_candidates():
            self.set_page(page)
            count = 0
            for chunk, _, _ in self.scan_chunks(self.chunksize):
                for pageind, binind, _ in self.run_starts(chunk):
                    if binind is not None:
                        if read_int32_from_memory(self.run_header(chunk, pageind), safe=True) == binind:
                            count += 1
                        else:
                            count += -1
                break
            if best_count is None or count > best_count:
                best, best_count = page, count
        self.set_page(best)
        return

    def run_starts(self, chunk):
        map_bias = self.off["map_bias"]
        data = read_memory(chunk + self.off["mapbits"], (self.chunk_npages - map_bias) * self.ptrsize, safe=True)
        if data is None:
            return
        mapbits = slice_unpack(data, self.ptrsize)
        for k, bits in enumerate(mapbits):
            if bits & 0x3 == 0x3 and bits >> 13:
                # v4 encodes page counts above bit 13
                yield k + map_bias, None, bits >> 13
                continue
            # small run: allocated, not large, run page offset (bits >> 13) is 0 at the head
            if bits & 0x3 != 0x1 or bits >> 13 != 0:
                continue
            binind = (bits >> 5) & 0xff
            if binind < self.nbins:
                yield k + map_bias, binind, None

    def run_header(self, chunk, pageind):
        # arena_run_t is embedded in arena_chunk_map_misc_t, and the regions are in the run pages.
        return chunk + self.off["map_misc_offset"] + (pageind - self.off["map_bias"]) * self.off["misc"] + self.off["run"]

    def collect_runs(self):
        large_pad = self.symbol_value("large_pad")
        if large_pad is None:
            cache_oblivious = self.symbol_value("config_cache_oblivious")
            if cache_oblivious == 0:
                large_pad = 0
            elif cache_oblivious is not None:
                large_pad = self.page
        bins = collections.defaultdict(lambda: collections.defaultdict(list))
        found = []
        for chunk, arena, index in self.scan_chunks(self.chunksize):
            self.arenas[index] = arena
            for pageind, binind, npages in self.run_starts(chunk):
                addr = chunk + pageind * self.page
                if binind is None:
                    if pageind + npages <= self.chunk_npages:
                        found.append((index, addr, npages * self.page))
                    continue
                run = self.run_header(chunk, pageind)
                reg_size, nregs, reg0 = self.bin_info[binind]
                bin_addr = arena + self.off["bins"] + self.off["bin"] * binind
                runcur = read_int_from_memory(bin_addr + self.off["runcur"], safe=True)
                if runcur == run:
                    kind = "runcur"
                else:
                    kind = "run"
                bins[index][binind].append({
                    "kind": kind,
                    "header": run,
                    "bin": bin_addr,
                    "addr": addr + reg0,
                    "size": nregs * reg_size,
                    "reg_size": reg_size,
                    "nregs": nregs,
                    "nfree": read_int32_from_memory(run + 0x4),
                    "free": self.read_free_regions(run + 0x8, nregs),
                })
        if large_pad is None:
            # Cache-oblivious runs are padded by one page, so the run size is a large size class plus a page.
            # It is 0 with --disable-cache-oblivious, where the run size is a large size class.
            # Both fit if the size class plus a page is also a size class (e.g., 0x5000 of 0x4000 and 0x5000).
            sizes = {self.size_from_szind(x) for x in range(self.nbins, self.nclasses)}
            padded = unpadded = 0
            for _, _, run_size in found:
                if run_size not in sizes:
                    padded += 1
                elif run_size - self.page not in sizes:
                    unpadded += 1
            if unpadded and not padded:
                large_pad = 0
            else:
                large_pad = self.page
        for index, addr, run_size in found:
            if run_size > large_pad:
                self.large[index].append(self.large_record(addr, addr, run_size - large_pad, run_size))
        return bins

    def find_tcache(self, start, data, arenas):
        found = self.find_tcache_pointer(start, data)
        if found is None:
            return None
        slot, tcache = found # slot is tsd.tcache
        arena = read_int_from_memory(slot + self.off["tsd_arena"], safe=True)
        return tcache + self.tbins_offset, arenas.get(arena)

    def read_cache_bin(self, tbin):
        # v4.1~ moved avail past the end of the stack
        return self.read_tbin(tbin, grows_down=self.version >= (4, 1))

    def offsets(self):
        return [
            ("chunksize", self.chunksize),
            ("offsetof(arena_t, bins)", self.off["bins"]),
            ("sizeof(arena_bin_t)", self.off["bin"]),
            ("offsetof(arena_bin_t, runcur)", self.off["runcur"]),
            ("offsetof(arena_chunk_t, map_bits)", self.off["mapbits"]),
            ("map_bias", self.off["map_bias"]),
            ("map_misc_offset", self.off["map_misc_offset"]),
            ("sizeof(arena_chunk_map_misc_t)", self.off["misc"]),
            ("offsetof(arena_chunk_map_misc_t, run)", self.off["run"]),
            ("offsetof(tcache_t, tbins)", self.tbins_offset),
        ]


class JemallocV5(JemallocBase):
    """jemalloc v5.x heap parser: je_arenas -> arena_t -> bin_t -> slab (extent_t/edata_t)."""

    SMALL_LIMIT = 0x4000 # small size classes are smaller than 4 pages; updated after the page size is known
    SLAB_NAME = "slab"
    NFREE_NAME = "e_bits.nfree"

    # Offsets of the default build. The entry of the newest version not newer than the target is used.
    # (offsetof(arena_t, bins), sizeof(bin_t), offsetof(bin_t, slabcur)) per architecture
    ARENA_TABLE = {
        "x86_64": {
            (5, 0): (0x3fc8, 0x108, 0x68), (5, 1): (0x3fd8, 0x108, 0x68), (5, 2): (0x7208, 0x118, 0x70),
            (5, 3): (0x13468, 0xe0, 0xc0), (5, 3, 1): (0x13b40, 0xe0, 0xc0), (5, 4): (0x189c0, 0xe0, 0xc0)
        },
        "x86_32": {
            (5, 0): (0x1840, 0xdc, 0x54), (5, 1): (0x184c, 0xdc, 0x54), (5, 2): (0x2390, 0xe4, 0x58),
            (5, 3): (0x55f4, 0xac, 0x9c), (5, 3, 1): (0x5900, 0xac, 0x9c), (5, 4): (0x6b80, 0xac, 0x9c)
        },
        "ARM64": { # 64KB pages since v5.3.1
            (5, 0): (0x4010, 0x110, 0x70), (5, 1): (0x4020, 0x110, 0x70), (5, 2): (0x7250, 0x120, 0x78),
            (5, 3): (0x134c8, 0xe8, 0xc8), (5, 3, 1): (0x125c0, 0xe8, 0xc8), (5, 4): (0x16e80, 0xe8, 0xc8)
        },
        "ARM32": {
            (5, 0): (0x19b8, 0xf0, 0x58), (5, 1): (0x19c0, 0xf0, 0x58), (5, 2): (0x2528, 0xf8, 0x60),
            (5, 3): (0x5ed0, 0xb8, 0xa8), (5, 3, 1): (0x61c0, 0xb8, 0xa8), (5, 4): (0x7700, 0xb8, 0xa8)
        },
        "m68k": {
            (5, 1): (0x184c, 0xdc, 0x54), (5, 2): (0x2390, 0xe4, 0x58),
            (5, 3): (0x55f0, 0xac, 0x9c), (5, 3, 1): (0x5900, 0xac, 0x9c), (5, 4): (0x6b80, 0xac, 0x9c)
        },
    }
    # (offsetof(extent_t/edata_t, ql_link), (ph_link), (e_slab_data)) per architecture
    EXTENT_TABLE = {
        "x86_64": {(5, 0): (0x18, 0x28, 0x40), (5, 3): (0x28, 0x28, 0x40)},
        "x86_32": {(5, 0): (0x10, 0x18, 0x24), (5, 3): (0x1c, 0x1c, 0x28)},
        "ARM64": {(5, 0): (0x18, 0x28, 0x40), (5, 3): (0x28, 0x28, 0x40)},
        "ARM32": {(5, 0): (0x10, 0x18, 0x24), (5, 2): (0x10, 0x18, 0x28), (5, 3): (0x20, 0x20, 0x30)},
        "m68k": {(5, 1): (0x10, 0x18, 0x24), (5, 3): (0x1c, 0x1c, 0x28)},
    }

    def parse(self, arenas_addr=None):
        specified_arenas = arenas_addr is not None
        self.resolve_layout()
        if arenas_addr is None:
            arenas_addr = self.symbol_address("arenas")
        if arenas_addr is None:
            self.messages.append("Use heuristic search for je_arenas")
            arenas_addr = self.find_arenas_heuristic()
        if arenas_addr is None:
            return "Could not find je_arenas, retry with --arenas"
        if not is_valid_addr(arenas_addr):
            return "Invalid je_arenas: {:#x}".format(arenas_addr)

        arena0 = read_int_from_memory(arenas_addr)
        if not self.from_types and arena0 and self.arena_index(arena0, self.off["bins"]) is None:
            self.calibrate_bins_offset(arena0)
        narenas = self.resolve_narenas(arenas_addr)
        for index in range(narenas):
            arena = read_int_from_memory(arenas_addr + self.ptrsize * index)
            if arena:
                if specified_arenas and self.arena_index(arena, self.off["bins"], min_count=0) not in (-1, index):
                    return "Invalid je_arenas: {:#x} (invalid arena[{:d}])".format(arenas_addr, index)
                self.arenas[index] = arena
        if specified_arenas and not self.arenas:
            return "Invalid je_arenas: {:#x} (no valid arenas)".format(arenas_addr)
        self.messages.append("je_arenas: {:#x} (narenas={:d})".format(arenas_addr, narenas))

        if self.sz_index2size is None:
            self.page = self.resolve_quantum()
        else:
            self.page = self.resolve_page()
        if self.page != 0x1000:
            self.set_size_classes(self.page * 4)
            self.messages.append("page size: {:#x}".format(self.page))
        self.nfree_mask = (self.page >> 2) - 1 # the width is LG_PAGE - 2
        self.resolve_shards()
        self.bins = self.collect_slabs()
        self.collect_large()
        return None

    def resolve_layout(self):
        ptr = self.ptrsize

        if self.version < (5, 1):
            bin_type = "struct arena_bin_s"
        else:
            bin_type = "struct bin_s"
        self.off = {
            "bins": GefUtil.offsetof("struct arena_s", "bins") or GefUtil.offsetof("struct arena_s", "all_bins"),
            "bin": GefUtil.sizeof(bin_type),
            "slabcur": GefUtil.offsetof(bin_type, "slabcur"),
            "nonfull": GefUtil.offsetof(bin_type, "slabs_nonfull"),
            "full": GefUtil.offsetof(bin_type, "slabs_full"),
        }
        self.from_types = None not in self.off.values()
        # pointers and uint64_t are aligned to 2 bytes on m68k (v5.1~ support it)
        if is_m68k():
            layout = "m68k"
        else:
            layout = self.layout
        if not self.from_types:
            # slabcur, slabs_nonfull (pairing heap: root, [auxcount (v5.3~)]) and slabs_full are adjacent.
            bins, size, slabcur = self.table_entry(self.ARENA_TABLE[layout])
            if is_riscv32(): # pthread_mutex_t is 32 bytes instead of 24
                size += 8
                slabcur += 8
            nonfull = slabcur + ptr
            if self.version >= (5, 3):
                full = nonfull + ptr * 2
            else:
                full = nonfull + ptr
            self.off.update(bins=bins, bin=size, slabcur=slabcur, nonfull=nonfull, full=full)

        # v5.2 has `bins_t bins[]`, which points to bin_t; the others embed bin_t.
        self.bins_indirect = self.version[:2] == (5, 2)
        self.bin_offsets = None

        # e_bits: arena[0:12], slab[12], ..., state[S:N], szind[N:N+W], nfree[N+W:N+W+LG_PAGE-2]
        # W is the bit width of the number of size classes, which are fewer on 32-bit.
        if self.version < (5, 1):
            self.state_shift, self.szind_shift = 15, 17
        elif self.version < (5, 3):
            self.state_shift, self.szind_shift = 16, 18
        else:
            self.state_shift, self.szind_shift = 17, 20
        if ptr == 8:
            szind_width = 8
        else:
            szind_width = 7
        self.szind_mask = (1 << szind_width) - 1
        self.nfree_shift = self.szind_shift + szind_width

        # extent_t/edata_t: e_bits, e_addr, e_size_esn, ..., ql_link, ph_link, e_slab_data (bitmap)
        self.e_size = 8 + ptr
        self.ql_link, self.ph_link, self.slab_bitmap = self.table_entry(self.EXTENT_TABLE[layout])
        if self.version < (5, 3):
            extent_type, members = "struct extent_s", ("ql_link", "ph_link", "e_slab_data")
        else:
            extent_type, members = "struct edata_s", ("ql_link_active", "heap_link", "e_slab_data")
        offsets = [GefUtil.offsetof(extent_type, x) for x in members]
        if None not in offsets:
            self.ql_link, self.ph_link, self.slab_bitmap = offsets

        # cache_bin_t: low_water, ncached, tstats, avail (v5.0~v5.2)
        #              stack_head, tstats, low_bits_low_water, low_bits_full, low_bits_empty, bin_info (v5.3.1~) (v5.3~)
        if self.version < (5, 3):
            self.cache_bin_size = align(0x10 + ptr, self.u64_align)
        else:
            self.cb_low_bits = align(ptr, self.u64_align) + 8
            if self.version < (5, 3, 1):
                self.cache_bin_size = align(self.cb_low_bits + 6, self.u64_align)
            else:
                self.cache_bin_size = align(self.cb_low_bits + 8, self.u64_align)
        cb_low_bits = GefUtil.offsetof("struct cache_bin_s", "low_bits_low_water")
        cache_bin_size = GefUtil.sizeof("struct cache_bin_s")
        if cache_bin_size is not None:
            self.cache_bin_size = cache_bin_size
        if cb_low_bits is not None:
            self.cb_low_bits = cb_low_bits
        return

    def resolve_page(self):
        """Return the page size of the build. ARM64 builds use 64KB pages by default since v5.3.1.
        The slab of a size class that divides the page is one page,
        and e_size_esn holds the size and a serial number below the page size."""
        for arena in self.arenas.values():
            for i, size in enumerate(self.small_sizes):
                if size > 0x1000 or size & (size - 1):
                    continue
                bin_addr = self.bin_address(arena, i)
                if not bin_addr:
                    continue
                slabcur = read_int_from_memory(bin_addr + self.off["slabcur"], safe=True)
                if slabcur:
                    return 1 << max(read_int_from_memory(slabcur + self.e_size).bit_length() - 1, 12)
        return 0x1000

    def resolve_quantum(self):
        """Set the quantum (8 or 16) whose size classes fit the slabs of the bins, and return the page size.
        The slab of a size class is the smallest multiple of the page that is a multiple of the region size (slab_size())."""
        if self.quantum == 8:
            quantums = (8, 16)
        else:
            quantums = (16, 8)
        best = None
        for quantum in quantums:
            self.quantum = quantum
            self.set_size_classes(self.SMALL_LIMIT)
            page = self.resolve_page()
            self.set_size_classes(page * 4)
            score = 0
            for arena in self.arenas.values():
                for i, size in enumerate(self.small_sizes):
                    bin_addr = self.bin_address(arena, i)
                    if not bin_addr:
                        continue
                    slabcur = read_int_from_memory(bin_addr + self.off["slabcur"], safe=True)
                    if not slabcur:
                        continue
                    slab_size = (read_int_from_memory(slabcur + self.e_size, safe=True) or 0) & ~(page - 1)
                    if slab_size == page * size // math.gcd(page, size):
                        score += 1
                    else:
                        score -= 1
            if best is None or score > best[0]:
                best = (score, quantum, page)
        _, self.quantum, page = best
        self.set_size_classes(self.SMALL_LIMIT)
        if self.quantum != quantums[0]:
            self.messages.append("quantum: {:#x}".format(self.quantum))
        return page

    def resolve_shards(self):
        """Set the number of the shards of each size class, which bin_shards of MALLOC_CONF increases from 1.
        v5.2 has them at bins_t.bin_shards, and v5.3~ place them in the bins from arena_bin_offsets[]."""
        self.bin_offsets = None
        offsets = self.symbol_address("arena_bin_offsets")
        if offsets is not None and self.version >= (5, 3):
            self.bin_offsets = slice_unpack(read_memory(offsets, 4 * self.nbins), 4)
        elif self.arenas:
            arena = self.arenas[min(self.arenas)]
            if self.bins_indirect:
                # v5.2 allocates the shards of all size classes in a row after arena_t and points to them from bins_t
                bin_addrs = [self.bin_address(arena, i) for i in range(self.nbins)]
                if None not in bin_addrs:
                    self.bin_offsets = [x - arena for x in bin_addrs]
            elif self.version >= (5, 3):
                # Without the symbol, arena_bin_offsets[] is searched in the writable maps. It holds
                # offsetof(arena_t, all_bins) plus sizeof(bin_t) times the shards before each size class.
                bin_size = self.off["bin"]
                for _, data in self.read_writable_maps():
                    words = slice_unpack(data[:len(data) & ~3], 4)
                    for k in range(len(words) - self.nbins + 1):
                        # the bins follow arena_t like the table
                        if not 0 < words[k] < 0x30000:
                            continue
                        # 1 to BIN_SHARDS_MAX (64) shards per size class
                        if not 0 < words[k + 1] - words[k] <= bin_size * 64:
                            continue
                        offsets = words[k:k + self.nbins]
                        for x, y in zip(offsets, offsets[1:]):
                            if not 0 < y - x <= bin_size * 64 or (y - x) % bin_size:
                                break
                        else:
                            # bin[i].slabcur of the arena must be a slab of size class i
                            self.bin_offsets = offsets
                            if self.arena_index(arena, None, min_count=1) is not None:
                                self.off["bins"] = offsets[0]
                                break
                            self.bin_offsets = None
                    if self.bin_offsets is not None:
                        break
        self.n_shards = []
        for i in range(self.nbins):
            n_shards = self.symbol_value("bin_infos[{:d}].n_shards".format(i))
            # the shards of a size class lie up to the offset of the next one
            if n_shards is None and self.bin_offsets is not None:
                if i + 1 < self.nbins:
                    n_shards = (self.bin_offsets[i + 1] - self.bin_offsets[i]) // self.off["bin"]
            self.n_shards.append(n_shards or 1)
        return

    def resolve_narenas(self, arenas_addr):
        narenas = self.symbol_value("narenas_total")
        if narenas is not None:
            return narenas

        # je_arenas[MALLOCX_ARENA_LIMIT]; the oversize arena may follow many NULL slots.
        count = 0
        for i in range(4095):
            value = read_int_from_memory(arenas_addr + self.ptrsize * i, safe=True)
            if value is None or value & 0x3f or (value and not is_valid_addr(value)):
                break
            if value:
                if self.arena_index(value, self.off["bins"], min_count=0) not in (-1, i):
                    break
                count = i + 1
        return count

    def bin_address(self, arena, index, bins_off=None):
        if bins_off is None:
            bins_off = self.off["bins"]
        if self.bins_indirect:
            return read_int_from_memory(arena + bins_off + self.ptrsize * index, safe=True)
        if self.bin_offsets is not None:
            return arena + self.bin_offsets[index]
        return arena + bins_off + self.off["bin"] * index

    def arena_index(self, arena, bins_off, min_count=3):
        """Validate an arena_t candidate and return its index, or None.
        bin[i].slabcur must be a slab of size class i, and all of them must agree on the arena index."""
        index = None
        count = 0
        for i in range(self.nbins):
            bin_addr = self.bin_address(arena, i, bins_off)
            if not bin_addr or not is_valid_addr(bin_addr + self.off["slabcur"]):
                return None
            for field in ("slabcur", "nonfull", "full"):
                slab = read_int_from_memory(bin_addr + self.off[field], safe=True)
                if slab is None:
                    return None
                if slab == 0:
                    continue
                ebits = read_int64_from_memory(slab, safe=True)
                if ebits is None or (ebits >> 12) & 1 == 0 or (ebits >> self.szind_shift) & self.szind_mask != i:
                    return None
                if index is None:
                    index = ebits & 0xfff
                elif index != ebits & 0xfff:
                    return None
                count += field == "slabcur"
        if count < min_count:
            return None
        if index is None:
            return -1
        return index

    def find_bin0_candidates(self, pages, min_votes=3):
        """Return (address of bin[0], sizeof(bin_t)) pairs in order of votes.
        Since bin[i].slabcur points to a slab of size class i, the words pointing to slabs
        line up as `bin0 + sizeof(bin_t) * i + offsetof(bin_t, slabcur)`."""
        hits = collections.defaultdict(list)
        for page_addr, page in pages.items():
            for k, value in enumerate(slice_unpack(page, self.ptrsize)):
                if value == 0 or value & 0x3f: # extent_t/edata_t is cacheline-aligned
                    continue
                ebits = self.word_at(pages, value, 8)
                if ebits is None or (ebits >> 12) & 1 == 0:
                    continue
                szind = (ebits >> self.szind_shift) & self.szind_mask
                if szind < self.nbins:
                    hits[ebits & 0xfff].append((page_addr + self.ptrsize * k, szind))

        votes = collections.Counter()
        for group in hits.values():
            strides = collections.Counter()
            for (x1, i1), (x2, i2) in itertools.combinations(group[:64], 2):
                d, di = x2 - x1, i2 - i1
                if di < 0:
                    d, di = -d, -di
                if di and d % di == 0 and 0 < d // di < 0x400 and d // di % self.ptrsize == 0:
                    strides[d // di] += 1
            for stride in dict.fromkeys([self.off["bin"]] + [size for size, _ in strides.most_common(3)]):
                for x, i in group:
                    votes[(x - self.off["slabcur"] - stride * i, stride)] += 1
        return [key for key, count in votes.most_common() if count >= min_votes]

    def bins_offset(self, pages, arena, bin0):
        if not self.bins_indirect:
            return bin0 - arena
        for addr in range(arena, bin0, self.ptrsize):
            if self.word_at(pages, addr) == bin0:
                return addr - arena
        return None

    def score_arenas_array(self, pages, base, bins_off):
        """Return (validated arenas, leading entries that are NULL or look like arenas), or None if inconsistent.
        je_arenas[] has many NULL slots, while a variable like `a0` next to it is followed by other variables."""
        validated = 0
        for i in range(0x40):
            value = self.word_at(pages, base + self.ptrsize * i)
            if value is None or (value and (value & 0x3f or self.word_at(pages, value) is None)):
                return None
            if value == 0:
                continue
            index = self.arena_index(value, bins_off, min_count=0)
            if index not in (-1, i):
                return None
            if index == i:
                validated += 1
        return validated, 0x40

    def find_arenas_heuristic(self):
        pages = self.read_writable_pages()
        table_bins = self.off["bins"]
        table_bin = self.off["bin"]
        # a process using a few size classes (e.g., a CTF challenge) has slabcur in less than 3 bins (5.3~),
        # so the second pass accepts 1 or 2 of them only if je_arenas[] has the arena at its index
        for min_count in (3, 1):
            self.off["bin"] = table_bin
            for bin0, stride in self.find_bin0_candidates(pages, min_count)[:8]:
                self.off["bin"] = stride
                arena_end = bin0 + stride * self.nbins
                refs = collections.defaultdict(list)
                expected = {bin0 - table_bins}
                for page_addr, page in pages.items():
                    for k, value in enumerate(slice_unpack(page, self.ptrsize)):
                        slot = page_addr + self.ptrsize * k
                        if value == bin0 and self.bins_indirect:
                            expected.add(slot - table_bins)
                        if value & 0x3f or not 0 < bin0 - value < 0x30000 or value <= slot < arena_end:
                            continue
                        refs[value].append(slot)

                # The arena at the offset of the table comes first. Otherwise, the head of arena_t is referred to
                # from je_arenas, tsd and tcache, while the base_t header in front of it is referred to only from b0.
                # On 32-bit, objects near the arena are also candidates, so the table is needed to tell them apart.
                for arena in sorted(refs, key=lambda x: (x not in expected, -len(refs[x]))):
                    bins_off = self.bins_offset(pages, arena, bin0)
                    if bins_off is None:
                        continue
                    index = self.arena_index(arena, bins_off, min_count=min_count)
                    if index is None:
                        continue
                    best = None
                    for slot in refs[arena]:
                        base = slot - self.ptrsize * index
                        score = self.score_arenas_array(pages, base, bins_off)
                        if score is None or (min_count < 3 and score[0] == 0):
                            continue
                        if best is None or score > best[0]:
                            best = (score, base)
                    if best is not None:
                        self.off["bins"] = bins_off
                        return best[1]
        self.off["bin"] = table_bin
        return None

    def calibrate_bins_offset(self, arena):
        pages = self.read_writable_pages()
        table_bin = self.off["bin"]
        # the arena is known, so bins with slabcur less than 3 are also accepted
        for min_count in (3, 1):
            for bin0, stride in self.find_bin0_candidates(pages, min_count)[:8]:
                if not 0 < bin0 - arena < 0x30000:
                    continue
                self.off["bin"] = stride
                bins_off = self.bins_offset(pages, arena, bin0)
                if bins_off is not None and self.arena_index(arena, bins_off, min_count=min_count) is not None:
                    self.off["bins"] = bins_off
                    return
        self.off["bin"] = table_bin
        return

    def scan_slabs(self):
        """Return {(arena index, szind): [extent]} of the active slabs found in memory.
        Full slabs of automatic arenas are not linked from bin_t, so they are found only by this."""
        slabs = collections.defaultdict(list)
        pages = self.read_writable_pages()
        for start, data in self.read_writable_maps():
            ebits_list = slice_unpack(data, 8)
            for k in range(0, len(ebits_list) - 15, 8): # extent_t/edata_t is cacheline-aligned
                ebits = ebits_list[k]
                szind = (ebits >> self.szind_shift) & self.szind_mask
                state = (ebits >> self.state_shift) & ((1 << (self.szind_shift - self.state_shift)) - 1)
                if (ebits >> 12) & 1 == 0 or state != 0 or szind >= self.nbins: # active slab only
                    continue
                pos = k * 8
                addr, size = slice_unpack(data[pos + 8:pos + 8 + self.ptrsize * 2], self.ptrsize)
                size &= ~(self.page - 1)
                if addr == 0 or addr & (self.page - 1) or size == 0 or size % self.small_sizes[szind]:
                    continue
                nregs = size // self.small_sizes[szind]
                if nregs > self.page // 8 or addr not in pages:
                    continue
                free = self.free_regions(data[pos + self.slab_bitmap:pos + self.slab_bitmap + (nregs + 63) // 64 * 8], nregs)
                if len(free) != (ebits >> self.nfree_shift) & self.nfree_mask:
                    continue
                slabs[(ebits & 0xfff, szind)].append(start + pos)
        return slabs

    def read_slab(self, kind, extent, szind, bin_addr):
        ebits = read_int64_from_memory(extent)
        addr = read_int_from_memory(extent + 0x8)
        size = read_int_from_memory(extent + self.e_size) & ~(self.page - 1)
        reg_size = self.size_from_szind(szind)
        nregs = size // reg_size
        return {
            "kind": kind,
            "header": extent,
            "bin": bin_addr,
            "addr": addr,
            "size": size,
            "reg_size": reg_size,
            "nregs": nregs,
            "nfree": (ebits >> self.nfree_shift) & self.nfree_mask,
            "free": self.read_free_regions(extent + self.slab_bitmap, nregs),
        }

    def heap_nodes(self, root):
        # pairing heap: visit all nodes by following phn_next and phn_lchild
        nodes = []
        seen = set()
        stack = [root]
        while stack and len(nodes) < 0x10000:
            node = stack.pop()
            if node == 0 or node in seen or not is_valid_addr(node):
                continue
            seen.add(node)
            nodes.append(node)
            stack.append(read_int_from_memory(node + self.ph_link + self.ptrsize)) # next
            stack.append(read_int_from_memory(node + self.ph_link + self.ptrsize * 2)) # lchild
        return nodes

    def list_nodes(self, head):
        nodes = []
        current = head
        while current and current not in nodes and is_valid_addr(current):
            nodes.append(current)
            current = read_int_from_memory(current + self.ql_link)
            if current == head:
                break
        return nodes

    def collect_slabs(self):
        scanned = self.scan_slabs()
        bins = collections.defaultdict(lambda: collections.defaultdict(list))
        for index, arena in self.arenas.items():
            for i in range(self.nbins):
                bin_addr = self.bin_address(arena, i)
                if not bin_addr or not is_valid_addr(bin_addr):
                    continue
                slabs = []
                # the shards of a size class follow the first one
                for shard in range(self.n_shards[i]):
                    shard_addr = bin_addr + self.off["bin"] * shard
                    slabcur = read_int_from_memory(shard_addr + self.off["slabcur"])
                    if slabcur:
                        slabs.append(("slabcur", slabcur, shard_addr))
                    for slab in self.heap_nodes(read_int_from_memory(shard_addr + self.off["nonfull"])):
                        slabs.append(("slabs_nonfull", slab, shard_addr))
                    for slab in self.list_nodes(read_int_from_memory(shard_addr + self.off["full"])):
                        slabs.append(("slabs_full", slab, shard_addr))
                linked = {slab for _, slab, _ in slabs}
                slabs += [("unlinked", slab, bin_addr) for slab in scanned[(index, i)] if slab not in linked]
                for kind, extent, shard_addr in slabs:
                    bins[index][i].append(self.read_slab(kind, extent, i, shard_addr))
        return bins

    def resolve_rtree(self, vaddr_bits=None):
        # Default virtual address widths, overridden by rtree_levels when debug symbols are present.
        self.vaddr_bits = vaddr_bits or self.ptrsize * 8
        levels = self.symbol_address("rtree_levels")
        if levels is not None:
            bits, cumbits = slice_unpack(read_memory(levels, 8), 4)
            self.vaddr_bits = self.ptrsize * 8 - (cumbits - bits)
        page_bits = self.page.bit_length() - 1
        nsb = self.vaddr_bits - page_bits
        if nsb <= 10:
            height = 1
        elif nsb <= 36:
            height = 2
        else:
            height = 3
        widths = []
        for i in range(height):
            if i >= height - nsb % height:
                widths.append(nsb // height + 1)
            else:
                widths.append(nsb // height)
        self.rtree_levels = []
        cumbits = self.ptrsize * 8 - self.vaddr_bits
        for bits in widths:
            cumbits += bits
            self.rtree_levels.append((bits, cumbits))
        if levels is not None:
            values = slice_unpack(read_memory(levels, height * 8), 4)
            self.rtree_levels = list(zip(values[::2], values[1::2]))
        if self.ptrsize * 8 - self.vaddr_bits >= self.szind_mask.bit_length():
            leaf_size = self.ptrsize
        else:
            if self.version < (5, 3):
                leaf_size = align(self.ptrsize + 5, self.ptrsize)
            else:
                leaf_size = align(self.ptrsize + 4, self.ptrsize)
        self.leaf_size = GefUtil.sizeof("struct rtree_leaf_elm_s") or leaf_size
        if self.version >= (5, 3):
            self.extent_mask = ((1 << self.vaddr_bits) - 1) & ~0x3f
        else:
            self.extent_mask = ((1 << self.vaddr_bits) - 1) & ~1
        known = {r["header"]: r["addr"] for bins in self.bins.values() for records in bins.values() for r in records}
        root = self.symbol_address("extents_rtree.root") or self.symbol_address("arena_emap_global.rtree.root")
        if root is not None:
            if all(self.rtree_extent(root, addr) == extent for extent, addr in known.items()):
                return root
            return None

        # Locate a leaf via a known slab and then its parent via the leaf pointer.
        # Validate the candidate root against independent slab addresses before using it.
        pages = self.read_writable_pages()
        leaves = {}
        leaf_bits = self.rtree_levels[-1][0]
        for start, data in self.read_writable_maps():
            for i, value in enumerate(slice_unpack(data, self.ptrsize)):
                extent = value & self.extent_mask
                if extent in known:
                    addr = known[extent]
                    leaf = start + i * self.ptrsize - ((addr >> page_bits) & ((1 << leaf_bits) - 1)) * self.leaf_size
                    if self.word_at(pages, leaf) is not None:
                        leaves[leaf] = addr
        for level in range(len(self.rtree_levels) - 2, -1, -1):
            parents = {}
            bits, cumbits = self.rtree_levels[level]
            shift = self.ptrsize * 8 - cumbits
            for start, data in self.read_writable_maps():
                for i, value in enumerate(slice_unpack(data, self.ptrsize)):
                    if value not in leaves:
                        continue
                    addr = leaves[value]
                    parent = start + i * self.ptrsize - ((addr >> shift) & ((1 << bits) - 1)) * self.ptrsize
                    if level:
                        parents[parent] = addr
                    elif all(self.rtree_extent(parent, a) == e for e, a in known.items()):
                        # TLS caches also contain leaf pointers, but are not sparse node arrays.
                        nodes = read_memory(parent, (1 << bits) * self.ptrsize, safe=True)
                        if nodes is None:
                            continue
                        nodes = slice_unpack(nodes, self.ptrsize)
                        for node in nodes:
                            if node and (node % self.ptrsize != 0 or self.word_at(pages, node) is None):
                                break
                        else:
                            return parent
            leaves = parents
        return None

    def rtree_leaf(self, root, addr):
        pages = self.read_writable_pages()
        node = root
        for bits, cumbits in self.rtree_levels[:-1]:
            index = (addr >> (self.ptrsize * 8 - cumbits)) & ((1 << bits) - 1)
            node = self.word_at(pages, node + index * self.ptrsize)
            if not node:
                return None
        return node

    def rtree_extent(self, root, addr):
        leaf = self.rtree_leaf(root, addr)
        if leaf is None:
            return None
        bits, cumbits = self.rtree_levels[-1]
        index = (addr >> (self.ptrsize * 8 - cumbits)) & ((1 << bits) - 1)
        value = self.word_at(self.read_writable_pages(), leaf + index * self.leaf_size)
        if value is not None:
            return value & self.extent_mask
        return None

    def collect_large(self):
        if self.ptrsize == 4:
            widths = (32,)
        elif is_x86_64() or is_arm64():
            widths = (48, 57, 64)
        else:
            widths = (64, 48, 57)
        for width in widths:
            root = self.resolve_rtree(width)
            if root is not None:
                break
        if root is None:
            self.messages.append("Could not find the rtree; large allocations are unavailable")
            return
        self.messages.append("rtree root: {:#x}".format(root))
        leaf_bits, cumbits = self.rtree_levels[-1]
        shift = self.ptrsize * 8 - cumbits
        span = 1 << (leaf_bits + shift)
        seen = set()
        pages = self.read_writable_pages()
        large_pad = self.symbol_value("sz_large_pad")
        if large_pad is None and self.symbol_value("config_cache_oblivious") == 0:
            large_pad = 0
        found = []
        for start, data in self.read_writable_maps():
            end = start + len(data)
            addr = start & ~((1 << shift) - 1)
            while addr < end:
                leaf = self.rtree_leaf(root, addr)
                stop = min(end, (addr & ~(span - 1)) + span)
                if leaf is not None:
                    for page in range(addr, stop, 1 << shift):
                        index = (page >> shift) & ((1 << leaf_bits) - 1)
                        value = self.word_at(pages, leaf + index * self.leaf_size)
                        if value is not None:
                            extent = value & self.extent_mask
                        else:
                            extent = 0
                        if not extent or extent in seen:
                            continue
                        seen.add(extent)
                        ebits = self.word_at(pages, extent, 8)
                        if ebits is None or ebits & (1 << 12) or ebits & 0xfff not in self.arenas:
                            continue
                        state = (ebits >> self.state_shift) & ((1 << (self.szind_shift - self.state_shift)) - 1)
                        szind = (ebits >> self.szind_shift) & self.szind_mask
                        if state or not self.nbins <= szind < self.nclasses:
                            continue
                        base = self.word_at(pages, extent + 8)
                        run_size = self.word_at(pages, extent + self.e_size)
                        if run_size is None:
                            continue
                        if base is None or not base or self.rtree_extent(root, base) != extent:
                            continue
                        found.append((ebits & 0xfff, extent, base, run_size & ~(self.page - 1), szind))
                addr = stop
        if large_pad is None:
            # sz_large_pad is a page with cache_oblivious, which places e_addr at a random cacheline in the first page.
            # It is 0 with --disable-cache-oblivious (e.g., Redis and Valkey) or cache_oblivious:false (v5.3.1~).
            if all(base % self.page == 0 for _, _, base, _, _ in found):
                large_pad = 0
            else:
                large_pad = self.page
        for index, extent, base, run_size, szind in found:
            size = run_size - large_pad
            if size <= 0:
                continue
            # v5.3.1~ can disable large size classes; szind is then only an upper size bound.
            record = self.large_record(extent, base, size)
            record["szind"] = szind
            self.large[index].append(record)
        return

    def cache_bin_address(self, bins, index):
        if index < self.nbins or self.version >= (5, 3):
            return super().cache_bin_address(bins, index)
        # v5.0~v5.2 keep the large cache bins behind the link, descriptor, arena and lg_fill_div[].
        if self.version < (5, 1):
            gap = self.ptrsize * 3
        elif self.version < (5, 2):
            gap = self.ptrsize * 7
        else:
            gap = self.ptrsize * 10
        gap = align(gap + 4 + self.nbins, self.u64_align)
        if self.version < (5, 1):
            small = "tbins_small"
        else:
            small = "bins_small"
        if self.version < (5, 1):
            large = "tbins_large"
        else:
            large = "bins_large"
        small_off = GefUtil.offsetof("struct tcache_s", small)
        large_off = GefUtil.offsetof("struct tcache_s", large)
        if small_off is not None and large_off is not None:
            gap = large_off - small_off - self.cache_bin_size * self.nbins
        return bins + self.cache_bin_size * index + gap

    def is_cache_bin_array(self, data, pos):
        ptr = self.ptrsize
        unpack = GefUtil.get_unpack()
        prev = None
        disabled = None
        for i in range(self.nbins):
            base = pos + self.cache_bin_size * i
            if self.version >= (5, 3):
                stack_head = unpack(data[base:base + ptr])
                full, empty = slice_unpack(data[base + self.cb_low_bits + 2:base + self.cb_low_bits + 6], 2)
                capacity = (empty - full) & 0xffff
                # the bins above tcache_max (32KB by default) share disabled_bin, whose capacity is 0
                if prev is not None and stack_head and capacity == 0 and stack_head & 0xffff == empty:
                    if disabled not in (None, stack_head):
                        return False
                    disabled = stack_head
                    continue
                if disabled is not None:
                    return False
                if (
                    stack_head == 0
                    or stack_head % ptr
                    or capacity == 0
                    or capacity % ptr
                    or (empty - stack_head) & 0xFFFF > capacity
                ):
                    return False
                if prev is not None and (full != prev[1] or abs(stack_head - prev[0]) >= 0x10000):
                    return False
                prev = (stack_head, empty)
            else:
                ncached = u32(data[base + 4:base + 8])
                avail = unpack(data[base + 0x10:base + 0x10 + ptr])
                if avail == 0 or avail % ptr:
                    return False
                if prev is not None:
                    capacity = (avail - prev) // ptr
                    if not 0 < capacity <= 0x400 or (avail - prev) % ptr or ncached > capacity:
                        return False
                elif ncached > 0x400:
                    return False
                prev = avail
        return True

    def find_tcache(self, start, data, arenas):
        # tcache is embedded in tsd, so the cache_bin_t array itself is in the TLS.
        for pos in range(0, len(data) - self.cache_bin_size * self.nbins + 1, self.ptrsize):
            if self.is_cache_bin_array(data, pos):
                return start + pos, self.tcache_arena(start + pos, arenas)
        return None

    def tcache_arena(self, bins, arenas):
        """Return the index of the arena that the tcache is bound to, or None.
        The pointer is tcache_t.arena behind bins_small[] (v5.0~v5.2) or tcache_slow_t.arena
        (v5.3~, tcache_t.tcache_slow is in front of bins[]). Their offsets vary, so look for a known arena."""
        if self.version >= (5, 3):
            start, size = read_int_from_memory(bins - align(self.ptrsize, self.u64_align)), 0x40
        else:
            start, size = bins + self.cache_bin_size * self.nbins, 0x100
        if not is_valid_addr(start):
            return None
        for value in slice_unpack(read_memory(start, size), self.ptrsize):
            if value in arenas:
                return arenas[value]
        return None

    def read_cache_bin(self, cache_bin):
        if self.version >= (5, 3):
            stack_head = read_int_from_memory(cache_bin)
            empty = read_int16_from_memory(cache_bin + self.cb_low_bits + 4)
            ncached = ((empty - stack_head) & 0xffff) // self.ptrsize
            top = stack_head
        else:
            ncached = read_int32_from_memory(cache_bin + 0x4)
            top = read_int_from_memory(cache_bin + 0x10) - ncached * self.ptrsize
        if ncached == 0:
            return top, []
        # the first entry is returned by the next malloc
        return top, list(slice_unpack(read_memory(top, ncached * self.ptrsize), self.ptrsize))

    def offsets(self):
        return [
            ("offsetof(arena_t, bins)", self.off["bins"]),
            ("sizeof(bin_t)", self.off["bin"]),
            ("offsetof(bin_t, slabcur)", self.off["slabcur"]),
            ("offsetof(bin_t, slabs_nonfull)", self.off["nonfull"]),
            ("offsetof(bin_t, slabs_full)", self.off["full"]),
        ]


@register_command
class JemallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """jemalloc (v3.0~) arena/bin/slab(run)/large/tcache viewer."""

    _cmdline_ = "jemalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-A", "--arenas", type=AddressUtil.parse_address,
                        help="the address of je_arenas (the arena pointer array; v5.x only).")
    parser.add_argument("-V", "--jemalloc-version",
                        help="the jemalloc version (e.g. 5.3.0) if the embedded version string is not found.")
    parser.add_argument("-i", "--arena-index", type=int,
                        help="dump only the specified arena and the tcaches bound to it.")
    parser.add_argument("-b", "--bin-index", type=int, help="dump only the specified size class index (small or large).")
    parser.add_argument("-x", "--address", type=AddressUtil.parse_address,
                        help="show the arena, size class, slab region and state of this address.")
    parser.add_argument("-t", "--tcache", action="store_true", help="also dump the tcache of each thread.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet mode.")
    parser.add_argument("-v", "--verbose", action="store_true", help="also dump the state of each region.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}                    # dump small and large allocations of all arenas",
        "{0:s} -t -i 0            # dump arena[0] and the tcaches bound to it",
        "{0:s} -t -b 1            # dump bin[1] (size=0x10) of all arenas and tcaches",
        "{0:s} -x 0x7ffff701d008  # show which region the address belongs to",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified jemalloc (v5.x) structure:",
        "",
        "+-je_arenas[]-+    +-arena_t-----------------+",
        "| arena[0]    |--->| ...                     |",
        "| arena[1]    |    | bins[] (v5.2: bins_t)   |",
        "| ...         |    |  bin_t                  |",
        "+-------------+    |   slabcur               |---------------------------+",
        "                   |   slabs_nonfull         |--> pairing heap of slabs  |",
        "                   |   slabs_full            |--> list of slabs          |",
        "                   |  ...                    |                           |",
        "                   +-------------------------+                           |",
        "                                                                         |",
        "  +----------------------------------------------------------------------+",
        "  |",
        "  v",
        "+-extent_t (v5.0~v5.2) / edata_t (v5.3~)-+       +-slab------+",
        "| e_bits (arena, slab, szind, nfree)     |       | region[0] |",
        "| e_addr                                 |------>| region[1] |",
        "| e_size_esn                             |       | ...       |",
        "| ...                                    |       +-----------+",
        "| slab_data.bitmap[] (bit=1 means free)  |",
        "+----------------------------------------+",
        "",
        "+-tsd (TLS)-------------------------------------+",
        "| tcache.bins_small[] (~v5.2) / bins[] (v5.3~)  |",
        "|  v5.0~v5.2: avail      -> objs[-ncached..-1]  |",
        "|  v5.3~    : stack_head -> objs[0..ncached-1]  |",
        "+-----------------------------------------------+",
        "",
        "Simplified jemalloc (v3.x/v4.x) structure:",
        "",
        "+-arena_t-------------+    +-chunk (v3.x: 4MB, v4.x: 2MB)-----------------+",
        "| ind                 |<---| arena_chunk_t                                |",
        "| ...                 |    |  arena                                       |",
        "| bins[]              |    |  map[] / map_bits[] (page state, bin index)  |",
        "|  arena_bin_t        |    |  map_misc[] (v4.x)                           |",
        "|   runcur            |--->|   arena_run_t (v4.x: binind, nfree, bitmap)  |",
        "|   runs (nonfull)    |    |  ...                                         |",
        "+---------------------+    | run pages                                    |",
        "                           |  arena_run_t (v3.x: bin, nextind, nfree)     |",
        "                           |  bitmap (v3.x)                               |",
        "                           |  region[0], region[1], ...                   |",
        "                           +----------------------------------------------+",
        "",
        "+-TLS--------------------------------------------------------+",
        "| tcache_tls (v3.x) / tsd.tcache (v4.x) --> tcache_t.tbins[] |",
        "|  v3.x~v4.0: avail[0..ncached-1]                            |",
        "|  v4.1~    : avail -> objs[-ncached..-1]                    |",
        "+------------------------------------------------------------+",
        "",
        "* Objects cached in tcache are marked as used in the slab/run bitmap.",
        "* Full slabs/runs are not linked from the bin. GEF finds them by scanning memory (v5.x shows them as `unlinked`).",
        "* Offsets come from debug types, else built-in values for the version and arch, corrected from memory if needed.",
        "* Without symbols, v5.x finds je_arenas by scanning memory; v3.x/v4.x read the arena of the chunks they find.",
        "* jemalloc's page size (--with-lg-page, 64KB on ARM64 since v5.3.1) may differ from the system's; GEF detects it.",
        "* Large allocations are read from the chunk page map (v3.x/v4.x) or the rtree (v5.x).",
        "* v4.x shows the run range of a large allocation, as cache-oblivious addresses are randomized in its first page.",
        "* v3.x/v4.x huge allocations (outside arena chunks) and jemalloc v2.x or older are not supported.",
    ])

    def detect_version(self):
        if self.args.jemalloc_version:
            m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", self.args.jemalloc_version)
            if not m:
                return None, None
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)), self.args.jemalloc_version

        # The libjemalloc, or the executable if jemalloc is linked statically.
        maps = ProcessMap.get_process_maps()
        paths = [m.path for m in maps if "jemalloc" in os.path.basename(m.path)]
        if not paths:
            codebase = ProcessMap.get_codebase()
            paths = [m.path for m in maps if m.page_start == codebase]

        # e.g. "5.3.0-0-g54eaed1d8b56b1aa528be3bdd1877e59c56fa90c", or "5.3.0-0-g0" bundled with Redis and Valkey
        pattern = re.compile(rb"(\d+)\.(\d+)\.(\d+)-\d+-g[0-9a-f]+")
        for m in maps:
            if m.path not in paths or m.is_writable() or not m.is_readable():
                continue
            data = read_memory(m.page_start, m.size, safe=True)
            if data is None:
                continue
            found = pattern.search(data)
            if found:
                return (int(found.group(1)), int(found.group(2)), int(found.group(3))), found.group(0).decode()
        return None, None

    def region_state(self, record, i):
        addr = record["addr"] + record["reg_size"] * i
        if addr in self.tcache_objs:
            return "free (tcache of thread {:d})".format(self.tcache_objs[addr])
        if i in record["free"]:
            return "free"
        return "used"

    def dump_record(self, record):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        used_address_color = Config.get("theme.heap_chunk_address_used")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        msg = "    {:s} @ {:#x}: addr={!s} size={:#x} reg_size={:s} nregs={:d} nfree={:d}".format(
            record["kind"], record["header"], ProcessMap.lookup(record["addr"]), record["size"],
            Color.colorify_hex(record["reg_size"], chunk_size_color), record["nregs"], len(record["free"]),
        )
        if record["nfree"] != len(record["free"]):
            msg += Color.colorify(" ({:s}={:d} does not match bitmap)".format(
                self.heap.NFREE_NAME, record["nfree"]), corrupted_msg_color)
        self.out.append(msg)

        if self.args.verbose:
            for i in range(record["nregs"]):
                addr = record["addr"] + record["reg_size"] * i
                state = self.region_state(record, i)
                if state == "used":
                    color = used_address_color
                else:
                    color = freed_address_color
                self.out.append("        region[{:d}] {:s} {:s}".format(i, Color.colorify_hex(addr, color), state))
        return

    def dump_arena(self, index, arena, bins):
        title = titlify("arena[{:d}] @ {:#x}".format(index, arena), color="bold", msg_color="bold")
        if self.args.verbose:
            self.out.append(title)
        for i, records in sorted(bins.items()):
            if self.args.bin_index is not None and i != self.args.bin_index:
                continue
            if title not in self.out:
                self.out.append(title)
            self.out.append("bin[{:d}] @ {:#x} (size={:#x}):".format(i, records[0]["bin"], self.heap.size_from_szind(i)))
            for record in records:
                self.dump_record(record)
        for record in sorted(self.heap.large[index], key=lambda r: (r["szind"], r["addr"])):
            if self.args.bin_index is not None and record["szind"] != self.args.bin_index:
                continue
            if title not in self.out:
                self.out.append(title)
            state = self.large_state(record)
            if state == "used":
                color = Config.get("theme.heap_chunk_address_used")
            else:
                color = Config.get("theme.heap_chunk_address_freed")
            if self.heap.version[0] == 4:
                self.out.append("large[{:d}] @ {:#x}: {:s}={:s}-{:s} size={:s} {:s}".format(
                    record["szind"], record["header"], "run",
                    Color.colorify_hex(record["addr"], color), Color.colorify_hex(record["addr"] + record["run_size"], color),
                    Color.colorify_hex(record["size"], Config.get("theme.heap_chunk_size")), state,
                ))
            else:
                self.out.append("large[{:d}] @ {:#x}: {:s}={:s}-{:s} size={:s} {:s}".format(
                    record["szind"], record["header"], "addr",
                    Color.colorify_hex(record["addr"], color), Color.colorify_hex(record["addr"] + record["run_size"], color),
                    Color.colorify_hex(record["size"], Config.get("theme.heap_chunk_size")), state,
                ))
        return

    def large_state(self, record):
        for addr, thread in self.tcache_objs.items():
            if record["addr"] <= addr < record["addr"] + record["run_size"]:
                return "free (tcache of thread {:d})".format(thread)
        return "used"

    def dump_tcaches(self, tcaches):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        for thread_num, arena_index, bins, cache_bins in tcaches:
            if self.args.arena_index is not None and arena_index != self.args.arena_index:
                continue
            if arena_index is None:
                arena_str = "?"
            else:
                arena_str = str(arena_index)
            title = titlify("tcache bins @ {:#x} (thread {:d}, arena[{:s}])".format(bins, thread_num, arena_str))
            if self.args.verbose:
                self.out.append(title)
            for i, (top, objs) in enumerate(cache_bins):
                if self.args.bin_index is not None and i != self.args.bin_index:
                    continue
                if not objs and not self.args.verbose:
                    continue
                if title not in self.out:
                    self.out.append(title)
                self.out.append("bins[{:d}] @ {:#x} (size={:#x}, ncached={:d}, stack={:#x}):".format(
                    i, self.heap.cache_bin_address(bins, i), self.heap.size_from_szind(i), len(objs), top,
                ))
                for obj in objs:
                    self.out.append(" -> {:s}".format(Color.colorify_hex(obj, freed_address_color)))
        return

    def locate_address(self, target):
        for index, bins in sorted(self.heap.bins.items()):
            if self.args.arena_index is not None and index != self.args.arena_index:
                continue
            for i, records in sorted(bins.items()):
                if self.args.bin_index is not None and i != self.args.bin_index:
                    continue
                for record in records:
                    if not record["nregs"] or not record["addr"] <= target < record["addr"] + record["size"]:
                        continue
                    region = (target - record["addr"]) // record["reg_size"]
                    region_addr = record["addr"] + record["reg_size"] * region
                    self.out.append("address:    {:#x}".format(target))
                    self.out.append("arena:      arena[{:d}] @ {:#x}".format(index, self.heap.arenas[index]))
                    self.out.append("size class: bin[{:d}] (size={:#x})".format(i, record["reg_size"]))
                    self.out.append("{:11s} {:#x}-{:#x} ({:s} @ {:#x})".format(
                        self.heap.SLAB_NAME + ":", record["addr"], record["addr"] + record["size"],
                        record["kind"], record["header"],
                    ))
                    self.out.append("region:     region[{:d}/{:d}] @ {:#x} (+{:#x})".format(
                        region, record["nregs"], region_addr, target - region_addr,
                    ))
                    self.out.append("state:      {:s}".format(self.region_state(record, region)))
                    return
        for index, records in sorted(self.heap.large.items()):
            if self.args.arena_index is not None and index != self.args.arena_index:
                continue
            for record in records:
                if self.args.bin_index is not None and record["szind"] != self.args.bin_index:
                    continue
                if not record["addr"] <= target < record["addr"] + record["run_size"]:
                    continue
                self.out.append("address:    {:#x}".format(target))
                self.out.append("arena:      arena[{:d}] @ {:#x}".format(index, self.heap.arenas[index]))
                self.out.append("size class: large[{:d}] (size={:#x})".format(record["szind"], record["size"]))
                self.out.append("large:      {:#x}-{:#x} (header @ {:#x}, +{:#x})".format(
                    record["addr"], record["addr"] + record["run_size"], record["header"], target - record["addr"],
                ))
                self.out.append("state:      {:s}".format(self.large_state(record)))
                return
        self.out.append("{:#x} is not found in any slab/run or large allocation".format(target))
        return

    def initialize(self):
        version, version_str = self.detect_version()
        if version is None and self.args.jemalloc_version:
            err("Invalid jemalloc version: {:s}".format(self.args.jemalloc_version))
            return False
        if version is None:
            err("Could not find the jemalloc version string, retry with --jemalloc-version")
            return False
        if version[0] not in (3, 4, 5):
            err("jemalloc {:s} is not supported".format(version_str))
            return False
        self.quiet_info("jemalloc version: {:s}".format(version_str))

        self.heap = {3: JemallocV3, 4: JemallocV4, 5: JemallocV5}[version[0]](version)
        error = self.heap.parse(self.args.arenas)
        for msg in self.heap.messages:
            self.quiet_info(msg)
        if error:
            err(error)
            return False
        if self.args.arena_index is not None and self.args.arena_index not in self.heap.arenas:
            err("Invalid arena index: {:d}".format(self.args.arena_index))
            return False
        if self.args.bin_index is not None and not 0 <= self.args.bin_index < self.heap.nclasses:
            err("size class index must be 0 to {:d}".format(self.heap.nclasses - 1))
            return False

        if self.args.meta:
            for name, value in self.heap.offsets():
                self.quiet_info("{:s}: {:#x}".format(name, value))
        return True

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if not self.initialize():
            return
        if args.meta:
            return

        self.out = []
        self.tcache_objs = {}
        tcaches = []
        if args.tcache or args.verbose or args.address is not None or any(self.heap.large.values()):
            tcaches = self.heap.get_tcaches()
            for thread_num, _, _, cache_bins in tcaches:
                for _, objs in cache_bins:
                    for obj in objs:
                        self.tcache_objs[obj] = thread_num

        if args.address is not None:
            self.locate_address(args.address)
            self.print_output()
            return

        for index, arena in sorted(self.heap.arenas.items()):
            if args.arena_index is not None and index != args.arena_index:
                continue
            self.dump_arena(index, arena, self.heap.bins.get(index, {}))

        if args.tcache:
            self.dump_tcaches(tcaches)

        self.print_output()
        return


@register_command
class MuslHeapDumpCommand(GenericCommand, BufferingOutput):
    """musl heap reusable chunks viewer (mallocng and the legacy malloc)."""

    # See https://h-noson.hatenablog.jp/entry/2021/05/03/161933#-177pts-mooosl
    _cmdline_ = "musl-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    modes = ["ctx", "unused", "find"]
    parser.add_argument("command", choices=modes, nargs="?", default="unused",
                        help="dump mode (default: %(default)s).")
    parser.add_argument("address", nargs="?", type=AddressUtil.parse_address,
                        help="an address inside the mallocng slot to find.")
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--malloc-context", type=AddressUtil.parse_address,
                        help="use a specific mallocng context address.")
    parser.add_argument("--mal", type=AddressUtil.parse_address, help="use a specific address of mal (the legacy malloc).")
    parser.add_argument("-i", "--active-idx", metavar="IDX", type=int,
                        help="the active index (mallocng, 0-47) or the bin index (the legacy malloc, 0-63) of dump target.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="also dump slots in groups with a single freed slot, or empty bins (the legacy malloc).")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Supports mallocng (1.2.1~) and the legacy malloc (0.5.0~1.2.0, or 1.2.1~ built with --with-malloc=oldmalloc).",
        "Without the __malloc_context symbol, specify --malloc-context; x86 also has heuristic detection.",
        "By default, unused lists only groups on active[48]; individually mapped large allocations are not enumerated.",
        "Use find ADDRESS to inspect the innermost slot containing its start, user address, or another address inside it.",
        "Find scans meta areas, so it can locate full groups and individually mapped large allocations.",
        "Without the mal symbol, GEF finds mal by a non-empty bin in the writable segments, or specify --mal.",
        "Only free chunks on bins[64] of the legacy malloc are listed.",
        "",
        "Simplified musl mallocng structure:",
        "",
        "+-malloc_context------+",
        "| ...                 |",
        "| active[0] ----------|----+",
        "| active[1]           |    |",
        "| ...                 |    |",
        "| active[47]          |    |",
        "| free_meta_head      |    |",
        "| avail_meta          |    |",
        "| meta_area_head      |    |",
        "| meta_area_tail      |    |",
        "+---------------------+    |",
        "                           v",
        "                 +-meta-------------+      +-meta-------------+",
        "                 | avail_mask       |      | avail_mask       |",
        "                 | freed_mask       |      | freed_mask       |",
        "                 | sizeclass        |      | sizeclass        |",
        "                 | last_idx         |      | last_idx         |",
        "                 | freeable         |      | freeable         |",
        "                 | maplen           |      | maplen           |",
        "        ...<---->| prev / next      |<---->| prev / next      |<---->...",
        "                 | mem              |--+   | mem              |--+",
        "                 +------------------+  |   +------------------+  |",
        "                                       v                         v",
        "                              +-group-------------+      +-group-------------+",
        "                              | meta              |      | meta              |",
        "                              | active_idx        |      | active_idx        |",
        "                              | pad               |      | pad               |",
        "                              | storage[]         |      | storage[]         |",
        "                              |  chunk[0]         |      |  chunk[0]         |",
        "                              |  chunk[1]         |      |  chunk[1]         |",
        "                              |  chunk[2]         |      |  chunk[2]         |",
        "                              |  ...              |      |  ...              |",
        "                              +-------------------+      +-------------------+",
        "",
        "Simplified musl legacy malloc structure:",
        "",
        "+-mal---------------+",
        "| brk (~1.1.10)     |",
        "| heap (~1.1.10)    |    +-chunk--------------+      +-chunk--------------+",
        "| binmap            |    | psize (0.7.11~)    |      | psize (0.7.11~)    |",
        "| bins[0]           |    | csize              |      | csize              |",
        "|   lock[2]         |    | next (user memory) |----->| next (user memory) |----> fake chunk of bins[0]",
        "|   head            |--->| prev               |<-----| prev               |",
        "|   tail            |    +--------------------+      +--------------------+",
        "| bins[1]           |",
        "| ...               |",
        "| bins[63]          |",
        "+-------------------+",
        "",
        "* A chunk pointer is &psize, or &csize until 0.7.10. The fake chunk of a bin overlaps the bin so that",
        "  fake->next is head and fake->prev is tail, and a chunk in a bin links to it at both ends of the list.",
    ])

    def __init__(self):
        super().__init__(complete="use_user_complete")
        return

    def complete(self, text, word):
        return GefUtil.complete_candidates(self.modes, text, word)

    def get_malloc_context_heuristic(self):
        if not is_x86():
            err("Specify --malloc-context or --mal when the symbols are unavailable on this architecture")
            return None
        try:
            # search for malloc
            malloc = AddressUtil.parse_address("malloc")
            self.info_add_out("malloc: {:#x}".format(malloc))

            # search for __libc_malloc_impl
            """
            [pattern 1]
               0x7ffff7d7dde0 <malloc>:     jmp    0x7ffff7d8ece2 <__libc_malloc_impl>

            [pattern 2]
               0x7ffff7f71650 <malloc>:     endbr64
               0x7ffff7f71654 <malloc+4>:   jmp    0x7ffff7f72ff0

            [pattern 3]
               0xf7f78bf0 <malloc>: jmp    0xf7f8bc3c
            """
            libc_malloc_impl = malloc
            res = gdb.execute("x/10i {:#x}".format(malloc), to_string=True)
            for line in res.splitlines():
                m = re.search(r"(?:jmp|call)\s*(0x\w+)", line)
                if not m:
                    continue
                libc_malloc_impl = int(m.group(1), 16)
                break
            self.info_add_out("__libc_malloc_impl: {:#x}".format(libc_malloc_impl))

            # search for __malloc_alloc_meta
            """
            [pattern 1]
               0x7ffff7d8ed0a <__libc_malloc_impl+40>:      call   0x7ffff7d88dc1 <__errno_location>
               0x7ffff7d8ed34 <__libc_malloc_impl+82>:      call   0x7ffff7da0c3b <mmap64>
               0x7ffff7d8ed48 <__libc_malloc_impl+102>:     call   0x7ffff7d8e36b <wrlock>
               0x7ffff7d8ed4d <__libc_malloc_impl+107>:     call   0x7ffff7d8e382 <step_seq>
               0x7ffff7d8ed52 <__libc_malloc_impl+112>:     call   0x7ffff7d8e45a <__malloc_alloc_meta>

            [pattern 2]
               0x7ffff7f7303b:      call   0x7ffff7f8a640 <mmap64>
               0x7ffff7f73074:      call   0x7ffff7f72290

            [pattern 3]
               0xf7f8bc40:  call   0xf7f7cf84
               0xf7f8bc67:  call   0xf7f84e85 <__errno_location>
               0xf7f8bc88:  call   0xf7f9cd53 <mmap64>
               0xf7f8bc9b:  call   0xf7f8b3aa
               0xf7f8bca0:  call   0xf7f8b3d2
               0xf7f8bca5:  call   0xf7f8b439
            """
            malloc_alloc_meta_candidate = []
            res = gdb.execute("x/256i {:#x}".format(libc_malloc_impl), to_string=True)
            for line in res.splitlines():
                m = re.search(r"call\s*(0x\w+)", line)
                if not m:
                    continue
                addr = int(m.group(1), 16)
                malloc_alloc_meta_candidate.append(addr)

            # search for __malloc_context
            """
            [pattern 1]
               0x7ffff7d8e45a <__malloc_alloc_meta>:        push   r12
               0x7ffff7d8e45c <__malloc_alloc_meta+2>:      push   rbp
               0x7ffff7d8e45d <__malloc_alloc_meta+3>:      push   rbx
               0x7ffff7d8e45e <__malloc_alloc_meta+4>:      sub    rsp,0x10
               0x7ffff7d8e462 <__malloc_alloc_meta+8>:      cmp    DWORD PTR [rip+0x26d67f],0x0  # 0x7ffff7ffbae8 <__malloc_context+8>

            [pattern 2]
               0x7ffff7f72290:      endbr64
               0x7ffff7f72294:      push   r12
               0x7ffff7f72296:      push   rbp
               0x7ffff7f72297:      push   rbx
               0x7ffff7f72298:      sub    rsp,0x10
               0x7ffff7f7229c:      mov    rax,QWORD PTR fs:0x28
               0x7ffff7f722a5:      mov    QWORD PTR [rsp+0x8],rax
               0x7ffff7f722aa:      xor    eax,eax
               0x7ffff7f722ac:      mov    eax,DWORD PTR [rip+0x89816]  # 0x7ffff7ffbac8
               0x7ffff7f722b2:      test   eax,eax

            [pattern 3]
               0xf7f8b439:  push   ebp
               0xf7f8b43a:  push   edi
               0xf7f8b43b:  push   esi
               0xf7f8b43c:  push   ebx
               0xf7f8b43d:  call   0xf7f7cf84
               0xf7f8b442:  add    ebx,0x6fbbe       # libc_bss_base
               0xf7f8b448:  sub    esp,0x1c
               0xf7f8b44b:  cmp    DWORD PTR [ebx+0x708],0x0
            """
            for cand in malloc_alloc_meta_candidate:
                self.info_add_out("alloc_meta (candidate): {:#x}".format(cand))
                res = gdb.execute("x/10i {:#x}".format(cand), to_string=True)
                pic_bases = {}
                for line in res.splitlines():
                    m = re.search(r"^\s*(0x\w+).*:\s*add\s+(e[abcd]x),(0x\w+)", line)
                    if m:
                        pic_bases[m.group(2)] = int(m.group(1), 16) + int(m.group(3), 16)
                    if is_x86_64():
                        m = re.search(r"DWORD PTR \[rip\+0x\w+\].*#\s*(0x\w+)", line)
                        if not m:
                            continue
                        malloc_context_init_done = int(m.group(1), 16)
                    else:
                        m = re.search(r"DWORD PTR \[(e[abcd]x)([+-])(0x\w+)\]", line)
                        if m and m.group(1) in pic_bases:
                            magnitude = int(m.group(3), 16)
                            if m.group(2) == "+":
                                displacement = magnitude
                            else:
                                displacement = -magnitude
                            malloc_context_init_done = pic_bases[m.group(1)] + displacement
                        else:
                            m = re.search(r"DWORD PTR (?:ds:|\[)(0x\w+)", line)
                            if not m:
                                continue
                            malloc_context_init_done = int(m.group(1), 16)
                    # check
                    value = read_int32_from_memory(malloc_context_init_done, safe=True)
                    if value != 1:
                        continue
                    # found
                    self.info_add_out("__malloc_context.init_done: {:#x}".format(malloc_context_init_done))
                    malloc_context = malloc_context_init_done - 8
                    init_offset = GefUtil.member_offset("struct malloc_context", "init_done")
                    if init_offset is not None:
                        malloc_context = malloc_context_init_done - init_offset
                    elif read_int_from_memory(malloc_context_init_done - runtime.current_arch.ptrsize) == get_pagesize():
                        malloc_context -= runtime.current_arch.ptrsize
                    area = read_int_from_memory(malloc_context_init_done + 8 + 5 * runtime.current_arch.ptrsize, safe=True)
                    if not area or read_int64_from_memory(area, safe=True) != read_int64_from_memory(malloc_context, safe=True):
                        continue
                    self.info_add_out("__malloc_context: {:#x}".format(malloc_context))
                    return malloc_context
            err("Could not find &__malloc_context or mal; specify --malloc-context or --mal")
            return None
        except Exception:
            err("Could not find &__malloc_context or mal; specify --malloc-context or --mal")
            return None

    def get_malloc_context_symbol(self):
        if is_sh4():
            symbols = ("__malloc_context", "_malloc_context")
        else:
            symbols = ("__malloc_context",)
        for symbol in symbols:
            address = Symbol.resolve_address(symbol)
            if address is not None:
                return address
        return None

    def get_malloc_context(self):
        if self.args.malloc_context is not None:
            return self.args.malloc_context
        address = self.get_malloc_context_symbol()
        if address is not None:
            return address
        self.info_add_out("Could not find the symbol, GEF will use heuristic search")
        return self.get_malloc_context_heuristic()

    def class_to_size(self, cl):
        class_to_size_list = [
            1, 2, 3, 4, 5, 6, 7, 8,
            9, 10, 12, 15,
            18, 20, 25, 31,
            36, 42, 50, 63,
            72, 84, 102, 127,
            146, 170, 204, 255,
            292, 340, 409, 511,
            584, 682, 818, 1023,
            1169, 1364, 1637, 2047,
            2340, 2730, 3276, 4095,
            4680, 5460, 6552, 8191,
        ]
        if not 0 <= cl < len(class_to_size_list):
            raise ValueError("Invalid mallocng size class: {:d}".format(cl))
        return class_to_size_list[cl] * 0x10

    def read_ctx(self):
        ptrsize = runtime.current_arch.ptrsize
        ctx = {}
        ctx["addr"] = current = self.get_malloc_context()
        if current is None:
            return None
        """
        struct malloc_context {
            uint64_t secret;
        #ifndef PAGESIZE
            size_t pagesize;
        #endif
            int init_done;
            unsigned mmap_counter;
            struct meta *free_meta_head;
            struct meta *avail_meta;
            size_t avail_meta_count;
            size_t avail_meta_area_count;
            size_t meta_alloc_shift;
            struct meta_area *meta_area_head;
            struct meta_area *meta_area_tail;
            unsigned char *avail_meta_areas;
            struct meta *active[48];
            size_t usage_by_class[48];
            uint8_t unmap_seq[32];
            uint8_t bounces[32];
            uint8_t seq;
            uintptr_t brk;
        };
        """
        ctx["secret"] = read_int64_from_memory(current)
        init_offset = GefUtil.member_offset("struct malloc_context", "init_done")
        if init_offset is None:
            init_offset = 8
        if init_offset > 8:
            ctx["pagesize"] = read_int_from_memory(current + 8)
        else:
            ctx["pagesize"] = None
        current += init_offset

        ctx["init_done"] = read_int32_from_memory(current)
        current += 4
        ctx["mmap_counter"] = read_int32_from_memory(current)
        current += 4
        ctx["free_meta_head"] = read_int_from_memory(current)
        current += ptrsize
        ctx["avail_meta"] = read_int_from_memory(current)
        current += ptrsize
        ctx["avail_meta_count"] = read_int_from_memory(current)
        current += ptrsize
        ctx["avail_meta_area_count"] = read_int_from_memory(current)
        current += ptrsize
        ctx["meta_alloc_shift"] = read_int_from_memory(current)
        current += ptrsize
        ctx["meta_area_head"] = read_int_from_memory(current)
        current += ptrsize
        ctx["meta_area_tail"] = read_int_from_memory(current)
        current += ptrsize
        ctx["avail_meta_areas"] = read_int_from_memory(current)
        current += ptrsize
        ctx["active"] = []
        for _ in range(48):
            ctx["active"].append(read_int_from_memory(current))
            current += ptrsize
        ctx["usage_by_class"] = []
        for _ in range(48):
            ctx["usage_by_class"].append(read_int_from_memory(current))
            current += ptrsize
        ctx["unmap_seq"] = read_memory(current, 32)
        current += 32
        ctx["bounces"] = read_memory(current, 32)
        current += 32
        ctx["seq"] = ord(read_memory(current, 1))
        brk_offset = GefUtil.member_offset("struct malloc_context", "brk")
        if brk_offset is not None:
            current = ctx["addr"] + brk_offset
        else:
            if is_m68k():
                current = current + 2
            else:
                current = current + ptrsize
        ctx["brk"] = read_int_from_memory(current)
        current += ptrsize

        return GefUtil.dict_to_namedtuple("Ctx", ctx)

    def dump_ctx(self, ctx):
        self.out.append(titlify("__malloc_context: {:#x}".format(ctx.addr)))
        self.out.append("  uint64_t secret:                    {:#x}".format(ctx.secret))
        if ctx.pagesize:
            self.out.append("  size_t pagesize:                    {:#x}".format(ctx.pagesize))
        self.out.append("  int init_done:                      {:#x}".format(ctx.init_done))
        self.out.append("  unsigned int mmap_counter:          {:#x}".format(ctx.mmap_counter))
        self.out.append("  struct meta* free_meta_head:        {!s}".format(ProcessMap.lookup(ctx.free_meta_head)))
        self.out.append("  struct meta* avail_meta:            {!s}".format(ProcessMap.lookup(ctx.avail_meta)))
        self.out.append("  size_t avail_meta_count:            {:#x}".format(ctx.avail_meta_count))
        self.out.append("  size_t avail_meta_area_count:       {:#x}".format(ctx.avail_meta_area_count))
        self.out.append("  size_t meta_alloc_shift:            {:#x}".format(ctx.meta_alloc_shift))
        self.out.append("  struct meta_area* meta_area_head:   {!s}".format(ProcessMap.lookup(ctx.meta_area_head)))
        self.out.append("  struct meta_area* meta_area_tail:   {!s}".format(ProcessMap.lookup(ctx.meta_area_tail)))
        self.out.append("  unsigned char* avail_meta_areas:    {!s}".format(ProcessMap.lookup(ctx.avail_meta_areas)))
        self.out.append("  struct meta* active[48]:")
        for i in range(48):
            if self.args.active_idx is not None and i != self.args.active_idx:
                continue
            self.out.append(
                "     active[{:2d}] (for chunk_size={:#7x}):     {:#x}".format(i, self.class_to_size(i), ctx.active[i])
            )
        self.out.append("  size_t usage_by_class[48]:")
        for i in range(48):
            if self.args.active_idx is not None and i != self.args.active_idx:
                continue
            self.out.append("     usage_by_class[{:2d}]:                     {:#x}".format(i, ctx.usage_by_class[i]))
        self.out.append(
            "  uint8_t unmap_seq[32]:              {}".format(" ".join(["{:02x}".format(x) for x in ctx.unmap_seq]))
        )
        self.out.append("  uint8_t bounces[32]:                {}".format(" ".join(["{:02x}".format(x) for x in ctx.bounces])))
        self.out.append("  uint8_t seq:                        {:#x}".format(ctx.seq))
        self.out.append("  uintptr_t brk:                      {!s}".format(ProcessMap.lookup(ctx.brk)))
        return

    def read_meta(self, addr):
        ptrsize = runtime.current_arch.ptrsize
        meta = {}
        meta["addr"] = current = addr
        """
        struct meta {
            struct meta *prev;
            struct meta *next;
            struct group *mem;
            volatile int avail_mask;
            volatile int freed_mask;
            uintptr_t last_idx:5;
            uintptr_t freeable:1;
            uintptr_t sizeclass:6;
            uintptr_t maplen:8*sizeof(uintptr_t)-12;
        };
        """
        meta["prev"] = read_int_from_memory(current)
        current += ptrsize
        meta["next"] = read_int_from_memory(current)
        current += ptrsize
        meta["mem"] = read_int_from_memory(current)
        current += ptrsize
        meta["avail_mask"] = read_int32_from_memory(current)
        current += 4
        meta["freed_mask"] = read_int32_from_memory(current)
        current += 4
        x = read_int_from_memory(current)
        if Endian.is_big_endian():
            bits = ptrsize * 8
            meta["last_idx"] = x >> (bits - 5)
            meta["freeable"] = (x >> (bits - 6)) & 1
            meta["sizeclass"] = (x >> (bits - 12)) & 63
            meta["maplen"] = x & ((1 << (bits - 12)) - 1)
        else:
            meta["last_idx"] = x & 31
            meta["freeable"] = (x >> 5) & 1
            meta["sizeclass"] = (x >> 6) & 63
            meta["maplen"] = x >> 12
        current += ptrsize

        return GefUtil.dict_to_namedtuple("Meta", meta)

    def make_state(self, meta):
        avail_mask = meta.avail_mask
        freed_mask = meta.freed_mask

        text = ""
        for _ in range(meta.last_idx + 1):
            if avail_mask & 1:
                text = "A" + text
            elif freed_mask & 1:
                text = "F" + text
            else:
                text = "U" + text
            avail_mask >>= 1
            freed_mask >>= 1
        return text

    def get_stride(self, meta):
        if meta.last_idx == 0 and meta.maplen:
            return meta.maplen * 4096 - 16
        return self.class_to_size(meta.sizeclass)

    def read_meta_area(self, addr, ctx):
        ptrsize = runtime.current_arch.ptrsize
        offset = (12 + ptrsize + ptrsize - 1) // ptrsize * ptrsize
        check = read_int64_from_memory(addr)
        next_area = read_int_from_memory(addr + 8)
        nslots = read_int32_from_memory(addr + 8 + ptrsize)
        capacity = (4096 - offset) // (4 * ptrsize + 8)
        if check != ctx.secret or not 0 <= nslots <= capacity:
            raise ValueError("Invalid mallocng meta area @ {:#x}".format(addr))
        return GefUtil.dict_to_namedtuple("MetaArea", {
            "addr": addr, "next": next_area, "nslots": nslots, "slots": addr + offset,
            "meta_size": 4 * ptrsize + 8,
        })

    def iter_meta_areas(self, ctx):
        current = ctx.meta_area_head
        seen = set()
        while current and current not in seen:
            area = self.read_meta_area(current, ctx)
            yield area
            seen.add(current)
            current = area.next

    def iter_area_metas(self, area, ctx):
        count = area.nslots
        if area.addr == ctx.meta_area_tail:
            count -= ctx.avail_meta_count
        for index in range(max(count, 0)):
            address = area.slots + area.meta_size * index
            meta = self.read_meta(address)
            if not meta.mem:
                continue
            if meta.sizeclass not in range(48) and meta.sizeclass != 63:
                continue
            if meta.last_idx > 31 or meta.avail_mask & meta.freed_mask:
                continue
            if read_int_from_memory(meta.mem, safe=True) != address:
                continue
            yield meta

    def find_slot(self, ctx, address):
        matches = []
        for area in self.iter_meta_areas(ctx):
            for meta in self.iter_area_metas(area, ctx):
                stride = self.get_stride(meta)
                for index in range(meta.last_idx + 1):
                    start = meta.mem + 16 + stride * index
                    if not start <= address < start + stride:
                        continue
                    matches.append((stride, meta, index))
        if not matches:
            return None
        return min(matches, key=lambda item: item[0])[1:]

    def dump_selected_slot(self, meta, index):
        stride = self.get_stride(meta)
        start = meta.mem + 16 + stride * index
        state = self.make_state(meta)[-index - 1]
        self.out.append(titlify("slot[{:d}] @ {:#x}".format(index, start)))
        self.out.append("state:{:s} stride:{:#x}".format(state, stride))
        self.out.append("group:{:#x} meta:{:#x}".format(meta.mem, meta.addr))
        if state != "U":
            self.out.append("Slot header is stale (not used)")
            return
        try:
            group = self.read_group(meta, stride * index, True)
            self.out.append("user:{:#x} reserved:{:#x} slot_offset:{:#x}".format(
                group.user_addr, group.reserved, group.slot_offset))
        except (gdb.MemoryError, ValueError):
            self.out.append("Slot header is unavailable")
        return

    def read_group(self, meta, offset, used):
        stride = self.get_stride(meta)
        group = {}
        group["addr"] = meta.mem + 16 + offset
        group["meta"] = read_int_from_memory(meta.mem)
        group["user_addr"] = group["reserved"] = group["slot_idx"] = group["slot_offset"] = None
        # an avail or freed slot keeps the stale header of the previous user, or the one written by free()
        if not used:
            return GefUtil.dict_to_namedtuple("Group", group)
        current = group["addr"]
        if read_int8_from_memory(current - 3) >> 5 == 7:
            current += 16 * read_int16_from_memory(current - 2)
        if current >= group["addr"] + stride - 4:
            raise ValueError("Slot header offset exceeds the slot")
        header = read_int8_from_memory(current - 3)
        group["user_addr"] = current
        group["reserved"] = header >> 5
        group["slot_idx"] = header & 31
        if read_int8_from_memory(current - 4):
            group["slot_offset"] = read_int32_from_memory(current - 8)
        else:
            group["slot_offset"] = read_int16_from_memory(current - 2)
        return GefUtil.dict_to_namedtuple("Group", group)

    def dump_chunk(self, group, data, state):
        chunk_used_color = Config.get("theme.heap_chunk_used")
        chunk_freed_color = Config.get("theme.heap_chunk_freed")

        if state == "Used":
            subinfo = "state:{:5s} meta:{:<#14x} reserved:{:#x} slot_idx:{:<#3x} slot_offset:{:#x} user:{:#x}".format(
                state, group.meta, group.reserved, group.slot_idx, group.slot_offset, group.user_addr,
            )
        else:
            subinfo = "state:{:5s} meta:{:#x}".format(state, group.meta)

        data = slicer(data, runtime.current_arch.ptrsize * 2)
        addr = group.addr
        group_line_threshold = 8

        # create dump text
        unpack = GefUtil.get_unpack()
        width = runtime.current_arch.ptrsize * 2 + 2
        for blk, blks in itertools.groupby(data):
            repeat_count = len(list(blks))
            d1, d2 = unpack(blk[:runtime.current_arch.ptrsize]), unpack(blk[runtime.current_arch.ptrsize:])
            dascii = GefUtil.bytes_to_ascii(blk)
            fmt = "{:#x}: {:#0{:d}x} {:#0{:d}x} | {:s} | {:s}"
            if repeat_count < group_line_threshold:
                for _ in range(repeat_count):
                    dump = fmt.format(addr, d1, width, d2, width, dascii, subinfo)
                    if state == "Used":
                        self.out.append(Color.colorify(dump, chunk_used_color))
                    else:
                        self.out.append(Color.colorify(dump, chunk_freed_color))
                    addr += runtime.current_arch.ptrsize * 2
                    if subinfo:
                        subinfo = ""
            else:
                dump = fmt.format(addr, d1, width, d2, width, dascii, subinfo)
                fold = "* {:#d} lines, {:#x} bytes".format(repeat_count - 1, (repeat_count - 1) * runtime.current_arch.ptrsize * 2)
                if state == "Used":
                    self.out.append(Color.colorify(dump, chunk_used_color))
                    self.out.append(Color.colorify(fold, chunk_used_color))
                else:
                    self.out.append(Color.colorify(dump, chunk_freed_color))
                    self.out.append(Color.colorify(fold, chunk_freed_color))
                addr += runtime.current_arch.ptrsize * 2 * repeat_count
                if subinfo:
                    subinfo = ""
        return

    def dump_meta(self, ctx):
        self.out.append("Legend for `Unused chunks list`: A:Avail F:Freed U:Used")
        self.out.append("  1. Search most right 'A' and return it")
        self.out.append("  2. Search most right 'F' and return it")
        self.out.append("  3. If nothing is found, create new meta")

        management_color = Config.get("theme.heap_management_address")

        # iterate __malloc_context.active
        for idx in range(48):
            if self.args.active_idx is not None and idx != self.args.active_idx:
                continue
            current = ctx.active[idx]
            if current == 0:
                continue

            self.out.append(titlify("active[{:2d}] (chunk_size={:#x})".format(idx, self.class_to_size(idx))))

            # iterate list of meta
            seen = set()
            while current and current not in seen:
                try:
                    meta = self.read_meta(current)
                except gdb.MemoryError:
                    self.out.append("Unreadable meta @ {:#x}".format(current))
                    break
                invalid_mask = (meta.avail_mask | meta.freed_mask) >> (meta.last_idx + 1)
                if meta.sizeclass != idx or not meta.mem or invalid_mask or meta.avail_mask & meta.freed_mask:
                    self.out.append("Invalid meta @ {:#x}".format(current))
                    break
                self.out.append("meta @ {:s}".format(Color.colorify_hex(meta.addr, management_color)))
                text = "  "
                colored_prev = Color.colorify_hex(meta.prev, management_color)
                colored_next = Color.colorify_hex(meta.next, management_color)
                text += "prev:{:s} next:{:s} ".format(colored_prev, colored_next)
                colored_mem = Color.colorify_hex(meta.mem, management_color)
                text += "mem:{:s} ".format(colored_mem)
                text += "avail_mask:{:#x} freed_mask:{:#x} ".format(meta.avail_mask, meta.freed_mask)
                text += "last_idx:{:#x} freeable:{:#x} ".format(meta.last_idx, meta.freeable)
                text += "sizeclass:{:#x} maplen:{:#x}".format(meta.sizeclass, meta.maplen)
                self.out.append(text)

                state = self.make_state(meta)
                self.out.append("  Unused chunks list: {}".format(repr(state)))

                # dump chunks
                # `state` has one character per slot, so "F" means the group has a single freed slot
                if state != "F" or self.args.verbose:
                    dic = {"A": "Avail", "F": "Freed", "U": "Used"}
                    stride = self.get_stride(meta)
                    for i in range(meta.last_idx + 1):
                        try:
                            group = self.read_group(meta, stride * i, state[-i - 1] == "U")
                            data = read_memory(group.addr, stride)
                        except (gdb.MemoryError, ValueError) as error:
                            self.out.append("Invalid slot[{:d}]: {!s}".format(i, error))
                            continue
                        self.dump_chunk(group, data, dic[state[-i - 1]])
                    self.out.append("")

                if meta.next and read_int_from_memory(meta.next, safe=True) != current:
                    self.out.append("Broken meta list: next.prev does not point to {:#x}".format(current))
                    break
                seen.add(current)
                current = meta.next
            if not current:
                self.out.append("Broken meta list: NULL link")
            elif current in seen and current != ctx.active[idx]:
                self.out.append("Meta list loop @ {:#x}".format(current))
        return

    def bin_index(self, size):
        x = size // (runtime.current_arch.ptrsize * 4) - 1
        if x <= 32:
            return x
        if x > 0x1c00:
            return 63
        return (struct.unpack("<I", struct.pack("<f", x))[0] >> 21) - 496

    def get_bin_sizes(self):
        lows, highs = {}, {}
        for x in range(1, 0x1c03):
            size = x * runtime.current_arch.ptrsize * 4
            i = self.bin_index(size)
            lows.setdefault(i, size)
            highs[i] = size
        sizes = {}
        for i, low in lows.items():
            if i == 63:
                sizes[i] = "{:#x}-".format(low)
            elif low == highs[i]:
                sizes[i] = "{:#x}".format(low)
            else:
                sizes[i] = "{:#x}-{:#x}".format(low, highs[i])
        return sizes

    def read_bins(self, addr):
        ptrsize = runtime.current_arch.ptrsize
        nwords = (8 + ptrsize * 2) // ptrsize
        words = slice_unpack(read_memory(addr, ptrsize * nwords * 64), ptrsize)
        return [(words[nwords * i + nwords - 2], words[nwords * i + nwords - 1]) for i in range(64)]

    def get_next_offset(self, head_addr, head, tail):
        # returns offsetof(struct chunk, next) if the bin is linked correctly
        ptrsize = runtime.current_arch.ptrsize
        for offset in (ptrsize * 2, ptrsize):
            fake = head_addr - offset
            if head == tail == fake:
                return offset
            # user memory is aligned to 4 words
            if (head + offset) % (ptrsize * 4) or (tail + offset) % (ptrsize * 4):
                continue
            if read_int_from_memory(head + offset + ptrsize, safe=True) != fake:
                continue
            if read_int_from_memory(tail + offset, safe=True) == fake:
                return offset
        return None

    def get_mal_layout(self, addr):
        # returns (the size of brk and heap, offsetof(struct chunk, next)) that most bins agree with
        ptrsize = runtime.current_arch.ptrsize
        stride = 8 + ptrsize * 2
        counts = {}
        for prefix in (ptrsize * 2, 0):
            bins_addr = addr + prefix + 8
            try:
                bins = self.read_bins(bins_addr)
            except gdb.MemoryError:
                continue
            for i, (head, tail) in enumerate(bins):
                if head and tail:
                    offset = self.get_next_offset(bins_addr + stride * i + 8, head, tail)
                    if offset is not None:
                        counts[prefix, offset] = counts.get((prefix, offset), 0) + 1
        if not counts:
            return None
        return max(counts, key=counts.get)

    def is_mal(self, addr):
        if self.get_mal_layout(addr) is not None:
            return True
        # no chunk has been freed yet
        size = (8 + runtime.current_arch.ptrsize * 2) * 64
        return any(read_memory(addr + prefix + 8, size, safe=True) == bytes(size) for prefix in (runtime.current_arch.ptrsize * 2, 0))

    def is_bins(self, bins_addr, binmap, next_offset):
        stride = 8 + runtime.current_arch.ptrsize * 2
        try:
            bins = self.read_bins(bins_addr)
        except gdb.MemoryError:
            return False
        for i, (head, tail) in enumerate(bins):
            fake = bins_addr + stride * i + 8 - next_offset
            if bool(head) != bool(tail) or (head == fake) != (tail == fake):
                return False
            if head and head != fake and not binmap >> i & 1:
                return False
        return True

    def find_mal(self):
        ptrsize = runtime.current_arch.ptrsize
        stride = 8 + ptrsize * 2
        # .data and .bss of each module are the writable file mappings and the mappings that follow the module
        # (.bss may have no file mapping before it, may hold the static TLS, or may be merged with [heap] while ASLR is off)
        regions = []
        module_end = None
        for m in ProcessMap.get_process_maps():
            if not m.path.startswith("/") and (m.page_start != module_end or m.size >= 0x1000000):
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
            for i in range(len(words) - 1):
                head, tail = words[i], words[i + 1]
                if not head or not tail:
                    continue
                head_addr = start + ptrsize * i
                next_offset = self.get_next_offset(head_addr, head, tail)
                if next_offset is None or head == head_addr - next_offset:
                    continue
                # the size of the chunk tells the index of the bin
                size = read_int_from_memory(head + next_offset - ptrsize, safe=True)
                if size is None:
                    continue
                index = self.bin_index(size)
                if not 0 <= index < 64:
                    continue
                bins_addr = head_addr - 8 - stride * index
                binmap = read_int64_from_memory(bins_addr - 8, safe=True)
                if binmap is None or not binmap >> index & 1:
                    continue
                if not self.is_bins(bins_addr, binmap, next_offset):
                    continue
                # brk is the end of the heap, where the sentinel chunk has csize = C_INUSE
                brk = read_int_from_memory(bins_addr - 8 - ptrsize * 2, safe=True)
                heap = read_int_from_memory(bins_addr - 8 - ptrsize, safe=True)
                if brk and heap and heap < brk and read_int_from_memory(brk - ptrsize, safe=True) == 1:
                    return bins_addr - 8 - ptrsize * 2
                return bins_addr - 8
        return None

    def get_mal(self):
        if self.args.mal is not None:
            return self.args.mal
        if self.args.malloc_context is not None or self.get_malloc_context_symbol() is not None:
            return None
        address = Symbol.resolve_address("mal")
        if address is not None and self.is_mal(address):
            return address
        return self.find_mal()

    def read_mal(self, addr):
        ptrsize = runtime.current_arch.ptrsize
        stride = 8 + ptrsize * 2
        mal = {}
        mal["addr"] = current = addr
        """
        struct chunk {
            size_t psize;                                   // 0.7.11~
            size_t csize;
            struct chunk *next;
            struct chunk *prev;
        };

        struct bin {
            volatile int lock[2];
            struct chunk *head;
            struct chunk *tail;
        };

        static struct {
            uintptr_t brk;                                  // ~1.1.10
            size_t *heap;                                   // ~1.1.10
            volatile uint64_t binmap;
            struct bin bins[64];
            volatile int brk_lock[2];                       // ~1.1.10
            volatile int free_lock[2];                      // split_merge_lock in oldmalloc (1.2.1~)
            unsigned mmap_step;                             // 1.0.5~1.1.10
        } mal;
        """
        layout = self.get_mal_layout(addr)
        if layout is not None:
            prefix, mal["next_offset"] = layout
        else:
            # no bin is linked correctly
            prefix, mal["next_offset"] = 0, ptrsize * 2
            if read_int_from_memory(addr) and read_int_from_memory(addr + ptrsize):
                prefix = ptrsize * 2

        mal["brk"] = mal["heap"] = mal["brk_lock"] = None
        if prefix:
            mal["brk"] = read_int_from_memory(current)
            current += ptrsize
            mal["heap"] = read_int_from_memory(current)
            current += ptrsize
        mal["binmap"] = read_int64_from_memory(current)
        current += 8
        mal["bins_addr"] = current
        mal["bins"] = self.read_bins(current)
        mal["locks"] = []
        for i in range(64):
            lock = current + stride * i
            mal["locks"].append((read_int32_from_memory(lock), read_int32_from_memory(lock + 4)))
        current += stride * 64
        if prefix:
            mal["brk_lock"] = (read_int32_from_memory(current), read_int32_from_memory(current + 4))
            current += 8
        mal["free_lock"] = (read_int32_from_memory(current), read_int32_from_memory(current + 4))
        return GefUtil.dict_to_namedtuple("Mal", mal)

    def dump_mal(self, mal):
        self.out.append(titlify("mal: {:#x}".format(mal.addr)))
        if mal.brk is not None:
            self.out.append("  uintptr_t brk:                      {!s}".format(ProcessMap.lookup(mal.brk)))
            self.out.append("  size_t* heap:                       {!s}".format(ProcessMap.lookup(mal.heap)))
        self.out.append("  uint64_t binmap:                    {:#x}".format(mal.binmap))
        self.out.append("  struct bin bins[64]:")
        sizes = self.get_bin_sizes()
        for i, ((head, tail), lock) in enumerate(zip(mal.bins, mal.locks)):
            if self.args.active_idx is not None and i != self.args.active_idx:
                continue
            self.out.append("     bins[{:2d}] (for chunk_size={:>17s}): lock:{:#x},{:#x} head:{:#x} tail:{:#x}".format(
                i, sizes[i], lock[0], lock[1], head, tail,
            ))
        if mal.brk_lock is not None:
            self.out.append("  int brk_lock[2]:                    {:#x},{:#x}".format(*mal.brk_lock))
        self.out.append("  int free_lock[2]:                   {:#x},{:#x}".format(*mal.free_lock))
        return

    def dump_bins(self, mal):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        chunk_size_color = Config.get("theme.heap_chunk_size")
        ptrsize = runtime.current_arch.ptrsize

        self.out.append(titlify("mal @ {:#x}".format(mal.addr), color="bold", msg_color="bold"))
        self.out.append("binmap: {:#x}".format(mal.binmap))
        sizes = self.get_bin_sizes()
        for i, (head, tail) in enumerate(mal.bins):
            if self.args.active_idx is not None and i != self.args.active_idx:
                continue

            fake = mal.bins_addr + (8 + ptrsize * 2) * i + 8 - mal.next_offset
            lines = []
            seen = set()
            previous = fake
            cur = head
            while cur and cur != fake:
                if cur in seen:
                    lines.append(" -> {:s}".format(Color.colorify("{:#x} (loop detected)".format(cur), corrupted_msg_color)))
                    break
                user = cur + mal.next_offset
                data = read_memory(user - ptrsize * 2, ptrsize * 4, safe=True)
                if data is None:
                    lines.append(" -> {:s}".format(Color.colorify("{:#x} (unreadable)".format(cur), corrupted_msg_color)))
                    break
                psize, csize, next_chunk, prev_chunk = slice_unpack(data, ptrsize)
                errors = []
                if prev_chunk != previous:
                    errors.append("corrupted prev")
                if csize & 1:
                    errors.append("C_INUSE is set")
                if self.bin_index(csize) != i:
                    errors.append("wrong bin")
                if read_int_from_memory(user + (csize & ~1) - ptrsize * 2, safe=True) != csize:
                    errors.append("corrupted footer")
                line = " -> {:s} (size: {:s}, user: {:#x}, psize: {:#x}, next: {:#x}, prev: {:#x})".format(
                    Color.colorify_hex(cur, freed_address_color), Color.colorify_hex(csize & ~1, chunk_size_color),
                    user, psize, next_chunk, prev_chunk,
                )
                if errors:
                    line += " {:s}".format(Color.colorify("({:s})".format(", ".join(errors)), corrupted_msg_color))
                lines.append(line)
                seen.add(cur)
                previous = cur
                cur = next_chunk
            if head and not cur:
                lines.append(" -> {:s}".format(Color.colorify("NULL (corrupted next)", corrupted_msg_color)))
            elif cur == fake and tail != previous:
                lines.append(" -> {:s}".format(Color.colorify("tail is {:#x} (corrupted)".format(tail), corrupted_msg_color)))
            if bool(seen) != bool(mal.binmap >> i & 1):
                lines.append(Color.colorify("binmap does not match this bin", corrupted_msg_color))

            if not lines and not self.args.verbose and self.args.active_idx is None:
                continue
            self.out.append(titlify("bins[{:2d}] (size: {:s}, num: {:#x}) @ {:#x}".format(i, sizes[i], len(seen), fake)))
            self.out.extend(lines)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        self.out = []

        if args.command == "find" and args.address is None:
            err("An address is required for find")
            return
        if args.command == "find" and args.active_idx is not None:
            err("--active-idx is only available in ctx and unused modes")
            return
        if args.command != "find" and args.address is not None:
            err("An address is only accepted in find mode")
            return
        mal_addr = self.get_mal()
        if mal_addr is not None:
            if args.command == "find":
                err("This mode requires mallocng; the selected allocator is the legacy malloc")
                return
            if args.active_idx is not None and not 0 <= args.active_idx < 64:
                err("The bin index of the legacy malloc must be 0-63")
                return
            try:
                mal = self.read_mal(mal_addr)
            except gdb.MemoryError:
                err("Could not read mal")
                return
            if args.command == "ctx":
                self.dump_mal(mal)
            elif args.command == "unused":
                self.dump_bins(mal)
            self.print_output()
            return

        if args.command in ("ctx", "unused") and args.active_idx is not None and not 0 <= args.active_idx < 48:
            err("The active index of mallocng must be 0-47")
            return

        try:
            ctx = self.read_ctx()
        except gdb.MemoryError:
            err("Could not read the mallocng context")
            return
        if ctx is None:
            return
        if ctx.init_done not in (0, 1):
            err("Invalid mallocng context")
            return

        try:
            if args.command == "ctx":
                self.dump_ctx(ctx)
            elif args.command == "unused":
                self.dump_meta(ctx)
            else:
                match = self.find_slot(ctx, args.address)
                if match is None:
                    raise ValueError("No mallocng slot found for {:#x}".format(args.address))
                meta, index = match
                self.dump_selected_slot(meta, index)
        except (gdb.MemoryError, ValueError) as error:
            err(str(error))
            return

        self.print_output()
        return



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
