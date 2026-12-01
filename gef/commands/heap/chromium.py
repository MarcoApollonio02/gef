"""GEF Chromium/V8 heap commands (category 05-b) extracted from the monolithic gef.py.

Chromium / V8 heap commands (cage, v8-*, partition-alloc-dump).

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""

import argparse
import collections
import hashlib
import os
import re
import struct
import sys
import tempfile

import gdb

from gef.commands.base import (
    ContextManager,
    BufferingOutput,
    GenericCommand,
    exclude_specific_arch,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_specific_arch,
    parse_args,
    register_command,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Permission, Section
from gef.core.auxv import Auxv
from gef.core.symbols import Symbol
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, ok, titlify
from gef.core.config import Config
from gef.core.display import ProgressBar
from gef.core.exec import ExecSyscall
from gef.core.http import http_get
from gef.core.memory import (
    is_valid_addr,
    read_int16_from_memory,
    read_int32_from_memory,
    read_int64_from_memory,
    read_int8_from_memory,
    read_int_from_memory,
    read_memory,
)
from gef.core.process import (
    Path,
    ProcessMap,
    is_alive,
    is_arm32,
    is_container_attach,
    is_pin,
    is_qemu_user,
    is_remote_debug,
    get_pagesize,
    get_pagesize_mask_high,
    get_pagesize_mask_low,
    is_32bit,
    is_64bit,
)
from gef.core.syscall import Syscall
from gef.core.utils import GEF_TEMP_DIR, GefUtil, align, byteswap, slice_unpack, u2i

@register_command
class CageCommand(GenericCommand, BufferingOutput):
    """Display v8 (Chromium and d8) ubercage area."""

    _cmdline_ = "cage"
    _category_ = "05-c. Heap - Chromium/V8"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address,
                        help="the address for filtering.")
    parser.add_argument("-f", "--force-heuristic", action="store_true", help="use heuristic detection.")
    parser.add_argument("-v", "--verbose", action="store_true", help="show with zero page.")
    parser.add_argument("-vv", "--vverbose", action="store_true", help="show with permission NONE.")
    parser.add_argument("-vvv", "--vvverbose", action="store_true", help="show all maps (=~ vmmap).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    def get_sym_addr(self, sym, force_heuristic=False):
        if force_heuristic:
            return None
        try:
            x = AddressUtil.parse_address(f"&{sym}")
            return read_int_from_memory(x)
        except Exception:
            pass
        return None

    def get_sym_value(self, sym, force_heuristic=False):
        if force_heuristic:
            return None
        try:
            return AddressUtil.parse_address(f"{sym}")
        except Exception:
            pass
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_isolate(self, force_heuristic=False):
        sym = "&'v8::internal::g_current_isolate_'.isolate_data_"
        addr = self.get_sym_value(sym, force_heuristic)
        if addr:
            return addr

        tls = runtime.current_arch.get_tls()
        if tls is None:
            return None
        for i in range(256 * 4): # heuristic; d8: 256, chromium: 1024
            x = read_int_from_memory(tls - runtime.current_arch.ptrsize * i, safe=True)
            if x is None:
                continue
            if x == 0:
                continue
            if x & 7:
                continue
            if not is_valid_addr(x):
                continue
            y = read_int_from_memory(x, safe=True)
            if y is None:
                continue
            if y == 0:
                continue
            if y & 0xffff_ffff:
                continue
            if not is_valid_addr(y):
                continue
            return x
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_cage_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.cage_base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr

        addr = self.get_isolate(force_heuristic)
        if addr:
            return read_int_from_memory(addr)
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_table_candidates(self):
        isolate = self.get_isolate(force_heuristic=True)
        if not isolate:
            return None

        """
        gef> dt 'v8::internal::IsolateData'
        struct v8::internal::IsolateData {
            /* offset | size   */
            /*        | 0x0008 */    const intptr_t kIsolateRootBias;
            /* 0x0000 | 0x0008 */    const v8::internal::Address cage_base_;
            /* 0x0008 | 0x0040 */    v8::internal::StackGuard stack_guard_;
            /* 0x0048 | 0x0001 */    uint8_t is_marking_flag_;
            /* 0x0049 | 0x0001 */    uint8_t is_minor_marking_flag_;
            /* 0x004a | 0x0001 */    uint8_t is_shared_space_isolate_flag_;
            /* 0x004b | 0x0001 */    uint8_t uses_shared_heap_flag_;
            /* 0x004c | 0x0001 */    v8::base::Flags<...> execution_mode_;
            /* 0x004d | 0x0001 */    uint8_t stack_is_iterable_;
            /* 0x004e | 0x0001 */    uint8_t error_message_param_;
            /* 0x004f | 0x0001 */    uint8_t [1] tables_alignment_padding_;
            /* 0x0050 | 0x0008 */    int32_t * regexp_static_result_offsets_vector_;
            /* 0x0058 | 0x0038 */    v8::internal::Address [7] builtin_tier0_entry_table_;
            /* 0x0090 | 0x0038 */    v8::internal::Address [7] builtin_tier0_table_;
            /* 0x00c8 | 0x0018 */    v8::internal::LinearAllocationArea new_allocation_info_;
            /* 0x00e0 | 0x0018 */    v8::internal::LinearAllocationArea old_allocation_info_;
            /* 0x00f8 | 0x0028 */    v8::internal::Address [5] fast_c_call_alignment_padding_;
            /* 0x0120 | 0x0010 */    struct {...} ;
            /* 0x0130 | 0x0008 */    v8::internal::Address fast_api_call_target_;
            /* 0x0138 | 0x0008 */    size_t long_task_stats_counter_;
            /* 0x0140 | 0x00f0 */    v8::internal::ThreadLocalTop thread_local_top_;
            /* 0x0230 | 0x0018 */    v8::internal::HandleScopeData handle_scope_data_;
            /* 0x0248 | 0x0020 */    void *[4] embedder_data_;
            /* 0x0268 | 0x0030 */    v8::internal::ExternalPointerTable external_pointer_table_;
            /* 0x0298 | 0x0008 */    v8::internal::ExternalPointerTable * shared_external_pointer_table_;
            /* 0x02a0 | 0x0030 */    v8::internal::CppHeapPointerTable cpp_heap_pointer_table_;
            /* 0x02d0 | 0x0008 */    const v8::internal::Address trusted_cage_base_;
            /* 0x02d8 | 0x0030 */    v8::internal::TrustedPointerTable trusted_pointer_table_;
            /* 0x0308 | 0x0008 */    v8::internal::TrustedPointerTable * shared_trusted_pointer_table_;
            /* 0x0310 | 0x0008 */    v8::internal::TrustedPointerPublishingScope * trusted_pointer_publishing_scope_;
            /* 0x0318 | 0x0008 */    const v8::internal::Address code_pointer_table_base_address_;
            /* 0x0320 | 0x0008 */    v8::internal::Address api_callback_thunk_argument_;
            /* 0x0328 | 0x0008 */    v8::internal::Address js_dispatch_table_base_;
            /* 0x0330 | 0x0008 */    v8::internal::Address regexp_exec_vector_argument_;
            /* 0x0338 | 0x0008 */    v8::internal::Tagged<...> continuation_preserved_embedder_data_;
            /* 0x0340 | 0x23b8 */    v8::internal::RootsTable roots_table_;
            /* 0x26f8 | 0x3320 */    v8::internal::ExternalReferenceTable external_reference_table_;
            /* 0x5a18 | 0x49b8 */    v8::internal::Address [2359] builtin_entry_table_;
            /* 0xa3d0 | 0x49b8 */    v8::internal::Address [2359] builtin_table_;
            /* 0xed88 | 0x0008 */    v8::internal::wasm::StackMemory * active_stack_;
            /* 0xed90 | 0x0008 */    v8::internal::Tagged<...> active_suspender_;
            /* 0xed98 | 0x0004 */    int32_t date_cache_stamp_;
            /* 0xed9c | 0x0001 */    uint8_t is_date_cache_used_;
            /* 0xed9d | 0x0003 */    uint8_t [3] raw_arguments_padding_;
            /* 0xeda0 | 0x0010 */    v8::internal::IsolateData::RawArgument [2] raw_arguments_;
            /* 0xedb0 | 0x0000 */    uint8_t [0] trailing_padding_;
        } // total: 0xedb0 bytes
        gef>

        [d8]
        gef> telescope 0x555555857000 256 -M 0xfff -P r__ -n \
                -t 0 cage_base_ \
                -t 77 external_pointer_table_.base \
                -t 84 cpp_heap_pointer_table_.base \
                -t 90 trusted_cage_base_ \
                -t 91 trusted_pointer_table_ \
                -t 99 code_pointer_table_base_address_ \
                -t 101 js_dispatch_table_base_
              0x555555857000|+0x0000|+000: cage_base_                      : 0x00001adc00000000  ->  0x0000000000081140
              0x5555558570d8|+0x00d8|+027:                                 : 0x00001adc001c0000  ->  0x0000000000081140
              0x5555558570f0|+0x00f0|+030:                                 : 0x00001adc00080000  ->  0x0000000000081140
              0x555555857268|+0x0268|+077: external_pointer_table_.base    : 0x00007fff4c000000  ->  0x0000000000000000
              0x5555558572a0|+0x02a0|+084: cpp_heap_pointer_table_.base    : 0x00007fff2c000000  ->  0x0000000000000000
              0x5555558572d8|+0x02d8|+091: trusted_pointer_table_          : 0x00007fff28000000  ->  0x0000000000000000
              0x555555857318|+0x0318|+099: code_pointer_table_base_address_: 0x00007fffa4000000  ->  0x0000000000000000
              0x555555857328|+0x0328|+101: js_dispatch_table_base_         : 0x00007fff94000000  ->  0x0000000000000000
        gef>

        [chromium]
        gef> telescope 0x3ea4004a4000 256 -M 0xfff -P r__ -n \
                -t 0 cage_base_ \
                -t 77 external_pointer_table_.base \
                -t 84 cpp_heap_pointer_table_.base \
                -t 90 trusted_cage_base_ \
                -t 91 trusted_pointer_table_ \
                -t 99 code_pointer_table_base_address_ \
                -t 100 js_dispatch_table_base_
              0x3ea4004a4000|+0x0000|+000: cage_base_                      : 0x0000321700000000  ->  0x0000000000000000
              0x3ea4004a4268|+0x0268|+077: external_pointer_table_.base    : 0x0000720dbb154000  ->  0x0000000000000000
              0x3ea4004a42a0|+0x02a0|+084: cpp_heap_pointer_table_.base    : 0x0000720d9b154000  ->  0x0000000000000000
              0x3ea4004a42d8|+0x02d8|+091: trusted_pointer_table_          : 0x0000720d97154000  ->  0x0000000000000000
              0x3ea4004a4318|+0x0318|+099: code_pointer_table_base_address_: 0x0000720de3154000  ->  0x0000000000000000
              0x3ea4004a4320|+0x0320|+100: js_dispatch_table_base_         : 0x0000720d87154000  ->  0x0000000000000000
        gef>
        """

        # Require reservation starts and a matching IsolateData table layout.
        candidates = {}
        for offset in range(0, 256 * runtime.current_arch.ptrsize, runtime.current_arch.ptrsize):
            value = read_int_from_memory(isolate + offset, safe=True)
            if not value or value & 0xfff:
                continue
            section = ProcessMap.lookup(value).section
            if section and section.page_start == value and section.permission.value == Permission.READ:
                if section.size <= 0x10000 and (not section.path or section.path.startswith("[anon:v8")):
                    candidates[offset] = value

        layouts = []
        # external, cpp heap, trusted, code, JS dispatch (V8 12, 13 and 14; Chromium 14 has JS dispatch at +0xb8).
        for offsets in (
            (0, None, 0x20, None, None), (0, 0x18, 0x30, None, None),
            (0, 0x38, 0x70, 0xb0, 0xc0), (0, 0x38, 0x70, 0xb0, 0xb8),
        ):
            for offset in candidates:
                fields = []
                for field in offsets:
                    if field is not None:
                        fields.append(candidates.get(offset + field))
                    else:
                        fields.append(None)
                if any(fields[i] is None for i, field in enumerate(offsets) if field is not None):
                    continue
                trusted_base = read_int_from_memory(isolate + offset + offsets[2] - 8, safe=True)
                if not trusted_base or trusted_base & 0xffff_ffff or not is_valid_addr(trusted_base):
                    continue
                if len({value for value in fields if value}) != sum(field is not None for field in offsets):
                    continue
                layouts.append([read_int_from_memory(isolate), *fields, trusted_base])
        if len(layouts) == 1:
            return layouts[0]
        return []

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_external_pointer_table_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.external_pointer_table_.base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr

        candidates = self.get_table_candidates()
        if candidates and len(candidates) > 1:
            return candidates[1]
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_external_pointer_table_size(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.external_pointer_table_.kReservationSize"
        value = self.get_sym_value(sym, force_heuristic)
        if value:
            return value
        return 0x400_0000 # hard-coded

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_shared_external_pointer_table_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.shared_external_pointer_table_.base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_shared_external_pointer_table_size(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.shared_external_pointer_table_.kReservationSize"
        value = self.get_sym_value(sym, force_heuristic)
        if value:
            return value
        return 0x400_0000 # hard-coded

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_cpp_heap_pointer_table_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.cpp_heap_pointer_table_.base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr

        candidates = self.get_table_candidates()
        if candidates and len(candidates) > 2:
            return candidates[2]
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_cpp_heap_pointer_table_size(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.cpp_heap_pointer_table_.kReservationSize"
        value = self.get_sym_value(sym, force_heuristic)
        if value:
            return value
        return 0x400_0000 # hard-coded

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_trusted_pointer_table_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.trusted_pointer_table_.base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr

        candidates = self.get_table_candidates()
        if candidates and len(candidates) > 3:
            return candidates[3]
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_trusted_pointer_table_size(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.trusted_pointer_table_.kReservationSize"
        value = self.get_sym_value(sym, force_heuristic)
        if value:
            return value
        return 0x400_0000 # hard-coded

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_shared_trusted_pointer_table_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.shared_trusted_pointer_table_.base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_shared_trusted_pointer_table_size(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.shared_trusted_pointer_table_.kReservationSize"
        value = self.get_sym_value(sym, force_heuristic)
        if value:
            return value
        return 0x400_0000 # hard-coded

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_code_pointer_table_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.code_pointer_table_base_address_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr

        candidates = self.get_table_candidates()
        if candidates and len(candidates) > 4:
            return candidates[4]
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_code_pointer_table_size(self, force_heuristic=False):
        return 0x400_0000 # hard-coded

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_js_dispatch_table_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.js_dispatch_table_base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr

        candidates = self.get_table_candidates()
        if candidates and len(candidates) > 5:
            return candidates[5]
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_js_dispatch_table_size(self, force_heuristic=False):
        return 0x400_0000 # hard-coded

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_code_range_base(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'->heap_.code_range_.base_"
        addr = self.get_sym_addr(sym, force_heuristic)
        if addr:
            return addr

        maps = ProcessMap.get_process_maps()
        if not maps:
            return None
        for i, m in enumerate(maps):
            if m.permission.value != Permission.READ | Permission.WRITE | Permission.EXECUTE:
                continue
            if (m.page_start & 0xffff) != 0:
                continue
            if m.size > 0x2000_0000:
                continue
            if m.size == 0x2000_0000:
                return m.page_start
            if m.size < 0x2000_0000:
                if i == len(maps) - 1:
                    continue
                # the rest of the reservation is another code mapping, or not committed yet (e.g., d8 of V8 14.2)
                next_permission = maps[i + 1].permission.value
                if next_permission & Permission.EXECUTE == 0 and next_permission != Permission.NONE:
                    continue
                return m.page_start
        return None

    @Cache.cache_until_next(per_cpu=True, per_inferior=True)
    def get_code_range_size(self, force_heuristic=False):
        sym = "'v8::internal::g_current_isolate_'->heap_.code_range_.size_"
        value = self.get_sym_value(sym, force_heuristic)
        if value:
            return value
        return 0x2000_0000 # hard-coded

    @Cache.cache_until_next(per_inferior=True)
    def get_page_metadata(self, page):
        """Read validated x64 page metadata; unknown layouts remain unclassified.

        V8 12: chunk + 0x08 -> inline metadata; area start/end +0x20/+0x28,
               heap +0x18, owner +0x48.
        V8 13/14: chunk + 0x08 contains a metadata table index (sandbox),
                  metadata area start/end +0x48/+0x38, heap +0x40, owner +0x50.
        V8 13 uses a global pointer table; V8 14 stores 16-byte entries in
        IsolateGroup. Locate the latter by checking its entries against pages,
        rather than assuming a fixed IsolateGroup field offset.
        """
        raw = read_int_from_memory(page + 8, safe=True)
        if raw is None:
            return None
        if raw == page:
            metadata = page
            start_offset, end_offset, heap_offset, owner_offset = 0x20, 0x28, 0x18, 0x48
        else:
            start_offset, end_offset, heap_offset, owner_offset = 0x48, 0x38, 0x40, 0x50
            metadata = raw
            index = raw & 0xffff_ffff
            if index < 0x7fff and raw >> 32 in (0, 0xbeadbeef):
                table = self.get_sym_value("&'v8::internal::MemoryChunk::metadata_pointer_table_'")
                if table:
                    metadata = read_int_from_memory(table + index * 8, safe=True)
                else:
                    group = self.get_sym_addr("'v8::internal::IsolateGroup::default_isolate_group_'")
                    if not group:
                        return None
                    table = getattr(self, "metadata_pointer_table", None)
                    if table is None:
                        section = ProcessMap.lookup(group + index * 16).section
                        if not section or not section.is_readable():
                            return None
                        size = min(0x10000, section.page_end - group - index * 16)
                        try:
                            data = read_memory(group + index * 16, size)
                        except gdb.error:
                            return None
                        matches = []
                        for offset in range(0, len(data) - 7, 8):
                            value = int.from_bytes(data[offset:offset + 8], "little")
                            if not value or value & 7:
                                continue
                            region = ProcessMap.lookup(value).section
                            if not region or not region.is_readable() or value + 0x58 > region.page_end:
                                continue
                            start = read_int_from_memory(value + start_offset, safe=True)
                            end = read_int_from_memory(value + end_offset, safe=True)
                            if start and end and page < start < end <= page + 0x40000:
                                matches.append(group + offset)
                        if len(matches) != 1:
                            return None
                        table = self.metadata_pointer_table = matches[0]
                    metadata = read_int_from_memory(table + index * 16, safe=True)
            if not metadata or metadata & 7:
                return None
        start = read_int_from_memory(metadata + start_offset, safe=True)
        end = read_int_from_memory(metadata + end_offset, safe=True)
        heap = read_int_from_memory(metadata + heap_offset, safe=True)
        owner = read_int_from_memory(metadata + owner_offset, safe=True)
        if not start or not end or not heap or not owner or owner & 7:
            return None
        if not page < start < end <= page + 0x40000:
            return None
        if read_int_from_memory(owner + 8, safe=True) != heap:
            return None
        return {"start": start, "end": end, "owner": owner}

    @Cache.cache_until_next(per_inferior=True)
    def get_owner_space(self, owner):
        # StickySpace can mix generations in one page; do not call it old_space.
        vtable = read_int_from_memory(owner, safe=True)
        if not vtable:
            return None
        location = Symbol.lookup(vtable, ksym="off")
        if location is None:
            return None
        symbol, _ = location
        identity = read_int32_from_memory(owner + 0x10, safe=True)
        if identity == 1 and symbol in (
            "vtable for v8::internal::SemiSpace",
            "vtable for v8::internal::PagedSpaceForNewSpace"
        ):
            return "new_space"
        if identity == 2 and symbol == "vtable for v8::internal::OldSpace":
            return "old_space"
        return None

    def get_detection_details(self, name):
        if name in ("new_space", "old_space"):
            return "validated page metadata and owner space (256 KiB pages)"
        root = "'v8::internal::g_current_isolate_'"
        data = root + ".isolate_data_."
        fields = {
            "external_pointer_table": "external_pointer_table_.base_",
            "shared_external_pointer_table": "shared_external_pointer_table_.base_",
            "cpp_heap_pointer_table": "cpp_heap_pointer_table_.base_",
            "trusted_pointer_table": "trusted_pointer_table_.base_",
            "shared_trusted_pointer_table": "shared_trusted_pointer_table_.base_",
            "code_pointer_table": "code_pointer_table_base_address_",
            "js_dispatch_table": "js_dispatch_table_base_",
            "cage": "cage_base_",
            "trusted_space": "trusted_cage_base_",
        }
        if name in fields:
            sym = data + fields[name]
        elif name == "code_range":
            sym = root + "->heap_.code_range_.base_"
        else:
            return "heuristic (mapping permissions, alignment or address proximity)"
        base = self.get_sym_addr(sym, self.args.force_heuristic)
        if base:
            source = "symbol"
        else:
            source = "heuristic"
        if not base and (name.endswith("pointer_table") or name in ("js_dispatch_table", "trusted_space")):
            source += " (validated IsolateData layout)"
        if name.endswith("pointer_table") and name != "code_pointer_table":
            sym = data + name + "_.kReservationSize"
            size = self.get_sym_value(sym, self.args.force_heuristic)
            if size:
                return "base={:s}, size={:s}".format(source, "symbol")
            else:
                return "base={:s}, size={:s}".format(source, "fixed 64 MiB")
        if name in ("code_pointer_table", "js_dispatch_table"):
            return "base={:s}, size=fixed 64 MiB".format(source)
        if name == "cage":
            return (
                "base={:s}, window=fixed 1 TiB (sandbox reservation unverified); "
                "page generation unknown unless metadata and owner are verified"
            ).format(source)
        return "base={:s}, bounds may use mapping heuristics".format(source)

    def dump_entry(self, entry, path):
        if path and path not in self.detection_details:
            name = path[4:-1]
            self.detection_details[path] = self.get_detection_details(name)

        # get color
        line_color = ""
        if entry.path.startswith("[stack]"):
            line_color = Config.get("theme.address_stack")
        elif entry.path.startswith("[heap]"):
            line_color = Config.get("theme.address_heap")
        elif entry.permission.value & Permission.EXECUTE:
            line_color = Config.get("theme.address_code")
        elif entry.permission.value & Permission.WRITE:
            line_color = Config.get("theme.address_writable")
        elif entry.permission.value & Permission.READ:
            line_color = Config.get("theme.address_readonly")
        elif entry.permission.value == Permission.NONE:
            line_color = Config.get("theme.address_valid_but_none")
        if entry.permission.value == (Permission.READ | Permission.WRITE | Permission.EXECUTE):
            line_color += " " + Config.get("theme.address_rwx")

        # make line
        lines = []
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.page_start, runtime.current_arch.ptrsize, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.page_end, runtime.current_arch.ptrsize, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.size, runtime.current_arch.ptrsize, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            AddressUtil.format_address(entry.offset, runtime.current_arch.ptrsize, long_fmt=True), line_color,
        ))
        lines.append(Color.colorify(
            str(entry.permission), line_color,
        ))

        if entry.path and path:
            path = entry.path + "," + path
        elif entry.path:
            path = entry.path
        lines.append(Color.colorify(path, line_color))

        self.out.append(" ".join(lines))
        return

    def is_external_pointer_table(self, entry):
        area_start = self.get_external_pointer_table_base(self.args.force_heuristic)
        area_size = self.get_external_pointer_table_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_shared_external_pointer_table(self, entry):
        area_start = self.get_shared_external_pointer_table_base(self.args.force_heuristic)
        area_size = self.get_shared_external_pointer_table_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_cpp_heap_pointer_table(self, entry):
        area_start = self.get_cpp_heap_pointer_table_base(self.args.force_heuristic)
        area_size = self.get_cpp_heap_pointer_table_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_trusted_pointer_table(self, entry):
        area_start = self.get_trusted_pointer_table_base(self.args.force_heuristic)
        area_size = self.get_trusted_pointer_table_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_shared_trusted_pointer_table(self, entry):
        area_start = self.get_shared_trusted_pointer_table_base(self.args.force_heuristic)
        area_size = self.get_shared_trusted_pointer_table_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_code_pointer_table(self, entry):
        area_start = self.get_code_pointer_table_base(self.args.force_heuristic)
        area_size = self.get_code_pointer_table_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_js_dispatch_table_space(self, entry):
        area_start = self.get_js_dispatch_table_base(self.args.force_heuristic)
        area_size = self.get_js_dispatch_table_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_code_range(self, entry):
        area_start = self.get_code_range_base(self.args.force_heuristic)
        area_size = self.get_code_range_size(self.args.force_heuristic)
        if area_start is not None and area_size is not None:
            area_end = area_start + area_size
            return area_start <= entry.page_start < area_end
        return False

    def is_ro_space(self, entry):
        if self.is_cage(entry):
            return entry.permission.value == Permission.READ
        return False

    def is_array_buffer(self, entry):
        if self.is_cage(entry):
            if entry.permission.value == Permission.READ | Permission.WRITE:
                if (entry.page_start & 0xffff_ffff) == 0:
                    return True
        return False

    def is_cage(self, entry):
        area_start = self.get_cage_base(self.args.force_heuristic)
        if area_start is None:
            return False
        area_end = area_start + (1 * 1024 * 1024 * 1024 * 1024) # 1TB
        return area_start <= entry.page_start < area_end

    def is_trusted_space(self, entry, trusted_space_high):
        if trusted_space_high is None:
            return False
        if trusted_space_high == (entry.page_start & 0x0000_ffff_0000_0000):
            return True
        return False

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_64",))
    def do_invoke(self, args):
        maps = ProcessMap.get_process_maps()
        if not maps:
            err("Could not find any maps")
            return

        if args.vvverbose:
            args.vverbose = True
        if args.vverbose:
            args.verbose = True

        self.out = []
        self.detection_details = {}
        self.metadata_pointer_table = None
        candidates = self.get_table_candidates()
        sym = "'v8::internal::g_current_isolate_'.isolate_data_.trusted_cage_base_"
        trusted_space_high = self.get_sym_addr(sym, args.force_heuristic)
        if trusted_space_high is None and candidates:
            trusted_space_high = candidates[6]
        # Traverse in reverse order; the output is reversed below.
        for entry in reversed(maps):
            # location filtering
            if args.location is not None:
                if args.location < entry.page_start or entry.page_end <= args.location:
                    continue

            if not args.vverbose:
                # None permission filtering
                if entry.permission.value == Permission.NONE:
                    continue

            if not args.verbose:
                # zero contents filtering
                try:
                    if entry.size <= 0x10_0000:
                        d = read_memory(entry.page_start, entry.size)
                        if set(d) == {0}:
                            continue
                except gdb.error:
                    pass

            # known already entry filtering
            if entry.path and not entry.path.startswith("[anon:v8"):
                if args.vvverbose:
                    self.dump_entry(entry, "")
                continue

            # display the cage regions
            if self.is_external_pointer_table(entry):
                self.dump_entry(entry, "[v8:external_pointer_table]")
            elif self.is_shared_external_pointer_table(entry):
                self.dump_entry(entry, "[v8:shared_external_pointer_table]")
            elif self.is_cpp_heap_pointer_table(entry):
                self.dump_entry(entry, "[v8:cpp_heap_pointer_table]")
            elif self.is_trusted_pointer_table(entry):
                self.dump_entry(entry, "[v8:trusted_pointer_table]")
            elif self.is_shared_trusted_pointer_table(entry):
                self.dump_entry(entry, "[v8:shared_trusted_pointer_table]")
            elif self.is_code_pointer_table(entry):
                self.dump_entry(entry, "[v8:code_pointer_table]")
            elif self.is_js_dispatch_table_space(entry):
                self.dump_entry(entry, "[v8:js_dispatch_table]")
            elif self.is_code_range(entry):
                path = "[v8:code_range]"
                sym = "'v8::internal::g_current_isolate_'->heap_.code_range_.base_"
                if self.get_sym_addr(sym, args.force_heuristic) is None:
                    path = "[v8:code_range candidate]"
                self.dump_entry(entry, path)
            elif self.is_ro_space(entry):
                self.dump_entry(entry, "[v8:ro_space]")
            elif self.is_array_buffer(entry):
                self.dump_entry(entry, "[v8:ArrayBuffer]")
            elif self.is_cage(entry):
                base = self.get_cage_base(args.force_heuristic)
                if entry.permission.value == Permission.READ | Permission.WRITE and entry.page_start < base + 0x100000000:
                    # OS mappings can contain pages from several V8 spaces.
                    for page in reversed(range(entry.page_start & ~0x3ffff, entry.page_end, 0x40000)):
                        start = max(page, entry.page_start)
                        end = min(entry.page_end, page + 0x40000)
                        if args.location is not None and not start <= args.location < end:
                            continue
                        if start % 0x40000 == 0:
                            metadata = self.get_page_metadata(start)
                        else:
                            metadata = None
                        if metadata:
                            space = self.get_owner_space(metadata["owner"])
                        else:
                            space = None
                        section = Section(
                            page_start=start, page_end=end, permission=entry.permission,
                            offset=entry.offset + start - entry.page_start, path=entry.path, inode=entry.inode
                        )
                        self.dump_entry(section, "[v8:{:s}]".format(space or "cage"))
                else:
                    self.dump_entry(entry, "[v8:cage]")
            elif self.is_trusted_space(entry, trusted_space_high):
                self.dump_entry(entry, "[v8:trusted_space]")
            else:
                if args.vvverbose:
                    self.dump_entry(entry, "")

        # Order the results in ascending order
        self.out = self.out[::-1]

        inferior = gdb.selected_inferior()
        info("V8 target: inferior {:d}, pid {:d}, thread {:d}; cache is kept for each thread until the next stop".format(
            inferior.num, inferior.pid, gdb.selected_thread().num,
        ))
        tagged_size = self.get_sym_value("'v8::internal::kTaggedSize'")
        sandbox_size = self.get_sym_value("'v8::internal::kSandboxSize'")
        if tagged_size is not None:
            tagged_size_text = str(tagged_size)
        else:
            tagged_size_text = "unknown (decoder requires 4)"
        if sandbox_size is not None:
            sandbox_size_text = hex(sandbox_size)
        else:
            sandbox_size_text = "unknown"
        info("Tagged size: {:s}; sandbox size: {:s}".format(
            tagged_size_text, sandbox_size_text,
        ))
        for path, details in self.detection_details.items():
            info("{:s}: {:s}".format(path[4:-1], details))
        self.print_output(check_terminal_size=True)
        return



@register_command
class V8ListMapsCommand(GenericCommand, BufferingOutput):
    """List v8 (Chromium and d8) built-in maps."""

    _cmdline_ = "v8-list-maps"
    _category_ = "05-c. Heap - Chromium/V8"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use map cache.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified built-in maps structure:",
        "",
        "                             +-cage-------------+",
        "chromium: partition-alloc    | +-ro_space-----+ |",
        "+-d8: glibc-heap-+           | | ...          | |",
        "| ...            |           | | ...          | |",
        "| *map           |------------>| map          | |",
        "| *map           |------------>| map          | |",
        "| *map1          |------------>| map1         |<----+",
        "| *map           |------------>| map          | |   |",
        "| *map           |------------>| map          | |   |",
        "| ...            |           | | ...          | |   + cage_base",
        "+----------------+           | | ...          | |   |",
        "                             | +-old_space----+ |   |",
        "                             | | ...          | |   |",
        "                             | | +0x10: ofs   |-----+",
        "                             | | ...          | |",
        "                             | +--------------+ |",
        "                             | | ...          | |",
        "                             | +--------------+ |",
        "                             | | ...          | |",
        "                             | +--------------+ |",
        "                             | ...              |",
        "                             +------------------+",
        "",
        "For Chromium: this command needs `--no-sandbox` to bypass `seccomp`.",
        "Also, since it uses V8 commands internally, `_v8_internal_Print_Object` must be resolvable.",
    ])

    @staticmethod
    def stdout_syscall(name, args):
        syscall_table = Syscall.get_syscall_table()
        ret = ExecSyscall(syscall_table.name_table[name].nr, args).exec_code()
        value = u2i(ret["reg"][runtime.current_arch.return_register])
        if value < 0:
            raise gdb.error("V8 stdout {:s} failed: {:d}".format(name, value))
        return value

    @staticmethod
    def make_output(prefix):
        """Create the file that the target opens as its stdout, in GEF_TEMP_DIR of the mount namespace of the target."""
        directory = GEF_TEMP_DIR
        # attaching from outside of a container, the target sees GEF_TEMP_DIR in the container
        if is_container_attach() and not is_remote_debug():
            directory = Path.append_proc_root(GEF_TEMP_DIR)
            if not os.path.isdir(directory):
                os.makedirs(directory)
                os.chmod(directory, 0o777) # see Gef.main
        output = tempfile.NamedTemporaryFile(prefix=prefix, dir=directory)
        # the target may run with other privileges (e.g., attached by root)
        os.chmod(output.name, 0o666)
        return output

    @staticmethod
    def get_target_path(output_path):
        path = os.path.join(GEF_TEMP_DIR, os.path.basename(output_path))
        # gdbserver may be on another host, and it is fetched by `remote get` (the stubs of qemu-user and pin run with
        # the local files). It has another name, so that removing it does not remove the local file on the same host.
        if is_remote_debug() and not is_qemu_user() and not is_pin():
            path += ".remote"
        return path

    @staticmethod
    def redirect_stdout(output_path):
        gdb.execute("call (void) fflush(0)", to_string=True)
        target_path = V8ListMapsCommand.get_target_path(output_path)
        if is_remote_debug() and not is_qemu_user() and not is_pin():
            # GEF_TEMP_DIR may not exist on the host of gdbserver (EEXIST is ignored)
            with ContextManager.temporary_memory(runtime.current_arch.sp, GEF_TEMP_DIR.encode() + b"\0"):
                syscall_table = Syscall.get_syscall_table()
                ExecSyscall(syscall_table.name_table["mkdir"].nr, [runtime.current_arch.sp, 0o777]).exec_code()
        stdout_oldfd = V8ListMapsCommand.stdout_syscall("dup", [1])
        file_fd = None
        redirected = False
        try:
            with ContextManager.temporary_memory(runtime.current_arch.sp, target_path.encode() + b"\0"):
                flags = 0o100 | 0o1 | 0o1000 # O_CREAT | O_WRONLY | O_TRUNC
                file_fd = V8ListMapsCommand.stdout_syscall("open", [runtime.current_arch.sp, flags, 0o600])
            V8ListMapsCommand.stdout_syscall("dup2", [file_fd, 1])
            redirected = True
        finally:
            try:
                if file_fd is not None:
                    V8ListMapsCommand.stdout_syscall("close", [file_fd])
            except BaseException:
                if redirected:
                    V8ListMapsCommand.revert_stdout(stdout_oldfd)
                    stdout_oldfd = None
                raise
            finally:
                if not redirected and stdout_oldfd is not None:
                    V8ListMapsCommand.stdout_syscall("close", [stdout_oldfd])
        return stdout_oldfd

    @staticmethod
    def revert_stdout(stdout_oldfd):
        if stdout_oldfd is None:
            return
        try:
            V8ListMapsCommand.stdout_syscall("dup2", [stdout_oldfd, 1])
        finally:
            V8ListMapsCommand.stdout_syscall("close", [stdout_oldfd])
        return

    @staticmethod
    def read_output(output_path):
        if is_remote_debug() and not is_qemu_user() and not is_pin():
            target_path = V8ListMapsCommand.get_target_path(output_path)
            content = Path.read_remote_file(target_path, as_byte=False)
            gdb.execute("remote delete {:s}".format(GefUtil.quote_gdb_argument(target_path)), to_string=True)
            return content
        return open(output_path, errors="replace").read()

    @staticmethod
    def get_cage_base():
        res = gdb.execute("cage --no-pager", to_string=True)
        if "Not found" in res:
            return None

        for line in res.splitlines():
            line = Color.remove_color(line)
            if "[v8:cage]" in line or "[v8:ro_space]" in line:
                cage_base, *_ = line.split(None, 1)
                cage_base = int(cage_base, 16)
                return cage_base & 0x0000_ffff_0000_0000
        return None

    def get_meta_map(self, cage_base):
        """Return the tagged pointer to the meta map, which is the map of the maps (its map is itself)."""
        res = gdb.execute("cage --no-pager", to_string=True)
        if "Not found" in res:
            return None

        for line in res.splitlines():
            line = Color.remove_color(line)
            if "[v8:ro_space]" not in line:
                continue
            start, end, *_ = line.split()
            start, end = int(start, 16), int(end, 16)
            data = read_memory(start, end - start, safe=True)
            if data is None:
                continue
            for index, value in enumerate(slice_unpack(data, 4)):
                address = start + index * 4
                # the compressed pointer to itself
                if value == (address - cage_base) | 1:
                    return address | 1
        return None

    def get_heap_contents(self, key, cage_base):
        # Isolate is allocated by PartitionAlloc (Chromium) or glibc (d8), but the heaps are not told by the names.
        # PartitionAlloc names its mappings only on Linux 5.17+ with CONFIG_ANON_VMA_NAME, and qemu-user loses the names
        # of the anonymous mappings. Isolate is not in the pointer compression cage.
        candidates = []
        needle = key.to_bytes(runtime.current_arch.ptrsize, "little")
        for m in ProcessMap.get_process_maps():
            if m.permission.value != Permission.READ | Permission.WRITE:
                continue
            if m.path and m.path not in ("[heap]", "[anon:partition_alloc]"):
                continue
            if cage_base <= m.page_start < cage_base + 0x1_0000_0000:
                continue
            heap_contents = read_memory(m.page_start, m.size, safe=True)
            if heap_contents is None:
                continue
            if needle not in heap_contents:
                continue
            candidates.append(slice_unpack(heap_contents, runtime.current_arch.ptrsize))
        return candidates

    def do_list_maps(self, meta_map, cage_base):
        # get heap contents
        candidates = self.get_heap_contents(meta_map, cage_base)
        if not candidates:
            err("Could not find the meta map in the heaps")
            return

        """
        0x555555859178|+0x0000|+000: 0x000011b7000013e5  ->  0xa54b000013000004  <- cage_base + 0x10
        0x555555859180|+0x0008|+001: 0x000011b70000140d  ->  0xa64b000003000004
        0x555555859188|+0x0010|+002: 0x000011b700001435  ->  0xa74b000008000004
        0x555555859190|+0x0018|+003: 0x000011b70000145d  ->  0xa84b000004000004
        0x555555859198|+0x0020|+004: 0x000011b700001485  ->  0xa94b000003000004
        0x5555558591a0|+0x0028|+005: 0x000011b7000014ad  ->  0xaa4b000003000004
        0x5555558591a8|+0x0030|+006: 0x000011b7000014d5  ->  0xab4b000003000004
        0x5555558591b0|+0x0038|+007: 0x000011b7000014fd  ->  0xac4b000002000004
        """

        # Isolate has the roots table, which is an array of addresses of v8 heap objects including the meta map.
        # Other arrays may have it (e.g., the handles of HandleScope), so the longest one is taken.
        cage_mask = cage_base & 0xffff_ffff_0000_0000
        best_contents = None
        best_start = best_end = 0
        for heap_contents in candidates:
            eidx = 0
            while True:
                try:
                    sidx = eidx = heap_contents.index(meta_map, eidx)
                except ValueError:
                    break
                while sidx > 0:
                    v = heap_contents[sidx - 1]
                    if v & 1 == 0 or cage_mask != (v & 0xffff_ffff_0000_0000):
                        break
                    sidx -= 1
                while eidx < len(heap_contents):
                    v = heap_contents[eidx]
                    if v & 1 == 0 or cage_mask != (v & 0xffff_ffff_0000_0000):
                        break
                    eidx += 1
                if eidx - sidx > best_end - best_start:
                    best_contents, best_start, best_end = heap_contents, sidx, eidx
        if best_start == best_end:
            err("Could not find wanted maps")
            return

        map_type = read_int16_from_memory(meta_map - 1 + 8)

        # dump
        try:
            # The v8 command simply invokes V8's own dump functions via an inferior function call.
            # The output is printed to stdout, but since it is not a GDB command, GDB cannot capture that output directly.
            # Therefore, GEF temporarily redirects stdout to collect the results.
            stdout_oldfd = None
            stdout_oldfd = V8ListMapsCommand.redirect_stdout(self.output_path)
            count = 0
            seen = set()
            for idx in ProgressBar(range(best_start, best_end)):
                v = best_contents[idx]
                if v in seen:
                    continue
                seen.add(v)
                map_raw = read_int32_from_memory(v - 1, safe=True)
                if map_raw is None or not map_raw & 1:
                    continue
                type_addr = cage_base + map_raw - 1 + 8
                if read_int16_from_memory(type_addr, safe=True) != map_type:
                    continue
                V8Command.print_object(v)
                count += 1
        finally:
            V8ListMapsCommand.revert_stdout(stdout_oldfd)
        return count > 0

    def list_maps(self, meta_map, cage_base):
        cache = V8Command.get_cache()["maps"]
        key = (meta_map, cage_base)
        if self.args.rescan:
            cache.pop(key, None)
        if key not in cache:
            with V8ListMapsCommand.make_output("v8-list-maps-") as output:
                self.output_path = output.name
                if not self.do_list_maps(meta_map, cage_base):
                    return
                content = V8ListMapsCommand.read_output(self.output_path)
                if not content:
                    err("V8 map scan produced no output")
                    return
                cache[key] = content
        else:
            info("Use current inferior map cache")

        res = cache[key]
        for line in res.splitlines():
            line = re.sub(r"^(0x[0-9a-f]+)", lambda x:Color.blueify(x.group(1)), line)
            self.out.append(line)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_64",))
    def do_invoke(self, args):
        cage_base = V8ListMapsCommand.get_cage_base()
        if not cage_base:
            err("Could not find cage base")
            return

        # the key to find the roots table, which does not depend on the version unlike the page metadata of old_space
        meta_map = self.get_meta_map(cage_base)
        if not meta_map:
            err("Could not find the meta map in ro_space")
            return

        self.out = []
        try:
            self.list_maps(meta_map, cage_base)
        except (gdb.error, OSError) as e:
            err("V8 map scan failed: {!s}".format(e))
            return
        self.print_output(check_terminal_size=True)
        return



@register_command
class V8DumpSpaceCommand(GenericCommand, BufferingOutput):
    """Dump v8 (Chromium and d8) heap objects in each space."""

    _cmdline_ = "v8-dump-space"
    _category_ = "05-c. Heap - Chromium/V8"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    spaces = ["old_space", "new_space", "ro_space", "trusted_space", "all", "o", "n", "r", "t", "a"]
    parser.add_argument("target_space", metavar="TARGET_SPACE", choices=spaces, nargs="?", default="all",
                        help="the space name to dump.")
    parser.add_argument("-m", "--max-count", type=AddressUtil.parse_address, default=0,
                        help="max count for each space.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="display also object details for string like objects (slow!).")
    parser.add_argument("-vv", "--vverbose", action="store_true",
                        help="display also object details for all objects (very slow!).")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "It only works with the debug build of d8 or Chromium.",
        "Since many parts are detected heuristically and testing is insufficient,",
        "it is highly likely that it will not work depending on the version of v8.",
    ])

    def get_target_regions(self):
        res = gdb.execute("cage --no-pager", to_string=True)
        if "Not found" in res:
            return []

        regions = []
        for line in res.splitlines():
            line = Color.remove_color(line)
            if self.args.target_space in ["all", "a"]:
                if "_space]" not in line:
                    continue
            elif self.args.target_space in ["old_space", "o"]:
                if "[v8:old_space]" not in line:
                    continue
            elif self.args.target_space in ["new_space", "n"]:
                if "[v8:new_space]" not in line:
                    continue
            elif self.args.target_space in ["ro_space", "r"]:
                if "[v8:ro_space]" not in line:
                    continue
            elif self.args.target_space in ["trusted_space", "t"]:
                if "[v8:trusted_space]" not in line:
                    continue
            start, limit, _, _, perm, path = line.split()
            start = int(start, 16)
            limit = int(limit, 16)
            regions.append([start, limit, perm, path])
        return regions

    def is_map(self, value, cage_base):
        if value & 1 == 0:
            return False # not a tagged pointer

        map_addr = cage_base + (value - 1) # untag
        if not is_valid_addr(map_addr):
            return False

        value2 = read_int32_from_memory(map_addr)
        if value2 & 1 == 0:
            return False # not a metamap

        meta_map_addr = cage_base + (value2 - 1) # untag
        if not is_valid_addr(meta_map_addr):
            return False
        return True

    def get_instance_name(self, map_addr):
        instance_type_dic = V8Command.get_cache()["instance_types"]
        instance_type = read_int16_from_memory((map_addr & ~1) + 8)
        if instance_type in instance_type_dic:
            return instance_type_dic[instance_type]

        map_content = V8Command.capture_object(map_addr | 1, self.output_path)
        r = re.search(r"- type: ([A-Z0-9_]+)", map_content)
        if r:
            type_name = r.group(1)
        elif re.search(r"<MetaMap ", map_content):
            type_name = "MAP_TYPE"
        else:
            r = re.search(r"\(([A-Z0-9_]+_TYPE)\)>$", map_content, re.MULTILINE)
            if not r:
                return "???"
            type_name = r.group(1)
        instance_type_dic[instance_type] = type_name
        return type_name

    def get_object_size(self, addr, map_addr, cage_base, area_end):
        """get header size and variable size"""

        """
        https://github.com/v8/v8/blob/main/src/objects/map.h
        Map layout:
          TaggedPointer   map - Always a pointer to the MetaMap root
          Int             The first int field
            Byte          [instance_size]
            ...
          Int             The second int field
            Short         [instance_type]
            ...
          ...
        """
        # Map size includes in-object properties; external properties have their own array.
        instance_size = read_int8_from_memory(map_addr + 4)
        if instance_size > 0:
            return instance_size * 4, None

        # instance_size == 0
        instance_name = self.get_instance_name(map_addr)
        if instance_name in ("FEEDBACK_METADATA_TYPE", "FEEDBACK_VECTOR_TYPE"):
            cache = V8Command.get_cache()
            if "version_major" not in cache:
                address = CageCommand().get_sym_value("&'v8::internal::Version::major_'")
                if address:
                    cache["version_major"] = read_int32_from_memory(address, safe=True)
                else:
                    cache["version_major"] = None
            major = cache["version_major"]

        # Object sizes are manually specified by referencing src/objects.h etc.
        if instance_name == "ARRAY_LIST_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 12, length * 4
        elif instance_name == "BIG_INT_BASE_TYPE":
            length = (read_int32_from_memory(addr + 4) >> 1) & 0x3fff_ffff
            return 8, length * runtime.current_arch.ptrsize
        elif instance_name == "BYTECODE_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 8)
            length >>= 1
            length = align(length, 4)
            return 0x28, length
        elif instance_name == "BYTE_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            length = align(length, 4)
            return 8, length
        elif instance_name == "CLOSURE_FEEDBACK_CELL_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "CODE_TYPE":
            return 0x44, 0
        elif instance_name == "COVERAGE_INFO_TYPE":
            length = read_int16_from_memory(addr + 4)
            return 8, length * 4 * 4
        elif instance_name in ("DESCRIPTOR_ARRAY_TYPE", "STRONG_DESCRIPTOR_ARRAY_TYPE"):
            length = read_int16_from_memory(addr + 4)
            for offset in (12, 16):
                enum_cache = read_int32_from_memory(addr + offset)
                if not self.is_map(enum_cache, cage_base):
                    continue
                enum_addr = cage_base + enum_cache - 1
                enum_map = cage_base + read_int32_from_memory(enum_addr) - 1
                if self.get_instance_name(enum_map) == "ENUM_CACHE_TYPE":
                    return offset + 4, length * 4 * 3
            self.warn_add_out("Could not determine DescriptorArray header at {:#x}".format(addr))
            return 0, 0
        elif instance_name == "DOUBLE_STRING_CACHE_TYPE":
            length = read_int32_from_memory(addr + 4)
            return 8, length * 12
        elif instance_name == "EMBEDDER_DATA_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            return 8, length * 4
        elif instance_name == "EPHEMERON_HASH_TABLE_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "EXTERNAL_POINTER_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "FEEDBACK_METADATA_TYPE":
            length1 = read_int32_from_memory(addr + 4)
            if length1 != 0:
                length1 = (length1 - 1) // 6 + 1 # 5-bit encode
            if "feedback_metadata_has_counts" not in cache:
                sym = "&'v8::internal::FeedbackMetadata::GetCreateClosureParameterCount(int) const'"
                cache["feedback_metadata_has_counts"] = bool(CageCommand().get_sym_value(sym)) or major != 12
            if cache["feedback_metadata_has_counts"]:
                length2 = read_int32_from_memory(addr + 8)
            else:
                length2 = 0
            length = align(length1 * 4 + length2 * 2, 4)
            return 12, length
        elif instance_name == "FEEDBACK_VECTOR_TYPE":
            length = read_int32_from_memory(addr + 4)
            if "feedback_vector_header" not in cache:
                header = CageCommand().get_sym_value("'v8::internal::FeedbackVector::kHeaderSize'")
                # V8 12/13 retain maybe_optimized_code; V8 14 leaptiering removes it.
                if header:
                    cache["feedback_vector_header"] = header
                elif major in (12, 13):
                    cache["feedback_vector_header"] = 0x20
                else:
                    cache["feedback_vector_header"] = 0x1c
            return cache["feedback_vector_header"], length * 4
        elif instance_name == "FIXED_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "FIXED_DOUBLE_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 8
        elif instance_name == "FREE_SPACE_TYPE":
            size_raw = read_int32_from_memory(addr + 4)
            if size_raw & 1:
                raise gdb.error("Invalid FreeSpace size at {:#x}".format(addr))
            size = size_raw >> 1
            if size == 0:
                return 8, -8
            cache = V8Command.get_cache()
            unit = cache.get("free_space_unit")
            if unit is None:
                # The size is in bytes or in tagged words, depending on the version. It is not taken from Print, which
                # aborts on a FreeSpace in ro_space of V8 12 (DCHECK of MemoryChunk::GetHeap). The right one reaches
                # the end of the area or the map of the next object.
                units = []
                for candidate in (1, 4):
                    next_addr = addr + size * candidate
                    if next_addr == area_end:
                        units.append(candidate)
                    elif next_addr < area_end and self.is_map(read_int32_from_memory(next_addr), cage_base):
                        units.append(candidate)
                if len(units) != 1:
                    raise gdb.error("Could not determine FreeSpace size unit at {:#x}".format(addr))
                unit = units[0]
                cache["free_space_unit"] = unit
            return 8, size * unit - 8
        elif instance_name == "GLOBAL_DICTIONARY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "HASH_TABLE_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "INSTRUCTION_STREAM_TYPE": # in code_range
            header = 0x10
            length = read_int32_from_memory(addr + 12)
            length = align(header + length, 0x40)
            return header, length - header
        elif instance_name == "INTERNALIZED_ONE_BYTE_STRING_TYPE":
            length = read_int32_from_memory(addr + 8)
            length = align(length, 4)
            return 12, length
        elif instance_name == "INTERNALIZED_TWO_BYTE_STRING_TYPE":
            length = read_int32_from_memory(addr + 8)
            length = align(length * 2, 4)
            return 12, length
        elif instance_name == "NAME_DICTIONARY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "NAME_TO_INDEX_HASH_TABLE_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "NATIVE_CONTEXT_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, (length * 4) + (2 * 4)
        elif instance_name == "NUMBER_DICTIONARY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "OBJECT_BOILERPLATE_DESCRIPTION_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 0x10, length * 4
        elif instance_name == "ORDERED_HASH_MAP_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "ORDERED_HASH_SET_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "ORDERED_NAME_DICTIONARY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "PREPARSE_DATA_TYPE":
            data_length = read_int32_from_memory(addr + 4)
            children_length = read_int32_from_memory(addr + 8)
            length = align(data_length, 4) + children_length * 4
            return 12, length
        elif instance_name == "PROPERTY_ARRAY_TYPE":
            length_or_hash = read_int32_from_memory(addr + 4)
            length = (length_or_hash >> 1) & 0x3ff
            return 8, length * 4
        elif instance_name == "PROTECTED_FIXED_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "PROTECTED_WEAK_FIXED_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "REGISTERED_SYMBOL_TABLE_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "REG_EXP_MATCH_INFO_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 0x14, length * 4
        elif instance_name == "SCOPE_INFO_TYPE":
            # The logic is very complicated, so the v8 command is used instead.
            try:
                stdout_oldfd = None
                stdout_oldfd = V8ListMapsCommand.redirect_stdout(self.output_path)
                if stdout_oldfd is None:
                    raise RuntimeError("Failed to redirect: {:s}".format(self.output_path))
                gdb.execute("v8 {:#x}".format(addr | 1), to_string=True)
            finally:
                V8ListMapsCommand.revert_stdout(stdout_oldfd)
            content = V8ListMapsCommand.read_output(self.output_path)
            r = re.search(r"- length: (\d+)", content)
            if r:
                return 4, int(r.group(1)) * 4
            else:
                return 4, 5 * 4
        elif instance_name == "SCRIPT_CONTEXT_TABLE_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 0x10, length * 4
        elif instance_name == "SCRIPT_CONTEXT_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name in ("SEQ_ONE_BYTE_STRING_TYPE", "SHARED_SEQ_ONE_BYTE_STRING_TYPE"):
            length = read_int32_from_memory(addr + 8)
            length = align(length, 4)
            return 12, length
        elif instance_name in ("SEQ_TWO_BYTE_STRING_TYPE", "SHARED_SEQ_TWO_BYTE_STRING_TYPE"):
            length = read_int32_from_memory(addr + 8)
            length = align(length * 2, 4)
            return 12, length
        elif instance_name in ("SIMPLE_NAME_DICTIONARY_TYPE", "SIMPLE_NUMBER_DICTIONARY_TYPE"):
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "SLOPPY_ARGUMENTS_ELEMENTS_TYPE":
            length = read_int32_from_memory(addr + 4) >> 1
            return 16, length * 4
        elif instance_name == "SMALL_ORDERED_HASH_MAP_TYPE":
            buckets = read_int8_from_memory(addr + 6)
            length = align(buckets * (2 * 2 * 4 + 3), 4)
            return 8, length
        elif instance_name == "SMALL_ORDERED_HASH_SET_TYPE":
            buckets = read_int8_from_memory(addr + 6)
            length = align(buckets * (2 * 4 + 3), 4)
            return 8, length
        elif instance_name == "SMALL_ORDERED_NAME_DICTIONARY_TYPE":
            buckets = read_int8_from_memory(addr + 10)
            length = align(buckets * (2 * 3 * 4 + 3), 4)
            return 12, length
        elif instance_name == "SWISS_NAME_DICTIONARY_TYPE":
            length = read_int32_from_memory(addr + 8)
            data_table_len = length * 2 * 4
            ctrl_table_len = align(length + 0x10, 4)
            property_details_table_len = align(length, 4)
            return 0x10, data_table_len + ctrl_table_len + property_details_table_len
        elif instance_name == "TRANSITION_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "TRUSTED_BYTE_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            length = align(length, 4)
            return 8, length
        elif instance_name == "TRUSTED_FIXED_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "TRUSTED_WEAK_FIXED_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4
        elif instance_name == "TURBOSHAFT_FLOAT64_SET_TYPE_TYPE":
            length = read_int32_from_memory(addr + 8)
            return 12, length * 8
        elif instance_name == "TURBOSHAFT_WORD32_SET_TYPE_TYPE":
            length = read_int32_from_memory(addr + 4)
            return 8, length * 4
        elif instance_name == "TURBOSHAFT_WORD64_SET_TYPE_TYPE":
            length = read_int32_from_memory(addr + 4)
            return 8, length * 8
        elif instance_name == "WASM_DISPATCH_TABLE_TYPE": # ???
            return 0x1c, 0
        elif instance_name == "WASM_NULL_TYPE":
            if is_valid_addr(addr + 4) and self.is_map(read_int32_from_memory(addr + 4), cage_base):
                return 4, 0
            next_addr = addr + 0x10004
            # GDB may read PROT_NONE pages, so check mapping permissions.
            section = ProcessMap.lookup(next_addr).section
            if section and section.permission & Permission.READ:
                return 4, 0x10000
            if section is None and is_valid_addr(next_addr):
                return 4, 0x10000
            return 4, 0x20000
        elif instance_name == "WASM_TYPE_INFO_TYPE":
            # Older layouts have the Smi length at +16; newer layouts have a tagged supertype there.
            length_offset = 12 if read_int32_from_memory(addr + 16) & 1 else 16
            length = read_int32_from_memory(addr + length_offset)
            return length_offset + 4, (length >> 1) * 4
        elif instance_name == "WEAK_ARRAY_LIST_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 12, length * 4
        elif instance_name == "WEAK_FIXED_ARRAY_TYPE":
            length = read_int32_from_memory(addr + 4)
            length >>= 1
            return 8, length * 4

        instance_type = read_int16_from_memory((map_addr & ~1) + 8)
        self.warn_add_out("Unknown instance_type: {:#x}".format(instance_type))
        return 0, 0

    def walk_space(self, start, limit, cage_base, space_name):
        addr = V8Command.get_object_start(start)
        if start % 0x40000 == 0:
            cage = getattr(self, "cage", None) or CageCommand()
            metadata = cage.get_page_metadata(start)
            if metadata:
                # The cage splits only the RW mappings of the main cage into pages. A mapping of trusted_space holds
                # several pages, each of which has its own metadata.
                if limit > start + 0x40000:
                    for page in range(start, limit, 0x40000):
                        self.walk_space(page, min(limit, page + 0x40000), cage_base, space_name)
                    return
                addr = metadata["start"]
                limit = min(limit, metadata["end"])

        pbar = ProgressBar(total=limit - start)

        count = 0
        while addr < limit:
            # check max_count
            if self.args.max_count:
                if self.space_counts[space_name] >= self.args.max_count:
                    return

            # get compressed pointer
            map_raw = read_int32_from_memory(addr, safe=True)
            if map_raw is None:
                self.warn_add_out("Cannot read memory at {:#x}".format(addr))
                return

            # check if magic number
            if map_raw == 0xbeadbeef:
                self.info_add_out("End of objects")
                return

            # check if it is a map
            if not self.is_map(map_raw, cage_base):
                if count == 0 and map_raw == 0 and not any(read_memory(addr, limit - addr)):
                    self.info_add_out("Empty allocation area")
                    return
                if addr % 0x40000 == 0:
                    object_start = V8Command.get_object_start(addr)
                    if addr < object_start < limit:
                        addr = object_start
                        continue
                self.warn_add_out("Could not find map at {:#x}".format(addr))
                return
            map_addr = cage_base + map_raw - 1 # untag

            # get size, type, name
            header_size, variable_size = self.get_object_size(addr, map_addr, cage_base, limit)
            instance_type = read_int16_from_memory(map_addr + 8)
            instance_name = self.get_instance_name(map_addr + 1)

            # dump
            if variable_size is not None:
                size_str = "{:#x}+{:#x},".format(header_size, variable_size)
            else:
                size_str = "{:#x},".format(header_size)

            line = "{:s}: map:{:#x}, sz={:12s} type={:#05x}(={:s})".format(
                Color.colorify_hex(addr + 1, 'blue'),
                map_addr + 1, size_str, instance_type, instance_name,
            )
            self.out.append(line)

            # dump details
            details = (self.args.verbose and "STRING" in instance_name) or self.args.vverbose
            # Print of V8 12 aborts on a FreeSpace in ro_space (see get_object_size), whose size is shown above
            if instance_name == "FREE_SPACE_TYPE" and space_name == "[v8:ro_space]":
                details = False
            if details:
                content = V8Command.capture_object(addr | 1, self.output_path)
                if not content:
                    self.warn_add_out("No content; Something is wrong")
                    return
                self.out.extend(content.splitlines()[:20])

            # goto next
            if header_size == 0:
                return
            if variable_size is None:
                total_size = header_size
            else:
                total_size = header_size + variable_size
            if variable_size is not None and variable_size < 0:
                self.warn_add_out("Invalid object size at {:#x}".format(addr))
                return
            # the payload of WasmNull is PROT_NONE, so it is always the last object of the read-only mapping
            if instance_name == "WASM_NULL_TYPE" and total_size > limit - addr:
                return
            if total_size <= 0 or total_size % 4 or total_size > limit - addr:
                self.warn_add_out("Invalid object size at {:#x}: {:#x}".format(addr, total_size))
                return
            addr += total_size

            pbar.update(total_size)

            count += 1
            self.space_counts[space_name] += 1
        return

    def walk_spaces(self, target_regions, cage_base):
        self.cage = CageCommand()
        self.space_counts = collections.defaultdict(int)
        for start, limit, perm, path in ProgressBar(target_regions):
            self.out.append(titlify("{:#x}-{:#x} {:s} {:s}".format(start, limit, perm, path)))
            self.walk_space(start, limit, cage_base, path)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_64",))
    def do_invoke(self, args):
        cage_base = V8ListMapsCommand.get_cage_base()
        if not cage_base:
            err("Cannot determine cage base")
            return
        info("The cage base: {:#x}".format(cage_base))

        target_regions = self.get_target_regions()
        if not target_regions:
            err("Cannot determine target space address range")
            return

        self.out = []
        try:
            with V8ListMapsCommand.make_output("v8-dump-space-") as output:
                self.output_path = output.name
                self.walk_spaces(target_regions, cage_base)
        except (gdb.error, OSError) as e:
            self.err_add_out("V8 space scan failed: {!s}".format(e))
        self.print_output(check_terminal_size=True)
        return


@register_command
class V8Command(GenericCommand):
    """Print v8 tagged object, or load more commands from internet."""

    _cmdline_ = "v8"
    _category_ = "05-c. Heap - Chromium/V8"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address, nargs="?",
                       help="the tagged value to print (HeapObject, Smi or compressed pointer).")
    group.add_argument("-l", "--load-v8-gdbinit", action="store_true",
                       help="load gdbinit for v8 from internet.")
    group.add_argument("-L", "--list-command", action="store_true",
                       help="show newly added commands from v8 gdbinit.")
    parser.add_argument("--revision",
                        help="V8 revision or tag for the external gdbinit. (default: main, or the last loaded one for -L)")
    _syntax_ = parser.format_help()

    loaded_gdbinit = []

    def load_gdbinit(self, revision):
        filename = self.get_gdbinit(revision)
        if filename in self.loaded_gdbinit:
            return filename
        lines = []
        for line in open(filename).read().splitlines():
            if line.startswith("alias "):
                name = line.split()[1]
                try:
                    gdb.execute("help " + name, to_string=True)
                except gdb.error:
                    pass
                else:
                    continue
            lines.append(line)
        with tempfile.NamedTemporaryFile(mode="w", prefix="v8-gdbinit-", dir=GEF_TEMP_DIR) as output:
            output.write("\n".join(lines) + "\n")
            output.flush()
            try:
                gdb.execute("source " + output.name, to_string=True)
            except gdb.error as e:
                # A part may need a newer GDB (e.g., FrameId of gdb.unwinder at the end of main, which GDB 11 lacks).
                # The definitions before it are kept, so it is recorded as loaded (sourcing again connects the
                # handlers twice).
                warn("Failed to load a part of V8 gdbinit: {!s}".format(e))
        self.loaded_gdbinit.append(filename)
        return filename

    def get_gdbinit(self, revision):
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", revision) or ".." in revision:
            raise gdb.error("Invalid V8 revision")
        cache_key = hashlib.sha256(revision.encode()).hexdigest()[:16]
        gdbinit_filename = os.path.join(GEF_TEMP_DIR, "gdbinit-v8-" + cache_key)
        if not os.path.exists(gdbinit_filename):
            url = "https://chromium.googlesource.com/v8/v8/+/{:s}/tools/gdbinit?format=TEXT".format(revision)
            gdbinit_data = http_get(url)
            if gdbinit_data is None:
                raise gdb.error("Could not download V8 gdbinit for revision {:s}".format(revision))
            import base64
            gdbinit_data = base64.b64decode(gdbinit_data)
            open(gdbinit_filename, "wb").write(gdbinit_data)
            info("Download gdbinit from internet")
        else:
            info("Reuse gdbinit cached previously")
        info("V8 gdbinit revision: {:s}; target compatibility is not verified".format(revision))
        return gdbinit_filename

    @staticmethod
    @Cache.cache_this_session(per_inferior=True, until_new_objfile=True)
    def get_cache():
        return {"maps": {}, "instance_types": {}}

    @staticmethod
    def get_object_start(start):
        if read_int32_from_memory(start) & 1:
            return start
        if read_int_from_memory(start + 8) == start:
            area_start = read_int_from_memory(start + 0x20)
            area_end = read_int_from_memory(start + 0x28)
            if start < area_start < area_end <= start + 0x40000:
                return area_start
        if read_int32_from_memory(start + 12) == 0xbeadbeef:
            area_start = read_int_from_memory(start + 0x58)
            area_end = read_int_from_memory(start + 0x48)
            if start < area_start < area_end <= start + 0x40000:
                return area_start
        return start + 0x10

    @staticmethod
    def capture_object(address, output_path):
        stdout_oldfd = None
        try:
            stdout_oldfd = V8ListMapsCommand.redirect_stdout(output_path)
            V8Command.print_object(address)
        finally:
            V8ListMapsCommand.revert_stdout(stdout_oldfd)
        return V8ListMapsCommand.read_output(output_path)

    @staticmethod
    def print_object(address):
        # V8 reads the value without checks (e.g., a wrong odd value, or a compressed one on a thread without Isolate in
        # 8.x-11.x), so the call does not stay in the inferior on a signal
        with ContextManager.gdb_parameter("unwindonsignal", "on"):
            gdb.execute("call (void) _v8_internal_Print_Object((void*)({:#x}))".format(address), to_string=True)
        # Print is ShortPrint without OBJECT_PRINT (e.g., is_debug=false), which does not end with a newline
        if Symbol.resolve_address("'v8::internal::HeapObject::HeapObjectPrint'") is None:
            gdb.execute("call (void) putchar(0x0a)", to_string=True)
        gdb.execute("call (void) fflush(0)", to_string=True)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.load_v8_gdbinit:
            try:
                self.load_gdbinit(args.revision or "main")
                info("Successfully loaded")
            except (gdb.error, OSError) as e:
                err("Failed to load V8 gdbinit: {!s}".format(e))
            return

        if args.list_command:
            try:
                # main is not loaded over the revision loaded by -l
                if args.revision is None and self.loaded_gdbinit:
                    gdbinit_filename = self.loaded_gdbinit[-1]
                else:
                    gdbinit_filename = self.load_gdbinit(args.revision or "main")
            except (gdb.error, OSError) as e:
                err("Failed to load V8 gdbinit: {!s}".format(e))
                return
            data = open(gdbinit_filename).read()
            for line in data.splitlines():
                line = line.strip()
                if line.startswith(("alias ", "define ", "try-alias ")):
                    comm = line.split()[1]
                elif line.startswith(("super(", "super (")) and '"' in line:
                    comm = line.split('"')[-2]
                else:
                    continue
                # the name of a gdb.unwinder.Unwinder (e.g., V8Unwinder) is not a command
                try:
                    content = gdb.execute("help {:s}".format(comm), to_string=True)
                except gdb.error:
                    continue
                gef_print(titlify(comm))
                gef_print(content.rstrip())
            return

        if args.address is not None:
            try:
                self.print_object(args.address)
            except gdb.error as e:
                err("V8 object print failed: {!s}".format(e))
        return



@register_command
class PartitionAllocDumpCommand(GenericCommand, BufferingOutput):
    """PartitionAlloc free-list viewer for Chromium v160."""

    _cmdline_ = "partition-alloc-dump"
    _category_ = "05-c. Heap - Chromium/V8"

    max_chain_length = 0x10000

    parser = argparse.ArgumentParser(prog=_cmdline_)
    modes = ["fast_malloc", "array_buffer", "buffer", "fm", "ab", "b"]
    parser.add_argument("target_buffer_root", choices=modes,
                        help="the target buffer_root. The last three are abbreviated forms.")
    parser.add_argument("-f", "--force-heuristic", action="store_true",
                        help="use heuristic roots detection.")
    parser.add_argument("-r", "--root", type=AddressUtil.parse_address,
                        help="the memory address of target {buffer,array_buffer,fast_malloc}_root_.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="display also empty buckets, empty/decommitted slot spans, the sentinel bucket and the ring.")
    parser.add_argument("--debug", action="store_true", help="[FOR DEVELOPER] enable debug print.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} array_buffer  # walk from array_buffer_root_",
        "{0:s} ab            # same above",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Version numbers do not identify the build layout; the fixed layout is checked against the heap.",
        "Requires 4 KiB system pages, 2 MiB super pages and 32-byte metadata entries.",
        "Settings must occupy 0x80 or 0xc0 bytes; metadata placement is checked against the extents.",
        "",
        "Simplified partition alloc structure:",
        "",
        "+-root-----------------+",
        "| ...                  |    +---->+-extent------------+  +-->+-extent------------+  +-> ...",
        "| next_super_page_     |    |     | next              |--+   | next              |--+",
        "| next_partition_page_ |    |     +-------------------+      +-------------------+",
        "| ...                  |    |",
        "| first_extent_        |----+",
        "| direct_map_list_     |--------->+-direct_map_extent-+  +-->+-direct_map_extent-+  +-> ...",
        "| ...                  |          | bucket            |  |   | bucket            |  |",
        "|                      |          | next_extent       |--+   | next_extent       |--+",
        "|                      |          +-------------------+      +-------------------+",
        "|                      |",
        "+-bucket[0](0x20)------+",
        "| head                 |--------->+-slot_span---------+  +-->+-slot_span---------+  +-> ...",
        "| slot_size            |<---------| bucket            |  |   | bucket            |  |",
        "| ...                  |    +-----| freelist_head     |  |   | freelist_head     |  |",
        "+-bucket[1](0x20)------+    |     | next_slot_span    |--+   | next_slot_span    |--+",
        "| head                 |    |     +-------------------+      +-------------------+",
        "| slot_size            |    |",
        "| ...                  |    |",
        "+----------------------+    +---->+-slot--------------+",
        "| ...                  |          | next              |---+",
        "|                      |          | (freed)           |   |",
        "+----------------------+          +-slot--------------+   |",
        "                                  |                   |   |",
        "                                  | (used)            |   |",
        "                                  +-slot--------------+<--+",
        "                              +---| next              |",
        "                              |   | (freed)           |",
        "                              |   +-slot--------------+",
        "                              |   |                   |",
        "                              |   | (used)            |",
        "                              +-->+-slot--------------+",
        "                                  | next              |---> NULL",
        "                                  | (freed)           |",
        "                                  +-slot--------------+",
        "                                  |                   |",
        "                                  |                   |",
        "                                  +-------------------+",
        "",
        "`extent`, `slot_span` and `slot` are in super_page.",
        "",
        "     [inline layout]              [PA_CONFIG(MOVE_METADATA_OUT_OF_GIGACAGE)=y]",
        "     +-super_page-(2MB)-----+      +-super_page(for meta)-+ +-super_page(for chunk)+",
        "4KB  | Guard Page           |      | Guard Page           | | Guard Page           |",
        "     +----------------------+      +----------------------+ +----------------------+",
        "4KB  | extent * 1           |      | extent * 1           | | Unused               |",
        "     | slot_span * 126      |      | slot_span * 126      | |                      |",
        "     | unused * 1           |      | unused * 1           | |                      |",
        "     +----------------------+      +----------------------+ +----------------------+",
        "8KB  | Guard Page           |      | Guard Page           | | Guard Page           |",
        "     +----------------------+      +----------------------+ +----------------------+",
        "16KB | Partition Page #1    |      | ...                  | | Partition Page #1    |",
        "     |   slot               |      |                      | |   slot               |",
        "     |   slot               |      |                      | |   slot               |",
        "     |   ...                |      |                      | |   ...                |",
        "     +----------------------+      |                      | +----------------------+",
        "     | ...                  |      |                      | | ...                  |",
        "     +----------------------+      |                      | +----------------------+",
        "16KB | Partition Page #126  |      |                      | | Partition Page #126  |",
        "     |   slot               |      |                      | |   slot               |",
        "     |   slot               |      |                      | |   slot               |",
        "     |   ...                |      |                      | |   ...                |",
        "     +----------------------+      +----------------------+ +----------------------+",
        "12KB | Unused               |      | Unused               | | Unused               |",
        "     +----------------------+      +----------------------+ +----------------------+",
        " 4KB | Guard Page           |      | Guard Page           | | Guard Page           |",
        "     +----------------------+      +----------------------+ +----------------------+",
        "",
        "                                   * super_page_for_meta - metadata_offset_ == super_page_for_chunk",
    ])

    def __init__(self):
        super().__init__(complete="use_user_complete")
        return

    def complete(self, text, word):
        return GefUtil.complete_candidates(self.modes, text, word)

    def initialize(self):
        self.bucket_alignment = runtime.current_arch.ptrsize
        if is_arm32():
            self.bucket_alignment = 8
        auxv = Auxv.get_auxiliary_values()
        if auxv:
            page_size = auxv.get("AT_PAGESZ")
        else:
            page_size = None
        self.out.append("PartitionAlloc version: unknown (build layout is checked, not inferred from a version).")
        self.out.append("Layout source: memory heuristic; fixed root/bucket/slot-span fields.")
        self.out.append("Supported layout: system page=0x1000, super page=0x200000, metadata entry=0x20.")
        self.out.append("Supported Settings size: 0x80/0xc0; inline or verified separated metadata.")
        if page_size is None:
            self.err_add_out("Cannot verify the target system page size: AT_PAGESZ is unavailable.")
            return False
        self.out.append("Target system page size: {:#x}".format(page_size))
        if page_size != 0x1000:
            self.err_add_out("Unsupported system page size; this fixed layout requires 4 KiB pages.")
            return False

        return True

    def validate_root(self, root, strict=True):
        if not root.buckets_ or root.sentinel_bucket_.slot_size != 0 or \
                root.sentinel_bucket_.num_system_pages_per_slot_span != 0:
            raise gdb.error("Unsupported or corrupted root: invalid sentinel bucket")
        if root.global_empty_slot_span_ring_size_ > len(root.global_empty_slot_span_ring_):
            raise gdb.error("Unsupported or corrupted root: invalid empty slot-span ring")
        # The live values below are inconsistent for a moment while the root is updated, so they reject only the candidates
        # of the heuristic search. AdjustSlotSpanRing() sets the ring size before resetting the index, and
        # InitializeSuperPage() sets next_partition_page_ before linking the new extent and counting its super pages.
        errors = []
        if root.global_empty_slot_span_ring_index_ >= root.global_empty_slot_span_ring_size_:
            errors.append("Inconsistent root: empty slot-span ring index out of the size")
        # the first extent is also the current one until another extent is added
        for head in dict.fromkeys((root.first_extent_, root.current_extent_)):
            if not head:
                continue
            extent, _ = self.read_extent(head)
            if extent.root != root.addr:
                raise gdb.error("Unsupported or corrupted extent @{:#x}: root mismatch".format(head))
            if extent.number_of_consecutive_super_pages == 0:
                errors.append("Inconsistent extent @{:#x}: no super pages".format(head))
            if head == root.current_extent_ and root.next_partition_page_ and \
                    not extent.super_page_base <= root.next_partition_page_ <= extent.super_page_end:
                errors.append("Inconsistent extent @{:#x}: metadata/data placement mismatch".format(head))
        if errors and strict:
            raise gdb.error(errors[0])
        for error in errors:
            self.warn_add_out(error)
        return

    # a failure is not cached, since the roots are set one by one while initializing
    @Cache.cache_this_session(cache_None=False, per_inferior=True)
    def get_roots_heuristic(self):
        """Search for fast_malloc_root, array_buffer_root_ and buffer_root_"""

        # Linux roots live in the main executable's writable mappings and anonymous BSS.
        # Android needs libchrome.so / APK ELF lookup; that module lookup is not implemented here.
        filepath = Path.get_binary_map_path()
        maps = ProcessMap.get_process_maps()
        image_maps = [p for p in maps if p.path == filepath]
        if not image_maps:
            err("Could not find the mappings of {!s}".format(filepath))
            return None
        image_start = min(p.page_start for p in image_maps)
        image_end = max(p.page_end for p in image_maps)
        elf = Elf.get_elf(image_start)
        if elf is not None and elf.is_valid():
            load_bias = 0
            if elf.e_type == Elf.ET_DYN:
                load_bias = image_start
            for phdr in elf.phdrs:
                if phdr.p_type == Elf.Phdr.PT_LOAD and phdr.p_flags & Elf.Phdr.PF_W:
                    image_end = max(image_end, align_to_pagesize(load_bias + phdr.p_vaddr + phdr.p_memsz))
        # the maps of a core file are all read-only, so its writable load sections are used instead
        if is_core_file():
            chromium_rw_ranges = ProcessMap.get_core_writable_ranges()
        else:
            chromium_rw_ranges = []
            for p in maps:
                if p.permission.value == Permission.READ | Permission.WRITE:
                    chromium_rw_ranges.append((p.page_start, p.page_end))
        # Include anonymous BSS, including PT_LOAD segments with no file-backed pages.
        chromium_rw_ranges = [(start, end) for start, end in chromium_rw_ranges if image_start <= start <= image_end]
        if not chromium_rw_ranges:
            err("Could not find the writable area of {!s}".format(filepath))
            return None
        roots_start = min(start for start, _ in chromium_rw_ranges)
        roots_end = max(end for _, end in chromium_rw_ranges)

        # n_gram([1,2,3,4,5], 3) -> [[1, 2, 3], [2, 3, 4], [3, 4, 5]]
        def n_gram(target, n):
            for idx in range(len(target) - n + 1):
                yield target[idx:idx + n]

        # Check the RW area
        roots = []
        for start, end in chromium_rw_ranges:
            # explode to each qword (if 64 bit arch) or dword (if 32 bit arch)
            data_list = slice_unpack(read_memory(start, end - start), runtime.current_arch.ptrsize)
            addr_list = list(range(start, end, runtime.current_arch.ptrsize))

            """
            https://source.chromium.org/chromium/chromium/src/+/main:third_party/blink/renderer/  \
            platform/wtf/allocator/partitions.cc

            partition_alloc::PartitionRoot* Partitions::fast_malloc_root_ = nullptr;
            partition_alloc::PartitionRoot* Partitions::array_buffer_root_ = nullptr;
            partition_alloc::PartitionRoot* Partitions::buffer_root_ = nullptr;

            Observed v160 Linux x64 snapshot 1742397 (2026-11-15):
            0x62264f791780 <blink::Partitions::fast_malloc_root_>: 0x0000000000000000
            0x62264f791788 <blink::Partitions::array_buffer_root_>: 0x000062264f7953c0
            0x62264f791790 <blink::Partitions::buffer_root_>: 0x000062264f7917c0
            0x62264f791798 <guard variable for blink::Partitions::Initialize()::initialized>: 0x00184c7700000101

            [blink::Partitions::InitializeOnce()::buffer_allocator]
            0x62264f7917c0: 0x0000000000000000

            [blink::Partitions::InitializeArrayBufferPartition()::array_buffer_allocator]
            0x62264f7953c0: 0x0000000000000000
            """
            # check consecutive quadruples
            for addr, data in zip(n_gram(addr_list, 4), n_gram(data_list, 4)):
                # Debian v156 x64 omits fast_malloc_root_; data[0] can be unrelated to Blink.
                # array_buffer_root_, buffer_root_ and the initialization guard remain adjacent.
                # array_buffer_root_ and buffer_root_ must both be non-zero.
                # Both roots and their pointers must lie in the writable image/BSS range.
                if not roots_start <= data[1] < roots_end or not roots_start <= data[2] < roots_end:
                    continue
                # On Linux, PartitionRoot::Settings has 64-byte cacheline alignment; the roots must be distinct.
                if data[1] & 0x3f or data[2] & 0x3f or data[1] == data[2]:
                    continue
                # initialized must be bool 0x01; only the guard's low byte is the initialization flag.
                if data[3] & 0xff != 1:
                    continue
                # Root spacing and Settings flag bytes vary; check inverted_self_ and extent backlinks.
                # A fixed buffer_root_size range or zero-word pattern in Settings is not required.
                # read_root() checks initialized_ == 1 after the buckets and inverted_self_ == ~root.addr.
                # validate_root() checks the sentinel, ring bounds and extent -> root backlinks, if extents exist.
                try:
                    for root_addr in addr[1:3]:
                        root, _ = self.read_root(root_addr, "candidate")
                        self.root = root
                        self.validate_root(root)
                except gdb.error:
                    continue
                # check root struct.
                """
                Settings values vary with the build and runtime configuration.
                Observed v160 Linux x64 snapshot 1742397 (2026-11-15):

                [blink::Partitions::InitializeOnce()::buffer_allocator]
                0x62264f7917c0: 0x0000000000000000      0xffffffffffffffff
                0x62264f7917d0: 0x0000000200000001      0x00002b8400000000
                0x62264f7917e0: 0xfffffffc00000000      0x000062264f566008
                0x62264f7917f0: 0x00002b8400000000      0xfffffffc00000000

                [blink::Partitions::InitializeArrayBufferPartition()::array_buffer_allocator]
                0x62264f7953c0: 0x0000000000000000      0xffffffffffffffff
                0x62264f7953d0: 0x0000000300000000      0x000009c800000000
                0x62264f7953e0: 0xfffffffc00000000      0x000062264f56a008
                0x62264f7953f0: 0x000009c800000000      0xfffffffc00000000
                """
                if self.args.debug:
                    gdb.execute(f"ml x/8xg {data[1]:#x}; x/8xg {data[2]:#x}")
                Root = collections.namedtuple("Root", ["name", "address"])
                root_candidate = [
                    Root("array_buffer_root_", addr[1]),
                    Root("buffer_root_", addr[2]),
                ]
                # fast_malloc_root_ may be zero; a non-zero predecessor needs the same root validation.
                if data[0] == 0:
                    root_candidate.insert(0, Root("fast_malloc_root_", addr[0]))
                elif roots_start <= data[0] < roots_end and data[0] & 0x3f == 0:
                    try:
                        root, _ = self.read_root(addr[0], "candidate")
                        self.root = root
                        self.validate_root(root)
                        root_candidate.insert(0, Root("fast_malloc_root_", addr[0]))
                    except gdb.error:
                        pass
                roots.append(root_candidate)

        # debug print
        if len(roots) == 0:
            err("Could not find any roots; specify the address of the root pointer with -r")
            return None

        if len(roots) == 1:
            for r in roots[0]:
                info("Found: {:s}: {:#x}".format(r.name, r.address))
            return roots[0]

        err("Candidates for root are found in multiple locations; specify one of them with -r")
        for root in roots:
            for r in root:
                gef_print("  candidate: {:20s} {:#x}".format(r.name, r.address))
            gef_print()
        return None

    def get_roots(self, force_heuristic):

        def get_root(root_string):
            for namespace in ("blink", "WTF"):
                root_addr = Symbol.resolve_address("'{:s}::Partitions::{:s}'".format(namespace, root_string))
                if root_addr is not None:
                    Root = collections.namedtuple("Root", ["name", "address"])
                    return [Root(root_string, root_addr)]
            return []

        roots = []
        # user-specified
        if self.args.root:
            Root = collections.namedtuple("Root", ["name", "address"])
            roots += [Root(self.args.target_buffer_root + "_root_", self.args.root)]
            return roots
        # try from symbols
        if not force_heuristic:
            for root_string in ["fast_malloc_root_", "array_buffer_root_", "buffer_root_"]:
                roots += get_root(root_string)
        # maybe no symbols, try heuristic
        if len(roots) == 0:
            info("Use heuristic search")
            roots = self.get_roots_heuristic()
        # retry checking
        if not roots:
            info("Could not find the root")
            return []
        return roots

    @Cache.cache_until_next
    def get_sentinel_slot_spans(self):
        """sentinel_slot_span is default slot_span, so search for it."""
        sentinel = []
        ns = "partition_alloc::internal::SlotSpanMetadata"
        t = Symbol.resolve_address("'{:s}::sentinel_slot_span_'".format(ns))
        if t is not None:
            sentinel.append(t)
        return sentinel

    def read_root(self, addr, name):
        ptrsize = runtime.current_arch.ptrsize
        root = {}
        root["name"] = name
        root["addr"] = current = read_int_from_memory(addr)
        """
        https://source.chromium.org/chromium/chromium/src/+/main:base/allocator/partition_allocator/  \
        src/partition_alloc/partition_root.h

        struct partition_alloc::PartitionRoot {
            struct alignas(internal::kPartitionCachelineSize) Settings {
                BucketDistribution bucket_distribution = BucketDistribution::kNeutral; // uint8_t
                bool with_thread_cache = false;
                bool intended_leak = false;
                size_t thread_cache_index = internal::kInvalidThreadCacheIndex;
                bool use_cookie = true; // USE_PARTITION_COOKIE only
                bool brp_enabled_ = false;
                internal::pool_handle pool_handle = internal::pool_handle::kNullPoolHandle;
                internal::PoolOffsetLookup offset_lookup;
                internal::ReservationOffsetTable reservation_offset_table;
                bool eventually_zero_freed_memory = false;
                internal::SchedulerLoopQuarantineConfig scheduler_loop_quarantine_thread_local_config;
                bool memory_tagging_enabled_ = false; // HAS_MEMORY_TAGGING only
                TagViolationReportingMode memory_tagging_reporting_mode_ = TagViolationReportingMode::kUndefined;
                ThreadIsolationOption thread_isolation; // ENABLE_THREAD_ISOLATION only
                uint32_t extras_size = 0;
                std::ptrdiff_t metadata_offset_ = 0;
                bool use_tighter_aligned_alloc_bound = false;
                bool allow_giga_allocations = false;
            } settings_; // 0x80 bytes or 0xc0 bytes
            alignas(internal::kPartitionCachelineSize) internal::Lock lock_; // 4 bytes, or 12 with priority inheritance
            std::array<Bucket, BucketIndexLookup::kNumBuckets + 1> buckets_ = {}; // last bucket is the sentinel
            bool initialized_ = false;
            std::atomic<size_t> total_size_of_committed_pages_{0};
            std::atomic<size_t> max_size_of_committed_pages_{0};
            std::atomic<size_t> total_size_of_super_pages_{0};
            std::atomic<size_t> total_size_of_direct_mapped_pages_{0};
            std::atomic<size_t> total_size_of_allocated_bytes_{0};
            std::atomic<size_t> max_size_of_allocated_bytes_{0};
            std::atomic<uint64_t> syscall_count_;
            std::atomic<uint64_t> syscall_total_time_ns_;
            std::atomic<size_t> total_size_of_brp_quarantined_bytes{0};
            std::atomic<size_t> total_count_of_brp_quarantined_slots_{0};
            std::atomic<size_t> cumulative_size_of_brp_quarantined_bytes_{0};
            std::atomic<size_t> cumulative_count_of_brp_quarantined_slots_{0};
            size_t empty_slot_spans_dirty_bytes_ PA_GUARDED_BY(internal::PartitionRootLock(this)) = 0;
            int max_empty_slot_spans_dirty_bytes_shift_ = 3;
            uintptr_t next_super_page_ = 0;
            uintptr_t next_partition_page_ = 0;
            uintptr_t next_partition_page_end_ = 0;
            SuperPageExtentEntry* current_extent_ = nullptr;
            SuperPageExtentEntry* first_extent_ = nullptr;
            DirectMapExtent* direct_map_list_ PA_GUARDED_BY(internal::PartitionRootLock(this)) = nullptr;
            std::array<SlotSpanMetadata*, internal::kMaxEmptySlotSpanRingSize> global_empty_slot_span_ring_ \
                PA_GUARDED_BY(internal::PartitionRootLock(this)) = {};
            int16_t global_empty_slot_span_ring_index_ PA_GUARDED_BY(internal::PartitionRootLock(this)) = 0;
            int16_t global_empty_slot_span_ring_size_ PA_GUARDED_BY(internal::PartitionRootLock(this)) = \
                internal::kDefaultEmptySlotSpanRingSize;
            uintptr_t inverted_self_ = 0;
            internal::Lock thread_cache_construction_lock_;
            size_t scheduler_loop_quarantine_branch_capacity_in_bytes_ = 0;
            internal::SchedulerLoopQuarantineRoot scheduler_loop_quarantine_root_;
            internal::GlobalSchedulerLoopQuarantineBranch scheduler_loop_quarantine_;
            internal::SanitizedObjectSchedulerLoopQuarantineBranch scheduler_loop_quarantine_for_sanitized_object_;
        };
        """
        # Settings/lock sizes depend on build flags; bucket[0]'s minimum slot size is 2 * sizeof(void*).
        buckets_addr = None
        for settings_size in (0x80, 0xc0):
            for lock_size in (4, 8, 12, 16):
                candidate = align(root["addr"] + settings_size + lock_size, self.bucket_alignment)
                if read_int_from_memory(candidate + 3 * ptrsize) != 2 * ptrsize:
                    continue
                if not is_valid_addr(read_int_from_memory(candidate)):
                    continue
                buckets_addr = candidate
                self.lock_size = lock_size
                break
            if buckets_addr is not None:
                break
        else:
            raise gdb.error("Unsupported Settings layout: first bucket not found")
        current += settings_size

        """
        Observed v160 layout with PA_CONFIG(MOVE_METADATA_OUT_OF_GIGACAGE) enabled.
        Linux x64 snapshot 1742397 (2026-11-15): telescope 'blink::Partitions::buffer_root_' 32 -n
        0x62264f7917c0|+0x0000|+000: settings (=&root)        : 0x0000000000000000
        0x62264f7917c8|+0x0008|+001:                          : 0xffffffffffffffff
        0x62264f7917d0|+0x0010|+002:                          : 0x0000000200000001
        0x62264f7917d8|+0x0018|+003:                          : 0x00002b8400000000
        0x62264f7917e0|+0x0020|+004:                          : 0xfffffffc00000000
        0x62264f7917e8|+0x0028|+005:                          : 0x000062264f566008
        0x62264f7917f0|+0x0030|+006:                          : 0x00002b8400000000
        0x62264f7917f8|+0x0038|+007:                          : 0xfffffffc00000000
        0x62264f791800|+0x0040|+008:                          : 0x0000000000000000
        0x62264f791808|+0x0048|+009:                          : 0x0000000000000000
        0x62264f791810|+0x0050|+010:                          : 0xaaaa000000000000
        0x62264f791818|+0x0058|+011:                          : 0x00000000000f0000
        0x62264f791820|+0x0060|+012:                          : 0x00000000000f0000
        0x62264f791828|+0x0068|+013:                          : 0x0000000000000000
        0x62264f791830|+0x0070|+014:                          : 0x0000000000000000
        0x62264f791838|+0x0078|+015:                          : 0x0000000000000000
        0x62264f791840|+0x0080|+016:                          : 0x0000000000000000
        0x62264f791848|+0x0088|+017:                          : 0x0000000000000000
        0x62264f791850|+0x0090|+018: settings.thread_isolation: 0x00000000ffffffff
        0x62264f791858|+0x0098|+019: settings.extras_size     : 0x0000000000000004
        0x62264f791860|+0x00a0|+020: settings.metadata_offset_: 0xffffefe4b97db000 <-- here
        0x62264f791868|+0x00a8|+021:                          : 0x0000000000000000
        0x62264f791870|+0x00b0|+022:                          : 0x0000000000000000
        0x62264f791878|+0x00b8|+023:                          : 0x0000000000000000
        0x62264f791880|+0x00c0|+024: lock_                    : 0x0000000000000000
        0x62264f791888|+0x00c8|+025: buckets[0]               : 0x00001b68b9bdb920
        0x62264f791890|+0x00d0|+026: buckets[0]               : 0x0000000000000000
        0x62264f791898|+0x00d8|+027: buckets[0]               : 0x0000000000000000
        0x62264f7918a0|+0x00e0|+028: buckets[0].slot_size     : 0x0000000000000010
        0x62264f7918a8|+0x00e8|+029: buckets[0]               : 0x0000000000000004
        0x62264f7918b0|+0x00f0|+030: buckets[0]               : 0x0000004000000000
        0x62264f7918b8|+0x00f8|+031: buckets[0]               : 0x0000000000000000
        """
        root["lock_"] = read_int32_from_memory(current)
        current = buckets_addr

        root["buckets_"] = []
        for _ in range(1024):
            if read_int_from_memory(current) == 1: # search for `bool initialized`
                break
            bucket, current = self.read_bucket(current)
            if bucket.can_store_raw_size not in (0, 1):
                raise gdb.error("Unsupported or corrupted bucket layout @{:#x}".format(bucket.addr))
            root["buckets_"].append(bucket)
        else:
            raise gdb.error("Unsupported or corrupted root: initialized flag not found within 1024 buckets")
        if not root["buckets_"]:
            raise gdb.error("Unsupported or corrupted root: no sentinel bucket")

        root["sentinel_bucket_"] = root["buckets_"].pop()

        root["initialized_"] = read_int_from_memory(current) & 0xff
        current += ptrsize # with pad
        root["total_size_of_committed_pages_"] = read_int_from_memory(current)
        current += ptrsize
        root["max_size_of_committed_pages_"] = read_int_from_memory(current)
        current += ptrsize
        root["total_size_of_super_pages_"] = read_int_from_memory(current)
        current += ptrsize
        root["total_size_of_direct_mapped_pages_"] = read_int_from_memory(current)
        current += ptrsize
        root["total_size_of_allocated_bytes_"] = read_int_from_memory(current)
        current += ptrsize
        root["max_size_of_allocated_bytes_"] = read_int_from_memory(current)
        current += ptrsize
        current = align(current, 8) # std::atomic<uint64_t> is also aligned to 8 on x86.
        root["syscall_count_"] = read_int64_from_memory(current)
        current += 8
        root["syscall_total_time_ns_"] = read_int64_from_memory(current)
        current += 8
        # BRP counters are conditional; inverted_self_ anchors both layouts.
        # The ring array has 128 or 1024 entries, independently of its configured active size.
        inv = root["addr"] ^ AddressUtil.get_vmem_end_mask()
        for brp_count, ring_size in ((4, 1024), (0, 1024), (4, 128), (0, 128)):
            inverted_addr = current + (brp_count + 8 + ring_size) * ptrsize + max(4, ptrsize)
            try:
                if read_int_from_memory(inverted_addr) == inv:
                    break
            except gdb.MemoryError:
                continue
        else:
            raise gdb.error("Unsupported root layout: BRP counters or empty slot-span ring")
        for field in (
            "total_size_of_brp_quarantined_bytes", "total_count_of_brp_quarantined_slots_",
            "cumulative_size_of_brp_quarantined_bytes_", "cumulative_count_of_brp_quarantined_slots_",
        ):
            root[field] = 0
            if brp_count:
                root[field] = read_int_from_memory(current)
                current += ptrsize
        root["empty_slot_spans_dirty_bytes_"] = read_int_from_memory(current)
        current += ptrsize # with pad
        root["max_empty_slot_spans_dirty_bytes_shift_"] = read_int32_from_memory(current)
        current += ptrsize # with pad
        root["next_super_page_"] = read_int_from_memory(current)
        current += ptrsize
        root["next_partition_page_"] = read_int_from_memory(current)
        current += ptrsize
        root["next_partition_page_end_"] = read_int_from_memory(current)
        current += ptrsize
        root["current_extent_"] = read_int_from_memory(current)
        current += ptrsize
        root["first_extent_"] = read_int_from_memory(current)
        current += ptrsize
        root["direct_map_list_"] = read_int_from_memory(current)
        current += ptrsize

        root["global_empty_slot_span_ring_"] = []
        inv = root["addr"] ^ AddressUtil.get_vmem_end_mask()
        for _ in range(1025):
            if read_int_from_memory(current + ptrsize) == inv: # search for `inverted_self_`
                break
            x = read_int_from_memory(current)
            current += ptrsize
            root["global_empty_slot_span_ring_"].append(x)
        else:
            raise gdb.error("Unsupported or corrupted root: inverted_self not found within 1024 ring entries")
        root["global_empty_slot_span_ring_index_"] = read_int16_from_memory(current)
        current += 2
        root["global_empty_slot_span_ring_size_"] = read_int16_from_memory(current)
        current += 2
        if is_64bit():
            current += 4 # pad
        root["inverted_self_"] = read_int_from_memory(current)
        current += ptrsize
        root["thread_cache_construction_lock_"] = read_int32_from_memory(current)
        current = align_to_ptrsize(current + self.lock_size)
        root["scheduler_loop_quarantine_branch_capacity_in_bytes_"] = read_int_from_memory(current)
        current += ptrsize # with pad
        # Debian v156 x64 uses +0x90 instead of v160 x64's +0xa0; verify both extent placements.
        # Build flags also affect this offset; version numbers alone do not determine it.
        metadata_offsets = [get_pagesize()]
        if settings_size == 0xc0:
            metadata_offsets = [read_int_from_memory(root["addr"] + offset) for offset in (0xa0, 0x98, 0x90)]
        field = GefUtil.lookup_field("partition_alloc::PartitionRoot::Settings", "metadata_offset_")
        if field is not None:
            metadata_offsets = [read_int_from_memory(root["addr"] + field.bitpos // 8)]
        for offset in metadata_offsets:
            if not offset or offset & get_pagesize_mask_low():
                continue
            if any((head - offset) & 0x1f_ffff for head in (root["first_extent_"], root["current_extent_"]) if head):
                continue
            root["metadata_offset_"] = offset
            break
        else:
            raise gdb.error("Unsupported or corrupted metadata offset")
        root = GefUtil.dict_to_namedtuple("Root", root)
        return root, current

    @Cache.cache_until_next
    def read_bucket(self, addr):
        ptrsize = runtime.current_arch.ptrsize
        bucket = {}
        bucket["addr"] = current = addr
        """
        https://source.chromium.org/chromium/chromium/src/+/main:base/allocator/partition_allocator/  \
        src/partition_alloc/partition_bucket.h

        struct partition_alloc::internal::PartitionBucket {
            SlotSpanMetadata* active_slot_spans_head;
            SlotSpanMetadata* empty_slot_spans_head;
            SlotSpanMetadata* decommitted_slot_spans_head;
            size_t slot_size;
            uint32_t num_system_pages_per_slot_span : 8;
            uint32_t num_full_slot_spans : 24;
            uint64_t slot_size_reciprocal;
            bool can_store_raw_size;
        };
        """
        bucket["active_slot_spans_head"] = read_int_from_memory(current)
        current += ptrsize
        bucket["empty_slot_spans_head"] = read_int_from_memory(current)
        current += ptrsize
        bucket["decommitted_slot_spans_head"] = read_int_from_memory(current)
        current += ptrsize
        bucket["slot_size"] = read_int_from_memory(current)
        current += ptrsize
        x = read_int32_from_memory(current)
        bucket["num_system_pages_per_slot_span"] = x & 0xff
        bucket["num_full_slot_spans"] = (x >> 8) & 0xff_ffff
        current += 4
        # uint64_t alignment is 4 on x86 and 8 on ARM32/x64/ARM64.
        current = align(current, self.bucket_alignment)
        bucket["slot_size_reciprocal"] = read_int64_from_memory(current)
        current += 8

        bucket["can_store_raw_size"] = read_int8_from_memory(current)
        current = align(current + 1, self.bucket_alignment)

        bucket = GefUtil.dict_to_namedtuple("Bucket", bucket)
        return bucket, current

    @Cache.cache_until_next
    def read_extent(self, addr):
        ptrsize = runtime.current_arch.ptrsize
        extent = {}
        extent["addr"] = current = addr
        extent["super_page_base"] = AddressUtil.normalize_address(current - self.root.metadata_offset_)
        if extent["super_page_base"] & 0x1f_ffff:
            raise gdb.error("Unsupported or corrupted metadata placement @{:#x}: unaligned super page".format(addr))
        """
        https://source.chromium.org/chromium/chromium/src/+/main:base/allocator/partition_allocator/  \
        src/partition_alloc/partition_superpage_extent_entry.h

        struct PartitionSuperPageExtentEntry {
          PartitionRoot* root;
          PartitionSuperPageExtentEntry* next;
          uint16_t number_of_consecutive_super_pages;
          uint16_t number_of_nonempty_slot_spans;
        };
        """
        extent["root"] = read_int_from_memory(current)
        current += ptrsize
        extent["next"] = read_int_from_memory(current)
        current += ptrsize
        extent["number_of_consecutive_super_pages"] = read_int16_from_memory(current)
        current += 2
        extent["number_of_nonempty_slot_spans"] = read_int16_from_memory(current)
        current += 2
        extent["super_page_end"] = extent["super_page_base"] + extent["number_of_consecutive_super_pages"] * 0x20_0000

        extent = GefUtil.dict_to_namedtuple("Extent", extent)
        return extent, current

    @Cache.cache_until_next
    def read_direct_map(self, addr):
        ptrsize = runtime.current_arch.ptrsize
        direct_map = {}
        direct_map["addr"] = current = addr
        """
        https://source.chromium.org/chromium/chromium/src/+/main:base/allocator/partition_allocator/  \
        src/partition_alloc/partition_direct_map_extent.h

        struct PartitionDirectMapExtent {
          PartitionDirectMapExtent* next_extent;
          PartitionDirectMapExtent* prev_extent;
          PartitionBucket* bucket;
          size_t reservation_size;
          size_t padding_for_alignment;
        };
        """
        direct_map["next_extent"] = read_int_from_memory(current)
        current += ptrsize
        direct_map["prev_extent"] = read_int_from_memory(current)
        current += ptrsize
        direct_map["bucket"] = read_int_from_memory(current)
        current += ptrsize
        direct_map["reservation_size"] = read_int_from_memory(current)
        current += ptrsize
        direct_map["padding_for_alignment"] = read_int_from_memory(current)
        current += ptrsize

        direct_map = GefUtil.dict_to_namedtuple("DirectMap", direct_map)
        return direct_map, current

    @Cache.cache_until_next
    def read_slot_span(self, addr):
        ptrsize = runtime.current_arch.ptrsize
        slot_span = {}
        slot_span["addr"] = current = addr
        slot_span["super_page_addr"] = AddressUtil.normalize_address(
            (slot_span["addr"] & get_pagesize_mask_high()) - self.root.metadata_offset_,
        )
        slot_span["partition_page_index"] = (slot_span["addr"] & get_pagesize_mask_low()) // 0x20
        super_page_addr_offset = slot_span["partition_page_index"] * get_pagesize() * 4
        slot_span["partition_page_start"] = slot_span["super_page_addr"] + super_page_addr_offset
        """
        https://source.chromium.org/chromium/chromium/src/+/main:base/allocator/partition_allocator/  \
        src/partition_alloc/partition_page.h

        struct SlotSpanMetadata {
          FreelistEntry* freelist_head = nullptr;
          SlotSpanMetadata* next_slot_span = nullptr;
          PartitionBucket* const bucket = nullptr;
          uint32_t num_allocated_slots : kMaxSlotsPerSlotSpanBits; // 15 bits
          uint32_t num_unprovisioned_slots : kMaxSlotsPerSlotSpanBits; // 15 bits
          uint32_t marked_full : 1;
          const uint32_t can_store_raw_size_ : 1;
          uint16_t freelist_is_sorted_ : 1;
          uint16_t in_empty_cache_ : 1;
          uint16_t empty_cache_index_ : std::bit_width(kMaxEmptySlotSpanRingSize - 1); // 7 or 10 bits
        };
        """
        slot_span["freelist_head"] = read_int_from_memory(current)
        current += ptrsize
        slot_span["next_slot_span"] = read_int_from_memory(current)
        current += ptrsize
        slot_span["bucket"] = read_int_from_memory(current)
        current += ptrsize
        x = read_int32_from_memory(current)
        current += 4
        slot_span["num_allocated_slots"] = (x >> 0) & 0x7fff
        slot_span["num_unprovisioned_slots"] = (x >> 15) & 0x7fff
        slot_span["marked_full"] = (x >> 30) & 1
        slot_span["can_store_raw_size_"] = (x >> 31) & 1

        x = read_int16_from_memory(current)
        current += 2
        slot_span["freelist_is_sorted_"] = (x >> 0) & 1
        slot_span["in_empty_cache_"] = (x >> 1) & 1
        slot_span["empty_cache_index_"] = (x >> 2) & 0x3ff

        slot_span = GefUtil.dict_to_namedtuple("SlotSpan", slot_span)
        return slot_span, current

    def C(self, address):
        # coloring function for heap address
        management_color = Config.get("theme.heap_management_address")

        # in extent
        current = self.root.first_extent_
        seen = set()
        while current:
            if current in seen:
                return "{:#x} (extent loop at {:#x})".format(address, current)
            if len(seen) >= self.max_chain_length:
                return "{:#x} (extent traversal limit at {:#x})".format(address, current)
            seen.add(current)
            try:
                extent, _ = self.read_extent(current)
            except gdb.error:
                return "{:#x} (unreadable extent at {:#x})".format(address, current)
            if extent.super_page_base <= address < extent.super_page_end:
                return Color.colorify_hex(address, management_color)
            current = extent.next

        # not in extent, but valid
        if is_valid_addr(address):
            return str(ProcessMap.lookup(address))

        # not valid
        return "{:#x}".format(address)

    def P(self, address):
        # coloring function for heap page address
        page_address_color = Config.get("theme.heap_page_address")
        return Color.colorify_hex(address, page_address_color)

    def dump_root(self, root):
        self.out.append(titlify("*{} @ {:#x}".format(root.name, root.addr)))
        self.out.append("struct Settings settings_:                                      ...")
        self.out.append("std::ptrdiff_t settings.metadata_offset_:                       {:#x}".format(
            root.metadata_offset_,
        ))
        self.out.append("::partition_alloc::Lock lock_:                                  {:#x}".format(
            root.lock_,
        ))
        self.out.append("Bucket buckets_[{:3d}]:".format(len(root.buckets_)))
        for idx, bucket in enumerate(root.buckets_):
            self.dump_bucket(bucket, root, idx)
        if self.args.verbose:
            self.out.append("Bucket sentinel_bucket_:")
            self.dump_bucket(root.sentinel_bucket_, root)
        else:
            self.out.append("Bucket sentinel_bucket_:                                        ...")
        self.out.append("bool initialized_:                                              {:#x}".format(
            root.initialized_,
        ))
        self.out.append("std::atomic<size_t> total_size_of_committed_pages_:             {:#x}".format(
            root.total_size_of_committed_pages_,
        ))
        self.out.append("std::atomic<size_t> max_size_of_committed_pages_:               {:#x}".format(
            root.max_size_of_committed_pages_,
        ))
        self.out.append("std::atomic<size_t> total_size_of_super_pages_:                 {:#x}".format(
            root.total_size_of_super_pages_,
        ))
        self.out.append("std::atomic<size_t> total_size_of_direct_mapped_pages_:         {:#x}".format(
            root.total_size_of_direct_mapped_pages_,
        ))
        self.out.append("std::atomic<size_t> total_size_of_allocated_bytes_:             {:#x}".format(
            root.total_size_of_allocated_bytes_,
        ))
        self.out.append("std::atomic<size_t> max_size_of_allocated_bytes_:               {:#x}".format(
            root.max_size_of_allocated_bytes_,
        ))
        self.out.append("std::atomic<uint64_t> syscall_count_:                           {:#x}".format(
            root.syscall_count_,
        ))
        self.out.append("std::atomic<uint64_t> syscall_total_time_ns_:                   {:#x}".format(
            root.syscall_total_time_ns_,
        ))
        self.out.append("std::atomic<size_t> total_size_of_brp_quarantined_bytes:        {:#x}".format(
            root.total_size_of_brp_quarantined_bytes,
        ))
        self.out.append("std::atomic<size_t> total_count_of_brp_quarantined_slots_:      {:#x}".format(
            root.total_count_of_brp_quarantined_slots_,
        ))
        self.out.append("std::atomic<size_t> cumulative_size_of_brp_quarantined_bytes_:  {:#x}".format(
            root.cumulative_size_of_brp_quarantined_bytes_,
        ))
        self.out.append("std::atomic<size_t> cumulative_count_of_brp_quarantined_slots_: {:#x}".format(
            root.cumulative_count_of_brp_quarantined_slots_,
        ))
        self.out.append("size_t empty_slot_spans_dirty_bytes_:                           {:#x}".format(
            root.empty_slot_spans_dirty_bytes_,
        ))
        self.out.append("int max_empty_slot_spans_dirty_bytes_shift_:                    {:#x}".format(
            root.max_empty_slot_spans_dirty_bytes_shift_,
        ))
        self.out.append("uintptr_t next_super_page_:                                     {:s}".format(
            self.P(root.next_super_page_),
        ))
        self.out.append("uintptr_t next_partition_page_:                                 {:s}".format(
            self.P(root.next_partition_page_),
        ))
        self.out.append("uintptr_t next_partition_page_end_:                             {:s}".format(
            self.P(root.next_partition_page_end_),
        ))
        self.out.append("SuperPageExtentEntry* current_extent_:                          {:s}".format(
            self.C(root.current_extent_),
        ))
        self.dump_extent_list(root.current_extent_)
        self.out.append("SuperPageExtentEntry* first_extent_:                            {:s}".format(
            self.C(root.first_extent_),
        ))
        self.dump_extent_list(root.first_extent_)
        self.out.append("DirectMapExtent* direct_map_list_:                              {:s}".format(
            self.C(root.direct_map_list_),
        ))
        self.dump_direct_map_list(root.direct_map_list_, root)
        ring_len = len(root.global_empty_slot_span_ring_)
        if self.args.verbose:
            self.out.append("SlotSpanMetadata* global_empty_slot_span_ring_[{:4d}]:".format(
                ring_len,
            ))
            for i, slot_span in enumerate(root.global_empty_slot_span_ring_):
                colored_slot_span = self.C(slot_span)
                self.out.append("    global_empty_slot_span_ring_[{:4d}]:                         {:s}".format(
                    i, colored_slot_span,
                ))
        else:
            self.out.append("SlotSpanMetadata* global_empty_slot_span_ring_[{:4d}]:           ...".format(
                ring_len,
            ))
        self.out.append("int16_t global_empty_slot_span_ring_index_:                     {:#x}".format(
            root.global_empty_slot_span_ring_index_,
        ))
        self.out.append("int16_t global_empty_slot_span_ring_size_:                      {:#x}".format(
            root.global_empty_slot_span_ring_size_,
        ))
        inv_inv = root.inverted_self_ ^ AddressUtil.get_vmem_end_mask()
        self.out.append("uintptr_t inverted_self_:                                       {:#x} (=~{!s})".format(
            root.inverted_self_, ProcessMap.lookup(inv_inv),
        ))
        self.out.append("internal::Lock thread_cache_construction_lock_:                 {:#x}".format(
            root.thread_cache_construction_lock_,
        ))
        self.out.append("size_t scheduler_loop_quarantine_branch_capacity_in_bytes_:     {:#x}".format(
            root.scheduler_loop_quarantine_branch_capacity_in_bytes_,
        ))
        self.out.append("internal::SchedulerLoopQuarantineRoot scheduler_loop_quarantine_root_: ...")
        self.out.append("internal::GlobalSchedulerLoopQuarantineBranch scheduler_loop_quarantine_: ...")
        self.out.append(
            "internal::SanitizedObjectSchedulerLoopQuarantineBranch scheduler_loop_quarantine_for_sanitized_object_: ..."
        )
        return

    def dump_extent_list(self, head):
        try:
            current = head
            seen = set()
            while current:
                if current in seen:
                    self.err_add_out("Extent chain loop at {:#x}".format(current))
                    break
                if len(seen) >= self.max_chain_length:
                    self.err_add_out("Extent traversal limit reached at {:#x}".format(current))
                    break
                seen.add(current)
                extent, _ = self.read_extent(current)
                self.out.append("    -> extent @{:s}".format(
                    self.C(extent.addr),
                ))
                self.out.append("           root:{!s} ".format(
                    ProcessMap.lookup(extent.root),
                ))
                super_page_info = "{:s} - {:s}".format(
                    self.P(extent.super_page_base), self.P(extent.super_page_end),
                )
                page_info = "(total 0x200000(2MB) * {:d} pages)".format(
                    extent.number_of_consecutive_super_pages,
                )
                self.out.append("           super_page:{:s} {:s}".format(
                    super_page_info, page_info,
                ))
                self.out.append("           non_empty_slot_spans:{:d} ".format(
                    extent.number_of_nonempty_slot_spans,
                ))
                self.out.append("           next:{:s}".format(
                    self.C(extent.next),
                ))
                current = extent.next
        except gdb.error as e:
            self.err_add_out("Corrupted extent at {:#x}: {!s}".format(current, e))
        return

    def dump_direct_map_list(self, head, root):
        try:
            current = head
            seen = set()
            while current:
                if current in seen:
                    self.err_add_out("Direct-map chain loop at {:#x}".format(current))
                    break
                if len(seen) >= self.max_chain_length:
                    self.err_add_out("Direct-map traversal limit reached at {:#x}".format(current))
                    break
                seen.add(current)
                direct_map, _ = self.read_direct_map(current)
                self.out.append("    -> direct_map @{:s}: ".format(
                    self.C(direct_map.addr),
                ))
                self.out.append("           next_extent:{:s} ".format(
                    self.C(direct_map.next_extent),
                ))
                self.out.append("           prev_extent:{:s} ".format(
                    self.C(direct_map.prev_extent),
                ))
                self.out.append("           bucket:{:s} ".format(
                    self.C(direct_map.bucket),
                ))
                self.out.append("           reservation_size:{:#x}".format(
                    direct_map.reservation_size,
                ))
                self.out.append("           padding_for_alignment:{:#x}".format(
                    direct_map.padding_for_alignment,
                ))
                bucket, _ = self.read_bucket(direct_map.bucket)
                self.dump_bucket(bucket, root)
                current = direct_map.next_extent
        except gdb.error as e:
            self.err_add_out("Corrupted direct map at {:#x}: {!s}".format(current, e))
        return

    def dump_bucket(self, bucket, root, idx=None):
        sentinel1 = self.get_sentinel_slot_spans() # from symbol
        sentinel2 = [root.sentinel_bucket_.active_slot_spans_head] # from heuristic search
        sentinel_or_0 = list(set(sentinel1 + sentinel2 + [0x0])) # uniq

        if not self.args.verbose:
            if bucket.active_slot_spans_head in sentinel_or_0:
                return # skip printing

        chunk_size_color = Config.get("theme.heap_chunk_size")
        label_active_color = Config.get("theme.heap_label_active")
        label_inactive_color = Config.get("theme.heap_label_inactive")

        slot_size = Color.colorify("{:#7x}".format(bucket.slot_size), chunk_size_color)
        if idx is not None:
            self.out.append("    buckets_[{:3d}](slot_size:{:s}) @{!s}".format(
                idx, slot_size, ProcessMap.lookup(bucket.addr),
            ))
        else:
            self.out.append("    bucket(slot_size:{:s}) @{!s}".format(
                slot_size, ProcessMap.lookup(bucket.addr),
            ))
        self.out.append("        num_system_pages_per_slot_span:{:#x} ".format(
            bucket.num_system_pages_per_slot_span,
        ))
        self.out.append("        num_full_slot_spans:{:#x} ".format(bucket.num_full_slot_spans))
        self.out.append("        slot_size_reciprocal:{:#x}".format(bucket.slot_size_reciprocal))
        self.out.append("        can_store_raw_size:{:#x}".format(bucket.can_store_raw_size))

        if self.args.verbose:
            target_list = ["active_slot_spans_head", "empty_slot_spans_head", "decommitted_slot_spans_head"]
        else:
            target_list = ["active_slot_spans_head"]

        for key in target_list:
            head = getattr(bucket, key)
            # sentinel can be ignored, so skip
            if not self.args.verbose and head in sentinel_or_0:
                continue
            if head in sentinel_or_0:
                # print sentinel (verbose)
                colored_key = Color.colorify(key, label_inactive_color)
                # only the active list uses the sentinel, and the other empty lists are NULL
                if head == 0:
                    self.out.append("        {:s}:{:s} (empty)".format(colored_key, self.C(head)))
                else:
                    self.out.append("        {:s}:{:s} (=sentinel_pages)".format(colored_key, self.C(head)))
                continue
            else:
                # default
                colored_key = Color.colorify(key, label_active_color)
                self.out.append("        {:s}:{:s}".format(colored_key, self.C(head)))
            self.dump_slot_span(head, bucket)
        return

    def dump_slot_span(self, head, bucket):
        current = head
        seen = set()
        while current:
            if current in seen:
                self.err_add_out("Slot-span chain loop at {:#x}".format(current))
                break
            if len(seen) >= self.max_chain_length:
                self.err_add_out("Slot-span traversal limit reached at {:#x}".format(current))
                break
            seen.add(current)
            try:
                slot_span, _ = self.read_slot_span(current)
            except gdb.error as e:
                self.err_add_out("Corrupted slot span at {:#x}: {!s}".format(current, e))
                break
            self.out.append("            -> slot_span @{:s} (#{:3d} of super_page @{:s})".format(
                self.C(slot_span.addr), slot_span.partition_page_index, self.P(slot_span.super_page_addr),
            ))
            self.out.append("                   next_slot_span:{:s} ".format(
                self.C(slot_span.next_slot_span),
            ))
            span_size = bucket.num_system_pages_per_slot_span * get_pagesize()
            if bucket.num_system_pages_per_slot_span == 0:
                span_size = bucket.slot_size
            self.out.append("                   slot_span_area:{:s}-{:s} ".format(
                self.P(slot_span.partition_page_start),
                self.P(slot_span.partition_page_start + span_size),
            ))
            self.out.append("                   num_allocated_slots:{:#x}".format(
                slot_span.num_allocated_slots),
            )
            self.dump_freelist(slot_span.freelist_head, bucket, slot_span)
            current = slot_span.next_slot_span
        return

    def dump_freelist(self, head, bucket, slot_span):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append("                   freelist_head:{:s} ".format(self.C(head)))

        slot_size = bucket.slot_size
        page_start = slot_span.partition_page_start
        page_end = page_start + bucket.num_system_pages_per_slot_span * get_pagesize()
        if head and slot_size == 0:
            self.err_add_out("Corrupted freelist at {:#x}: zero slot size".format(head))
            return

        text = ""
        cnt = 0
        chunk = head
        seen = set()
        while chunk:
            if cnt % 6 == 0:
                if cnt > 0:
                    text += "\n"
                text += " " * 23

            if chunk in seen:
                text += Color.colorify("-> {:#x} (loop) ".format(chunk), corrupted_msg_color)
                break

            if chunk < page_start or page_end <= chunk:
                text += Color.colorify("-> {:#x} (corrupted: out of range {:#x}-{:#x}) ".format(
                    chunk, page_start, page_end,
                ), corrupted_msg_color)
                break

            if (chunk - page_start) % slot_size != 0:
                text += Color.colorify("-> {:#x} (corrupted: not aligned) ".format(chunk), corrupted_msg_color)
                break

            try:
                next_chunk = byteswap(read_int_from_memory(chunk))
                # EncodedPoolOffset keeps only the offset in the pool. The next slot is in the same super page, so the pool
                # base comes from this slot. A pool can be smaller than 4 GiB (e.g., the shrunk configurable pool of V8),
                # but not than 256 MiB (the thread isolated pool).
                if is_64bit() and next_chunk:
                    next_chunk |= chunk & ~0xfff_ffff
            except gdb.MemoryError:
                text += Color.colorify("-> {:#x} (corrupted: invalid address) ".format(chunk), corrupted_msg_color)
                break

            text += "-> " + Color.colorify_hex(chunk, freed_address_color) + " "
            cnt += 1
            seen.add(chunk)
            chunk = next_chunk

        if cnt > 0:
            text += "(num: {:#x})".format(cnt)

        if text:
            self.out.append(text)
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    def do_invoke(self, args):
        if self.args.target_buffer_root == "fm":
            self.args.target_buffer_root = "fast_malloc"
        elif self.args.target_buffer_root == "b":
            self.args.target_buffer_root = "buffer"
        elif self.args.target_buffer_root == "ab":
            self.args.target_buffer_root = "array_buffer"

        if args.debug:
            # the debug print is emitted from inside the cached `get_roots_heuristic()`
            Cache.clear_cache_for(self.get_roots_heuristic)

        self.out = []
        if not self.initialize():
            self.print_output()
            return
        roots = self.get_roots(args.force_heuristic)
        if roots and not any(r.name == args.target_buffer_root + "_root_" for r in roots):
            self.out.append("{:s}_root_ was not found; it may be omitted by the linker.".format(args.target_buffer_root))

        for r in roots:

            ok = False
            if args.target_buffer_root == "fast_malloc":
                if r.name == "fast_malloc_root_":
                    ok = True
            if args.target_buffer_root == "array_buffer":
                if r.name == "array_buffer_root_":
                    ok = True
            if args.target_buffer_root == "buffer":
                if r.name == "buffer_root_":
                    ok = True

            if not ok:
                continue

            try:
                if not read_int_from_memory(r.address):
                    self.out.append("{:s} is not initialized.".format(r.name))
                    continue
                root, _ = self.read_root(r.address, r.name)
                self.root = root
                self.validate_root(root, strict=False)
            except gdb.error as e:
                self.err_add_out("Parse error {:s} @{:#x}: {!s}".format(r.name, r.address, e))
                continue

            self.dump_root(root)

        self.print_output()
        return
