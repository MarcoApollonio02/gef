"""Heap dumpers for Zig, sfmalloc, rpmalloc, and shared slab helpers."""

import argparse
import itertools
import re
import struct

import gdb

from gef.commands.base import BufferingOutput, ContextManager, Decorator, GenericCommand, register_command
from gef.core import runtime
from gef.core.address import AddressUtil, Endian, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, titlify
from gef.core.config import Config
from gef.core.kernel import KernelSlub
from gef.core.memory import (
    hexdump,
    is_valid_addr,
    read_int32_from_memory,
    read_int8_from_memory,
    read_int_from_memory,
    read_memory,
    u32,
)
from gef.core.process import (
    ProcessMap,
    get_pagesize,
    is_arc32,
    is_arm,
    is_cris,
    is_csky,
    is_loongarch64,
    is_m68k,
    is_microblaze,
    is_mips,
    is_nios2,
    is_or1k,
    is_ppc,
    is_riscv,
    is_s390x,
    is_sh4,
    is_sparc32,
    is_x86,
    is_x86_32,
)
from gef.core.utils import GefUtil, align, slice_unpack


class SlabDumpCommandMixin:
    """The common part of the slab allocator dump commands (slub-dump, slub-tiny-dump, slab-dump and slob-dump)."""

    def dump_names(self, parsed_caches, address_color=None):
        """Append the cache list of --list/--list-no-sort to self.out. The kmem_cache address is colored by
        `address_color` if specified."""
        name_width = max((len(k["name"]) for k in parsed_caches[1:]), default=4)

        if not self.args.quiet:
            fmt = "{:<18s} {:<18s} {:" + str(name_width) + "s} {:20s}"
            legend = ["Object Size", "Chunk Size", "Name", "kmem_cache"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        if self.args.list_no_sort:
            target_caches = parsed_caches[1:]
        else:
            target_caches = sorted(parsed_caches[1:], key=lambda x: (x["object_size"], x["size"], x["name"]))

        for kmem_cache in target_caches:
            objsz = "{0:d} ({0:#x})".format(kmem_cache["object_size"])
            chunksz = "{0:d} ({0:#x})".format(kmem_cache["size"])
            chunk_name = kmem_cache["name"]
            if address_color is None:
                address = "{:#x}".format(kmem_cache["address"])
            else:
                address = Color.colorify_hex(kmem_cache["address"], address_color)
            self.out.append("{:18s} {:18s} {:{:d}s} {:s}".format(objsz, chunksz, chunk_name, name_width, address))
        return

    # for slub-dump and slub-tiny-dump
    @Cache.cache_this_session
    def warmup_page2virt(self):
        if is_x86() or is_arm() or is_riscv() or is_mips() or is_ppc() or is_s390x() or is_loongarch64() or is_sparc32():
            args = self.args # backup
            KernelSlub.warmup_page2virt()
            # self.args will be overwritten. this is workaround.
            self.args = args # revert
        return

@register_command
class ZigHeapDumpCommand(GenericCommand, BufferingOutput):
    """Zig GeneralPurposeAllocator/DebugAllocator heap dumper."""

    _cmdline_ = "zig-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--allocator", help="the allocator object, pointer, or address (GDB expression).")
    parser.add_argument("-b", "--bucket", type=AddressUtil.parse_address, action="append",
                        help="dump only the specified bucket address (repeatable).")
    parser.add_argument("-i", "--size-class", type=lambda x: int(x, 0), help="dump only the specified size class index.")
    parser.add_argument("-H", "--force-heuristic", action="store_true", help="find allocators without debug symbols.")
    parser.add_argument("-d", "--dump", action="store_true", help="with per-object state and hexdump.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="display object states, empty size classes, and retained entries.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified Zig heap structure:",
        "",
        "+-allocator-----------+      +-BucketHeader--+",
        "| buckets[size_class] |----->| links / page  |",
        "| large_allocations   |--+   | counts        |",
        "+---------------------+  |   +---------------+",
        "                         |   | used bits     |",
        "                         |   +---------------+",
        "                         v",
        "                   +-HashMap------+",
        "                   | bytes.ptr    |----> large object",
        "                   | bytes.len    |",
        "                   +--------------+",
        "",
        "* Allocators are found from debug types, or by validating vtables, buckets, bitmaps, and allocation tables.",
        "* --allocator overrides detection with a concrete allocator object, pointer, or address (not mem.Allocator).",
        "* 0.11 uses circular lists, 0.12-0.13 use treaps, and 0.14 or later uses linked buckets.",
        "* Freed slots are recorded in the bitmap, not in a free list. Slots never allocated are omitted.",
        "* Retained freed large entries are shown with --verbose; their data is not read because it may be unmapped.",
        "* Fully freed, unlinked buckets in 0.14 or later cannot be enumerated, even with retain_metadata.",
        "* ArenaAllocator, FixedBufferAllocator, page_allocator, and smp_allocator are unsupported.",
    ])

    @staticmethod
    def type_layout(tp):
        fields = {}
        for field in tp.fields():
            size = field.type.sizeof
            width = re.fullmatch(r"u(\d+)", str(field.type))
            if width:
                # LLVM stores u18 in 3 bytes despite its 4-byte ABI stride.
                size = (int(width.group(1)) + 7) // 8
            fields[field.name] = (field.bitpos // 8, size)
        return fields

    def read_field(self, address, layout, name):
        offset, size = layout[name]
        return int.from_bytes(read_memory(address + offset, size), self.byteorder)

    @staticmethod
    def has_nested_types(tp):
        # The x86_64 backend of 0.15 and all of 0.16+ put the nested types under the parent DIE, which GDB cannot look up
        # by the name. Such allocators are read with the inferred layout, as without debug symbols.
        try:
            gdb.lookup_type(str(tp) + ".BucketHeader")
        except gdb.error:
            return False
        return True

    def get_typed_allocators(self):
        values = []
        unlocated = False
        for family in ("DebugAllocator", "GeneralPurposeAllocator"):
            output = gdb.execute("info variables -t " + family, to_string=True)
            for line in output.splitlines():
                match = re.search(r"\s([^\s;]+);$", line)
                if match:
                    try:
                        value = gdb.parse_and_eval("'{:s}'".format(match.group(1).lstrip("*")))
                    except gdb.error:
                        continue
                    # the global variables of 0.11 have no DW_AT_location, so they are left to the heuristic
                    if value.address is None:
                        unlocated = True
                    values.append(value)
        frame = gdb.selected_frame()
        while frame is not None:
            try:
                block = frame.block()
                while block is not None and not block.is_static and not block.is_global:
                    for symbol in block:
                        if symbol.is_variable or symbol.is_argument:
                            try:
                                values.append(frame.read_var(symbol))
                            except gdb.error:
                                continue
                    block = block.superblock
            except (gdb.error, RuntimeError):
                pass
            frame = frame.older()
        allocators = {}
        for value in values:
            try:
                tp = value.type.strip_typedefs()
                address = value.address
                if tp.code == gdb.TYPE_CODE_PTR:
                    address = value
                    tp = tp.target().strip_typedefs()
                if tp.code != gdb.TYPE_CODE_STRUCT or address is None:
                    continue
                if not {"backing_allocator", "buckets", "large_allocations"} <= {field.name for field in tp.fields()}:
                    continue
                if "DebugAllocator(" not in str(tp) and "GeneralPurposeAllocator(" not in str(tp):
                    continue
                address = int(address)
                if not address:
                    continue
                if self.has_nested_types(tp):
                    allocators[address] = (gdb.Value(address).cast(tp.pointer()), None)
                    continue
                config = self.get_raw_config(address)
                if config is not None:
                    allocators[address] = (gdb.Value(address), config)
            except (gdb.error, ValueError):
                continue
        if unlocated:
            for value, config in self.get_allocators_heuristic():
                allocators.setdefault(int(value), (value, config))
        return list(allocators.values())

    def bucket_capacity(self, size_class, frames, safety):

        def metadata_size(slots):
            size = self.bucket_header_size + (slots + self.ptrsize * 8 - 1) // (self.ptrsize * 8) * self.ptrsize
            if safety:
                bits = self.page_size.bit_length() - 2
                width = 1 << (((bits + 7) // 8 - 1).bit_length())
                size = align(size, width) + slots * (width + 1)
            return align(size, self.ptrsize) + frames * self.ptrsize * 2 * slots

        size = 1 << size_class
        lower = 2
        upper = (self.page_size - metadata_size(lower)) // size
        while upper > lower:
            proposed = lower + (upper - lower) // 2
            if proposed == lower:
                break
            if align(proposed * size, self.ptrsize) + metadata_size(proposed) > self.page_size:
                upper = proposed - 1
            else:
                lower = proposed
        return lower, metadata_size(lower)

    @staticmethod
    def is_code_address(address):
        section = ProcessMap.process_lookup_address(address)
        return section is not None and bool(section.permission & Permission.EXECUTE)

    def infer_large_config(self, config, frames):
        metadata = self.read_field(self.table, self.table_fields, "metadata")
        if not metadata:
            if self.read_field(self.table, self.table_fields, "size"):
                return None
            return config
        header = metadata - self.table_header_size
        capacity = self.read_field(header, self.header_fields, "capacity")
        if not capacity or capacity & (capacity - 1) or capacity > 1 << 16:
            return None
        keys = self.read_field(header, self.header_fields, "keys")
        values = self.read_field(header, self.header_fields, "values")
        if keys != align(metadata + capacity, self.ptrsize) or values != keys + capacity * self.ptrsize:
            return None
        bits = read_memory(metadata, capacity)
        indices = [i for i, bit in enumerate(bits) if bit & 0x80]
        # 0.17+ makes the SafetyLock of the runtime safety a usize, which is put before size on 64-bit
        for size_offset in (self.ptrsize, self.ptrsize * 2):
            count = self.read_field(self.table, {"size": (size_offset, 4)}, "size")
            if count == len(indices):
                break
        else:
            return None
        config = dict(config, size_offset=size_offset)
        if not count:
            return config
        section = ProcessMap.process_lookup_address(values)
        if section is None:
            return None
        data = read_memory(values, min(section.page_end - values, capacity * 132 * self.ptrsize, 1 << 20))
        keys = slice_unpack(read_memory(keys, capacity * self.ptrsize), self.ptrsize)
        best = None
        code = {}
        for frame_count, retain, limit in itertools.product(frames, (False, True), (False, True)):
            prefix = (2 + limit) * self.ptrsize
            freed_offset = prefix + frame_count * (1 + retain) * self.ptrsize
            stride = align(freed_offset + retain * 2, self.ptrsize)
            traces = freed = 0
            for index in indices:
                start = index * stride
                entry = data[start:start + stride]
                if len(entry) != stride:
                    break
                pointer, size = slice_unpack(entry[:self.ptrsize * 2], self.ptrsize)
                if not pointer or not size or pointer + size > 1 << (self.ptrsize * 8):
                    break
                if limit and int.from_bytes(entry[self.ptrsize * 2:prefix], self.byteorder) != size:
                    break
                if retain and entry[freed_offset] not in (0, 1):
                    break
                # the freed entry of a moved remap keeps the old key (see parse_large_allocations)
                if pointer != keys[index] and not (retain and entry[freed_offset]):
                    break
                if retain:
                    freed += entry[freed_offset]
                trace_end = freed_offset
                if retain and not entry[freed_offset]:
                    trace_end = prefix + frame_count * self.ptrsize
                words = slice_unpack(entry[prefix:trace_end], self.ptrsize)
                for word in words:
                    if word and word not in code:
                        code[word] = self.is_code_address(word)
                if any(word and not code[word] for word in words):
                    break
                traces += sum(bool(word) for word in words)
            else:
                score = (freed, traces, -stride)
                if best is None or score > best[0]:
                    best = (score, dict(config, stack_trace_frames=frame_count, retain_metadata=retain, memory_limit=limit))
        if best is None:
            return None
        _, result = best
        return result

    def get_raw_config(self, address):
        pages = [131072, 262144, 4096, 8192, 16384, 65536, 32768]
        pages += [1 << shift for shift in range(12, 25) if 1 << shift not in pages]
        old_pages = list(dict.fromkeys([get_pagesize(), 4096, 8192, 16384, 65536]))
        # Pages below 4 KiB have few size classes and pass the checks by chance, so they are the last resort
        tiny_pages = [1 << shift for shift in range(8, 12)]
        # BucketHeader of 0.14.0 has no next
        layouts = [
            ("0.14", True, pages), ("0.14", False, pages), ("0.12", True, old_pages), ("0.11", True, old_pages),
            ("0.14", True, tiny_pages), ("0.14", False, tiny_pages),
        ]
        # The roots and the table are read once (51 words at most) for the cheap checks before parsing the buckets
        ptr = runtime.current_arch.ptrsize
        region = ProcessMap.process_lookup_address(address)
        if region is None:
            return None
        span = read_memory(address, min(64 * ptr, region.page_end - address) & -ptr, safe=True)
        if span is None:
            return None
        # an active allocator has a root or the table that points to writable memory
        for word in slice_unpack(span[ptr * 2:], ptr):
            if not word:
                continue
            section = ProcessMap.process_lookup_address(word)
            if section is not None and section.permission & Permission.WRITE:
                break
        else:
            return None
        for layout, bucket_next, layout_pages in layouts:
            for page_size in layout_pages:
                config = {"layout": layout, "page_size": page_size, "stack_trace_frames": 0, "bucket_next": bucket_next}
                try:
                    self.initialize(gdb.Value(address), config)
                    stride = ptr
                    if layout == "0.12":
                        stride *= 2
                    offsets = [self.buckets - address + i * stride for i in range(self.bucket_count)]
                    offsets.append(self.table - address)
                    words = [int.from_bytes(span[offset:offset + ptr], self.byteorder) for offset in offsets]
                    # they are NULL or point to writable memory, and an active allocator has some of them
                    sections = [ProcessMap.process_lookup_address(word) for word in words if word]
                    if not sections:
                        continue
                    if None in sections:
                        continue
                    if not all(section.permission & Permission.WRITE for section in sections):
                        continue
                    self.out = []
                    buckets = self.parse_buckets()
                    if self.out:
                        continue
                    if layout == "0.11":
                        for bucket in buckets:
                            previous = self.read_field(bucket["address"], self.bucket_fields, "prev")
                            following = self.read_field(bucket["address"], self.bucket_fields, "next")
                            if not previous or not following or \
                                    self.read_field(previous, self.bucket_fields, "next") != bucket["address"] or \
                                    self.read_field(following, self.bucket_fields, "prev") != bucket["address"]:
                                raise ValueError("Invalid bucket links")
                    frames = range(33)
                    if layout == "0.14" and buckets:
                        canaries = {self.read_field(bucket["address"], self.bucket_fields, "canary") for bucket in buckets}
                        if len(canaries) != 1 or not next(iter(canaries)):
                            continue
                        # A page too small puts the table on the roots of the larger size classes (23 classes at 16 MiB)
                        canary = next(iter(canaries))
                        canary_offset = self.bucket_fields["canary"][0]
                        roots = slice_unpack(read_memory(self.table, max(23 - self.bucket_count, 0) * ptr), ptr)
                        if any(read_int_from_memory(root + canary_offset, safe=True) == canary for root in roots if root):
                            continue
                        frames = []
                        for count, safety in itertools.product(range(65), (False, True)):
                            # every bucket header is at the end of its page, which depends on the size class
                            for bucket in buckets:
                                _, metadata_size = self.bucket_capacity(bucket["size"].bit_length() - 1, count, safety)
                                expected = (bucket["start"] + page_size - metadata_size) & -self.ptrsize
                                if bucket["address"] != expected:
                                    break
                            else:
                                frames.append(count)
                        if not frames:
                            continue
                    config = self.infer_large_config(config, frames)
                    if config is None:
                        continue
                    self.initialize(gdb.Value(address), config)
                    entries = self.parse_large_allocations()
                    if any(bucket["used"] for bucket in buckets) or entries:
                        return config
                except (gdb.error, ValueError, OverflowError):
                    continue
        return None

    def get_allocators_heuristic(self):
        allocators = []
        vtables = {}
        ptr = runtime.current_arch.ptrsize
        for section in ProcessMap.get_process_maps():
            if not section.permission & Permission.READ or not section.permission & Permission.WRITE:
                continue
            tail = b""
            for page in range(section.page_start, section.page_end, 65536):
                data = read_memory(page, min(65536, section.page_end - page), safe=True)
                if data is None:
                    tail = b""
                    continue
                start = page - len(tail)
                data = tail + data
                tail = data[-ptr:]
                words = slice_unpack(data, ptr)
                for index, vtable in enumerate(words[1:], 1):
                    if not vtable or vtable % ptr:
                        continue
                    if vtable not in vtables:
                        target = ProcessMap.process_lookup_address(vtable)
                        valid = False
                        if target is not None and target.permission & Permission.READ:
                            functions = read_memory(vtable, ptr * 3, safe=True)
                            if functions is not None:
                                valid = all(self.is_code_address(fn) for fn in slice_unpack(functions, ptr))
                        vtables[vtable] = valid
                    if not vtables[vtable]:
                        continue
                    address = start + (index - 1) * ptr
                    config = self.get_raw_config(address)
                    if config is not None:
                        allocators.append((gdb.Value(address), config))
        return allocators

    def initialize(self, value, config=None):
        self.ptrsize = ptr = runtime.current_arch.ptrsize
        self.byteorder = Endian.endian_str()
        tp = value.type.strip_typedefs()
        if tp.code == gdb.TYPE_CODE_PTR:
            self.address = int(value)
            tp = tp.target().strip_typedefs()
        elif tp.code == gdb.TYPE_CODE_STRUCT:
            if value.address is None:
                raise ValueError("Allocator address is unavailable; pass a typed pointer or address")
            self.address = int(value.address)
        else:
            self.address = int(value)
        self.allocator_type = None
        if tp.code == gdb.TYPE_CODE_STRUCT:
            self.allocator_type = tp
            fields = self.type_layout(tp)
            if "DebugAllocator(" in str(tp):
                self.layout = "0.14"
            elif "GeneralPurposeAllocator(" in str(tp):
                self.layout = "0.11"
                if "cur_buckets" in fields:
                    self.layout = "0.12"
            else:
                raise ValueError("Unsupported allocator type; specify a GeneralPurposeAllocator or DebugAllocator")
            buckets_type = next(field.type for field in tp.fields() if field.name == "buckets")
            self.bucket_count = buckets_type.sizeof // buckets_type.target().sizeof
            shift = self.bucket_count
            if self.layout == "0.14":
                shift += 1
            self.page_size = 1 << shift
            bucket_type = gdb.lookup_type(str(tp) + ".BucketHeader")
            self.table_type = next(field.type for field in tp.fields() if field.name == "large_allocations")
            self.bucket_fields = self.type_layout(bucket_type)
            self.bucket_header_size = bucket_type.sizeof
            self.table_fields = self.type_layout(self.table_type)
            self.buckets = self.address + fields["buckets"][0]
            self.table = self.address + fields["large_allocations"][0]
        else:
            if config is None:
                raise ValueError("Allocator layout is unavailable")
            self.layout = config["layout"]
            self.page_size = config["page_size"]
            frames = config["stack_trace_frames"]
            retain = config.get("retain_metadata", False)
            limit = config.get("memory_limit", False)
            self.bucket_count = self.page_size.bit_length() - 1
            if self.layout == "0.14":
                self.bucket_count -= 1
            if self.page_size >= 65536:
                index_size = 4
            else:
                index_size = 2
            self.bucket_fields = {}
            if self.layout == "0.14":
                members = [
                    ("allocated_count", index_size), ("freed_count", index_size),
                    ("prev", ptr), ("next", ptr), ("canary", ptr)
                ]
                # next is added in 0.14.1
                if not config.get("bucket_next", True):
                    members.remove(("next", ptr))
            elif self.layout == "0.12":
                members = [("page", ptr), ("alloc_cursor", index_size), ("used_count", index_size)]
            else:
                members = [
                    ("prev", ptr), ("next", ptr), ("page", ptr),
                    ("alloc_cursor", index_size), ("used_count", index_size)
                ]
            members.sort(key=lambda member: -member[1])
            offset = 0
            for name, size in members:
                width = size
                if name in ("allocated_count", "freed_count", "alloc_cursor", "used_count"):
                    width = (self.page_size.bit_length() + 7) // 8
                self.bucket_fields[name] = (offset, width)
                offset += size
            self.bucket_header_size = (offset + ptr - 1) // ptr * ptr
            self.buckets = self.address + ptr * 2
            self.table = self.buckets + self.bucket_count * ptr
            if self.layout == "0.12":
                self.table = self.buckets + self.bucket_count * ptr * 3
            self.table_fields = {"metadata": (0, ptr), "size": (config.get("size_offset", ptr), 4)}
            self.header_fields = {"values": (0, ptr), "keys": (ptr, ptr), "capacity": (ptr * 2, 4)}
            self.table_header_size = (ptr * 2 + 4 + ptr - 1) // ptr * ptr
            offset = ptr * 2
            if limit:
                offset += ptr
            self.large_fields = {"bytes": (0, ptr * 2)}
            offset += frames * ptr * (1 + retain)
            if retain:
                self.large_fields["freed"] = (offset, 1)
                offset += 2
            self.large_size = (offset + ptr - 1) // ptr * ptr
        return

    def parse_bucket(self, address, size_class):
        size = 1 << size_class
        read = self.read_field
        if self.layout == "0.14":
            start = address & -self.page_size
            slots = read(address, self.bucket_fields, "allocated_count")
            freed = read(address, self.bucket_fields, "freed_count")
            if slots * size > address - start or freed > slots:
                raise ValueError("Invalid bucket counters at {:#x}".format(address))
            used = slots - freed
            unit = self.ptrsize
        else:
            start = read(address, self.bucket_fields, "page")
            slots = self.page_size // size
            used = read(address, self.bucket_fields, "used_count")
            cursor = read(address, self.bucket_fields, "alloc_cursor")
            if not start or used > cursor or cursor > slots or start % self.page_size:
                raise ValueError("Invalid bucket counters/page at {:#x}".format(address))
            slots = cursor
            unit = 1
        bits_per_unit = unit * 8
        bitmap = read_memory(address + self.bucket_header_size, (slots + bits_per_unit - 1) // bits_per_unit * unit)
        words = [int.from_bytes(bitmap[i:i + unit], self.byteorder) for i in range(0, len(bitmap), unit)]
        bits = [(words[i // bits_per_unit] >> (i % bits_per_unit)) & 1 for i in range(slots)]
        if sum(bits) != used:
            raise ValueError("Invalid allocation bitmap at {:#x}".format(address))
        return {"address": address, "start": start, "size": size, "slots": slots, "used": used, "bits": bits}

    def parse_buckets(self):
        buckets = []
        seen = set()
        for size_class in range(self.bucket_count):
            stride = self.ptrsize
            if self.layout == "0.12":
                stride *= 2
            root = read_int_from_memory(self.buckets + size_class * stride)
            pending = [root]
            if not root and self.args.verbose and not getattr(self, "scanning", False) and not self.args.bucket and \
                    (self.args.size_class is None or self.args.size_class == size_class):
                self.out.append("buckets[{:d}] (chunk_size={:#x}): empty".format(size_class, 1 << size_class))
            while pending:
                current = pending.pop()
                if not current:
                    continue
                if current in seen:
                    self.out.append("Bucket loop/duplicate at {:#x}".format(current))
                    continue
                seen.add(current)
                try:
                    address = current
                    if self.layout == "0.12":
                        address = read_int_from_memory(current)
                        pending.extend(read_int_from_memory(current + self.ptrsize * i) for i in (3, 4))
                    elif self.layout == "0.14":
                        pending.append(self.read_field(current, self.bucket_fields, "prev"))
                    else:
                        next_bucket = self.read_field(current, self.bucket_fields, "next")
                        if next_bucket != root:
                            pending.append(next_bucket)
                    buckets.append(self.parse_bucket(address, size_class))
                except (gdb.MemoryError, ValueError) as error:
                    self.out.append("Cannot read bucket at {:#x}: {!s}".format(current, error))
        return buckets

    def parse_large_allocations(self):
        read = self.read_field
        metadata = read(self.table, self.table_fields, "metadata")
        count = read(self.table, self.table_fields, "size")
        if not metadata:
            if count:
                raise ValueError("Invalid large allocation table")
            return []
        if self.allocator_type is not None:
            header_type = gdb.lookup_type(str(self.table_type) + ".Header")
            self.header_fields = self.type_layout(header_type)
            self.table_header_size = header_type.sizeof
            if count:
                large_type = gdb.lookup_type(str(self.allocator_type) + ".LargeAlloc")
                self.large_fields = self.type_layout(large_type)
                self.large_size = large_type.sizeof
        header = metadata - self.table_header_size
        capacity = read(header, self.header_fields, "capacity")
        if not capacity or capacity & (capacity - 1) or count > capacity or capacity > 1 << 24:
            raise ValueError("Invalid large allocation table capacity")
        values = read(header, self.header_fields, "values")
        keys = read(header, self.header_fields, "keys")
        bitmap = read_memory(metadata, capacity)
        entries = []
        occupied = 0
        for index, bit in enumerate(bitmap):
            if not bit & 0x80:
                continue
            occupied += 1
            if occupied > count:
                raise ValueError("Invalid large allocation table count")
            address = values + index * self.large_size
            data = address + self.large_fields["bytes"][0]
            start = read_int_from_memory(data)
            size = read_int_from_memory(data + self.ptrsize)
            if not start or not size or start + size > 1 << (self.ptrsize * 8):
                raise ValueError("Invalid large allocation at {:#x}".format(address))
            if "freed" in self.large_fields:
                freed = bool(read(address, self.large_fields, "freed"))
            else:
                freed = False
            # A remap that moves the allocation sets the new bytes before retain_metadata marks the entry freed,
            # so the freed entry keeps the old address as its key (0.14+).
            if not freed and read_int_from_memory(keys + index * self.ptrsize) != start:
                raise ValueError("Invalid large allocation key at {:#x}".format(address))
            if not freed or self.args.verbose:
                entries.append({"address": address, "start": start, "size": size, "freed": freed})
        if occupied != count:
            raise ValueError("Invalid large allocation table count")
        return entries

    def dump_objects(self, start, size, bits, dump=True):
        for index, used in enumerate(bits):
            address = start + index * size
            state = "freed"
            color = Config.get("theme.heap_chunk_address_freed")
            if used:
                state = "allocated"
                color = Config.get("theme.heap_chunk_address_used")
            self.out.append(" -> {:s} ({:s})".format(Color.colorify_hex(address, color), state))
            if not dump:
                continue
            data = read_memory(address, size, safe=True)
            if data is None:
                self.out.append("Unreadable object data at {:#x}".format(address))
                continue
            self.out.extend(hexdump(data, base=address, color=False, show_symbol=False, unit=1).splitlines())
        return

    @Decorator.parse_args
    @Decorator.only_if_gdb_running
    @Decorator.exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @Decorator.exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        self.out = []
        self.scanning = False
        try:
            if args.size_class is not None and args.size_class < 0:
                raise ValueError("Invalid size class index")
            # the layout inference reads the buckets in the same way as dumping them
            self.scanning = True
            if args.allocator is not None:
                value = gdb.parse_and_eval(args.allocator)
                tp = value.type.strip_typedefs()
                if tp.code == gdb.TYPE_CODE_PTR:
                    tp = tp.target().strip_typedefs()
                config = None
                if tp.code != gdb.TYPE_CODE_STRUCT or not self.has_nested_types(tp):
                    # an allocator object is inferred from its address
                    if value.type.strip_typedefs().code == gdb.TYPE_CODE_STRUCT:
                        value = value.address
                    if value is None:
                        raise ValueError("Allocator address is unavailable; pass a typed pointer or address")
                    value = gdb.Value(int(value))
                    config = self.get_raw_config(int(value))
                    if config is None:
                        raise ValueError("Could not detect the allocator layout")
                allocators = [(value, config)]
            else:
                allocators = []
                if not args.force_heuristic:
                    allocators = self.get_typed_allocators()
                if not allocators:
                    allocators = self.get_allocators_heuristic()
            self.scanning = False
            self.out = []
            if not allocators:
                err("Could not find an active Zig allocator; specify --allocator")
                return
        except (gdb.error, ValueError, OverflowError) as error:
            err("Cannot read Zig allocator: {!s}".format(error))
            return
        found = set()
        for value, config in allocators:
            try:
                self.initialize(value, config)
                # the output of the previous allocators is kept even if this one is broken
                pending = self.out
                self.out = []
                try:
                    buckets = self.parse_buckets()
                    messages = self.out
                finally:
                    self.out = pending
                if args.bucket:
                    buckets = [bucket for bucket in buckets if bucket["address"] in args.bucket]
                    found.update(bucket["address"] for bucket in buckets)
                if args.size_class is not None:
                    if args.size_class >= self.bucket_count:
                        raise ValueError("Invalid size class index")
                    buckets = [bucket for bucket in buckets if bucket["size"] == 1 << args.size_class]
                if args.bucket and not buckets:
                    continue
                self.out.append(titlify("Zig allocator @ {:#x} (layout={:s}, page_size={:#x})".format(
                    self.address, self.layout, self.page_size)))
                # the inferred pages below 4 KiB are the last resort of get_raw_config
                if config is not None and self.page_size < 0x1000:
                    self.out.append("Uncertain page_size: pages below 0x1000 have few size classes to check the layout")
                self.out.extend(messages)
                for bucket in sorted(buckets, key=lambda entry: (entry["size"], entry["address"])):
                    self.out.append("bucket @ {:#x} [page={:#x} class={:d} chunk_size={:#x} allocated={:d} freed={:d}]".format(
                        bucket["address"], bucket["start"], bucket["size"].bit_length() - 1,
                        bucket["size"], bucket["used"], bucket["slots"] - bucket["used"]))
                    if (args.dump or args.verbose) and bucket["used"]:
                        self.dump_objects(bucket["start"], bucket["size"], bucket["bits"], dump=args.dump)
                if args.bucket or args.size_class is not None:
                    continue
                for entry in self.parse_large_allocations():
                    if entry["freed"]:
                        state = "freed"
                    else:
                        state = "allocated"
                    self.out.append("large @ {:#x} [data={:#x} chunk_size={:#x} {:s}]".format(
                        entry["address"], entry["start"], entry["size"], state))
                    if (args.dump or args.verbose) and not entry["freed"]:
                        self.dump_objects(entry["start"], entry["size"], (1,), dump=args.dump)
            except (gdb.error, ValueError, OverflowError) as error:
                self.out.append("Cannot read Zig allocator: {!s}".format(error))
        if args.bucket:
            for address in set(args.bucket) - found:
                self.out.append("Bucket not found at {:#x}".format(address))
        self.print_output()
        return

@register_command
class SfmallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """SFMalloc heap free-list viewer (x64 only)."""

    _cmdline_ = "sfmalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--tlh", type=AddressUtil.parse_address, help="use specific address for l_tlh.")
    parser.add_argument("-a", "--all", action="store_true", help="dump l_tlh of all threads.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display also empty lists.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified SFMalloc structure:",
        "",
        "+-tlh_t(l_tlh)-------------+         +-block-+   +-block-+",
        "| blk_list[cl]             |    +--->| next  |-->| next  |-->NULL",
        "|   free_blk_list          |----+    +-------+   +-------+",
        "|   ptr_to_unused          |-------->[unused blocks]",
        "|   cnt_free, cnt_unused   |",
        "|   pbh_list               |-------->pbh_t <-> pbh_t <-> ...",
        "| free_pb_list[pages-1]    |-------->pbh_t <-> pbh_t <-> ... (free page blocks)",
        "| sp_list                  |-------->sph_t <-> sph_t <-> ...",
        "| hazard_ptr               |",
        "| pb_cache.block[way].data |-------->page block --> page block --> NULL",
        "| thread_id                |",
        "+--------------------------+",
        "",
        "+-superpage------------------------------------------+",
        "| page 0     : sph_t | pbh_t[1] | ... | pbh_t[63]    |",
        "| page 1..63 : page blocks (pbh_t[i] covers page i~) |",
        "+----------------------------------------------------+",
        "",
        "+-sph_t--------------+       +-pbh_t--------------+        +-block-+   +-block-+",
        "| next, prev         |       | next, prev         |   +--->| next  |-->| next  |-->NULL",
        "| start_page         |       | start_page, length |   |    +-------+   +-------+",
        "| omark.owner_id     |       | index, sizeclass   |   |",
        "| remote_pb_list     |--+    | status             |   |    +-block-+   +-block-+",
        "+--------------------+  |    | free_list          |---+ +->| next  |-->| next  |-->NULL",
        "                        |    | unallocated        |     |  +-------+   +-------+",
        "                        |    | remote_list.head   |-----+ (block index)",
        "                        |    +--------------------+",
        "                        |",
        "                        +--->page block --> page block --> NULL",
        "",
        "* `l_tlh` is resolved from symbols; without them, the static TLS below the thread pointer is scanned.",
        "* `--tlh` can be used when the scan rejects a corrupted `l_tlh`.",
        "* Superpages of exited threads are not reachable from any `l_tlh` and are not displayed.",
        "* Allocation pops `free_blk_list` first, then advances `ptr_to_unused`, then refills from `pbh_list`.",
        "* `remote_list` holds blocks freed by other threads; its head is a block index in the page block.",
        "* `free_pb_list[i]` holds free page blocks of i+1 pages.",
        "* `pb_cache` keeps up to two freed page blocks for each page count (larger than 0x8000 bytes).",
        "* Page blocks freed by other threads are linked to `remote_pb_list` of the owner's superpage.",
        "* Offsets follow the upstream x86_64 build with the default sf_malloc_ctrl.h.",
    ])

    # sf_malloc_def.h
    PAGE_SHIFT = 12
    NUM_CLASSES = 60
    NUM_PAGE_CLASSES = 62
    SUPERPAGE_LEN = NUM_PAGE_CLASSES + 1
    NUM_PB_CACHE_WAY = 8
    class_to_size = [
        0x8, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90,
        0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x100, 0x120, 0x140, 0x160,
        0x180, 0x1c0, 0x200, 0x240, 0x280, 0x2c0, 0x300, 0x340, 0x400, 0x480,
        0x500, 0x580, 0x600, 0x680, 0x800, 0x900, 0xa00, 0xc00, 0xd00, 0x1000,
        0x1100, 0x1200, 0x1400, 0x1800, 0x1a00, 0x1b00, 0x2000, 0x2200, 0x2800, 0x2900,
        0x3000, 0x3700, 0x4000, 0x4500, 0x5000, 0x5300, 0x6000, 0x6100, 0x7000, 0x8000,
    ]
    status_names = {
        0: "ON_FREE_LIST",
        1: "IN_USE",
        2: "AGAINST_FALSE_SHARING",
    }

    # x86_64 layout
    sizeof_tlh = 0xa18
    sizeof_blk_list = 0x20
    sizeof_pbh = 0x40
    sizeof_sph = 0x30
    offset_tlh_free_pb_list = 0x780
    offset_tlh_sp_list = 0x970
    offset_tlh_hazard_ptr = 0x978
    offset_tlh_pb_cache = 0x980
    offset_tlh_pb_cache_tag = 0xa00
    offset_tlh_thread_id = 0xa10

    def read_tlh(self, addr, data=None):
        """
        typedef struct {
            struct {
                void* free_blk_list;
                void* ptr_to_unused;
                uint32_t cnt_free;
                uint32_t cnt_unused;
                pbh_t* pbh_list;
            } blk_list[NUM_CLASSES];
            pbh_t* free_pb_list[NUM_PAGE_CLASSES];
            sph_t* sp_list;
            hazard_ptr_t* hazard_ptr;
            struct {
                struct {
                    void* data;
                    size_t length;
                } block[NUM_PB_CACHE_WAY];
                char8_t tag; // page count of each way
                uint8_t state;
            } pb_cache;
            uint32_t thread_id;
        } tlh_t; // total: 0xa18 bytes
        """
        if data is None:
            data = read_memory(addr, self.sizeof_tlh)
        words = slice_unpack(data[:self.offset_tlh_thread_id], 8)
        dic = {}
        dic["addr"] = addr
        dic["blk_list"] = []
        for cl in range(self.NUM_CLASSES):
            free_blk_list, ptr_to_unused, cnt, pbh_list = words[cl * 4:cl * 4 + 4]
            dic["blk_list"].append((free_blk_list, ptr_to_unused, cnt & 0xffff_ffff, cnt >> 32, pbh_list))
        i = self.offset_tlh_free_pb_list // 8
        dic["free_pb_list"] = words[i:i + self.NUM_PAGE_CLASSES]
        dic["sp_list"] = words[self.offset_tlh_sp_list // 8]
        dic["hazard_ptr"] = words[self.offset_tlh_hazard_ptr // 8]
        dic["pb_cache"] = []
        for way in range(self.NUM_PB_CACHE_WAY):
            i = self.offset_tlh_pb_cache // 8 + way * 2
            dic["pb_cache"].append((words[i], words[i + 1], data[self.offset_tlh_pb_cache_tag + way]))
        dic["thread_id"] = u32(data[self.offset_tlh_thread_id:self.offset_tlh_thread_id + 4])
        tlh = GefUtil.dict_to_namedtuple("Tlh", dic)
        return tlh

    def read_sph(self, addr):
        """
        typedef struct sph {
            struct sph* next;
            struct sph* prev;
            size_t start_page;
            volatile ownermark_t {
                uint32_t owner_id;
                uint32_t finish_mark;
            } omark;
            void* remote_pb_list;
            uint32_t hazard_mark;
        } sph_t; // total: 0x30 bytes
        """
        data = read_memory(addr, self.sizeof_sph)
        dic = {}
        dic["addr"] = addr
        dic["next"], dic["prev"], dic["start_page"] = struct.unpack_from("<3Q", data)
        dic["owner_id"], dic["finish_mark"] = struct.unpack_from("<2I", data, 0x18)
        dic["remote_pb_list"] = struct.unpack_from("<Q", data, 0x20)[0]
        sph = GefUtil.dict_to_namedtuple("Sph", dic)
        return sph

    def read_pbh(self, addr):
        """
        struct pbh {
            pbh_t* next;
            pbh_t* prev;
            size_t start_page;
            uint8_t length; // number of pages
            uint8_t index; // position in superpage
            uint8_t sizeclass;
            uint8_t status;
            uint32_t cnt_free;
            uint32_t cnt_unused;
            uint16_t page_color;
            uint16_t block_color;
            void* free_list;
            void* unallocated;
            volatile remote_list_t {
                uint32_t head; // block index
                uint32_t cnt;
            } remote_list;
        }; // total: 0x40 bytes
        """
        data = read_memory(addr, self.sizeof_pbh)
        dic = {}
        dic["addr"] = addr
        dic["next"], dic["prev"], dic["start_page"] = struct.unpack_from("<3Q", data)
        dic["length"], dic["index"], dic["sizeclass"], dic["status"] = struct.unpack_from("<4B", data, 0x18)
        dic["cnt_free"], dic["cnt_unused"] = struct.unpack_from("<2I", data, 0x1c)
        dic["free_list"], dic["unallocated"] = struct.unpack_from("<2Q", data, 0x28)
        dic["remote_head"], dic["remote_cnt"] = struct.unpack_from("<2I", data, 0x38)
        pbh = GefUtil.dict_to_namedtuple("Pbh", dic)
        return pbh

    def is_sph(self, addr):
        # the superpage header is placed at the page just before its first page
        if addr == 0 or addr & 0xfff:
            return False
        start_page = read_int_from_memory(addr + 0x10, safe=True)
        return start_page == (addr >> self.PAGE_SHIFT) + 1

    def is_pbh(self, addr):
        # pbh_t[index] is placed in the superpage header and describes the page `index` of the superpage
        index = read_int8_from_memory(addr + 0x19, safe=True)
        if not index or index > self.SUPERPAGE_LEN:
            return False
        sph = addr - self.sizeof_pbh * index
        if not self.is_sph(sph):
            return False
        return read_int_from_memory(addr + 0x10) == (sph >> self.PAGE_SHIFT) + index

    def is_tlh(self, tlh):
        # a live thread holds an active hazard pointer
        if tlh.thread_id == 0 or tlh.hazard_ptr % 0x40 or not is_valid_addr(tlh.hazard_ptr):
            return False
        if read_int32_from_memory(tlh.hazard_ptr + 0x10) != 1: # hazard_ptr_t.active
            return False
        if tlh.sp_list and not (self.is_sph(tlh.sp_list) and self.read_sph(tlh.sp_list).owner_id == tlh.thread_id):
            return False
        # the free lists and their counts are not checked: malloc stores cnt_free before free_blk_list,
        # and a free list can be corrupted
        for _, _, _, _, pbh_list in tlh.blk_list:
            if pbh_list and not self.is_pbh(pbh_list):
                return False
        return all(pbh == 0 or self.is_pbh(pbh) for pbh in tlh.free_pb_list)

    def get_tlh_heuristic(self):
        tls = runtime.current_arch.get_tls()
        if not tls:
            return None
        # l_tlh (initial-exec TLS model) is placed in the static TLS below the thread pointer
        tls_range = ProcessMap.lookup_range(tls - 1)
        if tls_range is None:
            return None
        start, _ = tls_range
        start = max(start, tls - 0x10000)
        data = read_memory(start, tls - start)
        for addr in range((tls - self.sizeof_tlh) & ~0x3f, start - 1, -0x40):
            offset = addr - start
            tlh = self.read_tlh(addr, data[offset:offset + self.sizeof_tlh])
            if self.is_tlh(tlh):
                return tlh
        return None

    def get_tlh(self):
        try:
            tlh = self.read_tlh(AddressUtil.parse_address("&l_tlh"))
            # thread_id is set when the thread initializes l_tlh
            if tlh.thread_id:
                return tlh
        except gdb.error:
            pass
        return self.get_tlh_heuristic()

    def get_tlh_list(self):
        if self.args.tlh is not None:
            return [(gdb.selected_thread().num, self.read_tlh(self.args.tlh))]

        if self.args.all:
            threads = None
        else:
            threads = [gdb.selected_thread()]
        tlh_list = []
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                tlh = self.get_tlh()
                if tlh:
                    tlh_list.append((thread.num, tlh))
        return tlh_list

    def get_ring(self, head, is_valid):
        nodes = []
        cur = head
        while cur:
            if not is_valid(cur):
                return nodes, "{:#x} (corrupted)".format(cur)
            next_cur = read_int_from_memory(cur, safe=True)
            if not next_cur or not is_valid(next_cur):
                return nodes, "{:#x} (corrupted)".format(cur)
            if read_int_from_memory(next_cur + runtime.current_arch.ptrsize, safe=True) != cur:
                return nodes, "{:#x} (corrupted: invalid prev)".format(next_cur)
            nodes.append(cur)
            cur = next_cur
            if cur == head:
                break
            if cur in nodes:
                return nodes, "{:#x} (loop detected)".format(cur)
        return nodes, None

    def dump_freelist(self, title, head, num=None):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        self.out.append(title)
        cur = head
        seen = set()
        while cur:
            if cur in seen:
                self.out.append(" -> {:s}".format(Color.colorify("{:#x} (loop detected)".format(cur), corrupted_msg_color)))
                return
            seen.add(cur)
            next_cur = read_int_from_memory(cur, safe=True)
            if next_cur is None:
                self.out.append(" -> {:s}".format(Color.colorify("{:#x} (corrupted)".format(cur), corrupted_msg_color)))
                return
            self.out.append(" -> {:s}".format(Color.colorify_hex(cur, freed_address_color)))
            cur = next_cur
        if num is None or num == len(seen):
            self.out.append(" -> 0x0 (num: {:#x})".format(len(seen)))
        else:
            self.out.append(" -> 0x0 (num: {:#x}, expected: {:#x})".format(len(seen), num))
        return

    def dump_error(self, error):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        if error:
            self.out.append(" -> {:s}".format(Color.colorify(error, corrupted_msg_color)))
        return

    def dump_pbh(self, addr, size):
        pbh = self.read_pbh(addr)
        start = pbh.start_page << self.PAGE_SHIFT
        self.out.append("pbh @{:#x} (pages: {:#x}-{:#x}, status: {:s}, cnt_free: {:#x}, cnt_unused: {:#x})".format(
            pbh.addr, start, start + (pbh.length << self.PAGE_SHIFT),
            self.status_names.get(pbh.status, "UNKNOWN"), pbh.cnt_free, pbh.cnt_unused,
        ))
        if pbh.free_list or self.args.verbose:
            self.dump_freelist("free_list:", pbh.free_list, pbh.cnt_free)
        if pbh.unallocated or self.args.verbose:
            self.out.append("unallocated: {:#x} (num: {:#x})".format(pbh.unallocated, pbh.cnt_unused))
        if pbh.remote_cnt or self.args.verbose:
            if pbh.remote_cnt:
                head = start + size * pbh.remote_head
            else:
                head = 0
            self.dump_freelist("remote_list (head: {:#x}):".format(pbh.remote_head), head, pbh.remote_cnt)
        return

    def dump_blk_list(self, tlh):
        for cl, (free_blk_list, ptr_to_unused, cnt_free, cnt_unused, pbh_list) in enumerate(tlh.blk_list):
            if not self.args.verbose and not (free_blk_list or ptr_to_unused or pbh_list):
                continue
            size = self.class_to_size[cl]
            self.out.append(titlify("blk_list[{:#x}] (size: {:#x}) @ {:#x}".format(
                cl, size, tlh.addr + self.sizeof_blk_list * cl,
            )))
            self.dump_freelist("free_blk_list:", free_blk_list, cnt_free)
            self.out.append("ptr_to_unused: {:#x} (num: {:#x})".format(ptr_to_unused, cnt_unused))
            nodes, error = self.get_ring(pbh_list, self.is_pbh)
            for pbh in nodes:
                self.dump_pbh(pbh, size)
            self.dump_error(error)
        return

    def dump_free_pb_list(self, tlh):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(titlify("free_pb_list @ {:#x}".format(tlh.addr + self.offset_tlh_free_pb_list)))
        for i, head in enumerate(tlh.free_pb_list):
            if not self.args.verbose and not head:
                continue
            self.out.append("free_pb_list[{:#x}] (pages: {:#x}):".format(i, i + 1))
            nodes, error = self.get_ring(head, self.is_pbh)
            for addr in nodes:
                pbh = self.read_pbh(addr)
                start = pbh.start_page << self.PAGE_SHIFT
                self.out.append(" -> pbh @{:#x} (pages: {:s}-{:#x})".format(
                    addr, Color.colorify_hex(start, freed_address_color), start + (pbh.length << self.PAGE_SHIFT),
                ))
            self.dump_error(error)
        return

    def dump_pb_cache(self, tlh):
        self.out.append(titlify("pb_cache @ {:#x}".format(tlh.addr + self.offset_tlh_pb_cache)))
        for way, (data, length, tag) in enumerate(tlh.pb_cache):
            if not self.args.verbose and not data:
                continue
            self.dump_freelist("block[{:#x}] (pages: {:#x}):".format(way, tag), data, length)
        return

    def dump_sp_list(self, tlh):
        self.out.append(titlify("sp_list @ {:#x}".format(tlh.addr + self.offset_tlh_sp_list)))
        nodes, error = self.get_ring(tlh.sp_list, self.is_sph)
        for addr in nodes:
            sph = self.read_sph(addr)
            start = sph.start_page << self.PAGE_SHIFT
            self.out.append("sph @{:#x} (pages: {:#x}-{:#x}, owner_id: {:#x})".format(
                addr, start, start + (self.SUPERPAGE_LEN << self.PAGE_SHIFT), sph.owner_id,
            ))
            if sph.remote_pb_list or self.args.verbose:
                self.dump_freelist("remote_pb_list:", sph.remote_pb_list)
        self.dump_error(error)
        return

    def dump_tlh(self, thread_num, tlh):
        self.out.append(titlify("l_tlh @ {:#x} (Thread Id:{:d})".format(tlh.addr, thread_num), color="bold", msg_color="bold"))
        self.out.append("thread_id: {:#x}, hazard_ptr: {:#x}".format(tlh.thread_id, tlh.hazard_ptr))
        self.dump_blk_list(tlh)
        self.dump_free_pb_list(tlh)
        self.dump_pb_cache(tlh)
        self.dump_sp_list(tlh)
        return

    @Decorator.parse_args
    @Decorator.only_if_gdb_running
    @Decorator.exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @Decorator.only_if_specific_arch(arch=("x86_64",))
    def do_invoke(self, args):
        try:
            tlh_list = self.get_tlh_list()
        except gdb.error:
            if args.tlh is None:
                err("Cannot read l_tlh")
            else:
                err("Cannot read l_tlh at {:#x}".format(args.tlh))
            return
        if not tlh_list:
            err("Could not find l_tlh; specify --tlh")
            return

        self.out = []
        for thread_num, tlh in tlh_list:
            try:
                self.dump_tlh(thread_num, tlh)
            except gdb.error:
                self.err_add_out("Cannot read l_tlh at {:#x}".format(tlh.addr))
        self.print_output()
        return

@register_command
class RpmallocHeapDumpCommand(GenericCommand, BufferingOutput):
    """rpmalloc heap free-list viewer."""

    _cmdline_ = "rpmalloc-heap-dump"
    _category_ = "05-d. Heap - Other"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--heap", type=AddressUtil.parse_address, help="use specific address for heap_t.")
    parser.add_argument("-a", "--all", action="store_true", help="dump heap_t of all threads.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display also empty lists.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified rpmalloc v1.4.x structure:",
        "",
        "+-heap_t(_memory_thread_heap)-+         +-block-+   +-block-+",
        "| owner_thread                |    +--->| next  |-->| next  |-->NULL",
        "| size_class[cl]              |    |    +-------+   +-------+",
        "|   free_list                 |----+",
        "|   partial_span              |-------->span_t <-> span_t <-> ...",
        "|   cache                     |-------->span_t (free span)",
        "| span_cache.span[]           |-------->span_t, span_t, ... (free spans)",
        "| span_free_deferred          |-------->span_t --> span_t --> ... (freed by other threads)",
        "| span_reserve                |-------->span_t (mapped but unused spans)",
        "| span_large_cache[i].span[]  |-------->span_t, span_t, ... (free spans of i+2 spans)",
        "+-----------------------------+",
        "",
        "+-span_t (64KiB aligned)-+         +-block-+   +-block-+",
        "| free_list              |-------->| next  |-->| next  |-->NULL",
        "| block_count            |         +-------+   +-------+",
        "| size_class             |",
        "| free_list_limit        |         +-block-+   +-block-+",
        "| used_count             |    +--->| next  |-->| next  |-->NULL",
        "| free_list_deferred     |----+    +-------+   +-------+",
        "| list_size              |",
        "| block_size             |",
        "| span_count             |",
        "| heap, next, prev       |",
        "+------------------------+",
        "| blocks                 |",
        "+------------------------+",
        "",
        "Simplified rpmalloc v2.0.x structure:",
        "",
        "+-heap_t(global_thread_heap)-+         +-block-+   +-block-+",
        "| owner_thread               |    +--->| next  |-->| next  |-->NULL",
        "| local_free[cl]             |----+    +-------+   +-------+",
        "| page_available[cl]         |-------->page_t <-> page_t <-> ...",
        "| page_free[type]            |-------->page_t --> page_t --> ... (free pages)",
        "| thread_free[type]          |-------->block --> block --> ... (freed by other threads)",
        "| span_partial[type]         |-------->span_t (has uninitialized pages)",
        "| span_used[type]            |-------->span_t --> span_t --> ...",
        "+----------------------------+",
        "",
        "+-span_t (256MiB aligned)-+    +-page_t------------+         +-block-+   +-block-+",
        "| page_t (page 0)         |    | size_class        |    +--->| next  |-->| next  |-->NULL",
        "| heap                    |    | block_size        |    |    +-------+   +-------+",
        "| page_address_mask       |    | block_count       |    |",
        "| page_initialized        |    | block_initialized |    |    +-block-+   +-block-+",
        "| page_count              |    | block_used        |    | +->| next  |-->| next  |-->NULL",
        "| page_size               |    | local_free_count  |    | |  +-------+   +-------+",
        "| next                    |    | local_free        |----+ |",
        "+-------------------------+    | heap, next, prev  |      |",
        "| page 1                  |    | thread_free       |------+ (block index | count << 32)",
        "| ...                     |    +-------------------+",
        "+-------------------------+    | blocks            |",
        "                               +-------------------+",
        "",
        "* The heap is resolved from `global_thread_heap` (v2) or `_memory_thread_heap` (v1) if symbols are available.",
        "* Without symbols, the TLS near the thread pointer is scanned for a heap_t owned by the thread.",
        "* `--heap` can be used when the scan rejects a corrupted heap_t.",
        "* Heaps of exited threads are not reachable from any thread and are not displayed.",
        "* v1: allocation pops `size_class[cl].free_list`, then takes the free list of the first partial span.",
        "* v1: `free_list_deferred` holds blocks freed by other threads, and `list_size` is its length.",
        "* v2: allocation pops `local_free[cl]`, then takes `local_free` of the first available page.",
        "* v2: blocks freed by other threads go to `thread_free` of the page, or of the heap if the page is full.",
        "* Supported versions are v1.4.1-v1.4.5 and v2.0.0-v2.0.1 with the default build configuration.",
    ])

    # rpmalloc.c (v1.4.x)
    V1_SIZE_CLASS_COUNT = 126
    V1_LARGE_CLASS_COUNT = 63
    V1_SPAN_SIZE = 0x10000
    V1_SPAN_HEADER_SIZE = 0x80
    V1_LAYOUTS = [
        # name, MAX_THREAD_SPAN_CACHE, MAX_THREAD_SPAN_LARGE_CACHE
        ("v1.4.3-v1.4.5", 400, 100),
        ("v1.4.1-v1.4.2", 256, 64),
    ]

    # rpmalloc.c (v2.0.x)
    V2_SIZE_CLASS_COUNT = 109
    V2_SPAN_SIZE = 0x1000_0000
    V2_PAGE_HEADER_SIZE = 0x80
    V2_HEAP_ALIGNMENT = 0x80
    V2_PAGE_TYPES = [
        ("SMALL", 0x10000),
        ("MEDIUM_SMALL", 0x100000),
        ("MEDIUM_LARGE", 0x400000),
        ("LARGE", 0x1000000),
        ("HUGE", None),
    ]
    v2_class_to_size = [
        0x10, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90,
        0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x100, 0x110, 0x120, 0x130,
        0x140, 0x150, 0x160, 0x170, 0x180, 0x190, 0x1a0, 0x1b0, 0x1c0, 0x1d0,
        0x1e0, 0x1f0, 0x200, 0x210, 0x220, 0x230, 0x240, 0x250, 0x260, 0x270,
        0x280, 0x290, 0x2a0, 0x2b0, 0x2c0, 0x2d0, 0x2e0, 0x2f0, 0x300, 0x310,
        0x320, 0x330, 0x340, 0x350, 0x360, 0x370, 0x380, 0x390, 0x3a0, 0x3b0,
        0x3c0, 0x3d0, 0x3e0, 0x3f0, 0x400, 0x500, 0x600, 0x700, 0x800, 0xa00,
        0xc00, 0xe00, 0x1000, 0x1400, 0x1800, 0x1c00, 0x2000, 0x2800, 0x3000, 0x3800,
        0x4000, 0x5000, 0x6000, 0x7000, 0x8000, 0xa000, 0xc000, 0xe000, 0x10000, 0x14000,
        0x18000, 0x1c000, 0x20000, 0x28000, 0x30000, 0x38000, 0x40000, 0x50000, 0x60000, 0x70000,
        0x80000, 0xa0000, 0xc0000, 0xe0000, 0x100000, 0x140000, 0x180000, 0x1c0000, 0x200000,
    ]

    def read_span_v1(self, addr):
        """
        struct span_t {
            void* free_list;
            uint32_t block_count;
            uint32_t size_class;
            uint32_t free_list_limit;
            uint32_t used_count;
            atomicptr_t free_list_deferred;
            uint32_t list_size;
            uint32_t block_size;
            uint32_t flags;
            uint32_t span_count;
            uint32_t total_spans;
            uint32_t offset_from_master;
            atomic32_t remaining_spans;
            uint32_t align_offset;
            heap_t* heap;
            span_t* next;
            span_t* prev;
        }; // total: 0x58 bytes (x64), 0x44 bytes (x86)
        """
        p = AddressUtil.pack_str()
        fmt = Endian.arrow_str() + p + "4I" + p + "8I" + p * 3
        values = struct.unpack(fmt, read_memory(addr, struct.calcsize(fmt)))
        names = [
            "free_list", "block_count", "size_class", "free_list_limit", "used_count", "free_list_deferred", "list_size",
            "block_size", "flags", "span_count", "total_spans", "offset_from_master", "remaining_spans", "align_offset",
            "heap", "next", "prev",
        ]
        dic = {"addr": addr, **dict(zip(names, values))}
        span = GefUtil.dict_to_namedtuple("SpanV1", dic)
        return span

    def read_heap_v1(self, addr, layout):
        """
        struct heap_t {
            uintptr_t owner_thread;
            struct heap_size_class_t {
                void* free_list;
                span_t* partial_span;
                span_t* cache;
            } size_class[SIZE_CLASS_COUNT];
            struct span_cache_t {
                size_t count;
                span_t* span[MAX_THREAD_SPAN_CACHE];
            } span_cache;
            atomicptr_t span_free_deferred;
            size_t full_span_count;
            span_t* span_reserve;
            span_t* span_reserve_master;
            uint32_t spans_reserved;
            atomic32_t child_count;
            heap_t* next_heap;
            heap_t* next_orphan;
            int32_t id;
            int finalize;
            heap_t* master_heap;
            struct span_large_cache_t {
                size_t count;
                span_t* span[MAX_THREAD_SPAN_LARGE_CACHE];
            } span_large_cache[LARGE_CLASS_COUNT - 1];
            ...
        };
        """
        name, max_cache, max_large_cache = layout
        n = self.V1_SIZE_CLASS_COUNT
        p = AddressUtil.pack_str()
        fmt = Endian.arrow_str() + p * (2 + n * 3 + max_cache) + p * 4 + "2I" + p * 2 + "2i" + p
        fmt += p * (1 + max_large_cache) * (self.V1_LARGE_CLASS_COUNT - 1)
        values = struct.unpack(fmt, read_memory(addr, struct.calcsize(fmt)))
        dic = {}
        dic["addr"] = addr
        dic["version"] = name
        dic["owner_thread"] = values[0]
        dic["size_class"] = [values[1 + i * 3:4 + i * 3] for i in range(n)]
        i = 1 + n * 3
        dic["span_cache"] = (values[i], values[i + 1:i + 1 + max_cache])
        i += 1 + max_cache
        (dic["span_free_deferred"], dic["full_span_count"], dic["span_reserve"], dic["span_reserve_master"],
         dic["spans_reserved"], dic["child_count"], dic["next_heap"], dic["next_orphan"],
         dic["id"], dic["finalize"], dic["master_heap"]) = values[i:i + 11]
        i += 11
        dic["span_large_cache"] = []
        for _ in range(self.V1_LARGE_CLASS_COUNT - 1):
            dic["span_large_cache"].append((values[i], values[i + 1:i + 1 + max_large_cache]))
            i += 1 + max_large_cache
        dic["max_cache"] = max_cache
        dic["max_large_cache"] = max_large_cache
        heap = GefUtil.dict_to_namedtuple("HeapV1", dic)
        return heap

    def is_heap_v1(self, heap, strict):
        # heaps are carved after the span_t header of a mapped span
        sizeof_span = runtime.current_arch.ptrsize * 5 + 0x30
        if heap.id <= 0 or not 0 <= heap.finalize < 0x100 or (heap.addr - sizeof_span) % 0x10:
            return False
        count, spans = heap.span_cache
        if count > heap.max_cache:
            return False
        spans = [heap.span_reserve, heap.span_reserve_master, *spans[:count]]
        for count, large_spans in heap.span_large_cache:
            if count > heap.max_large_cache:
                return False
            spans += large_spans[:count]
        # the pointers are checked only while scanning, since a heap_t at a known address is shown with corrupted ones
        if not strict:
            return True
        if heap.master_heap and (heap.master_heap - sizeof_span) % self.V1_SPAN_SIZE:
            return False
        for free_list, partial_span, cache in heap.size_class:
            if free_list and free_list % self.V1_SPAN_SIZE < self.V1_SPAN_HEADER_SIZE:
                return False
            spans += [partial_span, cache]
        return all(span % self.V1_SPAN_SIZE == 0 for span in spans)

    def get_page_v2_fmt(self):
        # the 13-bit flags take 2 bytes on m68k and CRIS, where uint32_t is aligned to 2 bytes or less
        if is_m68k() or is_cris():
            flags = "H"
        else:
            flags = "I"
        return "6I" + flags + "I" + AddressUtil.pack_str() * 4 + "Q"

    def read_page_v2(self, addr):
        """
        struct page_t {
            uint32_t size_class;
            uint32_t block_size;
            uint32_t block_count;
            uint32_t block_initialized;
            uint32_t block_used;
            page_type_t page_type;
            uint32_t flags; // is_full:1, is_free:1, is_zero:1, ...
            uint32_t local_free_count;
            block_t* local_free;
            heap_t* heap;
            page_t* next;
            page_t* prev;
            atomic_ullong thread_free; // block index in the low 32 bits, list count in the high 32 bits
        }; // total: 0x48 bytes (x64), 0x38 bytes (x86), 0x36 bytes (m68k)
        """
        fmt = Endian.arrow_str() + self.get_page_v2_fmt()
        values = struct.unpack(fmt, read_memory(addr, struct.calcsize(fmt)))
        names = [
            "size_class", "block_size", "block_count", "block_initialized", "block_used", "page_type", "flags",
            "local_free_count", "local_free", "heap", "next", "prev", "thread_free",
        ]
        dic = {"addr": addr, **dict(zip(names, values))}
        page = GefUtil.dict_to_namedtuple("PageV2", dic)
        return page

    def read_span_v2(self, addr):
        """
        struct span_t {
            page_t page;
            heap_t* heap;
            uintptr_t page_address_mask;
            uint32_t page_initialized;
            uint32_t page_count;
            uint32_t page_size;
            page_type_t page_type;
            uint32_t offset;
            uint64_t mapped_size;
            span_t* next;
        }; // total: 0x80 bytes (x64), 0x60 bytes (x86), 0x68 bytes (ARM), 0x5e bytes (m68k)
        """
        p = AddressUtil.pack_str()
        # uint64_t is aligned to less than 8 bytes on some architectures (offsetof by each cross compiler)
        if is_x86_32() or is_sh4() or is_csky() or is_microblaze() or is_nios2() or is_or1k() or is_arc32():
            padding = "" # 4 bytes
        elif is_m68k() or is_cris():
            padding = "" # 2 bytes or 1 byte
        else:
            padding = "4x"
        fmt = Endian.arrow_str() + self.get_page_v2_fmt() + p * 2 + "5I" + padding + "Q" + p
        values = struct.unpack(fmt, read_memory(addr, struct.calcsize(fmt)))
        names = ["heap", "page_address_mask", "page_initialized", "page_count", "page_size", "page_type", "offset"]
        dic = {"addr": addr, **dict(zip(names, values[13:20]))}
        dic["next"] = values[-1]
        span = GefUtil.dict_to_namedtuple("SpanV2", dic)
        return span

    def read_heap_v2(self, addr):
        """
        struct heap_t {
            uintptr_t owner_thread;
            block_t* local_free[SIZE_CLASS_COUNT];
            page_t* page_available[SIZE_CLASS_COUNT];
            page_t* page_free[4];
            uint32_t page_free_commit_count[4];
            atomic_uintptr_t thread_free[4];
            span_t* span_partial[4];
            span_t* span_used[5];
            heap_t* next;
            heap_t* prev;
            uint32_t id;
            uint32_t finalize;
            uint32_t offset;
            size_t mapped_size;
            ...
        };
        """
        n = self.V2_SIZE_CLASS_COUNT
        p = AddressUtil.pack_str()
        fmt = Endian.arrow_str() + p * (1 + n * 2 + 4) + "4I" + p * 15 + "2I"
        values = struct.unpack(fmt, read_memory(addr, struct.calcsize(fmt)))
        dic = {}
        dic["addr"] = addr
        dic["version"] = "v2.0.0-v2.0.1"
        dic["owner_thread"] = values[0]
        dic["local_free"] = values[1:1 + n]
        dic["page_available"] = values[1 + n:1 + n * 2]
        i = 1 + n * 2
        dic["page_free"] = values[i:i + 4]
        dic["page_free_commit_count"] = values[i + 4:i + 8]
        dic["thread_free"] = values[i + 8:i + 12]
        dic["span_partial"] = values[i + 12:i + 16]
        dic["span_used"] = values[i + 16:i + 21]
        dic["next"], dic["prev"], dic["id"], dic["finalize"] = values[i + 21:]
        heap = GefUtil.dict_to_namedtuple("HeapV2", dic)
        return heap

    def is_heap_v2(self, heap, strict):
        # heaps are carved from a page aligned mapping by HEAP_ALIGNMENT
        if heap.id == 0 or heap.finalize >= 0x100 or heap.addr % self.V2_HEAP_ALIGNMENT:
            return False
        # the pointers are checked only while scanning, since a heap_t at a known address is shown with corrupted ones
        if not strict:
            return True
        if any(x % self.V2_HEAP_ALIGNMENT for x in (heap.next, heap.prev)):
            return False
        if any(page % 0x10000 for page in heap.page_available + heap.page_free):
            return False
        return all(span % self.V2_SPAN_SIZE == 0 for span in heap.span_partial + heap.span_used)

    def read_heap(self, addr, strict=True):
        try:
            heap = self.read_heap_v2(addr)
            if self.is_heap_v2(heap, strict):
                return heap
        except gdb.MemoryError:
            pass
        for layout in self.V1_LAYOUTS:
            try:
                heap = self.read_heap_v1(addr, layout)
                if self.is_heap_v1(heap, strict):
                    return heap
            except gdb.MemoryError:
                pass
        return None

    def get_heap_heuristic(self):
        tls = runtime.current_arch.get_tls()
        if not tls:
            return None
        # the TLS pointer to the heap is placed in the static TLS, below (x86) or above (others) the thread pointer
        lower = ProcessMap.process_lookup_address(tls - 1)
        upper = ProcessMap.process_lookup_address(tls)
        if lower:
            start = max(lower.page_start, tls - 0x10000)
        else:
            start = tls
        if upper:
            end = min(upper.page_end, tls + 0x10000)
        else:
            end = tls
        ptrsize = runtime.current_arch.ptrsize
        # the window may hold the guard pages of an adjacent thread stack (MADV_GUARD_INSTALL), which are read as zero
        words = slice_unpack(GefUtil.read_memory_padded(start, end - start), ptrsize)
        for addr in sorted(range(start, end, ptrsize), key=lambda x: abs(x - tls)):
            value = words[(addr - start) // ptrsize]
            if value == 0 or value == tls or value % ptrsize:
                continue
            # heap_t.owner_thread is the thread pointer, or the address of the TLS variable on some architectures
            if read_int_from_memory(value, safe=True) not in (tls, addr):
                continue
            heap = self.read_heap(value)
            if heap:
                return heap
        return None

    def get_heap(self):
        for name in ("global_thread_heap", "_memory_thread_heap"):
            try:
                addr = read_int_from_memory(AddressUtil.parse_address("&" + name))
                # the strict check tells the layout, and the loose one accepts a heap_t with corrupted lists
                heap = self.read_heap(addr) or self.read_heap(addr, strict=False)
                if heap:
                    return heap
            except gdb.error:
                pass
        return self.get_heap_heuristic()

    def get_heap_list(self):
        if self.args.all:
            threads = None
        else:
            threads = [gdb.selected_thread()]
        heap_list = []
        with ContextManager.threads(threads) as threads:
            for thread in threads:
                heap = self.get_heap()
                if heap:
                    heap_list.append((thread.num, heap))
        return heap_list

    def get_list(self, head, alignment, read_next, is_valid=None):
        nodes = []
        cur = head
        while cur:
            if cur in nodes:
                return nodes, "{:#x} (loop detected)".format(cur)
            if cur % alignment or not is_valid_addr(cur):
                return nodes, "{:#x} (corrupted)".format(cur)
            if is_valid is not None and not is_valid(cur):
                return nodes, "{:#x} (corrupted: size_class or heap mismatch)".format(cur)
            nodes.append(cur)
            cur = read_next(cur)
        return nodes, None

    def dump_freelist(self, title, head, num=None):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")

        self.out.append(title)
        cur = head
        seen = set()
        while cur:
            if cur in seen:
                self.out.append(" -> {:s}".format(Color.colorify("{:#x} (loop detected)".format(cur), corrupted_msg_color)))
                return
            seen.add(cur)
            next_cur = read_int_from_memory(cur, safe=True)
            if next_cur is None:
                self.out.append(" -> {:s}".format(Color.colorify("{:#x} (corrupted)".format(cur), corrupted_msg_color)))
                return
            self.out.append(" -> {:s}".format(Color.colorify_hex(cur, freed_address_color)))
            cur = next_cur
        if num is None or num == len(seen):
            self.out.append(" -> 0x0 (num: {:#x})".format(len(seen)))
        else:
            self.out.append(" -> 0x0 (num: {:#x}, expected: {:#x})".format(len(seen), num))
        return

    def dump_error(self, error):
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        if error:
            self.out.append(" -> {:s}".format(Color.colorify(error, corrupted_msg_color)))
        return

    def dump_span_v1(self, addr):
        span = self.read_span_v1(addr)
        start = addr + self.V1_SPAN_HEADER_SIZE
        fmt = "span @{:#x} (blocks: {:#x}-{:#x}, used_count: {:#x}, free_list_limit: {:#x}, block_count: {:#x})"
        self.out.append(fmt.format(
            addr, start, start + span.block_size * span.block_count, span.used_count, span.free_list_limit, span.block_count,
        ))
        if span.free_list or self.args.verbose:
            self.dump_freelist("free_list:", span.free_list)
        if span.free_list_deferred == (1 << runtime.current_arch.ptrsize * 8) - 1:
            self.out.append("free_list_deferred: (locked by another thread)")
        elif span.free_list_deferred or self.args.verbose:
            self.dump_freelist("free_list_deferred:", span.free_list_deferred, span.list_size)
        return

    def dump_spans_v1(self, title, spans):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(title)
        for addr in spans:
            # the spans are elements of an array, so a corrupted one does not hide the others
            if addr % self.V1_SPAN_SIZE or not is_valid_addr(addr):
                self.dump_error("{:#x} (corrupted)".format(addr))
                continue
            span = self.read_span_v1(addr)
            self.out.append(" -> span @{:s} (size_class: {:#x}, span_count: {:#x})".format(
                Color.colorify_hex(addr, freed_address_color), span.size_class, span.span_count,
            ))
        return

    def dump_heap_v1(self, heap):
        ptrsize = runtime.current_arch.ptrsize
        offset_span_cache = ptrsize * (1 + self.V1_SIZE_CLASS_COUNT * 3)
        offset_span_free_deferred = offset_span_cache + ptrsize * (1 + heap.max_cache)
        offset_span_reserve = offset_span_free_deferred + ptrsize * 2
        offset_span_large_cache = offset_span_free_deferred + ptrsize * 7 + 0x10

        self.out.append("version: {:s}, owner_thread: {:#x}, id: {:#x}, finalize: {:#x}, full_span_count: {:#x}".format(
            heap.version, heap.owner_thread, heap.id, heap.finalize, heap.full_span_count,
        ))
        for cl, (free_list, partial_span, cache) in enumerate(heap.size_class):
            if not self.args.verbose and not (free_list or partial_span or cache):
                continue
            if cl < 0x41:
                size = max(cl, 1) * 0x10
            else:
                size = 0x400 + (cl - 0x40) * 0x200
            self.out.append(titlify("size_class[{:#x}] (size: {:#x}) @ {:#x}".format(
                cl, size, heap.addr + ptrsize * (1 + cl * 3),
            )))
            self.dump_freelist("free_list:", free_list)
            nodes, error = self.get_list(
                partial_span, self.V1_SPAN_SIZE, lambda x: self.read_span_v1(x).next,
                lambda x, cl=cl: (self.read_span_v1(x).size_class, self.read_span_v1(x).heap) == (cl, heap.addr),
            )
            for addr in nodes:
                self.dump_span_v1(addr)
            self.dump_error(error)
            if cache or self.args.verbose:
                self.out.append("cache: {:#x}".format(cache))

        count, spans = heap.span_cache
        if count or self.args.verbose:
            self.out.append(titlify("span_cache @ {:#x}".format(heap.addr + offset_span_cache)))
            self.dump_spans_v1("span (count: {:#x}):".format(count), spans[:count])
        for i, (count, spans) in enumerate(heap.span_large_cache):
            if not self.args.verbose and not count:
                continue
            self.out.append(titlify("span_large_cache[{:#x}] (span_count: {:#x}) @ {:#x}".format(
                i, i + 2, heap.addr + offset_span_large_cache + ptrsize * (1 + heap.max_large_cache) * i,
            )))
            self.dump_spans_v1("span (count: {:#x}):".format(count), spans[:count])

        if heap.span_free_deferred or self.args.verbose:
            self.out.append(titlify("span_free_deferred @ {:#x}".format(heap.addr + offset_span_free_deferred)))
            nodes, error = self.get_list(heap.span_free_deferred, self.V1_SPAN_SIZE, lambda x: self.read_span_v1(x).free_list)
            self.dump_spans_v1("span_free_deferred:", nodes)
            self.dump_error(error)
        if heap.span_reserve or self.args.verbose:
            self.out.append(titlify("span_reserve @ {:#x}".format(heap.addr + offset_span_reserve)))
            self.out.append("span_reserve: {:#x} (spans_reserved: {:#x}, span_reserve_master: {:#x})".format(
                heap.span_reserve, heap.spans_reserved, heap.span_reserve_master,
            ))
        return

    def dump_page_v2(self, addr):
        page = self.read_page_v2(addr)
        start = addr + self.V2_PAGE_HEADER_SIZE
        fmt = "page @{:#x} (blocks: {:#x}-{:#x}, block_used: {:#x}, block_initialized: {:#x}, block_count: {:#x})"
        self.out.append(fmt.format(
            addr, start, start + page.block_size * page.block_count, page.block_used, page.block_initialized, page.block_count,
        ))
        if page.local_free or self.args.verbose:
            self.dump_freelist("local_free:", page.local_free, page.local_free_count)
        index, count = page.thread_free & 0xffff_ffff, page.thread_free >> 32
        if count or self.args.verbose:
            if count:
                head = start + page.block_size * index
            else:
                head = 0
            self.dump_freelist("thread_free (head: {:#x}):".format(index), head, count)
        return

    def dump_heap_v2(self, heap):
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        corrupted_msg_color = Config.get("theme.heap_corrupted_msg")
        ptrsize = runtime.current_arch.ptrsize

        self.out.append("version: {:s}, owner_thread: {:#x}, id: {:#x}, finalize: {:#x}".format(
            heap.version, heap.owner_thread, heap.id, heap.finalize,
        ))
        for cl in range(self.V2_SIZE_CLASS_COUNT):
            local_free, page_available = heap.local_free[cl], heap.page_available[cl]
            if not self.args.verbose and not (local_free or page_available):
                continue
            self.out.append(titlify("size_class[{:#x}] (size: {:#x}) @ {:#x}".format(
                cl, self.v2_class_to_size[cl], heap.addr + ptrsize * (1 + cl),
            )))
            self.dump_freelist("local_free:", local_free)
            nodes, error = self.get_list(
                page_available, 0x10000, lambda x: self.read_page_v2(x).next,
                lambda x, cl=cl: (self.read_page_v2(x).size_class, self.read_page_v2(x).heap) == (cl, heap.addr),
            )
            for addr in nodes:
                self.dump_page_v2(addr)
            self.dump_error(error)

        for i, (name, page_size) in enumerate(self.V2_PAGE_TYPES):
            span_used = heap.span_used[i]
            if page_size is None:
                # huge blocks are linked only to first class heaps
                if span_used or self.args.verbose:
                    self.out.append(titlify("page_type[{:#x}] {:s}".format(i, name)))
                    nodes, error = self.get_list(span_used, self.V2_SPAN_SIZE, lambda x: self.read_span_v2(x).next)
                    self.out.append("span_used:")
                    for addr in nodes:
                        span = self.read_span_v2(addr)
                        self.out.append(" -> span @{:#x} (size: {:#x})".format(addr, span.page_size * span.page_count))
                    self.dump_error(error)
                continue
            page_free, thread_free, span_partial = heap.page_free[i], heap.thread_free[i], heap.span_partial[i]
            if not self.args.verbose and not (page_free or thread_free or span_partial or span_used):
                continue
            self.out.append(titlify("page_type[{:#x}] {:s} (page_size: {:#x})".format(i, name, page_size)))
            self.out.append("page_free (commit_count: {:#x}):".format(heap.page_free_commit_count[i]))
            nodes, error = self.get_list(page_free, 0x10000, lambda x: self.read_page_v2(x).next)
            for addr in nodes:
                self.out.append(" -> page @{:s}".format(Color.colorify_hex(addr, freed_address_color)))
            self.dump_error(error)
            self.dump_freelist("thread_free:", thread_free)
            if not span_partial:
                self.out.append("span_partial: 0x0")
            elif span_partial % self.V2_SPAN_SIZE or not is_valid_addr(span_partial):
                msg = Color.colorify("{:#x} (corrupted)".format(span_partial), corrupted_msg_color)
                self.out.append("span_partial: {:s}".format(msg))
            else:
                span = self.read_span_v2(span_partial)
                self.out.append("span_partial: {:#x} (page_initialized: {:#x}, page_count: {:#x})".format(
                    span_partial, span.page_initialized, span.page_count,
                ))
            self.out.append("span_used:")
            nodes, error = self.get_list(span_used, self.V2_SPAN_SIZE, lambda x: self.read_span_v2(x).next)
            for addr in nodes:
                self.out.append(" -> span @{:#x}".format(addr))
            self.dump_error(error)
        return

    def dump_heap(self, thread_num, heap):
        self.out.append(titlify("heap @ {:#x} (Thread Id:{:d})".format(heap.addr, thread_num), color="bold", msg_color="bold"))
        if heap.version.startswith("v1"):
            self.dump_heap_v1(heap)
        else:
            self.dump_heap_v2(heap)
        return

    @Decorator.parse_args
    @Decorator.only_if_gdb_running
    @Decorator.exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @Decorator.exclude_specific_arch(arch=("x86_16", "ARM32M"))
    def do_invoke(self, args):
        if args.heap is not None:
            heap = self.read_heap(args.heap) or self.read_heap(args.heap, strict=False)
            if heap is None:
                if is_valid_addr(args.heap):
                    err("Failed to parse heap_t at {:#x}".format(args.heap))
                else:
                    err("Cannot read heap_t at {:#x}".format(args.heap))
                return
            heap_list = [(gdb.selected_thread().num, heap)]
        else:
            try:
                heap_list = self.get_heap_list()
            except gdb.error:
                err("Cannot read heap_t")
                return
            if not heap_list:
                err("Could not find heap_t")
                return

        self.out = []
        for thread_num, heap in heap_list:
            try:
                self.dump_heap(thread_num, heap)
            except gdb.error:
                self.err_add_out("Cannot read heap_t at {:#x}".format(heap.addr))
        self.print_output()
        return
