"""GEF heap support classes (Phase 2 extraction).

Non-command helpers extracted from the monolithic gef.py:

- `GlibcHeapBinsDump` (gef.py L25604): pretty-printing helpers for glibc heap
  bins (tcache, fastbins, regular bins). Mixed into `GlibcHeapBinsCommand`,
  so `self.out` / `self.info_add_out` are provided by `BufferingOutput` at
  the command level; they remain unresolved attribute lookups here.
- `uClibcNgHeap` (gef.py L138836): uClibc-ng heap support with the nested
  `uClibcChunk` class.

Reads of the mutable global `current_arch` go through `runtime.current_arch`.
"""
import gdb

from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.color import Color, err, titlify
from gef.core.config import Config
from gef.core.memory import is_valid_addr, read_int_from_memory
from gef.core.process import (
    ProcessMap,
    get_pagesize,
    is_alpha,
    is_arc32,
    is_arc64,
    is_arm64,
    is_cris,
    is_or1k,
    is_sparc64,
)
from gef.core.symbols import Symbol
from gef.core.types import GlibcHeap
from gef.core.utils import get_libc_version


class GlibcHeapBinsDump:
    """Manage glibc heap bins dumper."""

    # Corrupt heaps can form an acyclic chain through readable memory. Cycle
    # detection alone cannot bound debugger work or output in that case.
    MAX_BIN_NODES = 4096

    @staticmethod
    def _truncated_walk_message(limit):
        return " [Traversal truncated after {:d} chunks] [Corrupted]".format(limit)

    def print_tcache(self, arena, verbose=False, index_filter=None):
        """Pretty-print tcache bins for the given arena, detecting loops and chunk corruption."""
        if get_libc_version() < (2, 26):
            return

        self.out.append(titlify("tcache (&tcache_perthread_struct: {:#x})".format(
            arena.tcache_perthread_struct,
        )))

        corrupted_msg_color = Config.get_gef_setting("theme.heap_corrupted_msg")
        nb_chunk = 0
        for i in range(arena.TCACHE_MAX_BINS()):
            # index filter
            if index_filter is not None:
                if i != index_filter:
                    continue

            chunk = arena.get_tcachebins_i(i)
            chunks = []
            m = []

            # Only print the entry if there are valid chunks. Don't trust count
            while True:
                if chunk is None:
                    break
                try:
                    m.append(" -> {!s}".format(chunk))
                    if chunk.address in chunks:
                        m.append(Color.colorify(
                            " -> {:#x} [Loop detected]".format(chunk.address),
                            corrupted_msg_color,
                        ))
                        break

                    chunks.append(chunk.address)
                    nb_chunk += 1

                    next_chunk = chunk.get_fwd_ptr(True)
                    if next_chunk == 0 or next_chunk is None:
                        break

                    chunk = GlibcHeap.GlibcChunk(arena, next_chunk)
                except gdb.MemoryError:
                    m.append(Color.colorify(
                        " -> {:#x} [Corrupted chunk]".format(chunk.address),
                        corrupted_msg_color,
                    ))
                    break

            if m or verbose:
                count = arena.tcachebins_i_count(i)
                bins_addr = ProcessMap.lookup_address(arena.addrof_tcachebins_i(i))
                fd = ProcessMap.lookup_address(read_int_from_memory(bins_addr.value))
                if "size" in GlibcHeap.get_binsize_table()["tcache"][i]:
                    size = GlibcHeap.get_binsize_table()["tcache"][i]["size"]
                    self.out.append("tcachebins[idx={:d}, size={:#x}, @{!s}]: fd={!s} count={:d}".format(
                        i, size, bins_addr, fd, count,
                    ))
                else:
                    size_min = GlibcHeap.get_binsize_table()["tcache"][i]["size_min"]
                    size_max = GlibcHeap.get_binsize_table()["tcache"][i]["size_max"]
                    self.out.append("tcachebins[idx={:d}, size={:#x}-{:#x}, @{!s}]: fd={!s} count={:d}".format(
                        i, size_min, size_max, bins_addr, fd, count,
                    ))
                if m:
                    self.out.extend(m)

        self.info_add_out("Found {:d} valid chunks in tcache".format(nb_chunk))
        return

    def print_fastbin(self, arena, verbose=False, index_filter=None):
        """Pretty-print fastbin lists for the given arena, checking for loops and incorrect indices."""
        if get_libc_version() >= (2, 43):
            self.info_add_out("No fastbins in this version of libc")
            return

        def fastbin_index(sz):
            sz &= 0xffff_ffff
            return (sz >> 4) - 2 if SIZE_SZ == 8 else (sz >> 3) - 2

        SIZE_SZ = runtime.current_arch.ptrsize
        MALLOC_ALIGN_MASK = GlibcHeap.HeapInfo.MALLOC_ALIGNMENT() - 1
        MAX_FAST_SIZE = 80 * SIZE_SZ // 4
        NFASTBINS = fastbin_index(
            (MAX_FAST_SIZE + SIZE_SZ + MALLOC_ALIGN_MASK) & ~MALLOC_ALIGN_MASK
        ) + 1

        self.out.append(titlify("fastbins"))
        corrupted_msg_color = Config.get_gef_setting("theme.heap_corrupted_msg")

        nb_chunk = 0
        for i in range(NFASTBINS):
            # index filter
            if index_filter is not None:
                if i != index_filter:
                    continue

            chunk = arena.get_fastbins_i(i)
            chunk_addresses = set()
            m = []

            while True:
                if chunk is None:
                    break

                if len(chunk_addresses) >= self.MAX_BIN_NODES:
                    m.append(Color.colorify(
                        self._truncated_walk_message(self.MAX_BIN_NODES),
                        corrupted_msg_color,
                    ))
                    break

                try:
                    m.append(" -> {!s}".format(chunk))
                    if chunk.address in chunk_addresses:
                        m.append(Color.colorify(
                            " -> {:#x} [Loop detected]".format(chunk.chunk_base_address),
                            corrupted_msg_color,
                        ))
                        break

                    if fastbin_index(chunk.get_chunk_size()) != i:
                        m.append(Color.colorify("[Incorrect fastbin_index]", corrupted_msg_color))

                    chunk_addresses.add(chunk.address)
                    nb_chunk += 1

                    next_chunk = chunk.get_fwd_ptr(True)
                    if next_chunk == 0 or next_chunk is None:
                        break

                    chunk = GlibcHeap.GlibcChunk(arena, next_chunk, from_base=True)
                except gdb.MemoryError:
                    m.append(Color.colorify(
                        " -> {:#x} [Corrupted chunk]".format(chunk.chunk_base_address),
                        corrupted_msg_color,
                    ))
                    break

            if m or verbose:
                bin_table = GlibcHeap.get_binsize_table()["fastbins"]
                bins_addr = ProcessMap.lookup(arena.addrof_fastbins_i(i))
                fd = ProcessMap.lookup(read_int_from_memory(bins_addr.value))
                if i in bin_table:
                    self.out.append("fastbins[idx={:d}, size={:#x}, @{!s}]: fd={!s}".format(
                        i, bin_table[i]["size"], bins_addr, fd,
                    ))
                else:
                    self.out.append("fastbins[idx={:d}, @{!s}]: fd={!s}".format(i, bins_addr, fd))
                if m:
                    self.out.extend(m)

        self.info_add_out("Found {:d} valid chunks in fastbins".format(nb_chunk))
        return

    def pprint_bin(self, arena, index, bin_name, verbose=False):
        """Pretty-print the contents of a heap bin, following forward and backward links
        and checking for corruption."""
        fw, bk = arena.get_bins_i(index)

        if bk == 0 and fw == 0:
            self.warn_add_out("{:s}[idx={:d}]: Invalid backward and forward bin pointers(fd==bk==NULL)".format(
                bin_name, index,
            ))
            return 0

        bins_addr = arena.addrof_bins_i(index)
        head = bins_addr - runtime.current_arch.ptrsize * 2
        if fw == head and bk == head and not verbose:
            return 0

        bin_table = GlibcHeap.get_binsize_table()[bin_name]
        if index not in bin_table:
            return 0

        bin_info = bin_table[index]
        if "size" in bin_info:
            size_str = "{:#x}".format(bin_info["size"])
        elif "size_min" in bin_info and "size_max" in bin_info:
            size_str = "{:#x}-{:#x}".format(bin_info["size_min"], bin_info["size_max"])
        elif "size_min" in bin_info:
            size_str = "{:#x}-".format(bin_info["size_min"])
        else:
            size_str = "any"

        corrupted_msg_color = Config.get_gef_setting("theme.heap_corrupted_msg")
        corrupted = (fw == head) != (bk == head)

        # follow the link backward
        mb = []
        seen_bk = set()
        nb_chunk = 0
        while bk != head:
            if len(seen_bk) >= self.MAX_BIN_NODES:
                mb.append(Color.colorify(
                    self._truncated_walk_message(self.MAX_BIN_NODES),
                    corrupted_msg_color,
                ))
                corrupted = True
                break
            chunk = GlibcHeap.GlibcChunk(arena, bk, from_base=True)
            if chunk.address in seen_bk:
                mb.append(Color.colorify(
                    " -> {:#x} [Loop detected]".format(chunk.chunk_base_address),
                    corrupted_msg_color,
                ))
                corrupted = True
                break
            seen_bk.add(chunk.address)
            try:
                if chunk.fwd is None or chunk.bck is None:
                    raise gdb.MemoryError("Cannot access the links")
                mb.append(" -> {!s}".format(chunk))
                if bin_name == "large_bins":
                    fd_nextsize = chunk.fd_nextsize
                    bk_nextsize = chunk.bk_nextsize
                    if bool(fd_nextsize) != bool(bk_nextsize):
                        mb[-1] += Color.colorify(" [Corrupted nextsize links]", corrupted_msg_color)
                    elif fd_nextsize and bk_nextsize:
                        try:
                            if not is_valid_addr(fd_nextsize) or not is_valid_addr(bk_nextsize):
                                raise gdb.MemoryError("Cannot access nextsize links")
                            fd_chunk = GlibcHeap.GlibcChunk(arena, fd_nextsize, from_base=True)
                            bk_chunk = GlibcHeap.GlibcChunk(arena, bk_nextsize, from_base=True)
                            if (
                                fd_chunk.bk_nextsize != chunk.chunk_base_address
                                or bk_chunk.fd_nextsize != chunk.chunk_base_address
                            ):
                                raise gdb.MemoryError("Invalid nextsize links")
                        except gdb.MemoryError:
                            mb[-1] += Color.colorify(" [Corrupted nextsize links]", corrupted_msg_color)
            except gdb.MemoryError:
                mb.append(Color.colorify(
                    " -> {:#x} [Corrupted chunk]".format(chunk.chunk_base_address),
                    corrupted_msg_color,
                ))
                corrupted = True
                break
            bk = chunk.bck
            nb_chunk += 1

        if corrupted:
            # follow the link forward
            mf = []
            seen_fw = set()
            while fw != head:
                if len(seen_fw) >= self.MAX_BIN_NODES:
                    mf.append(Color.colorify(
                        self._truncated_walk_message(self.MAX_BIN_NODES),
                        corrupted_msg_color,
                    ))
                    break
                chunk = GlibcHeap.GlibcChunk(arena, fw, from_base=True)
                if chunk.address in seen_bk:
                    break
                if chunk.address in seen_fw:
                    mf.append(Color.colorify(
                        " -> {:#x} [Loop detected]".format(chunk.chunk_base_address),
                        corrupted_msg_color,
                    ))
                    break
                seen_fw.add(chunk.address)
                try:
                    if chunk.fwd is None or chunk.bck is None:
                        raise gdb.MemoryError("Cannot access the links")
                    mf.append(" -> {!s}".format(chunk))
                except gdb.MemoryError:
                    mf.append(Color.colorify(
                        " -> {:#x} [Corrupted chunk]".format(chunk.chunk_base_address),
                        corrupted_msg_color,
                    ))
                    break
                fw = chunk.fwd

        # concat
        fw, bk = arena.get_bins_i(index)
        m = []
        m.append("{:s}[idx={:d}, size={:s}, @{!s}]: fd={!s}, bk={!s}".format(
            bin_name, index, size_str,
            ProcessMap.lookup(bins_addr),
            ProcessMap.lookup(fw),
            ProcessMap.lookup(bk),
        ))
        if (fw == head) != (bk == head):
            m[-1] += Color.colorify(" [Corrupted]", corrupted_msg_color)
        if corrupted and mf:
            m += mf
        m += mb[::-1]

        self.out.extend(m)
        return nb_chunk

    def dump_indexed_bins(self, args, bin_name, bin_indices):
        arena = GlibcHeap.get_arena(args.arena_addr)
        if arena is None:
            err("No valid arena")
            return
        if arena.heap_base is None or not is_valid_addr(arena.heap_base):
            err("Heap is not initialized")
            return

        arenas = GlibcHeap.get_all_arenas() if args.all else [arena]
        title = bin_name.replace("_", " ")
        self.out = []
        for arena in arenas:
            self.out.append(titlify("arena: {:s}".format(
                Symbol.format(arena.addr, show_address=True, nocolor=True)),
                color="bold", msg_color="bold",
            ))
            self.out.append(titlify(title))
            bins = {}
            for i in bin_indices:
                if args.index_filter is not None and i != args.index_filter:
                    continue
                nb_chunk = self.pprint_bin(arena, i, bin_name, args.verbose)
                if nb_chunk > 0:
                    bins[i] = nb_chunk
            self.info_add_out("Found {:d} valid chunks in {:d} {:s} (when traced from `bk`)".format(
                sum(bins.values()), len(bins), title,
            ))
        self.print_output(check_terminal_size=True)
        return


class uClibcNgHeap:
    """Manage uClibc heap-specific settings."""

    class uClibcChunk:
        """uClibc chunk class."""

        def __init__(self, addr, from_base=False):
            self.ptrsize = runtime.current_arch.ptrsize
            if from_base:
                self.chunk_base_address = addr
                self.address = addr + 2 * self.ptrsize
            else:
                self.chunk_base_address = AddressUtil.normalize_address(addr - 2 * self.ptrsize)
                self.address = addr

            self.size_addr = AddressUtil.normalize_address(self.address - self.ptrsize)
            return

        def get_chunk_size(self):
            return read_int_from_memory(self.size_addr) & (~0x03)

        @property
        def size(self):
            return self.get_chunk_size()

        # if freed functions
        def get_fwd_ptr(self, safe_linking=False):
            value = read_int_from_memory(self.address, safe=True)
            if value is None:
                return None
            if not safe_linking:
                return value
            return value ^ (self.address >> uClibcNgHeap.get_page_shift())

        @property
        def fwd(self):
            return self.get_fwd_ptr(False)

        fd = fwd # for compat

        def get_bkw_ptr(self):
            return read_int_from_memory(self.address + self.ptrsize)

        @property
        def bck(self):
            return self.get_bkw_ptr()

        bk = bck # for compat
        # endif freed functions

        def has_p_bit(self):
            return read_int_from_memory(self.size_addr) & 0x01

        def has_m_bit(self):
            return read_int_from_memory(self.size_addr) & 0x02

        def get_prev_chunk_size(self):
            return read_int_from_memory(self.chunk_base_address)

        def flags_as_string(self):
            flags = []
            if self.has_p_bit():
                flags.append(Color.colorify("PREV_INUSE", Config.get_gef_setting("theme.heap_chunk_flag_prev_inuse")))
            if self.has_m_bit():
                flags.append(Color.colorify("IS_MMAPPED", Config.get_gef_setting("theme.heap_chunk_flag_is_mmapped")))
            return "|".join(flags)

        def to_str(self, is_fastbin=False, safe_linking=False, is_used=False, is_top=False):
            chunk_c = Color.colorify("Chunk", Config.get_gef_setting("theme.heap_chunk_label"))
            size_c = Color.colorify_hex(self.get_chunk_size(), Config.get_gef_setting("theme.heap_chunk_size"))
            if is_used:
                address_color = Config.get_gef_setting("theme.heap_chunk_address_used")
            else:
                address_color = Config.get_gef_setting("theme.heap_chunk_address_freed")
            base_c = Color.colorify_hex(self.chunk_base_address, address_color)
            addr_c = Color.colorify_hex(self.address, address_color)
            flags = self.flags_as_string()

            if is_used or is_top:
                msg = "{:s}(base={:s}, addr={:s}, size={:s}, flags={:s})".format(
                    chunk_c, base_c, addr_c, size_c, flags,
                )
            elif is_fastbin:
                decoded_fd = ProcessMap.lookup(self.get_fwd_ptr(safe_linking))
                fd = self.get_fwd_ptr()
                msg = "{:s}(base={:s}, addr={:s}, size={:s}, flags={:s}, fd={:#x}(={!s}))".format(
                    chunk_c, base_c, addr_c, size_c, flags, fd, decoded_fd,
                )
            else:
                fd = ProcessMap.lookup(self.fd)
                bk = ProcessMap.lookup(self.bk)
                msg = "{:s}(base={:s}, addr={:s}, size={:s}, flags={:s}, fd={!s}, bk={!s})".format(
                    chunk_c, base_c, addr_c, size_c, flags, fd, bk,
                )
            return msg

        def str_detail(self, is_freed):
            msg = ["  Chunk size: {:#x}".format(self.get_chunk_size())]
            msg.append("  Usable size: {:#x}".format(max(self.get_chunk_size() - 2 * self.ptrsize, 0)))
            if self.has_p_bit():
                msg.append("  Previous chunk size: ??? (PREV_INUSE flag: On)")
            else:
                msg.append("  Previous chunk size: {:#x}".format(self.get_prev_chunk_size()))
            for name, flag in (("PREV_INUSE", self.has_p_bit()), ("IS_MMAPPED", self.has_m_bit())):
                msg.append("  {:s} flag: {:s}".format(
                    name, Color.greenify("On") if flag else Color.redify("Off"),
                ))
            if is_freed:
                msg.append("")
                msg.append("  Forward pointer: {:#x}".format(read_int_from_memory(self.address)))
                msg.append("  Backward pointer: {:#x}".format(self.get_bkw_ptr()))
            return "\n".join(msg)

    @staticmethod
    def get_page_shift():
        if is_alpha() or is_cris() or is_or1k() or is_sparc64():
            return 13
        if is_arm64() or is_arc32() or is_arc64():
            return get_pagesize().bit_length() - 1
        return 12
