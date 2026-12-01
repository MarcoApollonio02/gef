"""GEF kernel commands (category 06-h) extracted from the monolithic gef.py.

Qemu-system/KGDB Cooperation - Linux Allocator: slub/slub-tiny/slab/slob/buddy/
vmalloc free-list dumpers, slab-contains and kmem-cache-alias. Auto-discovered
by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import itertools
import re
import struct

import gdb

from gef.commands.base import (
    BufferingOutput,
    GenericCommand,
    only_if_gdb_running,
    only_if_in_kernel_or_kpti_disabled,
    only_if_specific_arch,
    only_if_specific_gdb_mode,
    parse_args,
    register_command,
)
from gef.core import runtime
from gef.core.address import AddressUtil
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, titlify, warn
from gef.core.config import Config
from gef.core.display import ProgressBar
from gef.core.kernel import (
    AddrMap,
    Kernel,
    KernelListHead,
    KernelPage,
    KernelPerCpu,
    KernelRBTree,
    KernelResourceLayout,
    KernelSlab,
    KernelSlabContains,
    KernelSlabVirtual,
    KernelSlub,
    KernelSlubTiny,
    KernelTask,
    Ksym,
)
from gef.core.memory import (
    hexdump,
    is_double_link_list,
    is_valid_addr,
    is_valid_addr_addr,
    read_cstring_from_memory,
    read_int8_from_memory,
    read_int32_from_memory,
    read_int_from_memory,
    read_memory,
)
from gef.core.pagewalk import KernelAddressHeuristicFinder, PageMap
from gef.core.process import (
    get_pagesize,
    get_pagesize_mask_high,
    get_pagesize_mask_low,
    is_32bit,
    is_64bit,
    is_arm,
    is_arm32,
    is_arm64,
    is_in_kernel,
    is_kgdb,
    is_loongarch64,
    is_mips,
    is_ppc,
    is_ppc64,
    is_qemu_system,
    is_riscv,
    is_s390x,
    is_sparc32,
    is_x86,
    is_x86_64,
)
from gef.core.registers import to_unsigned_long
from gef.core.symbols import Symbol
from gef.core.utils import (
    GefUtil,
    align,
    align_to_ptrsize,
    byteswap,
    slice_unpack,
    u2i,
)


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
class SlubDumpCommand(GenericCommand, BufferingOutput, SlabDumpCommandMixin):
    """Dump SLUB free-list reachable from slab_caches."""

    _cmdline_ = "slub-dump"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-hs", "--help-for-slab-virtual", action="store_true",
                        help="show ASCII diagram for CONFIG_SLAB_VIRTUAL=y.")
    parser.add_argument("cache_name", metavar="SLUB_CACHE_NAME", nargs="*",
                        help="filter by specific slub cache name.")
    parser.add_argument("-l", "--list", action="store_true", help="list all slub cache names.")
    parser.add_argument("-L", "--list-no-sort", action="store_true", help="list all slub cache names without sort.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("--cpu", type=int, help="filter by specific cpu.")
    parser.add_argument("-R", "--reverse-walk", action="store_true", help="reverse order walk for slab_caches->list_head.")
    parser.add_argument("-s", "--simple", action="store_true", help="skip displaying layout and freelist.")
    parser.add_argument("-v", "--verbose", "--partial", action="store_true",
                        help="kernel < 7.0: dump partial pages too. kernel >= 7.0: ignored.")
    parser.add_argument("-vv", "--vverbose", "--node", action="store_true",
                        help="kernel < 7.0: dump partial pages and node pages too. kernel >= 7.0: ignored.")
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--only-partial", action="store_true",
                       help="kernel < 7.0: dump only partial pages. kernel >= 7.0: ignored.")
    group.add_argument("--only-node", action="store_true",
                       help="kernel < 7.0: dump only node pages. kernel >= 7.0: ignored.")
    parser.add_argument("--skip-sheaf", action="store_true", help="skip dumping cpu_sheaves / slab_sheaf path (6.18+).")
    parser.add_argument("--hexdump-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="hexdump `used chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--hexdump-freed", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="hexdump `unused (freed) chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--telescope-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="telescope `used chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--telescope-freed", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="telescope `unused (freed) chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--slub-debug-y", action="store_true",
                        help="assumes `CONFIG_SLUB_DEBUG=y` and dumps kmem_cache_node->full slabs.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cached offset.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    parser.add_argument("--tlbflush-queue", action="store_true",
                        help="dump `slub_tlbflush_queue` (x86-64 only && CONFIG_SLAB_VIRTUAL=y).")
    parser.add_argument("--skip-page2virt", action="store_true",
                        help="[FOR DEVELOPER] used internally in gef, please don't use it.")
    parser.add_argument("--no-xor", action="store_true",
                        help="[FOR DEVELOPER] skip xor to chunk->next when `kmem_cache.random` is falsely detected.")
    parser.add_argument("--no-byte-swap", action="store_true", default=None,
                        help="[FOR DEVELOPER] skip byteswap to chunk->next when `kmem_cache.random` is falsely detected.")
    parser.add_argument("--offset-random", type=AddressUtil.parse_address,
                        help="[FOR DEVELOPER] user-specified offsetof(kmem_cache, random) when "
                             "`kmem_cache.random` is falsely detected.")
    parser.add_argument("--offset-node", type=AddressUtil.parse_address,
                        help="[FOR DEVELOPER] user-specified offsetof(kmem_cache, "
                             "node/per_node[0].node) when node is falsely detected.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} kmalloc-256             # <7.0: active pages; 7.0+: cpu sheaves and node slabs",
        "{0:s} kmalloc-256 --cpu 1     # dump kmalloc-256 from cpu 1",
        "{0:s} kmalloc-256 --partial   # <7.0 only: show active pages and partial pages",
        "{0:s} kmalloc-256 --node      # <7.0 only: show active pages, partial pages and node pages",
        "{0:s} --list                  # list slub cache names",
        "{0:s} -vv --offset-node 0xc8  # user specified offsetof(kmem_cache, node)",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified SLUB structure:",
        "",
        "                         +-kmem_cache----------+         +-kmem_cache--+   +-kmem_cache--+",
        "                         | cpu_slab (~6.19)    |---+     | cpu_slab    |   | cpu_slab    |",
        "                         | cpu_sheaves (6.18~) |---|-+   | cpu_sheaves |   | cpu_sheaves |",
        "                         | flags               |   | |   | flags       |   | flags       |",
        "                         | size                |   | |   | size        |   | size        |",
        "                         | object_size         |   | |   | object_size |   | object_size |",
        "                         | offset              |   | |   | offset      |   | offset      |",
        "       +-slab_caches-+   | name                |   | |   | name        |   | name        |",
        " ...<->| list_head   |<->| list_head           |<------->| list_head   |<->| list_head   |<-> ...",
        "       +-------------+   | random              |   | |   | random      |   | random      |",
        "                         | node[] (~7.0)       |-+ | |   | node[]      |   | node[]      |",
        "                         | per_node[] (7.1~)   | | | |   +-------------+   +-------------+",
        "  +----------------------|   [0].barn          | | | |",
        "  |                      |   [0].node          |-+ | |",
        "  |                      +---------------------+ | | |",
        "  |                                              | | |",
        "  |                                              | | |     [sheaf/barn (the fastest path)]",
        "  |  +-------------------------------------------+ | |                     +-->+-slab_sheaf-+",
        "  |  |  +------------------------------------------+ |                     |   | barn_list  |",
        "  |  |  |                               +------------+                     |   | size       |",
        "  |  |  |     +-__per_cpu_offset-+      |                                  |   | objects[]  |",
        "  |  |  +-----| cpu0_offset      |------+------->+-slub_percpu_sheaves-+   |   |  ptr       |->chunk",
        "  |  |  |     | cpu1_offset      |               | main                |---+   |  ptr       |->chunk",
        "  |  |  |     | cpu2_offset      |               | spare               |-->... |  ...       |",
        "  |  |  |     | ...              |               +---------------------+       +------------+",
        "  |  |  |     +------------------+",
        "  |  |  |                                                  [active page freelist (fast path)]",
        "  |  |  |                                                    +-chunk---+  +-chunk---+",
        "  |  |  |                                                    | ^       |  | ^       |",
        "  |  |  |                                                    | |offset |  | |offset |",
        "  |  |  |                                                    | v       |  | v       |",
        "  |  |  |                  +-------------------------------->| next    |->| next    |->NULL",
        "  |  |  v (~6.19)          |                                 +---------+  +---------+",
        "  |  | +-kmem_cache_cpu-+  |",
        "  |  | | freelist       |--+                               [active page freelist (slow path)]",
        "  |  | | page/slab      |---->+-page/slab(active)--+         +-chunk---+  +-chunk---+",
        "  |  | | partial        |--+  | freelist           |----+    | ^       |  | ^       |",
        "  |  | +----------------+  |  |                    |    |    | |offset |  | |offset |",
        "  |  |                     |  +--------------------+    |    | v       |  | v       |",
        "  |  |                     |                            +--->| next    |->| next    |->NULL",
        "  |  |                     |                                 +---------+  +---------+",
        "  |  |                     |",
        "  |  |                     |                               [partial page freelist]",
        "  |  |                     +->+-page/slab(partial)-+         +-chunk---+  +-chunk---+",
        "  |  |                        | freelist           |----+    | ^       |  | ^       |",
        "  |  |                        | next               |--+ |    | |offset |  | |offset |",
        "  |  |                        +--------------------+  | |    | v       |  | v       |",
        "  |  |                                                | +--->| next    |->| next    |->NULL",
        "  |  |                          +---------------------+      +---------+  +---------+",
        "  |  |                          |",
        "  |  |                          v",
        "  |  +-+                       ...",
        "  |    |                                                    [numa node partial page freelist]",
        "  |    v                      +-page/slab(numa-node)+         +-chunk---+  +-chunk---+",
        "  |   +-kmem_cache_node-+     | freelist            |----+    | ^       |  | ^       |",
        "  |   | partial         |---->| next                |--+ |    | |offset |  | |offset |",
        "  |   | (full)          |     +---------------------+  | |    | v       |  | v       |",
        "  +---| barn (6.18~7.0) |                              | +--->| next    |->| next    |->NULL",
        "  |   +-----------------+  +---------------------------+      +---------+  +---------+",
        "  |   | ...             |  |",
        "  |   |                 |  |                                [numa node partial page freelist]",
        "  |   +-----------------+  |  +-page/slab(numa-node)+         +-chunk---+  +-chunk---+",
        "  |                        |  | freelist            |----+    | ^       |  | ^       |",
        "  |                        +->| next                |--+ |    | |offset |  | |offset |",
        "  |                           +---------------------+  | |    | v       |  | v       |",
        "  |                                                    | +--->| next    |->| next    |->NULL",
        "  |                        +---------------------------+      +---------+  +---------+",
        "  +----+                   |",
        "       |                   v",
        "       |                  ...",
        "       v",
        "      +-node_barn-----+         +-slab_sheaf-+    +-slab_sheaf-+",
        "      | sheaves_full  |<------->| barn_list  |<-->| barn_list  |<-->",
        "      | sheaves_empty |<-->...  | ...        |    | ...        |",
        "      +---------------+         +------------+    +------------+",
        "",
        "* `struct page` has been split into `struct page` and `struct slab` since kernel 5.17.",
        "  The structure name used for SLUB has been changed to `struct slab`.",
        "* If all chunks in certain page (or slab) are in use, they will not be displayed by this command.",
        "  This is because they cannot be reached by parsing from `slab_caches`.",
        "  So use `slab-contains` (if you know the address) or `kvmmap` (if you want to see all slabs even if it takes time).",
        "* `slab_sheaf`/`barn` was introduced in 6.18. In 6.18 and 6.19, it is not used by default, "
        "but used by setting it when calling `kmem_cache_create`.",
        "  `slab_sheaf.objects[]` is a stack that grows downwards and caches freed addresses.",
        "  The top of the stack is represented by `slab_sheaf.size`.",
        "* `kmem_cache_cpu` is removed from 7.0. active/partial slabs no longer exist.",
        "  In kernel >= 7.0, `slab_sheaf`/`barn` is used by most caches,",
        "  and this command dumps `cpu_sheaves` and node slabs by default.",
        "* `--partial`, `--node`, `--only-partial`, and `--only-node` affect only kernel < 7.0.",
        "* To see the CONFIG_SLAB_VIRTUAL ASCII diagram, execute `slub-dump --help-for-slab-virtual`.",
    ])

    _note2_ = [
        "* A mitigation called CONFIG_SLAB_VIRTUAL was proposed in September 2023 to prevent cross-cache attacks.",
        "  This config is not merged into mainline as of May 2025, but is used in KernelCTF@Google Security Research.",
        "* A unique feature of CONFIG_SLAB_VIRTUAL is that in addition to the existing SLUB structure,",
        "  it also has a structure for managing released slab structures.",
        "",
        "Structures in `CONFIG_SLAB_VIRTUAL=y`",
        "- v6.1-based",
        "                                 +---slab----------+    +---slab----------+   +---slab----------+",
        "       (Temporary Lists)         | backing_folio   |    | backing_folio   |   | backing_folio   |",
        "       +-slub_tlbflush_queue-+   | oo              |    | oo              |   | oo              |",
        " ...<->| list_head           |<->| flush_list_elem |<-->| flush_list_elem |<->| flush_list_elem |<->...",
        "       +---------------------+   | slab_list       |    | slab_list       |   | slab_list       |",
        "                                 | slab_cache      |-+  | slab_cache      |   | slab_cache      |",
        "                                 | ...             | |  | ...             |   | ...             |",
        "                                 +-----------------+ |  +-----------------+   +-----------------+",
        "                                                     |",
        "                             +-----------------------+",
        "                             |",
        "                             v",
        "                         +---kmem_cache-------+             +---kmem_cache-------+",
        "                         | cpu_slab           |----+        | cpu_slab           |",
        "                         | flags              |    |        | flags              |",
        "                         | size               |    |        | size               |",
        "                         | object_size        |    |        | object_size        |",
        "                         | offset             |    |        | offset             |",
        "                         | min                |    |        | min                |",
        "                         | oo                 |    |        | oo                 |",
        "                         | freed_slabs_normal |<---------+  | freed_slabs_normal |",
        "                         | freed_slabs_min    |<------+  |  | freed_slabs_min    |",
        "       +-slab_caches-+   | name               |    |  |  |  | name               |",
        " ...<->| list_head   |<->| list_head          |<------|--|->| list_head          |<->...",
        "       +-------------+   | random             |    |  |  |  | random             |",
        "                         | node[]             |-+  |  |  |  | node[]             |",
        "                         +--------------------+ |  |  |  |  +--------------------+",
        "                                                |  |  |  |",
        "    +-------------------------------------------+  |  |  |   +---slab----+   +---slab----+",
        "    |                                              |  |  |   | ...       |   | ...       |",
        "    |    +-----------------------------------------+  |  |   | oo        |   | oo        |",
        "    |    |                                            |  +-->| slab_list |<->| slab_list |<->...",
        "    |    |     +-__per_cpu_offset-+                   |      | ...       |   | ...       |",
        "    |    +-----| ...              |                   |      +-----------+   +-----------+",
        "    |    |     +------------------+                   |",
        "    |    v                                            |      +---slab----+   +---slab----+",
        "    |    +-kmem_cache_cpu-+                           |      | ...       |   | ...       |",
        "    |    | ...            |                           |      | oo        |   | oo        |",
        "    |    +----------------+                           +----->| slab_list |<->| slab_list |<->...",
        "    v                                                        | ...       |   | ...       |",
        "    +-kmem_cache_node-+                                      +-----------+   +-----------+",
        "    | ...             |",
        "    +-----------------+",
        "",
        "",
        "- v6.6-based, v6.12-based",
        "                                 +-virtual_slab-+     +-virtual_slab-+   +-virtual_slab-+",
        "       (Temporary Lists)         | ...          |     | ...          |   | ...          |",
        "       +-slub_tlbflush_queue-+   | slab_cache   |--+  | slab_cache   |   | slab_cache   |",
        " ...<->| list_head           |<->| slab_list    |<-|->| slab_list    |<->| slab_list    |<->...",
        "       +---------------------+   | oo           |  |  | oo           |   | oo           |",
        "                                 | ...          |  |  | ...          |   | ...          |",
        "                                 +--------------+  |  +--------------+   +--------------+",
        "                                                   |",
        "                             +---------------------+",
        "                             |",
        "                             v",
        "                         +-kmem_cache------+             +-kmem_cache------+",
        "                         | cpu_slab        |----+        | cpu_slab        |",
        "                         | flags           |    |        | flags           |",
        "                         | size            |    |        | size            |",
        "                         | object_size     |    |        | object_size     |",
        "                         | offset          |    |        | offset          |",
        "                         | oo              |    |        | oo              |",
        "                         | min             |    |        | min             |",
        "                         | freed_slabs     |<---------+  | freed_slabs     |",
        "                         | freed_slabs_min |<------+  |  | freed_slabs_min |",
        "                         | nr_freed_pages  |    |  |  |  | nr_freed_pages  |",
        "       +-slab_caches-+   | name            |    |  |  |  | name            |",
        " ...<->| list_head   |<->| list_head       |<------|--|->| list_head       |<->...",
        "       +-------------+   | random          |    |  |  |  | random          |",
        "                         | node[]          |-+  |  |  |  | node[]          |",
        "                         +-----------------+ |  |  |  |  +-----------------+",
        "                                             |  |  |  |",
        "    +----------------------------------------+  |  |  |   +-virtual_slab-+   +-virtual_slab-+",
        "    |                                           |  |  |   | ...          |   | ...          |",
        "    |    +--------------------------------------+  |  +-->| slab_list    |<->| slab_list    |<->...",
        "    |    |                                         |      | oo           |   | oo           |",
        "    |    |     +-__per_cpu_offset-+                |      | ...          |   | ...          |",
        "    |    +-----| ...              |                |      +--------------+   +--------------+",
        "    |    |     +------------------+                |",
        "    |    v                                         |      +-virtual_slab-+   +-virtual_slab-+",
        "    |    +-kmem_cache_cpu-+                        |      | ...          |   | ...          |",
        "    |    | ...            |                        +----->| slab_list    |<->| slab_list    |<->...",
        "    |    +----------------+                               | oo           |   | oo           |",
        "    v                                                     | ...          |   | ...          |",
        "    +-kmem_cache_node-+                                   +--------------+   +--------------+",
        "    | ...             |",
        "    +-----------------+",
        "",
        "* The freed slab structure is initially connected to `slub_tlbflush_queue`.",
        "  It is then reconnected to kmem_cache->freed_slabs_normal or freed_slabs_min or freed_slabs.",
        "* If oo_order(virtual_slab->slab.oo) == oo_order(kmem_cache->min),",
        "  `slub_tlbflush_worker` uses `kmem_cache->freed_slabs_min` as freelist of pages for the `kmem_cache`.",
        "  Otherwise, it uses `kmem_cache->freed_slabs`.",
        "* v6.12-based has the kmem_cache of v6.6-based, but links `slab->flush_list_elem` to `slub_tlbflush_queue`",
        "  like v6.1-based.",
    ]
    _note2_ = "\n".join(_note2_)

    def dump_page_print_layout(self, tag, kmem_cache, page, freelist_fastpath, freelist_sheaf):
        from gef.commands.debugging.context import DereferenceCommand

        used_address_color = Config.get("theme.heap_chunk_address_used")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        if page["virt_addr"] is None:
            self.out.append("        layout: Failed to get the first page")
            return

        for idx, chunk, state, next_chunk in KernelSlub.get_page_layout(kmem_cache, page, freelist_fastpath, freelist_sheaf):
            is_freed = state not in ("in-use", "never-used")
            if not is_freed:
                next_msg = state
            elif state == "sheaf":
                next_msg = "in-use (sheaf)"
            elif isinstance(next_chunk, str):
                next_msg = "next: {:s}".format(next_chunk)
            else:
                next_msg = "next: {:#x}".format(next_chunk)
            if state == "slow" and tag == "active":
                next_msg += " (slow path)"
            if is_freed:
                chunk_s = Color.colorify_hex(chunk, freed_address_color)
            else:
                chunk_s = Color.colorify_hex(chunk, used_address_color)
            if idx == 0:
                layout_label = "layout:"
            else:
                layout_label = ""
            self.out.append("        {:7s}   {:#05x} {:s} ({:s})".format(layout_label, idx, chunk_s, next_msg))

            # dump chunks
            if self.args.hexdump_used and next_msg == "in-use":
                peeked_data = read_memory(chunk, self.args.hexdump_used)
                h = hexdump(peeked_data, 0x10, base=chunk, unit=runtime.current_arch.ptrsize)
                self.out.append(h)

            if self.args.hexdump_freed and is_freed:
                peeked_data = read_memory(chunk, self.args.hexdump_freed)
                h = hexdump(peeked_data, 0x10, base=chunk, unit=runtime.current_arch.ptrsize)
                self.out.append(h)

            if self.args.telescope_used and next_msg == "in-use":
                n = self.args.telescope_used // runtime.current_arch.ptrsize
                for i in range(n):
                    line = DereferenceCommand.pprint_dereferenced(chunk, i)
                    self.out.append(line)

            if self.args.telescope_freed and is_freed:
                n = self.args.telescope_freed // runtime.current_arch.ptrsize
                for i in range(n):
                    line = DereferenceCommand.pprint_dereferenced(chunk, i)
                    self.out.append(line)
        return

    def dump_page_print_freelist(self, tag, kmem_cache, page, freelist, freelist_fastpath):
        pagesize = Kernel.slab_page_size()
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        def print_freelist(freelist):
            for chunk_addr in freelist:
                if page["virt_addr"] is not None:
                    if chunk_addr == 0:
                        continue
                    if isinstance(chunk_addr, str):
                        chunk_idx = ""
                        msg = chunk_addr
                    else:
                        chunk_offset = chunk_addr - page["virt_addr"] - kmem_cache["red_left_pad"]
                        chunk_idx = chunk_offset // kmem_cache["size"]
                        end_virt = page["virt_addr"] + page["num_pages"] * pagesize
                        if (
                            chunk_offset < 0
                            or chunk_offset % kmem_cache["size"]
                            or chunk_addr - kmem_cache["red_left_pad"] + kmem_cache["size"] > end_virt
                            or page["objects"] <= chunk_idx
                        ):
                            chunk_idx = ""
                        else:
                            chunk_idx = "{:#05x}".format(chunk_idx)
                        msg = Color.colorify_hex(chunk_addr, freed_address_color)
                    self.out.append("                  {:5s} {:s}".format(chunk_idx, msg))
                else:
                    if isinstance(chunk_addr, str):
                        msg = chunk_addr
                    else:
                        msg = Color.colorify_hex(chunk_addr, freed_address_color)
                    self.out.append("                        {:s}".format(msg))
            return

        if tag == "active":
            if freelist_fastpath == [] or freelist_fastpath == [0]:
                self.out.append("        freelist (fast path): (none)")
            else:
                self.out.append("        freelist (fast path):")
                print_freelist(freelist_fastpath)
            if freelist == [] or freelist == [0]:
                self.out.append("        freelist (slow path): (none)")
            else:
                self.out.append("        freelist (slow path):")
                print_freelist(freelist)
        else:
            if freelist == [] or freelist == [0]:
                self.out.append("        freelist: (none)")
            else:
                self.out.append("        freelist:")
                print_freelist(freelist)
        return

    def dump_page(self, page, kmem_cache, tag, freelist_fastpath=()):
        label_active_color = Config.get("theme.heap_label_active")
        label_inactive_color = Config.get("theme.heap_label_inactive")
        heap_page_color = Config.get("theme.heap_page_address")
        slab_address_color = Config.get("theme.heap_slab_address")
        freelist_fastpath = list(freelist_fastpath)

        # page address
        if tag == "active":
            tag_s = Color.colorify("{:s} page".format(tag), label_active_color)
        else:
            tag_s = Color.colorify("{:s} page".format(tag), label_inactive_color)
        page_addr_s = Color.colorify_hex(page["address"], slab_address_color)
        self.out.append("      {:s}: {:s}".format(tag_s, page_addr_s))

        # fast return if invalid (NULL is readable on s390x, the lowcore)
        if not page["address"] or not is_valid_addr(page["address"]):
            return

        # print virtual address
        if page["virt_addr"] is None:
            self.out.append("        virtual address: ???")
        else:
            colored_virt_addr = Color.colorify_hex(page["virt_addr"], heap_page_color)
            self.out.append("        virtual address: {:s}".format(colored_virt_addr))

        # print info
        self.out.append("        num pages: {:d}".format(page["num_pages"]))

        if self.args.simple:
            return

        freelist = page["freelist"]
        freelist_sheaf = self.kslub.get_page_sheaf_objects(kmem_cache, page)
        if tag == "active":
            freelist_len = len({
                x for x in freelist + freelist_fastpath + freelist_sheaf
                if isinstance(x, int) and x != 0 # ignore str and 0
            })
            inuse = page["objects"] - freelist_len
        else:
            freelist_set = {x for x in freelist if isinstance(x, int)}
            inuse = page["inuse"] - len(set(freelist_sheaf) - freelist_set)
        self.out.append("        in-use: {:d}/{:d}".format(inuse, page["objects"]))
        self.out.append("        frozen: {:d}".format(page["frozen"]))

        # print layout
        self.dump_page_print_layout(tag, kmem_cache, page, freelist_fastpath, freelist_sheaf)

        # print freelist
        self.dump_page_print_freelist(tag, kmem_cache, page, freelist, freelist_fastpath)
        return

    # for CONFIG_SLAB_VIRTUAL
    def dump_slub_tlbflush_queue(self, parsed_slabs):
        chunk_label_color = Config.get("theme.heap_chunk_label")
        not_mapped_virt = Config.get("theme.address_valid_but_none")
        slab_address_color = Config.get("theme.heap_slab_address")
        # dump
        queue_addr_s = Color.colorify_hex(self.kslub.slub_tlbflush_queue, slab_address_color)
        self.out.append("slub_tlbflush_queue @ {:s}".format(queue_addr_s))
        for slab in parsed_slabs:
            slab_addr = slab["address"]
            self.out.append("")
            slab_addr_s = Color.colorify_hex(slab_addr, slab_address_color)
            self.out.append("  slab: {:s}".format(slab_addr_s))
            self.out.append("    kmem_cache: {:s}".format(Color.colorify(slab["slab_cache_name"], chunk_label_color)))
            # virtual address is not mapped here
            if slab["virt_addr"] is not None:
                virt = "{:#x}".format(slab["virt_addr"])
            else:
                virt = "???"
            self.out.append("    virt: {:s}".format(Color.colorify(virt, not_mapped_virt)))
        return

    # for sheaf / barn
    def dump_sheaf(self, sheaf, tag):
        from gef.commands.debugging.context import DereferenceCommand

        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        slab_address_color = Config.get("theme.heap_slab_address")

        sheaf_addr_s = Color.colorify_hex(sheaf["address"], slab_address_color)
        self.out.append("      {:s}: {:s}".format(tag, sheaf_addr_s))
        self.out.append("        size: {:d}".format(sheaf["size"]))

        if self.args.simple:
            return

        for i, chunk in enumerate(sheaf["objects"]):
            chunk_s = Color.colorify_hex(chunk, freed_address_color)
            if i == 0:
                objects_label = "objects:"
            else:
                objects_label = ""
            # a sheaf of one object has the top at the first line
            if i == len(sheaf["objects"]) - 1:
                top_msg = " <- top"
            else:
                top_msg = ""
            self.out.append("        {:9s} {:#05x} {:s}{:s}".format(objects_label, i, chunk_s, top_msg))

            if self.args.hexdump_freed:
                peeked_data = read_memory(chunk, self.args.hexdump_freed)
                h = hexdump(peeked_data, 0x10, base=chunk, unit=runtime.current_arch.ptrsize)
                self.out.append(h)
            if self.args.telescope_freed:
                n = self.args.telescope_freed // runtime.current_arch.ptrsize
                for i in range(n):
                    line = DereferenceCommand.pprint_dereferenced(chunk, i)
                    self.out.append(line)
        return

    # for sheaf / barn
    def dump_node_barn(self, node_barn):
        if not node_barn.get("address"):
            return

        slab_address_color = Config.get("theme.heap_slab_address")
        node_barn_addr_s = Color.colorify_hex(node_barn["address"], slab_address_color)
        self.out.append("      node_barn: {:s}".format(node_barn_addr_s))

        for name in ["sheaves_full", "sheaves_empty"]:
            sheaves = node_barn.get(name, [])
            if len(sheaves) == 0:
                self.out.append("        {:14s} (none)".format(name + ":"))
                continue

            for i, sheaf in enumerate(sheaves):
                if i == 0:
                    sheaf_addr_s = Color.colorify_hex(sheaf["address"], slab_address_color)
                    self.out.append("        {:14s} {:s}".format(name + ":", sheaf_addr_s))
                else:
                    sheaf_addr_s = Color.colorify_hex(sheaf["address"], slab_address_color)
                    self.out.append("                       {:s}".format(sheaf_addr_s))
        return

    # for sheaf / barn
    def dump_sheaves(self, cpu_sheaves, kmem_cache, cpu):
        label_active_color = Config.get("theme.heap_label_active")
        label_inactive_color = Config.get("theme.heap_label_inactive")
        slab_address_color = Config.get("theme.heap_slab_address")
        kversion = Kernel.version()

        if not cpu_sheaves.get("address"):
            return

        cpu_sheaves_addr_s = Color.colorify_hex(cpu_sheaves["address"], slab_address_color)
        self.out.append("    slub_percpu_sheaves (cpu{:d}): {:s}".format(cpu, cpu_sheaves_addr_s))

        # main
        if "main" in cpu_sheaves:
            if cpu_sheaves["main"]["address"]:
                if kversion < "7.0":
                    tag = Color.colorify("main sheaf", label_active_color) + " (fastest path)"
                else:
                    tag = Color.colorify("main sheaf", label_active_color)
                self.dump_sheaf(cpu_sheaves["main"], tag)

        # spare
        if "spare" in cpu_sheaves:
            if cpu_sheaves["spare"]["address"]:
                tag = Color.colorify("spare sheaf", label_inactive_color)
                self.dump_sheaf(cpu_sheaves["spare"], tag)
        return

    def dump_caches(self, target_names, cpus, parsed_caches):
        chunk_label_color = Config.get("theme.heap_chunk_label")
        chunk_size_color = Config.get("theme.heap_chunk_size")
        label_inactive_color = Config.get("theme.heap_label_inactive")
        slab_address_color = Config.get("theme.heap_slab_address")

        slab_caches_s = Color.colorify_hex(self.kslub.slab_caches, slab_address_color)
        self.out.append("slab_caches @ {:s}".format(slab_caches_s))
        for kmem_cache in parsed_caches[1:]:
            if target_names != [] and kmem_cache["name"] not in target_names:
                continue

            # dump kmem_cache metadata
            self.out.append("")
            kmem_cache_addr_s = Color.colorify_hex(kmem_cache["address"], slab_address_color)
            self.out.append("  kmem_cache: {:s}".format(kmem_cache_addr_s))
            self.out.append("    name: {:s}".format(Color.colorify(kmem_cache["name"], chunk_label_color)))
            flags_str = kmem_cache["flags_str"]
            if flags_str is not None:
                flags_suffix = " ({:s})".format(flags_str)
            else:
                flags_suffix = ""
            self.out.append("    flags: {:#x}{:s}".format(kmem_cache["flags"], flags_suffix))
            object_size_s = Color.colorify_hex(kmem_cache["object_size"], chunk_size_color)
            self.out.append("    object size: {:s} (chunk size: {:#x})".format(object_size_s, kmem_cache["size"]))
            self.out.append("    offset (next pointer in chunk): {:#x}".format(kmem_cache["offset"]))
            if self.kslub.kmem_cache_offset_random is not None:
                if self.args.no_xor is False:
                    if self.kslub.swap is True:
                        fmt = "    random (xor key): {:#x} ^ byteswap(&chunk->next)"
                        self.out.append(fmt.format(kmem_cache["random"]))
                    elif self.kslub.swap is False:
                        fmt = "    random (xor key): {:#x} ^ &chunk->next"
                        self.out.append(fmt.format(kmem_cache["random"]))
                    else:
                        # No next pointer was decoded (e.g., -s or empty freelists), so byteswap is unknown.
                        # The version does not tell it, since stable kernels (e.g., 4.14.336) backported swab().
                        fmt = "    random (xor key): {:#x}"
                        self.out.append(fmt.format(kmem_cache["random"]))
            self.out.append("    red_left_pad: {:#x}".format(kmem_cache["red_left_pad"]))

            # dump freelist in kmem_cache only if CONFIG_SLAB_VIRTUAL=y
            if self.kslub.slab_virtual_enabled:
                nr_freed_pages = kmem_cache["nr_freed_pages"]
                self.out.append("    nr_freed_pages: {:#d}".format(nr_freed_pages))

                # freed_slabs_normal/freed_slabs
                self.out.append(
                    "    freed_slabs_normal: {:#d}/{:#d}".format(len(kmem_cache["freed_slabs_normal"]), nr_freed_pages)
                )
                for idx, slab in enumerate(kmem_cache["freed_slabs_normal"]):
                    slab_addr_s = Color.colorify_hex(slab["address"], slab_address_color)
                    self.out.append("             {:#05x} {:s}".format(idx, slab_addr_s))

                # freed_slabs_min
                self.out.append("    freed_slabs_min: {:#d}/{:#d}".format(len(kmem_cache["freed_slabs_min"]), nr_freed_pages))
                for idx, slab in enumerate(kmem_cache["freed_slabs_min"]):
                    slab_addr_s = Color.colorify_hex(slab["address"], slab_address_color)
                    self.out.append("             {:#05x} {:s}".format(idx, slab_addr_s))

            # dump each cpu
            for cpu in cpus:
                # dump kmem_cache_cpu
                if self.dump_target_kmem_cache_cpu:
                    kmem_cache_cpu_addr_s = Color.colorify_hex(
                        kmem_cache["kmem_cache_cpu"][cpu]["address"], slab_address_color,
                    )
                    self.out.append("    kmem_cache_cpu (cpu{:d}): {:s}".format(cpu, kmem_cache_cpu_addr_s))

                    # dump active
                    if self.dump_target_active:
                        active_page = kmem_cache["kmem_cache_cpu"][cpu]["active_page"]
                        freelist_fastpath = kmem_cache["kmem_cache_cpu"][cpu]["freelist"]
                        self.dump_page(active_page, kmem_cache, "active", freelist_fastpath)

                    # dump partial
                    if self.dump_target_partial:
                        printed_count = 0
                        for partial_page in kmem_cache["kmem_cache_cpu"][cpu]["partial_pages"]:
                            self.dump_page(partial_page, kmem_cache, "partial")
                            printed_count += 1
                        if printed_count > 1 : # included address == 0
                            self.out.append("        (end of the list)")

                # dump sheaves
                if self.dump_target_cpu_sheaves:
                    if "cpu_sheaves" in kmem_cache:
                        cpu_sheaves = kmem_cache["cpu_sheaves"][cpu]
                        self.dump_sheaves(cpu_sheaves, kmem_cache, cpu)

            # dump nodes
            if self.dump_target_node and "nodes_partial" in kmem_cache:
                for node_index, node_page_list_partial in enumerate(kmem_cache["nodes_partial"]):
                    node_addr = kmem_cache["node_addresses"][node_index]
                    node_id = kmem_cache["node_ids"][node_index]
                    node_addr_s = Color.colorify_hex(node_addr, slab_address_color)
                    self.out.append("    kmem_cache_node[{:d}]: {:s}".format(node_id, node_addr_s))

                    # node list (partial)
                    printed_count = 0
                    for node_page in node_page_list_partial:
                        self.dump_page(node_page, kmem_cache, "node")
                        printed_count += 1
                    if printed_count == 0:
                        self.out.append("      {:s}: (none)".format(Color.colorify("node pages", label_inactive_color)))

                    # node list (full; exists when CONFIG_SLUB_DEBUG=y)
                    if "nodes_full" in kmem_cache:
                        node_page_list_full = kmem_cache["nodes_full"][node_index]
                        printed_count = 0
                        for node_page in node_page_list_full:
                            self.dump_page(node_page, kmem_cache, "node (full)")
                            printed_count += 1
                        if printed_count == 0:
                            self.out.append(
                                "      {:s}: (none)".format(Color.colorify("node (full) pages", label_inactive_color))
                            )

                    # barn list (6.18~)
                    if "node_barn" in kmem_cache and node_index < len(kmem_cache["node_barn"]):
                        self.dump_node_barn(kmem_cache["node_barn"][node_index])

            next_addr_s = Color.colorify_hex(kmem_cache["next"], slab_address_color)
            self.out.append("    next: {:s}".format(next_addr_s))
        return

    def slubwalk(self, target_names, cpu):
        if self.args.no_byte_swap is None:
            byte_swap = None
        else:
            byte_swap = not self.args.no_byte_swap
        self.kslub = Kernel.slub(
            no_xor=self.args.no_xor, byte_swap=byte_swap,
            offset_random=self.args.offset_random, offset_node=self.args.offset_node,
        )
        if self.args.rescan:
            Cache.clear_cache_for(self.kslub.initialize)

        ret = self.kslub.initialize()
        if self.args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kslub.meta):
                func(line)
        if not ret:
            self.quiet_err("Initialization failed")
            return

        if self.args.meta:
            return

        if self.args.list or self.args.list_no_sort:
            target_cpus = None
        elif cpu is None:
            target_cpus = list(range(self.kslub.ncpus))
        else:
            if not 0 <= cpu < self.kslub.ncpus:
                self.quiet_err("CPU number is invalid (valid range: {:d}-{:d})".format(0, self.kslub.ncpus - 1))
                return
            target_cpus = [cpu]

        if self.args.tlbflush_queue and not (self.args.list or self.args.list_no_sort):
            if self.kslub.slab_virtual_enabled:
                if self.kslub.slub_tlbflush_queue is None:
                    self.quiet_err("Failed to resolve `slub_tlbflush_queue`")
                    return
                parsed_queue = self.kslub.walk_slab_list(
                    self.kslub.slub_tlbflush_queue, self.kslub.page_offset_flush_list_elem, resolve_virt=True,
                )
                self.dump_slub_tlbflush_queue(parsed_queue)
            else:
                self.quiet_warn("CONFIG_SLAB_VIRTUAL is disabled. option `--tlbflush-queue` is ignored")
            return

        if self.args.list or self.args.list_no_sort:
            parsed_caches = self.kslub.walk_cache_list(target_names, reverse_walk=self.args.reverse_walk)
            self.dump_names(parsed_caches, Config.get("theme.heap_slab_address"))
            return

        parsed_caches = self.kslub.walk_caches(
            target_names, target_cpus,
            reverse_walk=self.args.reverse_walk,
            simple=self.args.simple,
            quiet=self.args.quiet,
            skip_page2virt=self.args.skip_page2virt,
            slub_debug_y=self.args.slub_debug_y,
            active=self.dump_target_active,
            partial=self.dump_target_partial,
            node=self.dump_target_node,
            cpu_sheaves=self.dump_target_cpu_sheaves,
        )
        self.dump_caches(target_names, target_cpus, parsed_caches)
        return

    def setup(self, args):
        if args.no_xor or args.no_byte_swap:
            args.rescan = True
        if args.offset_random is not None or args.offset_node is not None:
            args.rescan = True

        kversion = Kernel.version()
        if not kversion:
            self.quiet_err("Failed to resolve kernel version")
            return False

        # dump target
        self.dump_target_active = False
        self.dump_target_partial = False
        if kversion < "7.0":
            self.dump_target_kmem_cache_cpu = True
            if kversion < "6.18":
                self.dump_target_cpu_sheaves = False
            else:
                self.dump_target_cpu_sheaves = True
            self.dump_target_active = True
            self.dump_target_partial = args.verbose or args.vverbose
            self.dump_target_node = args.vverbose
            if args.only_partial:
                self.dump_target_active = False
                self.dump_target_partial = True
                self.dump_target_node = False
            elif args.only_node:
                self.dump_target_active = False
                self.dump_target_partial = False
                self.dump_target_node = True
            if args.skip_sheaf:
                self.dump_target_cpu_sheaves = False
        else:
            self.dump_target_kmem_cache_cpu = False
            self.dump_target_cpu_sheaves = True
            self.dump_target_node = True
            if args.skip_sheaf:
                self.dump_target_cpu_sheaves = False
        return True

    def get_kmem_caches(self, target_names):
        return Kernel.slub().get_kmem_caches(target_names)

    @parse_args
    def do_invoke(self, args):
        # like -hh, the diagram is shown without connecting to the kernel
        if args.help_for_slab_virtual:
            gef_print(self._note2_.strip())
            return
        self.slub_dump(args)
        return

    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def slub_dump(self, args):
        if args.hexdump_used < 0 or args.hexdump_freed < 0:
            self.quiet_err("Hexdump size must be >= 0")
            return
        if args.telescope_used < 0 or args.telescope_freed < 0:
            self.quiet_err("Telescope size must be >= 0")
            return

        self.quiet_info("Wait for memory scan")

        allocator = Kernel.get_slab_type()
        if allocator == "SLUB":
            pass
        elif allocator == "SLUB_TINY":
            self.quiet_err("Unsupported; You should use `slub-tiny-dump`")
            return
        elif allocator == "SLAB":
            self.quiet_err("Unsupported; You should use `slab-dump`")
            return
        elif allocator == "SLOB":
            self.quiet_err("Unsupported; You should use `slob-dump`")
            return
        else:
            self.quiet_err("Unsupported: Unknown allocator")
            return

        # The slub-dump command is used by page2virt and kmagic to find vmemmap and sizeof(struct page).
        # Therefore, slub-dump itself may be called recursively (up to once) from slub-dump.
        # If a recursive call is made, various parameters held by self will be destroyed.
        # It's very tricky, but if we make sure to call page2virt first,
        # no further calls will be made and it will work without any problems.
        if not args.skip_page2virt:
            self.warmup_page2virt()

        if not self.setup(args):
            return
        self.maps = None
        self.out = []
        self.slubwalk(args.cache_name, args.cpu)
        self.print_output()
        return



@register_command
class SlubTinyDumpCommand(GenericCommand, BufferingOutput, SlabDumpCommandMixin):
    """Dump SLUB-TINY free-list reachable from slab_caches."""

    _cmdline_ = "slub-tiny-dump"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("cache_name", metavar="SLUB_CACHE_NAME", nargs="*", help="filter by specific slub cache name.")
    parser.add_argument("-l", "--list", action="store_true", help="list all slub cache names.")
    parser.add_argument("-L", "--list-no-sort", action="store_true", help="list all slub cache names without sort.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-R", "--reverse-walk", action="store_true", help="reverse order walk for slab_caches->list_head.")
    parser.add_argument("-s", "--simple", action="store_true", help="skip displaying layout and freelist.")
    parser.add_argument("--hexdump-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="hexdump `used chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--hexdump-freed", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="hexdump `unused (freed) chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--telescope-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="telescope `used chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--telescope-freed", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="telescope `unused (freed) chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cached offset.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    parser.add_argument("--skip-page2virt", action="store_true",
                        help="[FOR DEVELOPER] used internally in gef, please don't use it.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} kmalloc-256  # dump kmalloc-256",
        "{0:s} --list       # list slub cache names",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified SLUB-TINY structure:",
        "",
        "                         +-kmem_cache----------+     +-kmem_cache--+   +-kmem_cache--+",
        "                         | cpu_sheaves (6.18~) |     | cpu_sheaves |   | cpu_sheaves |",
        "                         | flags               |     | flags       |   | flags       |",
        "                         | size                |     | size        |   | size        |",
        "                         | object_size         |     | object_size |   | object_size |",
        "                         | offset              |     | offset      |   | offset      |",
        "       +-slab_caches-+   | name                |     | name        |   | name        |",
        " ...<->| list_head   |<->| list_head           |<--->| list_head   |<->| list_head   |<-> ...",
        "       +-------------+   | node[]              |--+  | node[]      |   | node[]      |",
        "                         +---------------------+  |  +-------------+   +-------------+",
        "                                                  |",
        "    +---------------------------------------------+",
        "    |                                               [numa node partial page freelist]",
        "    v                     +-slab-----------+          +-chunk---+  +-chunk---+",
        "  +-kmem_cache_node-+     | freelist       |----+     | ^       |  | ^       |",
        "  | partial         |---->| next           |--+ |     | |offset |  | |offset |",
        "  +-----------------+     +----------------+  | |     | v       |  | v       |",
        "  | ...             |                         | +---->| next    |->| next    |->NULL",
        "  +-----------------+  +----------------------+       +---------+  +---------+",
        "                       |",
        "                       |                            [numa node partial page freelist]",
        "                       |  +-slab-----------+          +-chunk---+  +-chunk---+",
        "                       |  | freelist       |----+     | ^       |  | ^       |",
        "                       +->| next           |--+ |     | |offset |  | |offset |",
        "                          +----------------+  | |     | v       |  | v       |",
        "                                              | +---->| next    |->| next    |->NULL",
        "                       +----------------------+       +---------+  +---------+",
        "                       |",
        "                       v",
        "                      ...",
        "* SLUB-TINY was introduced in kernel 6.2.",
    ])

    def dump_page_print_layout(self, kmem_cache, page):
        from gef.commands.debugging.context import DereferenceCommand

        used_address_color = Config.get("theme.heap_chunk_address_used")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        if page["virt_addr"] is None:
            self.out.append("        layout: Failed to get the first page")
            return

        for idx, chunk, state, next_chunk in KernelSlubTiny.get_page_layout(kmem_cache, page):
            if state != "freed":
                next_msg = state
                chunk_s = Color.colorify_hex(chunk, used_address_color)
            elif isinstance(next_chunk, str):
                next_msg = "next: {:s}".format(next_chunk)
                chunk_s = Color.colorify_hex(chunk, freed_address_color)
            else:
                next_msg = "next: {:#x}".format(next_chunk)
                chunk_s = Color.colorify_hex(chunk, freed_address_color)
            if idx == 0:
                layout_msg = "layout:"
            else:
                layout_msg = ""
            self.out.append("        {:7s}   {:#05x} {:s} ({:s})".format(layout_msg, idx, chunk_s, next_msg))

            # dump chunks
            if self.args.hexdump_used and next_msg == "in-use":
                peeked_data = read_memory(chunk, self.args.hexdump_used)
                h = hexdump(peeked_data, 0x10, base=chunk, unit=runtime.current_arch.ptrsize)
                self.out.append(h)

            if self.args.hexdump_freed and next_msg.startswith("next: "):
                peeked_data = read_memory(chunk, self.args.hexdump_freed)
                h = hexdump(peeked_data, 0x10, base=chunk, unit=runtime.current_arch.ptrsize)
                self.out.append(h)

            if self.args.telescope_used and next_msg == "in-use":
                n = self.args.telescope_used // runtime.current_arch.ptrsize
                for i in range(n):
                    line = DereferenceCommand.pprint_dereferenced(chunk, i)
                    self.out.append(line)

            if self.args.telescope_freed and next_msg.startswith("next: "):
                n = self.args.telescope_freed // runtime.current_arch.ptrsize
                for i in range(n):
                    line = DereferenceCommand.pprint_dereferenced(chunk, i)
                    self.out.append(line)
        return

    def dump_page_print_freelist(self, kmem_cache, page, freelist):
        pagesize = Kernel.slab_page_size()
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        if freelist == [] or freelist == [0]:
            self.out.append("        freelist: (none)")
            return

        for idx, chunk_addr in enumerate(freelist):
            if page["virt_addr"] is not None:
                if chunk_addr == 0:
                    continue
                if isinstance(chunk_addr, str):
                    chunk_idx = ""
                    msg = chunk_addr
                else:
                    chunk_offset = chunk_addr - page["virt_addr"] - kmem_cache["red_left_pad"]
                    chunk_idx = chunk_offset // kmem_cache["size"]
                    end_virt = page["virt_addr"] + page["num_pages"] * pagesize
                    if (
                        chunk_offset < 0
                        or chunk_offset % kmem_cache["size"]
                        or chunk_addr - kmem_cache["red_left_pad"] + kmem_cache["size"] > end_virt
                        or page["objects"] <= chunk_idx
                    ):
                        chunk_idx = ""
                    else:
                        chunk_idx = "{:#05x}".format(chunk_idx)
                    msg = Color.colorify_hex(chunk_addr, freed_address_color)
                if idx == 0:
                    freelist_msg = "freelist:"
                else:
                    freelist_msg = ""
                self.out.append("        {:9s} {:5s} {:s}".format(freelist_msg, chunk_idx, msg))
            else:
                if isinstance(chunk_addr, str):
                    msg = chunk_addr
                else:
                    msg = Color.colorify_hex(chunk_addr, freed_address_color)
                if idx == 0:
                    freelist_msg = "freelist:"
                else:
                    freelist_msg = ""
                self.out.append("        {:9s}       {:s}".format(freelist_msg, msg))
        return

    def dump_page(self, page, kmem_cache, tag, freelist=None):
        label_active_color = Config.get("theme.heap_label_active")
        heap_page_color = Config.get("theme.heap_page_address")

        # page address
        tag_s = Color.colorify("{:s} page".format(tag), label_active_color)
        self.out.append("      {:s}: {:#x}".format(tag_s, page["address"]))

        # fast return if invalid
        if not is_valid_addr(page["address"]):
            return

        # for partial or node page
        if freelist is None:
            freelist = page["freelist"]

        # print virtual address
        if page["virt_addr"] is None:
            self.out.append("        virtual address: ???")
        else:
            colored_virt_addr = Color.colorify_hex(page["virt_addr"], heap_page_color)
            self.out.append("        virtual address: {:s}".format(colored_virt_addr))

        # print info
        self.out.append("        num pages: {:d}".format(page["num_pages"]))

        if self.args.simple:
            return

        if tag == "active":
            freelist_len = len({x for x in freelist if isinstance(x, int) and x != 0}) # ignore str and last 0
            inuse = page["objects"] - freelist_len
        else:
            inuse = page["inuse"]
        self.out.append("        in-use: {:d}/{:d}".format(inuse, page["objects"]))
        self.out.append("        frozen: {:d}".format(page["frozen"]))

        # print layout
        self.dump_page_print_layout(kmem_cache, page)

        # print freelist
        self.dump_page_print_freelist(kmem_cache, page, freelist)
        return

    def dump_caches(self, target_names, parsed_caches):
        chunk_label_color = Config.get("theme.heap_chunk_label")
        chunk_size_color = Config.get("theme.heap_chunk_size")
        label_inactive_color = Config.get("theme.heap_label_inactive")

        self.out.append("slab_caches @ {:#x}".format(self.kslub_tiny.slab_caches))
        for kmem_cache in parsed_caches[1:]:
            if target_names != [] and kmem_cache["name"] not in target_names:
                continue

            # dump kmem_cache metadata
            self.out.append("")
            self.out.append("  kmem_cache: {:#x}".format(kmem_cache["address"]))
            self.out.append("    name: {:s}".format(Color.colorify(kmem_cache["name"], chunk_label_color)))
            flags_str = kmem_cache["flags_str"]
            if flags_str is not None:
                flags_suffix = " ({:s})".format(flags_str)
            else:
                flags_suffix = ""
            self.out.append("    flags: {:#x}{:s}".format(kmem_cache["flags"], flags_suffix))
            object_size_s = Color.colorify_hex(kmem_cache["object_size"], chunk_size_color)
            self.out.append("    object size: {:s} (chunk size: {:#x})".format(object_size_s, kmem_cache["size"]))
            self.out.append("    offset (next pointer in chunk): {:#x}".format(kmem_cache["offset"]))
            self.out.append("    red_left_pad: {:#x}".format(kmem_cache["red_left_pad"]))

            # dump nodes
            for node_index, node_page_list in enumerate(kmem_cache["nodes"]):
                node_addr = kmem_cache["node_addresses"][node_index]
                node_id = kmem_cache["node_ids"][node_index]
                self.out.append("    kmem_cache_node[{:d}]: {:#x}".format(node_id, node_addr))
                printed_count = 0
                for node_page in node_page_list:
                    self.dump_page(node_page, kmem_cache, "node")
                    printed_count += 1
                if printed_count == 0:
                    tag = Color.colorify("node pages", label_inactive_color)
                    self.out.append("      {:s}: (none)".format(tag))

            self.out.append("    next: {:#x}".format(kmem_cache["next"]))
        return

    def slub_tiny_walk(self, target_names):
        self.kslub_tiny = Kernel.slub_tiny()
        if self.args.rescan:
            Cache.clear_cache_for(self.kslub_tiny.initialize)

        ret = self.kslub_tiny.initialize()
        if self.args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kslub_tiny.meta):
                func(line)
        if not ret:
            self.quiet_err("Initialization failed")
            return

        if self.args.meta:
            return

        parsed_caches = self.kslub_tiny.walk_caches(
            target_names,
            names_only=self.args.list or self.args.list_no_sort,
            reverse_walk=self.args.reverse_walk,
            simple=self.args.simple,
            quiet=self.args.quiet,
            skip_page2virt=self.args.skip_page2virt,
        )
        if self.args.list or self.args.list_no_sort:
            self.dump_names(parsed_caches)
            return

        self.dump_caches(target_names, parsed_caches)
        return

    def get_kmem_caches(self, target_names):
        return Kernel.slub_tiny().get_kmem_caches(target_names)

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if args.hexdump_used < 0 or args.hexdump_freed < 0:
            self.quiet_err("Hexdump size must be >= 0")
            return
        if args.telescope_used < 0 or args.telescope_freed < 0:
            self.quiet_err("Telescope size must be >= 0")
            return
        self.quiet_info("Wait for memory scan")

        allocator = Kernel.get_slab_type()
        if allocator == "SLUB":
            self.quiet_err("Unsupported; You should use `slub-dump`")
            return
        elif allocator == "SLUB_TINY":
            pass
        elif allocator == "SLAB":
            self.quiet_err("Unsupported; You should use `slab-dump`")
            return
        elif allocator == "SLOB":
            self.quiet_err("Unsupported; You should use `slob-dump`")
            return
        else:
            self.quiet_err("Unsupported: Unknown allocator")
            return

        # The slub-tiny-dump command is used by page2virt and kmagic to find vmemmap and sizeof(struct page).
        # Therefore, slub-tiny-dump itself may be called recursively (up to once) from slub-tiny-dump.
        # If a recursive call is made, various parameters held by self will be destroyed.
        # It's very tricky, but if we make sure to call page2virt first,
        # no further calls will be made and it will work without any problems.
        if not args.skip_page2virt:
            self.warmup_page2virt()

        self.maps = None
        self.out = []
        self.slub_tiny_walk(args.cache_name)
        self.print_output()
        return



@register_command
class SlabDumpCommand(GenericCommand, BufferingOutput, SlabDumpCommandMixin):
    """Dump SLAB free-list reachable from slab_caches."""

    _cmdline_ = "slab-dump"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("cache_name", metavar="SLAB_CACHE_NAME", nargs="*", help="filter by specific slab cache name.")
    parser.add_argument("-l", "--list", action="store_true", help="list all slab cache names.")
    parser.add_argument("-L", "--list-no-sort", action="store_true", help="list all slab cache names without sort.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("--cpu", type=int, help="filter array_cache by specific cpu.")
    parser.add_argument("-R", "--reverse-walk", action="store_true", help="reverse order walk for slab_caches->list_head.")
    parser.add_argument("-s", "--simple", action="store_true", help="skip displaying layout and freelist.")
    parser.add_argument("--skip-partial", action="store_true", help="skip displaying slabs_partial.")
    parser.add_argument("--skip-full", action="store_true", help="skip displaying slabs_full.")
    parser.add_argument("--skip-free", action="store_true", help="skip displaying slabs_free.")
    parser.add_argument("--hexdump-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="hexdump `used chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--hexdump-freed", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="hexdump `unused (freed) chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--telescope-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="telescope `used chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("--telescope-freed", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="telescope `unused (freed) chunks` if layout is resolved (SIZE is hex).")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cached offset.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} kmalloc-256          # dump kmalloc-256 from all cpus",
        "{0:s} kmalloc-256 --cpu 1  # dump kmalloc-256 with only the array_cache of cpu 1",
        "{0:s} --list               # list slab cache names",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified SLAB structure:",
        "\n"
        "                         +-kmem_cache--+         +-kmem_cache--+   +-kmem_cache--+",
        "                         | cpu_cache   |---+     | cpu_cache   |   | cpu_cache   |",
        "                         | limit       |   |     | limit       |   | limit       |",
        "                         | size        |   |     | size        |   | size        |",
        "                         | flags       |   |     | flags       |   | flags       |",
        "                         | num         |   |     | num         |   | num         |",
        "                         | gfporder    |   |     | gfporder    |   | gfporder    |",
        "       +-slab_caches-+   | name        |   |     | name        |   | name        |",
        " ...<->| list_head   |<->| list_head   |<------->| list_head   |<->| list_head   |<-> ...",
        "       +-------------+   | object_size |   |     | object_size |   | object_size |",
        "                         | node[]      |------+  | node[]      |   | node[]      |",
        "                         +-------------+   |  |  +-------------+   +-------------+",
        "    +-__per_cpu_offset-+                   |  |",
        "    | cpu0_offset      |--+----------------+  |",
        "    | cpu1_offset      |  |                   |",
        "    | cpu2_offset      |  |                   v                  +-page/slab-+    +-page/slab-+",
        "    | ...              |  |       +-kmem_cache_node-+      +---->| slab_list |--->| slab_list |-->...",
        "    +------------------+  |       | slabs_partial   |------+     | freelist  |    | freelist  |",
        "                          |       | slabs_full      |----->...   | s_mem     |-+  | s_mem     |-+",
        "      +-------------------+       | slabs_free      |----->...   | active    | |  | active    | |",
        "      |                           | shared          |-----+      +-----------+ |  +-----------+ |",
        "      |                           | alien (NUMA)    |--+  +->array_cache       |                |",
        "      |                           +-----------------+  +---->alien_cache[]     |                |",
        "      v                                                                        |                |",
        "    +-array_cache--------+                                         +-----------+    +-----------+",
        "    | avail              |                                         |                |",
        "    | limit              |                                         v                v",
        "    | entry[]            |                                       +-chunk--+       +-chunk--+",
        "    |   freed_chunk_ptr  |-------------------------------------->|        |       |        |",
        "    |   freed_chunk_ptr  |----------------------------+          +-chunk--+       +-chunk--+",
        "    |   freed_chunk_ptr  |                            |          |        |       |        |",
        "    |   freed_chunk_ptr  |                            |          +-chunk--+       +-chunk--+",
        "    |   freed_chunk_ptr  |                            +--------->|        |       |        |",
        "    |   ...              |                                       +-...----+       +-...----+",
        "    +--------------------+",
        "* `struct page` has been split into `struct page` and `struct slab` since kernel 5.17.",
        "  The structure name used for SLAB has been changed to `struct slab`.",
        "* Chunks in array_cache are marked as in-use, even though they are actually reusable.",
        "  It includes the shared array_cache and the alien array_caches (for the other nodes) of each node.",
        "* SLAB was removed in kernel 6.8.",
    ])

    def dump_page(self, page, kmem_cache, tag):
        from gef.commands.debugging.context import DereferenceCommand

        heap_page_color = Config.get("theme.heap_page_address")
        label_inactive_color = Config.get("theme.heap_label_inactive")
        used_address_color = Config.get("theme.heap_chunk_address_used")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        # page address
        tag_s = Color.colorify(tag, label_inactive_color)
        self.out.append("      {:s}: {:#x}".format(tag_s, page["address"]))

        # fast return if invalid
        if not is_valid_addr(page["address"]):
            return

        # print virtual address
        colored_s_mem_base = Color.colorify_hex(page["s_mem_base"], heap_page_color)
        self.out.append("        virtual address: {:s}".format(colored_s_mem_base))

        # print info
        self.out.append("        num pages: {:d}".format(kmem_cache["pagesperslab"]))
        self.out.append("        colour offset: {:#x}".format(page["colour_off"]))

        if self.args.simple:
            return

        # print layout
        for i, (idx, chunk, state, next_idx) in enumerate(KernelSlab.get_page_layout(kmem_cache, page)):
            if i == 0:
                layout_label = "layout:"
            else:
                layout_label = ""
            if idx is None:
                # colour offset or the management on the slab
                chunk_s = Color.colorify_hex(chunk, used_address_color)
                self.out.append("        {:7s}   ---- {:s} ({:s})".format(layout_label, chunk_s, state))
                continue
            if state == "freed" and next_idx is None:
                next_msg = "next: None"
                chunk_s = Color.colorify_hex(chunk, freed_address_color)
            elif state == "freed":
                next_msg = "next: {:#x}".format(next_idx)
                chunk_s = Color.colorify_hex(chunk, freed_address_color)
            elif state == "array_cache":
                next_msg = "in-use (array_cache)"
                chunk_s = Color.colorify_hex(chunk, freed_address_color)
            else:
                next_msg = state
                chunk_s = Color.colorify_hex(chunk, used_address_color)
            self.out.append("        {:7s}   {:#04x} {:s} ({:s})".format(layout_label, idx, chunk_s, next_msg))

            # dump chunks
            if self.args.hexdump_used and next_msg == "in-use":
                peeked_data = read_memory(chunk, self.args.hexdump_used)
                h = hexdump(peeked_data, 0x10, base=chunk, unit=runtime.current_arch.ptrsize)
                self.out.append(h)

            if self.args.hexdump_freed and next_msg.startswith(("next: ", "in-use (array_cache)")):
                peeked_data = read_memory(chunk, self.args.hexdump_freed)
                h = hexdump(peeked_data, 0x10, base=chunk, unit=runtime.current_arch.ptrsize)
                self.out.append(h)

            if self.args.telescope_used and next_msg == "in-use":
                n = self.args.telescope_used // runtime.current_arch.ptrsize
                for i in range(n):
                    line = DereferenceCommand.pprint_dereferenced(chunk, i)
                    self.out.append(line)

            if self.args.telescope_freed and next_msg.startswith(("next: ", "in-use (array_cache)")):
                n = self.args.telescope_freed // runtime.current_arch.ptrsize
                for i in range(n):
                    line = DereferenceCommand.pprint_dereferenced(chunk, i)
                    self.out.append(line)

        # print freelist
        if page["freelist"] == []:
            self.out.append("        freelist: (none)")
        else:
            for i, idx in enumerate(page["freelist"]):
                chunk = page["s_mem"] + kmem_cache["size"] * idx
                msg = Color.colorify_hex(chunk, freed_address_color)
                if i == 0:
                    self.out.append("        {:9s} {:#04x} {:s}".format("freelist:", idx, msg))
                else:
                    self.out.append("        {:9s} {:#04x} {:s}".format("", idx, msg))
        return

    def dump_array_cache(self, tag, array_cache):
        label_active_color = Config.get("theme.heap_label_active")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        tag_s = Color.colorify(tag, label_active_color)
        if "address" not in array_cache:
            self.out.append("      {:s}: (none)".format(tag_s))
            return
        self.out.append("      {:s}: {:#x}".format(tag_s, array_cache["address"]))

        self.out.append("        avail: {:d}".format(array_cache["avail"]))
        self.out.append("        limit: {:d}".format(array_cache["limit"]))

        if self.args.simple:
            return

        freelist = array_cache["freelist"]
        if freelist == []:
            self.out.append("        entry: (none)")
        else:
            for idx, f in enumerate(freelist):
                if not is_valid_addr(f):
                    break
                msg = Color.colorify_hex(f, freed_address_color)
                if idx == 0:
                    self.out.append("        {:6s} {:s}".format("entry:", msg))
                else:
                    self.out.append("        {:6s} {:s}".format("", msg))
        return

    def dump_caches(self, target_names, cpus, parsed_caches):
        chunk_label_color = Config.get("theme.heap_chunk_label")
        chunk_size_color = Config.get("theme.heap_chunk_size")
        label_inactive_color = Config.get("theme.heap_label_inactive")

        self.out.append("slab_caches @ {:#x}".format(self.kslab.slab_caches))
        for kmem_cache in parsed_caches[1:]:
            if target_names != [] and kmem_cache["name"] not in target_names:
                continue

            # dump kmem_cache metadata
            self.out.append("")
            self.out.append("  kmem_cache: {:#x}".format(kmem_cache["address"]))
            self.out.append("    name: {:s}".format(Color.colorify(kmem_cache["name"], chunk_label_color)))
            flags_str = kmem_cache["flags_str"]
            if flags_str is not None:
                flags_suffix = " ({:s})".format(flags_str)
            else:
                flags_suffix = ""
            self.out.append("    flags: {:#x}{:s}".format(kmem_cache["flags"], flags_suffix))
            object_size_s = Color.colorify_hex(kmem_cache["object_size"], chunk_size_color)
            self.out.append("    object size: {:s} (chunk size: {:#x})".format(object_size_s, kmem_cache["size"]))
            self.out.append("    object per slab: {:#x}".format(kmem_cache["objperslab"]))
            self.out.append("    pages per slab: {:#x}".format(kmem_cache["pagesperslab"]))

            # dump array_cache
            for cpu in cpus:
                self.dump_array_cache("array_cache (cpu{:d})".format(cpu), kmem_cache["array_cache"][cpu])

            # dump nodes
            if len(kmem_cache["nodes"]) == 0:
                self.out.append("      {:s}: (none)".format(Color.colorify("node pages", label_inactive_color)))
            else:
                for node_index, slabs_list in enumerate(kmem_cache["nodes"]):
                    node_addr = kmem_cache["node_addresses"][node_index]
                    node_id = kmem_cache["node_ids"][node_index]
                    self.out.append("    kmem_cache_node[{:d}]: {:#x}".format(node_id, node_addr))

                    # the shared array_cache, and the alien array_caches for the other nodes (NUMA only)
                    if "shared" in kmem_cache:
                        self.dump_array_cache("node[{:d}].shared".format(node_id), kmem_cache["shared"][node_index])
                        for alien_node_id, alien in kmem_cache["alien"][node_index].items():
                            self.dump_array_cache("node[{:d}].alien[{:d}]".format(node_id, alien_node_id), alien)

                    if not self.args.skip_partial and "slabs_partial" in slabs_list:
                        if len(slabs_list["slabs_partial"]) == 0:
                            tag = Color.colorify("node[{:d}].slabs_partial".format(node_id), label_inactive_color)
                            self.out.append("      {:s}: (none)".format(tag))
                        else:
                            for node_page in slabs_list["slabs_partial"]:
                                self.dump_page(node_page, kmem_cache, tag="node[{:d}].slabs_partial".format(node_id))

                    if not self.args.skip_full and "slabs_full" in slabs_list:
                        if len(slabs_list["slabs_full"]) == 0:
                            tag = Color.colorify("node[{:d}].slabs_full".format(node_id), label_inactive_color)
                            self.out.append("      {:s}: (none)".format(tag))
                        else:
                            for node_page in slabs_list["slabs_full"]:
                                self.dump_page(node_page, kmem_cache, tag="node[{:d}].slabs_full".format(node_id))

                    if not self.args.skip_free and "slabs_free" in slabs_list:
                        if len(slabs_list["slabs_free"]) == 0:
                            tag = Color.colorify("node[{:d}].slabs_free".format(node_id), label_inactive_color)
                            self.out.append("      {:s}: (none)".format(tag))
                        else:
                            for node_page in slabs_list["slabs_free"]:
                                self.dump_page(node_page, kmem_cache, tag="node[{:d}].slabs_free".format(node_id))

            self.out.append("    next: {:#x}".format(kmem_cache["next"]))
        return

    def slabwalk(self, target_names, cpu):
        self.kslab = Kernel.slab()
        if self.args.rescan:
            Cache.clear_cache_for(self.kslab.initialize)

        ret = self.kslab.initialize()
        if self.args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kslab.meta):
                func(line)
        if not ret:
            self.quiet_err("Initialization failed")
            return

        if self.args.meta:
            return

        if self.args.list or self.args.list_no_sort:
            target_cpus = None
        elif cpu is None:
            target_cpus = list(range(self.kslab.ncpus))
        else:
            if not 0 <= cpu < self.kslab.ncpus:
                self.quiet_err("CPU number is invalid (valid range: {:d}-{:d})".format(0, self.kslab.ncpus - 1))
                return
            target_cpus = [cpu]

        # The node slabs are not dedicated to a cpu, so the array_caches of all cpus decide their layout,
        # and `--cpu` filters only the array_caches to dump.
        parsed_caches = self.kslab.walk_caches(
            target_names, list(range(self.kslab.ncpus)),
            names_only=self.args.list or self.args.list_no_sort,
            reverse_walk=self.args.reverse_walk,
            simple=self.args.simple,
            quiet=self.args.quiet,
        )
        if self.args.list or self.args.list_no_sort:
            self.dump_names(parsed_caches)
            return

        self.dump_caches(target_names, target_cpus, parsed_caches)
        return

    def get_kmem_caches(self, target_names):
        return Kernel.slab().get_kmem_caches(target_names)

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if args.hexdump_used < 0 or args.hexdump_freed < 0:
            self.quiet_err("Hexdump size must be >= 0")
            return
        if args.telescope_used < 0 or args.telescope_freed < 0:
            self.quiet_err("Telescope size must be >= 0")
            return
        self.quiet_info("Wait for memory scan")

        allocator = Kernel.get_slab_type()
        if allocator == "SLUB":
            self.quiet_err("Unsupported; You should use `slub-dump`")
            return
        elif allocator == "SLUB_TINY":
            self.quiet_err("Unsupported; You should use `slub-tiny-dump`")
            return
        elif allocator == "SLAB":
            pass
        elif allocator == "SLOB":
            self.quiet_err("Unsupported; You should use `slob-dump`")
            return
        else:
            self.quiet_err("Unsupported: Unknown allocator")
            return

        self.maps = None
        self.out = []
        self.slabwalk(args.cache_name, args.cpu)
        self.print_output()
        return



@register_command
class SlobDumpCommand(GenericCommand, BufferingOutput, SlabDumpCommandMixin):
    """Dump SLOB free-list reachable from slab_caches."""

    _cmdline_ = "slob-dump"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("cache_name", metavar="SLOB_CACHE_NAME", nargs="*",
                        help="filter by specific slob cache name (need -v option).")
    parser.add_argument("-l", "--list", action="store_true", help="list all slob cache names.")
    parser.add_argument("-L", "--list-no-sort", action="store_true", help="list all slob cache names without sort.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-R", "--reverse-walk", action="store_true", help="reverse order walk for slab_caches->list_head.")
    parser.add_argument("-s", "--simple", action="store_true", help="skip showing freelist.")
    parser.add_argument("--large", action="store_true", help="display only free_slob_large.")
    parser.add_argument("--medium", action="store_true", help="display only free_slob_medium.")
    parser.add_argument("--small", action="store_true", help="display only free_slob_small.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cached offset.")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable verbose mode (print kmem_cache).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -v task_struct  # dump task_struct kmem_cache and all freelists",
        "{0:s} --list          # list slob cache names",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified SLOB structure:",
        "",
        "                         +-kmem_cache--+   +-kmem_cache--+   +-kmem_cache--+",
        "                         | object_size |   | object_size |   | object_size |",
        "                         | size        |   | size        |   | size        |",
        "                         | flags       |   | flags       |   | flags       |",
        "       +-slab_caches-+   | name        |   | name        |   | name        |",
        " ...<->| list_head   |<->| list_head   |<->| list_head   |<->| list_head   |<-> ...",
        "       +-------------+   +-------------+   +-------------+   +-------------+",
        "* slab_caches is not used when traversing the freelist",
        "",
        "   +-free_slob_large--+              +-page/slab-----+           +-page/slab-----+",
        "   | list_head        |<---------+   | freelist      |-----+     | freelist      |",
        "   +-free_slob_medium-+          |   | units (total) |     |     | units (total) |",
        "   | list_head        |-->...    +-->| list_head     |<----|---->| list_head     |<->...",
        "   +-free_slob_small--+              +---------------+     |     +---------------+",
        "   | list_head        |-->...                              |",
        "   +------------------+                      +-------------+",
        "   small : size < 0x100                      |",
        "   medium: 0x100 <= size < 0x400             |   +-chunk-----+   +-chunk-----+",
        "   large : 0x400 <= size < PAGE_SIZE         +-->| units     |-->| -offset   |-->...",
        "* size is only judged when first inserted,       | offset    |   +-----------+",
        "  so the divided remainder stays on that list.   +-----------+   (when units=1, stored negative offset)",
        "",
        "* `struct page` has been split into `struct page` and `struct slab` since kernel 5.17.",
        "  The structure name used for SLOB has been changed to `struct slab`.",
        "* SLOB was removed in kernel 6.4.",
    ])

    def dump_freelist(self, tag, page_freelist):
        unit_size = self.kslob.sizeof_slob_t
        chunk_size_color = Config.get("theme.heap_chunk_size")
        label_active_color = Config.get("theme.heap_label_active")
        heap_page_color = Config.get("theme.heap_page_address")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")

        self.out.append(titlify("{:s} @ {:#x}".format(tag, getattr(self.kslob, tag))))

        for page in page_freelist:
            self.out.append("  {:s}: {:#x}".format(Color.colorify("page", label_active_color), page["address"]))
            colored_virt_addr = Color.colorify_hex(page["virt_addr"], heap_page_color)
            self.out.append("    virtual address: {:s}".format(colored_virt_addr))
            self.out.append("    num pages: {:d}".format(page["num_pages"]))
            self.out.append("    total units: {:#x}".format(page["units"]))
            for i, (chunk, units) in enumerate(page["freelist"]):
                if i == 0:
                    freelist_label = "freelist:"
                else:
                    freelist_label = ""
                self.out.append("    {:9s} {:s} (units: {:#x}, size: {:s})".format(
                    freelist_label,
                    Color.colorify_hex(chunk, freed_address_color),
                    units,
                    Color.colorify_hex(units * unit_size, chunk_size_color),
                ))
            self.out.append("    next: {:#x}".format(page["next"]))
            self.out.append("")
        return

    def dump_caches(self, target_names, parsed_caches, parsed_freelist):
        chunk_label_color = Config.get("theme.heap_chunk_label")
        chunk_size_color = Config.get("theme.heap_chunk_size")

        if self.args.verbose:
            self.out.append(titlify("{:s} @ {:#x}".format("slab_caches", self.kslob.slab_caches)))
            for kmem_cache in parsed_caches[1:]:
                if target_names != [] and kmem_cache["name"] not in target_names:
                    continue
                self.out.append("  kmem_cache: {:#x}".format(kmem_cache["address"]))
                colored_name = Color.colorify(kmem_cache["name"], chunk_label_color)
                self.out.append("    name: {:s}".format(colored_name))
                flags_str = kmem_cache["flags_str"]
                if flags_str is not None:
                    flags_suffix = " ({:s})".format(flags_str)
                else:
                    flags_suffix = ""
                self.out.append("    flags: {:#x}{:s}".format(kmem_cache["flags"], flags_suffix))
                object_size_s = Color.colorify_hex(kmem_cache["object_size"], chunk_size_color)
                self.out.append("    object size: {:s} (chunk size: {:#x})".format(object_size_s, kmem_cache["size"]))
                self.out.append("    next: {:#x}".format(kmem_cache["next"]))
                self.out.append("")

        if self.args.large:
            self.dump_freelist("free_slob_large", parsed_freelist["large"])
        if self.args.medium:
            self.dump_freelist("free_slob_medium", parsed_freelist["medium"])
        if self.args.small:
            self.dump_freelist("free_slob_small", parsed_freelist["small"])
        return

    def slobwalk(self, target_names):
        self.kslob = Kernel.slob()
        if self.args.rescan:
            Cache.clear_cache_for(self.kslob.initialize)

        ret = self.kslob.initialize()
        if self.args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kslob.meta):
                func(line)
        if not ret:
            self.quiet_err("Initialization failed")
            return

        if self.args.meta:
            return

        parsed_caches, parsed_freelist = self.kslob.walk_caches(
            target_names,
            names_only=self.args.list or self.args.list_no_sort,
            reverse_walk=self.args.reverse_walk,
            simple=self.args.simple,
            large=self.args.large,
            medium=self.args.medium,
            small=self.args.small,
        )
        if self.args.list or self.args.list_no_sort:
            self.dump_names(parsed_caches)
            return

        self.dump_caches(target_names, parsed_caches, parsed_freelist)
        return

    def get_kmem_caches(self, target_names):
        return Kernel.slob().get_kmem_caches(target_names)

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.quiet_info("Wait for memory scan")

        allocator = Kernel.get_slab_type()
        if allocator == "SLUB":
            self.quiet_err("Unsupported; You should use `slub-dump`")
            return
        elif allocator == "SLUB_TINY":
            self.quiet_err("Unsupported; You should use `slub-tiny-dump`")
            return
        elif allocator == "SLAB":
            self.quiet_err("Unsupported; You should use `slab-dump`")
            return
        elif allocator == "SLOB":
            pass
        else:
            self.quiet_err("Unsupported: Unknown allocator")
            return

        if (args.large, args.medium, args.small) == (False, False, False):
            self.args.large = True
            self.args.medium = True
            self.args.small = True

        self.maps = None
        self.out = []
        self.slobwalk(args.cache_name)
        self.print_output()
        return



@register_command
class SlabContainsCommand(GenericCommand):
    """Resolve the slab cache (kmem_cache) that an object belongs to (for slab/slub/slub-tiny)."""

    _cmdline_ = "slab-contains"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"
    _aliases_ = ["xslab"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address, help="target address.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified page/slab structure:",
        "",
        "+-kmem_cache-+",
        "| cpu_slab   |--->+-kmem_cache_cpu-+",
        "| ...        |    | page/slab      |--+",
        "+------------+    | freelist       |  |",
        "      ^           +----------------+  |   <---virt/page translate--->",
        "      |                               v",
        "      |                         +-page/slab---+               +-0x1000-page-+ <--base (named by GEF)",
        "      +-------------------------|  slab_cache |               | chunk       |",
        "      |                         +-page/slab---+               | ...         |",
        "      +-------------------------|  slab_cache |               +-0x1000-page-+",
        "      |                         +-page/slab---+               | chunk       |",
        "      +-------------------------|  slab_cache |               | chunk       | <--user specified address",
        "                                +-------------+               | ...         |",
        "                                                              +-0x1000-page-+",
        "                                                              | chunk       |",
        "                                                              | ...         |",
        "                                                              +-------------+",
        "* Compound pages and huge pages are not supported.",
    ])

    def print_meta(self):
        resolver = self.kslab_contains
        if self.allocator == "SLAB" and Kernel.version() < "3.13":
            for func, line in Kernel.export_meta(self, Kernel.slab().meta):
                func(line)
            return
        info("offsetof({:s}, slab_cache): {:#x}".format(Kernel.slab_page_str(), resolver.page_offset_slab_cache))
        info("offsetof({:s}, next): {:#x}".format(Kernel.slab_page_str(), resolver.page_offset_next))
        info("offsetof(kmem_cache, name): {:#x}".format(resolver.kmem_cache_offset_name))
        info("offsetof(kmem_cache, size): {:#x}".format(resolver.kmem_cache_offset_size))
        info("offsetof(kmem_cache, object_size): {:#x}".format(resolver.kmem_cache_offset_object_size))
        if self.allocator in ["SLUB", "SLUB_TINY"]:
            if resolver.kmem_cache_offset_red_left_pad is None:
                info("offsetof(kmem_cache, red_left_pad): Not present")
            else:
                info("offsetof(kmem_cache, red_left_pad): {:#x}".format(resolver.kmem_cache_offset_red_left_pad))
        if self.allocator == "SLAB":
            info("offsetof({:s}, s_mem): {:#x}".format(Kernel.slab_page_str(), resolver.page_offset_s_mem))
        if resolver.slab_virtual_enabled:
            info("offsetof(kmem_cache, freed_slabs_min): {:#x}".format(resolver.kmem_cache_offset_freed_slabs_min))
        if self.allocator in ["SLUB", "SLUB_TINY"]:
            info("offsetof({:s}, inuse_objects_frozen): {:#x}".format(
                Kernel.slab_page_str(), resolver.page_offset_inuse_objects_frozen,
            ))
        elif self.allocator == "SLAB":
            info("offsetof(kmem_cache, gfporder): {:#x}".format(resolver.kmem_cache_offset_gfporder))
        return

    def slab_contains(self):
        chunk_label_color = Config.get("theme.heap_chunk_label")
        chunk_size_color = Config.get("theme.heap_chunk_size")

        obj = self.kslab_contains.get_slab_object(self.args.address)
        for page in obj["pages"]:
            self.quiet_print("{:s}: {:#x}".format(Kernel.slab_page_str(), page))
        if "kmem_cache" in obj:
            self.quiet_print("kmem_cache: {:#x}".format(obj["kmem_cache"]))
            self.quiet_print("base: {:#x}".format(obj["base"]))
        if "name" in obj:
            gef_print("name: {:s}  object_size: {:s} (chunk_size: {:#x})  num_pages: {:#x}".format(
                Color.colorify(obj["name"], chunk_label_color),
                Color.colorify_hex(obj["object_size"], chunk_size_color),
                obj["chunk_size"], obj["num_pages"],
            ))
            if obj["object_base"] is None:
                gef_print("remarks: {:s}".format(Color.redify(obj["error"])))
                return
            self.quiet_print("object_base: {:#x}".format(obj["object_base"]))
            if obj["offset"] != 0:
                gef_print("remarks: {:s} (offset: +{:#x})".format(Color.redify("unaligned"), obj["offset"]))
        if obj["error"]:
            self.quiet_err(obj["error"])
            return

        # resolve freelist and print chunk status (in-use or freed)
        freed = self.kslab_contains.is_freed(obj["object_base"], obj["name"], obj.get("kmem_cache"))
        if freed:
            self.quiet_print("status: {:s} (found object base in freelist)".format(
                Color.colorify("freed", Config.get("theme.heap_chunk_address_freed")),
            ))
        elif freed is not None:
            self.quiet_print("status: {:s} (not found object base in freelist)".format(
                Color.colorify("in-use", Config.get("theme.heap_chunk_address_used")),
            ))
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_64", "x86_32", "ARM64", "ARM32", "RISCV64", "RISCV32", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.quiet_info("Wait for memory scan")

        self.kslab_contains = Kernel.slab_contains()

        if args.rescan:
            # KernelSlabContains copies the offsets that the resolver of the allocator caches
            for resolver in (KernelSlub, KernelSlubTiny, KernelSlab, KernelSlabVirtual):
                Cache.clear_cache_for(resolver.initialize)
            Cache.clear_cache_for(self.kslab_contains.initialize)

        self.allocator = Kernel.get_slab_type()
        if self.allocator not in ["SLUB", "SLUB_TINY", "SLAB"]:
            self.quiet_err("Unsupported: SLOB, Unknown allocator")
            return

        if not self.kslab_contains.initialize(self.allocator):
            self.quiet_err("Failed to initialize")
            return

        if args.meta:
            self.print_meta()

        self.slab_contains()
        return



@register_command
class KmemCacheAliasCommand(GenericCommand, BufferingOutput):
    """Resolve the slab cache (kmem_cache) alias."""

    _cmdline_ = "kmem-cache-alias"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("names", nargs="*", help="filter by specific cache name(s) (substring match).")
    parser.add_argument("-s", "--sort-by-size", action="store_true", help="sort by object size.")
    parser.add_argument("-m", "--merged-only", action="store_true",
                        help="show only merged caches grouped by physical cache. "
                             "with names, the groups of the matched caches are shown even if not merged.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "This command requires CONFIG_SYSFS=y.",
        "CONFIG_SLUB_TINY=y is unsupported because slab sysfs is unavailable.",
    ])

    def make_output_merged(self, alias_groups):
        chunk_label_color = Config.get("theme.heap_chunk_label")
        chunk_size_color = Config.get("theme.heap_chunk_size")

        # group entries by their physical sysfs node
        merged_groups = {}
        for name, info in alias_groups.items():
            if not info["slab_cache_name"]:
                continue

            if info["unresolved"]:
                phys_id = name
            else:
                if info["alias"] == "-":
                    phys_id = name
                else:
                    phys_id = info["alias"]
            entry = info.copy()
            entry["logical_name"] = info["name"]
            merged_groups.setdefault(phys_id, []).append(entry)

        # list keys
        if self.args.names:
            target_phys_groups = set()

            # Check every physical group
            for phys_id, children in merged_groups.items():
                matched_group = False
                for child in children:
                    child_name = child["logical_name"]
                    for filter_name in self.args.names:
                        if filter_name in child_name:
                            target_phys_groups.add(phys_id)
                            matched_group = True
                            break

                    if matched_group:
                        break # found a match in this group, move to next one
            if not target_phys_groups:
                self.out.append("No caches found matching filter '{}'.".format(", ".join(self.args.names)))
                return

            # Only process the unique set of matching groups
            keys_to_process = [k for k in merged_groups.keys() if k in target_phys_groups]
        else:
            keys_to_process = list(merged_groups.keys())

        # sort by keys
        if self.args.sort_by_size:
            def sort_key(key):
                if merged_groups[key]:
                    return merged_groups[key][0]["object_size"]
                return 0

            sorted_phys_ids = sorted(keys_to_process, key=sort_key)
        else:
            sorted_phys_ids = sorted(keys_to_process,
                key=lambda k: merged_groups[k][0]["slab_cache_name"])

        # print
        self.out.append(titlify("Merged Slab Caches"))
        found_merge = False
        for phys_id in sorted_phys_ids:
            children = merged_groups[phys_id]
            phys_name = children[0]["slab_cache_name"]

            # MERGE-ONLY LOGIC:
            # We want to hide groups that are just [PhysicalOwner, SysfsID]
            # We count how many "real" aliases exist.
            # A "real" alias is one that is NOT the physical owner AND NOT the sysfs group ID (alias == "-")
            real_aliases = 0
            keep_this_group = False
            for child in children:
                # If alias is "-" it's the sysfs group ID (e.g. :0000064)
                # If logical_name == phys_name, it's the physical owner
                if child["alias"] != "-" and child["logical_name"] != phys_name:
                    real_aliases += 1

                # filtering by name
                if self.args.names:
                    for filter_name in self.args.names:
                        if filter_name in child["logical_name"]:
                            keep_this_group = True
                            break
            if real_aliases == 0 and not keep_this_group:
                continue
            found_merge = True

            # print header
            header = "{:s} (Object size: {:s}, Chunk size: {:#x}, kmem_cache: {:#x})".format(
                Color.colorify(phys_name, chunk_label_color),
                Color.colorify_hex(children[0]["object_size"], chunk_size_color),
                children[0]["chunk_size"],
                children[0]["kmem_cache"],
            )
            self.out.append(header)

            # print as tree
            children.sort(key=lambda x: x["logical_name"])
            for i, child in enumerate(children):
                if i == len(children) - 1:
                    tree_char = "└── "
                else:
                    tree_char = "├── "

                # coloring
                name_str = child["logical_name"]
                already_colored = False
                # Highlight the specific match if filtering is active
                if self.args.names:
                    for filter_name in self.args.names:
                        if filter_name in name_str:
                            name_str = Color.colorify(name_str, "bold underline orange")
                            already_colored = True
                            break

                if child["unresolved"]:
                    line = tree_char + Color.colorify(name_str, "yellow") + " (Unresolved Physical Cache)"
                elif child["logical_name"] == phys_name:
                    if not already_colored:
                        name_str = Color.colorify(name_str, "green")
                    line = tree_char + name_str + " (Physical Owner)"
                elif child["alias"] == "-":
                    line = tree_char + Color.colorify(name_str, "gray") + " (Sysfs Group)"
                else:
                    line = tree_char + name_str
                self.out.append(line)
            self.out.append("")

        if not found_merge:
            self.out.append("No interesting merges found (1:1 mappings only).")
        return

    def make_output(self, alias_groups):
        fmt = "{:16s} {:16s} {:30s} {:12s} {:30s} {:s}"
        legend = ["Object Size", "Chunk Size", "Name", "Alias", "slab_cache name", "kmem_cache"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        # sort by keys
        if self.args.sort_by_size:
            sorted_alias_groups = sorted(alias_groups.items(),
                key=lambda x: (x[1]["object_size"], x[1]["chunk_size"], x[1]["name"], x[1]["kmem_cache"] or 0))
        else:
            sorted_alias_groups = sorted(alias_groups.items(),
                key=lambda x: (x[1]["name"], x[1]["kmem_cache"] or 0, x[1]["alias"]))

        found = False
        # print
        for _name, v in sorted_alias_groups:
            display_name = v["name"]
            # filtering by name
            if self.args.names:
                for filter_name in self.args.names:
                    if filter_name in display_name:
                        break
                    if filter_name in v["alias"]:
                        break
                    if v["slab_cache_name"] and filter_name in v["slab_cache_name"]:
                        break
                else:
                    continue

            # print flat
            found = True
            if v["object_size"] == 0:
                self.out.append(fmt.format("-", "-", display_name, v["alias"], "<UNUSED>", "-"))
            else:
                object_size = "{0:d} ({0:#x})".format(v["object_size"])
                chunk_size = "{0:d} ({0:#x})".format(v["chunk_size"])
                self.out.append(fmt.format(
                    object_size, chunk_size, display_name, v["alias"], v["slab_cache_name"],
                    "{:#x}".format(v["kmem_cache"]),
                ))

        if self.args.names and not found:
            self.out.append("No caches found matching filters")
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.quiet_info("Wait for memory scan")

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return
        if kversion < "3.14":
            self.quiet_err("Unsupported before v3.14")
            return

        self.allocator = Kernel.get_slab_type()

        if self.allocator == "SLUB_TINY":
            self.quiet_err("Unsupported: CONFIG_SLUB_TINY has no slab sysfs support")
            return

        if self.allocator != "SLUB":
            self.quiet_err("Unsupported: SLAB, SLOB, Unknown allocator")
            return

        kcache_alias = Kernel.kmem_cache_alias()
        ret = kcache_alias.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, kcache_alias.meta):
                func(line)
        if not ret:
            self.quiet_err("Failed to initialize")
            return

        if args.meta:
            return

        self.out = []
        alias_groups, meta = kcache_alias.parse_kmem_cache_alias(self.allocator)
        for func, line in Kernel.export_meta(self, meta):
            func(line)
        if alias_groups is None:
            for func, line in Kernel.export_meta(self, Kernel.slub().meta):
                func(line)
            self.quiet_err("Failed to initialize")
            return
        if self.args.merged_only:
            self.make_output_merged(alias_groups)
        else:
            self.make_output(alias_groups)
        self.print_output()
        return



@register_command
class BuddyDumpCommand(GenericCommand, BufferingOutput):
    """Dump the free lists of the zones of the page allocator (buddy allocator)."""

    _cmdline_ = "buddy-dump"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"
    _aliases_ = ["zone-dump", "pcplist"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-z", "--zone", dest="zone_filter", action="append",
                        choices=["DMA", "DMA32", "Normal", "HighMem", "Movable", "Device"],
                        help="filter by specified zone name.")
    parser.add_argument("-o", "--order", dest="order_filter", action="append", type=int,
                        help="filter by specified order.")
    parser.add_argument("-m", "--mtype", dest="mtype_filter", action="append", type=int,
                        help="filter by specified mtype.")
    parser.add_argument("-p", "--pcp-index", dest="pcp_index_filter", action="append", type=int,
                        help="filter by specified per-cpu index.")
    parser.add_argument("-P", "--only-pcp", action="store_true", help="dump only per-cpu pages.")
    parser.add_argument("-F", "--skip-pcp", action="store_true", help="skip dumping per-cpu pages (dump only free_area).")
    parser.add_argument("--cpu", action="append", type=int, help="filter by specific cpu for per-cpu pages.")
    parser.add_argument("-s", "--sort", action="store_true",
                        help="sort by page address instead of linked list order of each list. overrides -c to 0.")
    parser.add_argument("-S", "--sort-verbose", action="store_true",
                        help="enable --sort and add used area. filtered areas are treated as used. overrides -c to 0.")
    parser.add_argument("-Q", "--skip-phys", action="store_true", help="do not show the phys column.")
    parser.add_argument("--MIGRATE_PCPTYPES", type=int, choices=[3, 4], default=3,
                        help="use the specified value; linux: 3, android: 4 (2023~).")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-c", "--count", metavar="N", type=AddressUtil.parse_address, default=5,
                        help="max entries to read per list (default: %(default)s, 0=unlimited). "
                             "-s/-S/-v/-vv override this to 0.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show all entries for non-sort mode. equivalent to -c 0.")
    parser.add_argument("-vv", "--vverbose", action="store_true",
                        help="show empty entries too for non-sort mode. overrides -c to 0.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -z DMA32",
        "{0:s} -o 1 -o 2",
        "{0:s} --only-pcp --pcp-index 0 --cpu 0",
        "{0:s} --sort-verbose",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified buddy allocator structure:",
        "",
        "  +-node_data[MAX_NUMNODES]-+",
        "  | *pglist_data (node 0)   |--+",
        "  | *pglist_data (node 1)   |  |",
        "  | *pglist_data (node 2)   |  |",
        "  | ...                     |  |",
        "  +-------------------------+  |",
        "                               |",
        "    +--------------------------+",
        "    |",
        "    v",
        "  +-pglist_data------------------------------+",
        "  | node_zones[MAX_NR_ZONES]                 |",
        "  |   +-node_zones[0]----------------------+ |   +--->+-per_cpu_pages--------+",
        "  |   |  ...                               | |   |    | ...                  |",
        "  |   |  per_cpu_pageset                   |-----+    | lists[NR_PCP_LISTS]  |    +-page-----+",
        "  |   |  ...                               | |        |   +-lists[0]-------+ |    | flags    |",
        "  |   |  name                              | |        |   | next           |----->| lru.next |->...",
        "  |   |  ...                               | |        |   | prev           | |    | lru.prev |",
        "  |   |  free_area[NR_PAGE_ORDERS]         | |        |   +-lists[1]-------+ |    | ...      |",
        "  |   |    +-free_area[0]----------------+ | |        |   | ...            | |    +----------+",
        "  |   |    | free_list[MIGRATE_TYPES]    | | |        |   +----------------+ |",
        "  |   |    |   +-free_list[0]----------+ | | |        +----------------------+",
        "  |   |    |   | next                  |---------+",
        "  |   |    |   | prev                  | | | |   |",
        "  |   |    |   +-free_list[1]----------+ | | |   |    +-page-----+    +-page-----+    +-page-----+",
        "  |   |    |   | ...                   | | | |   |    | flags    |    | flags    |    | flags    |",
        "  |   |    |   +-----------------------+ | | |   +--->| lru.next |--->| lru.next |--->| lru.next |->...",
        "  |   |    | nr_free                     | | |        | lru.prev |    | lru.prev |    | lru.prev |",
        "  |   |    +-free_area[1]----------------+ | |        | ...      |    | ...      |    | ...      |",
        "  |   |    | ...                         | | |        +----------+    +----------+    +----------+",
        "  |   |    +-----------------------------+ | |",
        "  |   +-node_zones[1]----------------------+ |",
        "  |   |  ...                               | |",
        "  |   +------------------------------------+ |",
        "  | ...                                      |",
        "  +------------------------------------------+",
        "",
        "You can combine this result with information of in-use space. Try using `kvmmap` command.",
    ])

    def format_entry(self, entry):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        heap_page_color = Config.get("theme.heap_page_address")
        align = AddressUtil.get_format_address_width()
        page_str = Color.colorify("{:#0{:d}x}".format(entry["page"], align), freed_address_color)
        size_str = Color.colorify("{:#08x}".format(entry["size"]), chunk_size_color)
        addresses = self.kbuddy.get_entry_addresses(entry, skip_phys=self.args.skip_phys)
        virt, phys = addresses["virt"], addresses["phys"]
        if virt is None:
            virt_str = "???"
        else:
            virt_str = Color.colorify(
                "{:#0{:d}x}-{:#0{:d}x}".format(virt, align, virt + entry["size"], align), heap_page_color,
            )
        if phys is None:
            phys_str = "???"
        else:
            phys_str = "{:#0{:d}x}-{:#0{:d}x}".format(phys, align, phys + entry["size"], align)
        msg = "    page:{:s}  size:{:s}  virt:{:s}  phys:{:s}".format(page_str, size_str, virt_str, phys_str)
        if entry["cpu_num"] is not None:
            msg += " (pcp, cpu={:d})".format(entry["cpu_num"])
        return msg

    @staticmethod
    def format_pcp_list(pcp_list):
        color = Config.get("theme.heap_chunk_size")
        size_str = Color.colorify("{:#08x}".format(pcp_list["size"]), color)
        return "  pcp_index: {:d}, order: {:d} ({:s} bytes), mtype: {:d} (={:s})".format(
            pcp_list["index"], pcp_list["order"], size_str, pcp_list["mtype"], pcp_list["mtype_name"],
        )

    @staticmethod
    def format_free_area(free_area):
        color = Config.get("theme.heap_chunk_size")
        return "order: {:d} ({:s} bytes)".format(free_area["order"], Color.colorify_hex(free_area["size"], color))

    @staticmethod
    def format_free_list(free_list):
        return "  mtype: {:d} (={:s})".format(free_list["mtype"], free_list["mtype_name"])

    def make_output_for_sort(self, nodes):
        entries = self.kbuddy.get_sorted_entries(nodes)

        # the used area before the first free block starts at the lowest System RAM (not shown if it is not found)
        ram_start = None
        if self.args.sort_verbose:
            root = KernelAddressHeuristicFinder.get_iomem_resource()
            if root:
                layout = KernelResourceLayout.get_layout(root, "PCI mem", 0x200)
                if layout:
                    resources, _ = KernelResourceLayout.walk(root, layout)
                    ram_start = min((start for _, start, _, name, _ in resources if name == "System RAM"), default=None)
            # RISC-V v5.4 registers no System RAM, and the RAM of the kernel starts at the phys of PAGE_OFFSET (pfn_base)
            if ram_start is None and is_riscv():
                ram_start = KernelAddressHeuristicFinder.consts().resolve_phys_offset_from_maps()

        prev_phys = None
        prev_size = None
        first = True
        align = AddressUtil.get_format_address_width()
        for entry in ProgressBar(entries, disable=self.args.quiet):
            if not self.args.sort_verbose:
                self.out.append(self.format_entry(entry))
                continue
            # the used area is measured by phys, which the HighMem pages without virt also have
            phys = Kernel.page2phys(entry["page"])
            if first:
                if None not in (phys, ram_start) and phys != ram_start and not self.kbuddy.list_scan_incomplete:
                    self.out.append("    used:{:{:d}s}  size:{:#08x}".format("", align, phys - ram_start))
                first = False
            elif (
                not self.kbuddy.list_scan_incomplete and isinstance(phys, int) and isinstance(prev_phys, int)
                and prev_phys + prev_size != phys
            ):
                self.out.append("    used:{:{:d}s}  size:{:#08x}".format("", align, phys - (prev_phys + prev_size)))
            self.out.append(self.format_entry(entry))
            prev_phys, prev_size = phys, entry["size"]
        return

    def make_output(self, nodes):
        for node in ProgressBar(nodes, desc="node", disable=self.args.quiet):
            self.out.append(titlify("node[{:d}] @ {:#x}".format(node["index"], node["address"])))
            for zone in ProgressBar(node["zones"], desc="zone", disable=self.args.quiet):
                self.out.append(titlify("zone[{:d}] @ {:#x} ({:s})".format(zone["index"], zone["address"], zone["name"])))
                if "per_cpu_pageset" in zone:
                    self.out.append(titlify("per_cpu_pageset"))
                    for cpu_num, lists in ProgressBar(zone["per_cpu_pageset"].items(), desc="cpu", disable=self.args.quiet):
                        self.out.append("cpu: {:d}".format(cpu_num))
                        for pcp_list in ProgressBar(lists, desc="pcplist", disable=self.args.quiet):
                            if not pcp_list["entries"] and not self.args.vverbose:
                                continue
                            self.out.append(self.format_pcp_list(pcp_list))
                            for i, entry in enumerate(pcp_list["entries"]):
                                if self.args.count and i >= self.args.count:
                                    self.out.append("    ...")
                                    break
                                self.out.append(self.format_entry(entry))
                if "free_area" in zone:
                    self.out.append(titlify("free_area"))
                    for free_area in ProgressBar(zone["free_area"], desc="order", disable=self.args.quiet):
                        if not free_area["has_any"] and not self.args.vverbose:
                            continue
                        self.out.append(self.format_free_area(free_area))
                        for free_list in ProgressBar(free_area["free_lists"], desc="mtype", disable=self.args.quiet):
                            if not free_list["entries"] and not self.args.vverbose:
                                continue
                            self.out.append(self.format_free_list(free_list))
                            for i, entry in enumerate(free_list["entries"]):
                                if self.args.count and i >= self.args.count:
                                    self.out.append("    ...")
                                    break
                                self.out.append(self.format_entry(entry))
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if any(order < 0 for order in args.order_filter or []):
            err("Order must be >= 0")
            return
        if args.count < 0:
            err("Count must be >= 0")
            return
        kversion = Kernel.version()
        if kversion is None:
            self.quiet_err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            self.quiet_err("Unsupported before v3.0")
            return

        self.kbuddy = Kernel.buddy(args.MIGRATE_PCPTYPES)
        if args.rescan:
            Cache.clear_cache_for(self.kbuddy.initialize)

        self.args.sort = args.sort_verbose or args.sort
        self.args.verbose = args.vverbose or args.verbose
        if self.args.sort or self.args.verbose:
            self.args.count = 0

        # initialize
        self.quiet_info("Wait for memory scan")
        ret = self.kbuddy.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kbuddy.meta):
                func(line)
        if not ret:
            return

        if args.meta:
            return

        # migratetype_names
        self.kbuddy.resolve_migratetype_names()

        # dump
        node_entries = self.kbuddy.get_nodes(
            zone_filter=args.zone_filter, order_filter=args.order_filter, mtype_filter=args.mtype_filter,
            pcp_index_filter=args.pcp_index_filter, cpus=args.cpu, count=args.count,
            only_pcp=args.only_pcp, skip_pcp=args.skip_pcp, quiet=args.quiet,
        )
        self.quiet_info("Parse OK, making output...")

        # print
        self.out = []
        if self.args.sort:
            self.make_output_for_sort(node_entries)
        else:
            self.make_output(node_entries)
        if self.kbuddy.list_scan_incomplete:
            self.warn_add_out("Allocator list scan was incomplete due to unreadable or cyclic list data.")
        self.print_output(check_terminal_size=True)
        return



@register_command
class BuddyContainsCommand(BuddyDumpCommand):
    """Resolves which buddy block an address belongs to."""

    _cmdline_ = "buddy-contains"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"
    _aliases_ = []

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address, help="target address.")
    parser.add_argument("-p", "--page", action="store_true",
                        help="interpret ADDRESS as a `struct page` address instead of a virtual address.")
    parser.add_argument("-L", "--skip-free-list", action="store_true",
                        help="do not walk the free lists; use struct page metadata only. "
                             "pcp free pages and zone/mtype/cpu cannot be reported in this mode.")
    parser.add_argument("-Q", "--skip-phys", action="store_true", help="do not show the phys column.")
    parser.add_argument("--MIGRATE_PCPTYPES", type=int, choices=[3, 4], default=3,
                        help="use the specified value; linux: 3, android: 4 (2023~).")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Given an address, resolves which buddy allocator block contains it.",
        "",
        "A free block of order N is described by its head page only, page->private holds the",
        "order and PG_buddy is set on the head, while the tail pages carry neither. So a page",
        "that was merged into a higher order block cannot be identified from its own struct",
        "page. -L checks the head page at the position aligned to each order instead.",
        "",
        "Two modes:",
        "  default: walk the free lists like buddy-dump and locate the block.",
        "  -L     : read PG_buddy (page_type or _mapcount) and page->private of struct page only,",
        "           but cannot report pcp free pages.",
    ])

    _example_ = "\n".join([
        "{0:s} 0xffff96a7c2144000",
        "{0:s} -p 0xffffca7640004040    # ADDRESS is a struct page",
        "{0:s} -L 0xffff96a7c2144000    # Skip free lists",
    ]).format(_cmdline_)

    def print_block_info(self, head_page, head_pfn, order):
        chunk_size_color = Config.get("theme.heap_chunk_size")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        PAGE_SIZE = Kernel.slab_page_size()
        PAGE_SHIFT = PAGE_SIZE.bit_length() - 1

        size = PAGE_SIZE << order
        head_phys = head_pfn << PAGE_SHIFT
        head_virt = Kernel.page2virt(head_page)

        page_str = Color.colorify("{:#x}".format(head_page), freed_address_color)
        size_str = Color.colorify_hex(size, chunk_size_color)

        gef_print("order: {:d} ({:#x} bytes, {:d} pages)".format(order, size, 1 << order))
        if head_virt is not None:
            virt_str = "{:#x}-{:#x}".format(head_virt, head_virt + size)
        else:
            virt_str = "(no direct map)"
        phys_str = "{:#x}-{:#x}".format(head_phys, head_phys + size)
        gef_print("    page:{:s}  size:{:s}  virt:{:s}  phys:{:s}".format(page_str, size_str, virt_str, phys_str))
        return

    def parse_page(self, result):
        used_address_color = Config.get("theme.heap_chunk_address_used")
        PAGE_SIZE = Kernel.slab_page_size()
        page, pfn = result["page"], result["pfn"]
        phys, virt, offset_in_page = result["phys"], result["virt"], result["offset"]
        head_page, head_pfn, order = result["head_page"], result["head_pfn"], result["order"]

        self.quiet_print("page: {:#x}".format(page))
        if virt is not None:
            self.quiet_print("virt: {:#x}".format(virt))
        self.quiet_print("phys: {:#x} (pfn: {:#x})".format(phys, pfn))
        if offset_in_page:
            self.quiet_print("remarks: {:s} to page (offset: +{:#x})".format(Color.redify("unaligned"), offset_in_page))

        if result["status"] == "invalid_order":
            self.quiet_print("status: {:s}".format(Color.colorify("unknown", used_address_color)))
            gef_print("remarks: PG_buddy is set but buddy order is invalid or unreadable.")
            return

        # Not in buddy ?
        if result["status"] == "unknown":
            self.quiet_print("status: {:s}".format(Color.colorify("unknown", used_address_color)))
            gef_print("remarks: no PG_buddy head page found, run buddy-contains without skipping free lists.")

        # Part of a larger block
        elif result["status"] == "tail":
            self.quiet_print("status: {:s}".format(
                Color.colorify("in buddy (part of a larger block)", "bold green"),
            ))
            self.print_block_info(head_page, head_pfn, order)
            gef_print("remarks: this page is page[{:d}] of the block, +{:#x} bytes from base".format(
                pfn - head_pfn, (pfn - head_pfn) * PAGE_SIZE,
            ))

        # Present in the buddy and it's the head of the block
        else:
            self.quiet_print("status: {:s}".format(Color.colorify("in buddy (head page)", "bold green")))
            self.print_block_info(head_page, head_pfn, order)
        return

    def parse_free_lists(self, result):
        used_address_color = Config.get("theme.heap_chunk_address_used")
        PAGE_SIZE = Kernel.slab_page_size()
        page, found = result["page"], result["block"]

        if found is None:
            if result["status"] == "unknown":
                self.quiet_print("status: {:s}".format(Color.colorify("unknown", used_address_color)))
                gef_print("remarks: allocator list scan was incomplete due to unreadable or cyclic list data.")
            else:
                self.quiet_print("status: {:s}".format(Color.colorify("in-use", used_address_color)))
                gef_print("remarks: not found in any free_area or pcp list.")
            return

        entry = found["entry"]
        node, zone = found["node"], found["zone"]
        gef_print(titlify("node[{:d}] @ {:#x}".format(node["index"], node["address"])))
        gef_print(titlify("zone[{:d}] @ {:#x} ({:s})".format(zone["index"], zone["address"], zone["name"])))
        if found["kind"] == "pcp":
            gef_print(titlify("per_cpu_pageset"))
            gef_print("cpu: {:d}".format(found["cpu_num"]))
            gef_print(self.format_pcp_list(found["list"]))
        else:
            gef_print(titlify("free_area"))
            gef_print(self.format_free_area(found["free_area"]))
            gef_print(self.format_free_list(found["list"]))
        gef_print(self.format_entry(entry).rstrip())

        if entry["page"] != page:
            index = (page - entry["page"]) // self.kcontains.sizeof_struct_page
            gef_print("remarks: this page is page[{:d}] of the block, +{:#x} bytes from base".format(
                index, index * PAGE_SIZE,
            ))
        return

    def buddy_contains(self):
        if self.args.skip_free_list:
            result = self.kcontains.get_page_block(self.args.address, self.args.page)
            if result["error"]:
                self.quiet_err(result["error"])
                return
            self.parse_page(result)
        else:
            result = self.kcontains.get_free_list_block(self.args.address, self.args.page, quiet=self.args.quiet)
            if result["error"]:
                self.quiet_err(result["error"])
                return
            self.parse_free_lists(result)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        kversion = Kernel.version()
        if kversion is None:
            self.quiet_err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            self.quiet_err("Unsupported before v3.0")
            return

        # parse args
        if self.args.skip_free_list and self.args.skip_phys:
            self.quiet_err("option -Q cannot be used with -L")
            return

        self.kcontains = Kernel.buddy_contains(args.MIGRATE_PCPTYPES)
        self.kbuddy = self.kcontains.buddy
        if args.rescan:
            Cache.clear_cache_for(self.kbuddy.initialize)

        # initialize
        self.quiet_info("Wait for memory scan")
        ret = self.kbuddy.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kbuddy.meta):
                func(line)
        if not ret:
            self.quiet_err("Failed to initialize")
            return

        if args.meta:
            return

        # migratetype_names
        self.kbuddy.resolve_migratetype_names()

        if not self.kcontains.initialize():
            self.quiet_err("Could not find sizeof(struct page)")
            return

        # doit
        self.buddy_contains()
        return




@register_command
class VmallocDumpCommand(GenericCommand, BufferingOutput):
    """Dump vmalloc used list and freed list."""

    _cmdline_ = "vmalloc-dump"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--only-used", action="store_true", help="display only used area.")
    parser.add_argument("--only-freed", action="store_true", help="display only free area.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("--hexdump-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="hexdump `used chunks` if layout is resolved.")
    parser.add_argument("--telescope-used", metavar="SIZE", type=lambda x: int(x, 16), default=0,
                        help="telescope `used chunks` if layout is resolved.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified vmalloc structure:",
        "",
        "                                       +-vmap_area--+",
        "                                       | va_start   |",
        "                                       | va_end     |",
        "+---------------------------------+    | ...        |",
        "| vmap_area_list (~v6.8)          |--->| list       |--->...",
        "| vmap_nodes[i].busy.head (v6.9~) |    | ...        |",
        "+---------------------------------+    | vm         |---->+-vm_struct--+",
        "                                       | ...        |     | ...        |",
        "                                       +------------+     | flags      |",
        "                                                          | ...        |",
        "                                                          +------------+",
        "                           +-vmap_area--+",
        "                           | va_start   |",
        "(v5.2~)                    | va_end     |",
        "+---------------------+    | ...        |",
        "| free_vmap_area_list |--->| list       |--->...",
        "+---------------------+    | ...        |",
        "                           +------------+",
        "",
        "`unpurged` is an area freed lazily but not purged yet. It is still linked to vmap_area_list (~v5.3),",
        "or linked to vmap_purge_list (v5.4~v5.10), purge_vmap_area_list (v5.11~v6.8) or vmap_nodes[i].lazy.head (v6.9~).",
        "`pooled` is a purged area kept in vmap_nodes[i].pool[] for reuse (v6.9~).",
        "`free` is an unallocated range of the vmalloc space, not a history of vfree().",
        "--hexdump-used and --telescope-used skip VM_IOREMAP areas, since reading device registers may have side effects.",
    ])

    def print_meta(self):
        kversion = Kernel.version()

        if kversion is not None:
            if self.kvmalloc.vmap_area_lists:
                for name, head in self.kvmalloc.vmap_area_lists:
                    self.quiet_info("{:s}: {:#x}".format(name, head))
            else:
                if kversion < "6.9":
                    name = "vmap_area_list"
                else:
                    name = "vmap_nodes[0].busy.head"
                self.quiet_err("Could not find {:s}".format(name))

        if self.kvmalloc.sizeof_vmap_node:
            self.quiet_info("sizeof(vmap_node): {:#x}".format(self.kvmalloc.sizeof_vmap_node))

        if kversion and "4.7" <= kversion < "5.11":
            if self.kvmalloc.vmap_purge_list:
                self.quiet_info("vmap_purge_list: {:#x}".format(self.kvmalloc.vmap_purge_list))
            else:
                self.quiet_err("Could not find vmap_purge_list")

        if kversion and "5.11" <= kversion:
            if self.kvmalloc.lazy_lists:
                for name, head in self.kvmalloc.lazy_lists:
                    self.quiet_info("{:s}: {:#x}".format(name, head))
            else:
                if kversion < "6.9":
                    name = "purge_vmap_area_list"
                else:
                    name = "vmap_nodes[0].lazy.head"
                self.quiet_err("Could not find {:s}".format(name))

        if kversion and "5.2" <= kversion:
            if self.kvmalloc.free_vmap_area_list:
                self.quiet_info("free_vmap_area_list: {:#x}".format(self.kvmalloc.free_vmap_area_list))
            else:
                self.quiet_err("Could not find free_vmap_area_list")

        self.quiet_info("offsetof(vmap_area, list): {:#x}".format(self.kvmalloc.offset_list))
        self.quiet_info("offsetof(vmap_area, vm): {:#x}".format(self.kvmalloc.offset_vm))
        if kversion and kversion < "5.4":
            self.quiet_info("offsetof(vmap_area, flags): {:#x}".format(self.kvmalloc.offset_va_flags))
        if kversion and kversion < "5.11":
            self.quiet_info("offsetof(vmap_area, purge_list): {:#x}".format(self.kvmalloc.offset_purge_list))
        self.quiet_info("offsetof(vm_struct, flags): {:#x}".format(self.kvmalloc.offset_flags))
        return

    def dump_areas(self, areas):
        from gef.commands.debugging.context import DereferenceCommand

        fmt = "{:4s} {:8s} {:37s} {:18s} {:s}"
        legend = ["#", "state", "virtual address", "size", "flags"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        used_address_color = Config.get("theme.heap_chunk_address_used")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        chunk_size_color = Config.get("theme.heap_chunk_size")
        page_size = KernelAddressHeuristicFinder.consts().PAGE_SIZE

        for idx, (state, va_start, va_end, va_size, flags) in enumerate(areas):
            used = state == "in-use"
            size_str = "{:<#18x}".format(va_size)
            size_str = Color.colorify(size_str, chunk_size_color)
            virt_str = "{:#018x}-{:#018x}".format(va_start, va_end)
            if used:
                virt_str = Color.colorify(virt_str, used_address_color)
            else:
                virt_str = Color.colorify(virt_str, freed_address_color)
            if flags is None:
                flags_str = "-"
            else:
                flags_str = "{:#x}".format(flags)
            self.out.append("{:<4d} {:8s} {:s} {:s} {:s}".format(
                idx, state, virt_str, size_str, flags_str,
            ))

            # dump chunks
            # VM_IOREMAP maps device registers, whose reads may have side effects (QEMU dies reading the ARM GIC)
            dumpable = used and va_end > va_start and not (flags or 0) & 0x1
            if self.args.hexdump_used and dumpable:
                # The guard page, the pages of VM_SPARSE not populated yet and the unused part of vmap_block
                # are not mapped, so read page by page up to the first unreadable one
                end = va_start + min(self.args.hexdump_used, va_end - va_start)
                peeked_data = b""
                for addr in range(va_start, end, page_size):
                    data = read_memory(addr, min(page_size, end - addr), safe=True)
                    if data is None:
                        break
                    peeked_data += data
                if peeked_data:
                    h = hexdump(peeked_data, 0x10, base=va_start, unit=runtime.current_arch.ptrsize)
                    self.out.append(h)

            if self.args.telescope_used and dumpable:
                n = min(self.args.telescope_used, va_end - va_start) // runtime.current_arch.ptrsize
                for i in range(n):
                    try:
                        line = DereferenceCommand.pprint_dereferenced(va_start, i)
                        self.out.append(line)
                    except Exception:
                        pass
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.quiet_info("Wait for memory scan")
        self.kvmalloc = Kernel.vmalloc()

        if args.rescan:
            Cache.clear_cache_for(self.kvmalloc.initialize)

        ret = self.kvmalloc.initialize()
        if args.meta or not ret:
            self.print_meta()
        if not ret:
            return

        if args.meta:
            return

        result = self.kvmalloc.get_areas(args.only_used, args.only_freed)
        if result is None:
            return
        self.out = []
        self.dump_areas(result["areas"])
        if not args.quiet:
            for error in result["errors"]:
                self.err_add_out(error)

        self.print_output()
        return



@register_command
class KobjCommand(GenericCommand):
    """Identify an arbitrary kernel address: mapping, allocator, slab cache, object base/offset and a type candidate."""

    _cmdline_ = "kobj"
    _category_ = "06-h. Qemu-system/KGDB Cooperation - Linux Allocator"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address, help="target address.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="check the caches merged into the same physical cache for any cache "
                             "(by default, only for a well-known cache outside KGDB).")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache in underlying commands.")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress progress messages, show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff888012345678",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Unified resolver combining kvmmap/virt2page/pageinfo/slab-contains/buddy-contains/vmalloc-dump.",
        "The type candidate is inferred from the slab cache name, so `Confidence` is reported honestly:",
        "mergeable caches (kmalloc-*) and unaligned addresses lower it. SLUB may merge dedicated caches,",
        "so use -v to list the caches sharing the same physical kmem_cache via kmem-cache-alias.",
        "A page is classified as `pageinfo` decodes it, and a page table page is told on v4.18 and later (PG_table).",
    ])

    # Well-known caches whose name differs from the struct, or that are frequently targeted.
    # Dedicated caches whose name already matches the struct fall through to the generic guess.
    CACHE_TYPE_HINTS = {
        "filp": "struct file", # codespell:ignore
        "cred_jar": "struct cred",
        "names_cache": "path name buffer (PATH_MAX)",
        "files_cache": "struct files_struct",
        "fs_cache": "struct fs_struct",
        "sighand_cache": "struct sighand_struct",
        "signal_cache": "struct signal_struct",
        "inode_cache": "struct inode",
        "shmem_inode_cache": "struct shmem_inode_info",
        "proc_inode_cache": "struct proc_inode",
        "sock_inode_cache": "struct socket_alloc",
        "skbuff_head_cache": "struct sk_buff",
        "skbuff_fclone_cache": "struct sk_buff_fclones (paired/fclone sk_buff instances)",
        "key_jar": "struct key",
        "mnt_cache": "struct mount",
        "uid_cache": "struct user_struct",
        "pool_workqueue": "struct pool_workqueue",
        "task_delay_info": "struct task_delay_info",
        "posix_timers_cache": "struct k_itimer",
        "pde_opener": "struct pde_opener",
        "eventpoll_epi": "struct epitem",
        "eventpoll_pwq": "struct eppoll_entry",
        # Canonical self-named dedicated caches (KMEM_CACHE), rarely merged.
        "dentry": "struct dentry",
        "task_struct": "struct task_struct",
        "mm_struct": "struct mm_struct",
        "vm_area_struct": "struct vm_area_struct",
        "anon_vma": "struct anon_vma",
        "anon_vma_chain": "struct anon_vma_chain",
        "cred": "struct cred",
        "pid": "struct pid",
        "nsproxy": "struct nsproxy",
        "seq_file": "struct seq_file",
        "user_namespace": "struct user_namespace",
    }

    # Page types of the pages that are not raw, by the name of `pageinfo` without the prefix (PG_ or PGTY_).
    PAGE_TYPE_HINTS = {
        "large_kmalloc": "large kmalloc allocation (multi-page)",
        "hugetlb": "HugeTLB page",
        "zsmalloc": "zsmalloc page (zram/zswap)",
        "offline": "offline page (balloon or memory hotplug)",
        "balloon": "balloon page",
        "guard": "guard page of CONFIG_DEBUG_PAGEALLOC",
        "unaccepted": "unaccepted memory",
    }

    def emit(self, label, value):
        gef_print("{:14s}{}".format(label, value))
        return

    def classify(self, addr):
        """Return (start, end, label, kind) of the most specific known region containing addr, or None."""
        F = KernelAddressHeuristicFinder
        ranges = []

        def add(start, end, label, kind):
            # 0 is a valid start (e.g., the direct map of s390x)
            if start is None or end is None:
                return
            if start < end and start <= addr < end:
                ranges.append((end - start, start, end, label, kind))
            return

        try:
            klayout = Kernel.layout()
            add(klayout.text_base, klayout.text_end, "kernel image (.text)", "kernel_image")
            add(klayout.ro_base, klayout.ro_end, "kernel image (.rodata)", "kernel_image")
            add(klayout.rw_base, klayout.rw_end, "kernel image (.data/.bss)", "kernel_image")
        except Exception:
            pass

        # On 32-bit the image lives inside the linear map and Kernel.layout() may miss the
        # .data/.bss range, so also derive image bounds from kallsyms when available.
        # The init sections are freed after boot, so they are told from the static image (e.g., RISC-V v5.4 puts them
        # before _stext). __init_begin needs CONFIG_KALLSYMS_ALL=y on some arches, but _sinittext is always there.
        for start_sym, end_sym, label, kind in (
            ("_stext", "_end", "kernel image", "kernel_image"),
            ("_stext", "_etext", "kernel image (.text)", "kernel_image"),
            ("__start_rodata", "__end_rodata", "kernel image (.rodata)", "kernel_image"),
            ("_sdata", "_edata", "kernel image (.data)", "kernel_image"),
            ("__init_begin", "__init_end", "kernel image (.init)", "kernel_init"),
            ("_sinittext", "_einittext", "kernel image (.init.text)", "kernel_init"),
        ):
            try:
                add(Ksym.get_addr(start_sym), Ksym.get_addr(end_sym), label, kind)
            except Exception:
                pass

        # modules may be outside MODULES_VADDR~MODULES_END (e.g., ARM64 with KASLR allocates them in vmalloc)
        for _module, _name, regions in Kernel.modules().get_loaded() or []:
            for _type, base, size in regions:
                add(base, base + size, "modules", "module")

        try:
            consts = F.consts()
            # x86_32, MIPS32, PPC64 and SPARC32 load the modules in the vmalloc area, and their consts return its range.
            # Then the modules are told only by the regions of the loaded modules above.
            if (consts.MODULES_VADDR, consts.MODULES_END) != (F.get_VMALLOC_START(), F.get_VMALLOC_END()):
                add(consts.MODULES_VADDR, consts.MODULES_END, "modules", "module")
            if is_x86_64() or is_arm64() or is_riscv() or is_ppc64() or is_s390x() or is_loongarch64():
                add(F.get_VMEMMAP_START(), F.get_VMEMMAP_END(), "vmemmap (struct page array)", "vmemmap")
            add(F.get_VMALLOC_START(), F.get_VMALLOC_END(), "vmalloc", "vmalloc")
            add(F.get_PAGE_OFFSET(), F.get_PAGE_OFFSET_END(), "direct-map (physmap)", "physmap")
            for start_attr, end_attr, label in (
                ("FIXADDR_START", "FIXADDR_TOP", "fixmap"),
                ("CPU_ENTRY_AREA_BASE", "CPU_ENTRY_AREA_END", "cpu_entry_area"),
                ("VSYSCALL_ADDR", "VSYSCALL_END", "vsyscall"),
                ("LDT_BASE_ADDR", "LDT_END_ADDR", "ldt"),
                ("EFI_VA_END", "EFI_VA_START", "efi"), # EFI_VA_START is above EFI_VA_END
            ):
                add(getattr(consts, start_attr, None), getattr(consts, end_attr, None), label, "other")
        except Exception:
            pass

        if not ranges:
            return None
        ranges.sort()
        _size, start, end, label, kind = ranges[0]
        return start, end, label, kind

    def type_candidate(self, name, aligned, object_size=None):
        """Infer a C type candidate from the slab cache name. Returns (candidate, confidence)."""
        if aligned:
            conf_ok = "high"
        else:
            conf_ok = "low"
        if aligned:
            conf_maybe = "medium"
        else:
            conf_maybe = "low"

        if name == "mnt_cache":
            # `mnt_cache` allocated struct vfsmount through v3.2 and struct mount
            # afterwards.  Prefer the target's DWARF and use the version only when
            # neither type can be matched to the allocator's reported object size.
            matches = []
            for type_name in ("struct mount", "struct vfsmount"):
                type_obj = GefUtil.cached_lookup_type(type_name)
                if type_obj is None:
                    continue
                try:
                    size = int(type_obj.sizeof)
                except (gdb.error, TypeError):
                    continue
                if object_size is None or size <= object_size:
                    matches.append((type_name, size))
            if object_size is not None:
                exact = [entry for entry in matches if entry[1] == object_size]
                if len(exact) == 1:
                    return exact[0][0], conf_ok
            if len(matches) == 1:
                return matches[0][0], conf_ok
            kversion = Kernel.version()
            if kversion and kversion < "3.3":
                return "struct vfsmount", conf_ok
            else:
                return "struct mount", conf_ok

        if name in self.CACHE_TYPE_HINTS:
            return self.CACHE_TYPE_HINTS[name], conf_ok
        # `size-N` is the kmalloc cache of SLAB before 3.10
        for prefix in ("kmalloc-cg-", "dma-kmalloc-", "kmalloc-rcl-", "kmalloc-", "size-"):
            if name.startswith(prefix):
                return "generic kmalloc buffer ({:s}); type not determinable".format(name), conf_maybe
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            return "struct {:s} (guessed from cache name)".format(name), conf_maybe
        return "object from '{:s}' cache (type unknown)".format(name), conf_maybe

    def get_slab(self, addr):
        """Return the slab object of `addr` as `slab-contains` resolves it, or None if it is not a slab object."""
        allocator = Kernel.get_slab_type()
        if allocator not in ["SLUB", "SLUB_TINY", "SLAB"]:
            return None
        resolver = Kernel.slab_contains()
        if self.rr:
            # the same as `slab-contains -r`
            for allocator_resolver in (KernelSlub, KernelSlubTiny, KernelSlab, KernelSlabVirtual):
                Cache.clear_cache_for(allocator_resolver.initialize)
            Cache.clear_cache_for(resolver.initialize)
        if not resolver.initialize(allocator):
            return None
        obj = resolver.get_slab_object(addr)
        if "name" not in obj:
            return None
        result = {
            "name": obj["name"], "object_size": obj["object_size"], "chunk_size": obj["chunk_size"],
            "object_base": obj["object_base"], "offset": obj["offset"], "state": None,
        }
        if obj["object_base"] is None:
            # before the first object or in the slab padding
            result["offset"] = -1
            result["padding"] = True
        elif not obj["error"]:
            freed = resolver.is_freed(obj["object_base"], obj["name"], obj.get("kmem_cache"))
            if freed:
                result["state"] = "freed"
            elif freed is not None:
                result["state"] = "allocated"
        return result

    def color_state(self, state):
        if state == "freed":
            return Color.colorify("freed", Config.get("theme.heap_chunk_address_freed"))
        if state == "allocated":
            return Color.colorify("allocated", Config.get("theme.heap_chunk_address_used"))
        return state or "unknown"

    def report_slab(self, addr, page, slab):
        aligned = slab["offset"] == 0
        if page is not None:
            self.emit("Page", "{:#x}".format(page))
        self.emit("Allocator", Kernel.get_slab_type())
        self.emit("Slab cache", Color.colorify(slab["name"], Config.get("theme.heap_chunk_label")))
        if slab["object_base"] is not None:
            self.emit("Object base", "{:#x}".format(slab["object_base"]))
            self.emit("Object offset", "+{:#x}".format(addr - slab["object_base"]))
        if slab.get("padding"):
            self.emit("Candidate", "slab padding (no object)")
            self.emit("Confidence", "high")
            return
        if slab["state"]:
            self.emit("State", self.color_state(slab["state"]))
        # A memcg child cache (v3.x~v5.8) is named like `filp(1234:systemd-journald.service)`, and SLAB names
        # its DMA cache like `size-64(DMA)`. Like kmem-cache-alias, anything after the parentheses is ignored.
        name = slab["name"]
        if "(" in name:
            name = name[:name.find("(")]
        candidate, confidence = self.type_candidate(name, aligned, slab["object_size"])

        # If the physical cache has merged aliases, the reported name is only the owner: the
        # object may belong to any merged cache. In KGDB, reserve the full alias lookup for -v.
        checked = self.args.verbose or (confidence == "high" and not is_kgdb())
        if checked:
            aliases = self.get_merged_aliases(name)
        else:
            aliases = None
        if aliases != [] and confidence == "high":
            confidence = "medium"

        self.emit("Candidate", candidate)
        self.emit("Confidence", confidence)
        if not aligned and slab["offset"] != -1:
            self.emit("Remarks", Color.redify("address is not at an object boundary"))
        if aliases is None and confidence == "medium":
            if checked:
                self.emit("Remarks", "cache merge status could not be verified")
            else:
                self.emit("Remarks", "cache merge status is not checked (use -v to check it)")
        if aliases:
            self.emit("Merged with", ", ".join(aliases))
            self.emit("Remarks", "merged cache: object may instead be one of the above types")
        return

    def get_merged_aliases(self, name):
        """Return the caches merged into the same physical cache as `name` (excluding itself),
        [] when verified not merged, or None when merge status could not be determined."""
        kcache_alias = Kernel.kmem_cache_alias()
        if self.rr:
            Cache.clear_cache_for(kcache_alias.initialize)
        groups = kcache_alias.get_alias_groups()
        if groups is None:
            return None
        matches = [entry for entry in groups.values() if entry["slab_cache_name"] == name]
        if not matches or any(entry["unresolved"] for entry in matches):
            return None
        if len({entry["kmem_cache"] for entry in matches}) != 1:
            return None
        return sorted({entry["name"] for entry in matches if entry["alias"] != "-" and entry["name"] != name})

    def get_page_state(self, addr):
        """Return (in_buddy_list, refcount, page_type, flags) of the page containing addr as `pageinfo` decodes it,
        or None if the page metadata is unavailable. page_type is "" if the page has no type."""
        # the same conditions as `pageinfo`, which runs only in qemu-system mode and in kernel context
        if not is_qemu_system() or not is_in_kernel():
            return None
        try:
            if KernelPage.get_page_layout() is None:
                return None
            page_addr = Kernel.virt2page(addr & get_pagesize_mask_high())
            if page_addr is None or not is_valid_addr(page_addr):
                return None
            page_info = KernelPage.get_page_info(page_addr)
            if page_info is None:
                return None
            ptype = ""
            if page_info["slot6_kind"] == "type":
                ptype = KernelPage.get_pagetype_str(page_info["slot6_raw"])
            elif page_info["slot6_kind"] == "slab":
                # PG_slab is a page flag until v6.9, like `pageinfo` shows it
                ptype = "PG_slab"
        except Exception:
            # like the `pageinfo` command, a failed decode means that the page metadata is unavailable
            return None
        return page_info["in_buddy_list"], page_info["refcount"], ptype, page_info["flags"]

    def get_buddy_block(self, addr):
        """Return (order, size) of the free buddy block containing addr as `buddy-contains -L` resolves it, or None."""
        try:
            kversion = Kernel.version()
            if kversion is None or kversion < "3.0":
                return None
            kcontains = Kernel.buddy_contains()
            if self.rr:
                Cache.clear_cache_for(kcontains.buddy.initialize)
            if not kcontains.buddy.initialize():
                return None
            kcontains.buddy.resolve_migratetype_names()
            if not kcontains.initialize():
                return None
            result = kcontains.get_page_block(addr)
        except Exception:
            return None
        if result["error"] or result["status"] not in ("head", "tail"):
            return None
        return result["order"], Kernel.slab_page_size() << result["order"]

    def report_page_alloc(self, addr):
        page_state = self.get_page_state(addr)
        if page_state is None:
            self.emit("Allocator", "unknown (not slab; page metadata unavailable)")
            self.emit("State", "unknown")
            self.emit("Candidate", "not a slab object; buddy/page-type data unavailable on this target")
            self.emit("Confidence", "low")
            return

        in_buddy, refcount, ptype, _ = page_state

        self.emit("Allocator", "buddy (page allocator)")
        # Only the head page of a free buddy block has PG_buddy and the order, and the other pages have refcount 0.
        # `buddy-contains -L` resolves them as a part of the block.
        if in_buddy or not refcount:
            block = self.get_buddy_block(addr)
        else:
            block = None
        if in_buddy or block:
            self.emit("State", self.color_state("freed"))
            if block:
                self.emit("Block", "order {:d} ({:#x} bytes)".format(*block))
            self.emit("Candidate", "free page block in buddy allocator")
            self.emit("Confidence", "medium")
            return

        if refcount:
            self.emit("State", self.color_state("allocated"))
        else:
            self.emit("State", "unknown")
        pcp_remark = False
        if "table" in ptype:
            candidate, confidence = "page table page ({:s})".format(ptype), "medium"
        elif "slab" in ptype.lower():
            candidate, confidence = "slab page (cache could not be resolved)", "low"
        else:
            candidate, confidence = "raw page (page cache / anonymous / driver buffer)", "low"
            # A free page in a per-cpu (pcp) list has neither PG_buddy nor a buddy block. A typed page may have
            # refcount 0 too, since slab (v6.14~) and large kmalloc (v6.17~) use frozen pages.
            pcp_remark = not refcount
            for name, hint in self.PAGE_TYPE_HINTS.items():
                if name in ptype:
                    candidate, confidence = "{:s} ({:s})".format(hint, ptype), "medium"
                    pcp_remark = False
                    break
        self.emit("Candidate", candidate)
        self.emit("Confidence", confidence)
        if pcp_remark:
            self.emit("Remarks", "refcount is 0, so it may be a free page in a per-cpu (pcp) list")
        return

    def report_lowmem(self, addr):
        # e.g., a hole of the direct map or a mistyped address, which has neither an object nor the page metadata
        if not is_valid_addr(addr):
            self.emit("Allocator", "n/a (not mapped)")
            self.emit("Candidate", "unmapped address (not a readable object)")
            self.emit("Confidence", "low")
            return
        page = Kernel.virt2page(addr & -KernelAddressHeuristicFinder.consts().PAGE_SIZE)
        slab = self.get_slab(addr)
        if slab:
            self.report_slab(addr, page, slab)
            return
        if page is not None:
            self.emit("Page", "{:#x}".format(page))
        self.report_page_alloc(addr)
        return

    def report_vmemmap(self, addr):
        self.emit("Allocator", "n/a (page descriptor array)")
        consts = KernelAddressHeuristicFinder.consts()
        start = KernelAddressHeuristicFinder.get_VMEMMAP_START()
        if is_riscv() or is_ppc64() or is_s390x() or is_loongarch64():
            page = Kernel.page()
            if page.initialize():
                stride = page.sizeof_struct_page
            else:
                stride = None
        elif consts is not None:
            stride = consts.sizeof_struct_page
        else:
            stride = None
        if start is None or not stride:
            self.emit("Candidate", "VMEMMAP address; sizeof(struct page) is unknown")
            self.emit("Confidence", "low")
            return

        delta = addr - start
        page = addr - (delta % stride)
        offset = addr - page
        self.emit("Descriptor", "{:#x}".format(page))
        self.emit("Stride", "{:#x} (sizeof(struct page))".format(stride))
        if offset:
            self.emit("Object offset", "+{:#x}".format(offset))

        # Sparse VMEMMAP reserves a broad virtual range but only populates the
        # portions that describe real memory sections.  Check the whole record,
        # rather than treating every canonical address in that range as a page.
        populated = is_valid_addr(page) and is_valid_addr(page + stride - 1)
        if not populated:
            self.emit("Candidate", "unpopulated VMEMMAP range (not a readable struct page)")
            self.emit("Confidence", "low")
        elif offset:
            self.emit("Candidate", "interior pointer into struct page")
            self.emit("Confidence", "low")
            self.emit("Remarks", Color.redify("address is not at a struct page boundary"))
        else:
            self.emit("Candidate", "struct page (describes one physical page frame)")
            self.emit("Confidence", "high")
        return

    def find_vmalloc_chunk(self, addr):
        """Return (start, end, flags) of the vmalloc used chunk containing addr, or None."""
        try:
            kvmalloc = Kernel.vmalloc()
            if self.rr:
                Cache.clear_cache_for(kvmalloc.initialize)
            if not kvmalloc.initialize():
                return None
            result = kvmalloc.get_areas(only_used=True)
        except Exception:
            return None
        if result is None:
            return None
        for state, va_start, va_end, _va_size, flags in result["areas"]:
            if state != "in-use" or not va_start <= addr < va_end:
                continue
            # the same notation as `vmalloc-dump`
            if flags is None:
                return va_start, va_end, "-"
            return va_start, va_end, "{:#x}".format(flags)
        return None

    def emit_vmalloc_chunk(self, addr, chunk, candidate_prefix):
        start, end, flags = chunk
        self.emit("Object base", "{:#x}".format(start))
        self.emit("Object offset", "+{:#x}".format(addr - start))
        self.emit("Size", "{:#x}".format(end - start))
        if flags:
            self.emit("Flags", flags)
        if flags:
            self.emit("Candidate", candidate_prefix + " ({:s})".format(flags))
        else:
            self.emit("Candidate", candidate_prefix)
        self.emit("Confidence", "medium")
        return

    def report_vmalloc(self, addr):
        self.emit("Allocator", "vmalloc")
        chunk = self.find_vmalloc_chunk(addr)
        if chunk:
            self.emit_vmalloc_chunk(addr, chunk, "vmalloc allocation")
            return
        self.emit("Candidate", "vmalloc region (no matching used chunk found)")
        self.emit("Confidence", "low")
        return

    def report_module(self, addr):
        self.emit("Allocator", "module loader (vmalloc-backed)")
        for _module, name, regions in Kernel.modules().get_loaded() or []:
            for region_name, base, size in regions:
                if not base <= addr < base + size:
                    continue
                self.emit("Module", name)
                self.emit("Object base", "{:#x}".format(base))
                self.emit("Object offset", "+{:#x}".format(addr - base))
                self.emit("Candidate", "kernel module image ({:s} {:s})".format(name, region_name))
                self.emit("Confidence", "high")
                self.report_symbol(addr)
                return
        # Modules share the vmalloc range on some arches; fall back to the vmalloc chunk lookup.
        chunk = self.find_vmalloc_chunk(addr)
        if chunk:
            self.emit_vmalloc_chunk(addr, chunk, "vmalloc allocation in module VA range")
            self.report_symbol(addr)
            return
        self.emit("Candidate", "module region (module not identified)")
        self.emit("Confidence", "low")
        self.report_symbol(addr)
        return

    def report_kernel_image(self, addr):
        self.emit("Allocator", "n/a (static kernel image)")
        self.emit("Candidate", "static kernel code/data")
        self.emit("Confidence", "high")
        self.report_symbol(addr)
        return

    def report_kernel_init(self, addr):
        # free_initmem() clears PG_reserved of the init sections and frees them to the buddy allocator
        page_state = self.get_page_state(addr)
        if page_state is None:
            self.emit("Allocator", "unknown (page metadata unavailable)")
            self.emit("State", "unknown")
            self.emit("Candidate", "init code/data, or a page reused after it was freed")
            self.emit("Confidence", "low")
        else:
            _, _, _, flags = page_state
            if KernelPage.has_flag(flags, "PG_reserved"):
                self.emit("Allocator", "n/a (static kernel image)")
                self.emit("Candidate", "init code/data (not freed yet)")
                self.emit("Confidence", "medium")
            else:
                self.report_lowmem(addr)
                self.emit("Remarks", "the init section was freed after boot")
        self.report_symbol(addr)
        return

    def report_symbol(self, addr):
        sym = Symbol.format(addr)
        if sym:
            self.emit("Symbol", sym)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if Kernel.version() is None:
            err("Could not find Linux kernel")
            return

        self.quiet_info("Resolving")
        if args.rescan:
            self.rr = "-r "
        else:
            self.rr = ""

        addr = args.address
        self.emit("Address", "{:#x}".format(addr))

        region = self.classify(addr)
        if region is None:
            self.emit("Mapping", "unknown")
            kind = None
        else:
            _start, _end, label, kind = region
            self.emit("Mapping", label)

        if kind == "vmemmap":
            self.report_vmemmap(addr)
        elif kind == "vmalloc":
            self.report_vmalloc(addr)
        elif kind == "module":
            self.report_module(addr)
        elif kind == "kernel_image":
            self.report_kernel_image(addr)
        elif kind == "kernel_init":
            self.report_kernel_init(addr)
        elif kind == "other":
            self.emit("Allocator", "n/a")
            self.emit("Candidate", "special kernel region")
            self.emit("Confidence", "high")
            self.report_symbol(addr)
        else:
            self.report_lowmem(addr)
        return


class KernelAllocTracer:
    """Resolve what the kernel allocator tracers need (kmalloc-tracer, kmalloc-allocated-by, kuaf-watch, kpage-watch and
    ktrace, and their breakpoints): the current task, the slab cache of an object, the hooked allocator symbols of each
    kernel version and the struct page passed to the slab hooks. Nothing here prints; see KernelAllocTracerOutput."""

    @staticmethod
    def create_option_info(args, target_task=None):
        dic = {
            "print_null": args.print_null,
            "backtrace": args.backtrace,
            "filter": args.filter,
            "dump_chunk": args.dump_chunk,
            "task_name": getattr(args, "task_name", []),
            "target_task": target_task,
        }
        option_info = GefUtil.dict_to_namedtuple("OptionInfo", dic)
        return option_info

    @staticmethod
    def clear_disabled_breakpoints(name, force=False, owner=None):
        if owner is not None:
            breakpoints = GefUtil.get_owned_breakpoints(owner)
        else:
            breakpoints = gdb.breakpoints() or ()
        for bp in breakpoints:
            try:
                if bp.__class__.__name__ != name:
                    continue
                if force is False and bp.enabled:
                    continue
                bp.delete()
            except Exception:
                pass
        return

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def get_extra_info(allocator):
        if allocator == "SLUB":
            resolver = Kernel.slub()
            KernelSlub.warmup_page2virt()
        elif allocator == "SLUB_TINY":
            resolver = Kernel.slub_tiny()
            KernelSlub.warmup_page2virt()
        elif allocator == "SLAB":
            resolver = Kernel.slab()
        else:
            return None
        if not resolver.initialize():
            return None
        dic = {
            "kmem_cache_offset_name": resolver.kmem_cache_offset_name,
            "kmem_cache_offset_size": resolver.kmem_cache_offset_size,
        }
        if None in dic.values():
            return None
        # only for --meta, since Kernel.get_slab_object resolves the cache of an object
        dic["page_offset_slab_cache"] = getattr(resolver, "page_offset_slab_cache", None)
        return GefUtil.dict_to_namedtuple("ExtraInfo", dic)

    @staticmethod
    def get_task():
        task = KernelTask.get_current_task()
        if not task:
            return 0, ""
        offset_comm = KernelTask.resolve_offset_comm()
        if offset_comm is None:
            return task, "???"
        return task, read_cstring_from_memory(task + offset_comm, allow_non_ascii=True) or "???"

    @staticmethod
    def get_offset_pid():
        """Return offsetof(task_struct, pid), or None if the task layout is not resolved."""
        ktask = Kernel.task()
        if ktask.initialize():
            return ktask.offset_pid
        return None

    @staticmethod
    def get_task_info(offset_pid=None):
        """Return (task, comm, pid, cpu) of the current context. pid is None without `offset_pid`."""
        cpu = KernelPerCpu.get_cpu_index(gdb.selected_thread())
        task_addr, comm = KernelAllocTracer.get_task()
        if task_addr and offset_pid is not None:
            pid = read_int32_from_memory(task_addr + offset_pid)
        else:
            pid = None
        return task_addr, comm, pid, cpu

    @staticmethod
    def virt2name_and_size(vaddr):
        obj = Kernel.get_slab_object(vaddr, allow_unaligned=False)
        if not obj:
            return None
        return obj["name"], obj["object_size"]

    @staticmethod
    def resolve_slab_object(addr):
        """Resolve (object_base, cache_name, object_size, state) for a slab address, or None."""
        obj = Kernel.get_slab_object(addr)
        if not obj:
            return None
        freed = KernelSlabContains.is_freed(obj["object_base"], obj["name"], obj.get("kmem_cache"))
        if freed:
            state = "freed"
        elif freed is None:
            state = None
        else:
            state = "allocated"
        return obj["object_base"], obj["name"], obj["object_size"], state

    @staticmethod
    def get_kmem_cache_name_offset(allocator):
        """Return offsetof(kmem_cache, name) resolved by the resolver of `allocator` as its dump command (e.g.
        `slub-dump --meta`) shows it, or None."""
        if allocator in ("SLUB", "SLUB_TINY"):
            # slub-dump and slub-tiny-dump resolve page2virt first
            KernelSlub.warmup_page2virt()
        if allocator == "SLUB":
            if not Kernel.version():
                return None
            resolver = Kernel.slub()
        elif allocator == "SLUB_TINY":
            resolver = Kernel.slub_tiny()
        elif allocator == "SLAB":
            resolver = Kernel.slab()
        else:
            return None
        # the offset is resolved early, so it is available even if a later step of the initialization fails
        resolver.initialize()
        return getattr(resolver, "kmem_cache_offset_name", None)

    @staticmethod
    def get_kmem_cache_name(kmem_cache, name_offset):
        """Return the name of `kmem_cache`, or None."""
        if name_offset is None or not kmem_cache:
            return None
        try:
            name_ptr = read_int_from_memory(kmem_cache + name_offset)
            return read_cstring_from_memory(name_ptr)
        except gdb.error:
            return None

    @staticmethod
    def get_kmalloc_kfree_syms():
        # `kmalloc` is always inlined and not exported, so its symbol cannot be identified.
        # Therefore, you must set a breakpoint in a function that is exported instead of kmalloc.
        # This can be done by checking EXPORT_SYMBOL, and a tool to automate this is dev/update-kmalloc-tracer.
        # The same symbol may be found multiple times from different *.c files, and they can be treated as the same.
        """
        [3.0~3.15]
        EXPORT_SYMBOL(__kmalloc);
        EXPORT_SYMBOL(__kmalloc_node);
        EXPORT_SYMBOL(__kmalloc_node_track_caller);
        EXPORT_SYMBOL(__kmalloc_track_caller);
        EXPORT_SYMBOL(__krealloc);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmalloc_order_trace);
        EXPORT_SYMBOL(kmem_cache_alloc);
        EXPORT_SYMBOL(kmem_cache_alloc_node);
        EXPORT_SYMBOL(kmem_cache_alloc_node_trace);
        EXPORT_SYMBOL(kmem_cache_alloc_trace);
        EXPORT_SYMBOL(krealloc);
        [3.16~5.5]
        EXPORT_SYMBOL(__kmalloc);
        EXPORT_SYMBOL(__kmalloc_node);
        EXPORT_SYMBOL(__kmalloc_node_track_caller);
        EXPORT_SYMBOL(__kmalloc_track_caller);
        EXPORT_SYMBOL(__krealloc);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmalloc_order);
        EXPORT_SYMBOL(kmalloc_order_trace);
        EXPORT_SYMBOL(kmem_cache_alloc);
        EXPORT_SYMBOL(kmem_cache_alloc_node);
        EXPORT_SYMBOL(kmem_cache_alloc_node_trace);
        EXPORT_SYMBOL(kmem_cache_alloc_trace);
        EXPORT_SYMBOL(krealloc);
        [5.6~5.17]
        EXPORT_SYMBOL(__kmalloc);
        EXPORT_SYMBOL(__kmalloc_node);
        EXPORT_SYMBOL(__kmalloc_node_track_caller);
        EXPORT_SYMBOL(__kmalloc_track_caller);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmalloc_order);
        EXPORT_SYMBOL(kmalloc_order_trace);
        EXPORT_SYMBOL(kmem_cache_alloc);
        EXPORT_SYMBOL(kmem_cache_alloc_node);
        EXPORT_SYMBOL(kmem_cache_alloc_node_trace);
        EXPORT_SYMBOL(kmem_cache_alloc_trace);
        EXPORT_SYMBOL(krealloc);
        [5.18~6.0]
        EXPORT_SYMBOL(__kmalloc);
        EXPORT_SYMBOL(__kmalloc_node);
        EXPORT_SYMBOL(__kmalloc_node_track_caller);
        EXPORT_SYMBOL(__kmalloc_track_caller);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmalloc_order);
        EXPORT_SYMBOL(kmalloc_order_trace);
        EXPORT_SYMBOL(kmem_cache_alloc);
        EXPORT_SYMBOL(kmem_cache_alloc_lru);
        EXPORT_SYMBOL(kmem_cache_alloc_node);
        EXPORT_SYMBOL(kmem_cache_alloc_node_trace);
        EXPORT_SYMBOL(kmem_cache_alloc_trace);
        EXPORT_SYMBOL(krealloc);
        [6.1~6.9]
        EXPORT_SYMBOL(__kmalloc);
        EXPORT_SYMBOL(__kmalloc_node);
        EXPORT_SYMBOL(__kmalloc_node_track_caller);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmalloc_large);
        EXPORT_SYMBOL(kmalloc_large_node);
        EXPORT_SYMBOL(kmalloc_node_trace);
        EXPORT_SYMBOL(kmalloc_trace);
        EXPORT_SYMBOL(kmem_cache_alloc);
        EXPORT_SYMBOL(kmem_cache_alloc_lru);
        EXPORT_SYMBOL(kmem_cache_alloc_node);
        EXPORT_SYMBOL(krealloc);
        [6.10]
        EXPORT_SYMBOL(__kmalloc_node_noprof);
        EXPORT_SYMBOL(__kmalloc_noprof);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmalloc_large_node_noprof);
        EXPORT_SYMBOL(kmalloc_large_noprof);
        EXPORT_SYMBOL(kmalloc_node_trace_noprof);
        EXPORT_SYMBOL(kmalloc_node_track_caller_noprof);
        EXPORT_SYMBOL(kmalloc_trace_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_lru_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_node_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_noprof);
        EXPORT_SYMBOL(krealloc_noprof);
        [6.11~6.17]
        EXPORT_SYMBOL(__kmalloc_cache_node_noprof);
        EXPORT_SYMBOL(__kmalloc_cache_noprof);
        EXPORT_SYMBOL(__kmalloc_large_node_noprof);
        EXPORT_SYMBOL(__kmalloc_large_noprof);
        EXPORT_SYMBOL(__kmalloc_node_noprof);
        EXPORT_SYMBOL(__kmalloc_node_track_caller_noprof);
        EXPORT_SYMBOL(__kmalloc_noprof);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmem_cache_alloc_lru_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_node_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_noprof);
        EXPORT_SYMBOL(krealloc_noprof);
        [6.18~7.1]
        EXPORT_SYMBOL(__kmalloc_cache_node_noprof);
        EXPORT_SYMBOL(__kmalloc_cache_noprof);
        EXPORT_SYMBOL(__kmalloc_large_node_noprof);
        EXPORT_SYMBOL(__kmalloc_large_noprof);
        EXPORT_SYMBOL(__kmalloc_node_noprof);
        EXPORT_SYMBOL(__kmalloc_node_track_caller_noprof);
        EXPORT_SYMBOL(__kmalloc_noprof);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmem_cache_alloc_lru_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_node_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_noprof);
        EXPORT_SYMBOL(krealloc_node_align_noprof);
        EXPORT_SYMBOL_GPL(kfree_nolock);
        EXPORT_SYMBOL_GPL(kmalloc_nolock_noprof);
        [7.2]
        EXPORT_SYMBOL(__kmalloc_cache_node_noprof);
        EXPORT_SYMBOL(__kmalloc_cache_noprof);
        EXPORT_SYMBOL(__kmalloc_large_node_noprof);
        EXPORT_SYMBOL(__kmalloc_large_noprof);
        EXPORT_SYMBOL(__kmalloc_node_noprof);
        EXPORT_SYMBOL(__kmalloc_node_track_caller_noprof);
        EXPORT_SYMBOL(__kmalloc_noprof);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmem_cache_alloc_lru_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_node_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_noprof);
        EXPORT_SYMBOL(krealloc_node_align_noprof);
        EXPORT_SYMBOL_GPL(kfree_nolock);
        EXPORT_SYMBOL_GPL(_kmalloc_nolock_noprof);
        [7.3~]
        EXPORT_SYMBOL(__kmalloc_cache_node_noprof);
        EXPORT_SYMBOL(__kmalloc_cache_noprof);
        EXPORT_SYMBOL(__kmalloc_large_node_noprof);
        EXPORT_SYMBOL(__kmalloc_large_noprof);
        EXPORT_SYMBOL(__kmalloc_node_noprof);
        EXPORT_SYMBOL(__kmalloc_node_track_caller_noprof);
        EXPORT_SYMBOL(__kmalloc_noprof);
        EXPORT_SYMBOL(kfree);
        EXPORT_SYMBOL(kmem_cache_alloc_lru_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_node_noprof);
        EXPORT_SYMBOL(kmem_cache_alloc_noprof);
        EXPORT_SYMBOL(krealloc_node_align_noprof);
        EXPORT_SYMBOL_GPL(kfree_nolock);
        EXPORT_SYMBOL_GPL(_kmalloc_nolock_noprof);
        EXPORT_SYMBOL_GPL(kfree_call_rcu_nolock);
        """

        # This list may be incomplete.
        # If you know of any memory-allocating functions that may be freed with kfree, please let me know.
        # The number is the argument index of the size. -1 means index 0 is `struct kmem_cache*`.
        kversion = Kernel.version()
        if kversion < "3.16":
            # SLAB before v3.7 takes the size first: kmem_cache_alloc_trace(size, cachep, flags)
            if kversion < "3.7" and Kernel.get_slab_type() == "SLAB":
                index_trace, index_node_trace = 0, 0
            else:
                index_trace, index_node_trace = 2, 3
            kmalloc_syms = [
                ["__kmalloc", 0],
                ["__kmalloc_node", 0],
                ["__kmalloc_node_track_caller", 0],
                ["__kmalloc_track_caller", 0],
                ["__krealloc", 1],
                ["kmalloc_order_trace", 0],
                ["kmem_cache_alloc", -1],
                ["kmem_cache_alloc_node", -1],
                ["kmem_cache_alloc_node_trace", index_node_trace],
                ["kmem_cache_alloc_trace", index_trace],
                ["krealloc", 1],
            ]
        elif kversion < "5.6":
            kmalloc_syms = [
                ["__kmalloc", 0],
                ["__kmalloc_node", 0],
                ["__kmalloc_node_track_caller", 0],
                ["__kmalloc_track_caller", 0],
                ["__krealloc", 1],
                ["kmalloc_order", 0],
                ["kmalloc_order_trace", 0],
                ["kmem_cache_alloc", -1],
                ["kmem_cache_alloc_node", -1],
                ["kmem_cache_alloc_node_trace", 3],
                ["kmem_cache_alloc_trace", 2],
                ["krealloc", 1],
            ]
        elif kversion < "5.18":
            kmalloc_syms = [
                ["__kmalloc", 0],
                ["__kmalloc_node", 0],
                ["__kmalloc_node_track_caller", 0],
                ["__kmalloc_track_caller", 0],
                ["kmalloc_order", 0],
                ["kmalloc_order_trace", 0],
                ["kmem_cache_alloc", -1],
                ["kmem_cache_alloc_node", -1],
                ["kmem_cache_alloc_node_trace", 3],
                ["kmem_cache_alloc_trace", 2],
                ["krealloc", 1],
            ]
        elif kversion < "6.1":
            kmalloc_syms = [
                ["__kmalloc", 0],
                ["__kmalloc_node", 0],
                ["__kmalloc_node_track_caller", 0],
                ["__kmalloc_track_caller", 0],
                ["kmalloc_order", 0],
                ["kmalloc_order_trace", 0],
                ["kmem_cache_alloc", -1],
                ["kmem_cache_alloc_lru", -1],
                ["kmem_cache_alloc_node", -1],
                ["kmem_cache_alloc_node_trace", 3],
                ["kmem_cache_alloc_trace", 2],
                ["krealloc", 1],
            ]
        elif kversion < "6.10":
            kmalloc_syms = [
                ["__kmalloc", 0],
                ["__kmalloc_node", 0],
                ["__kmalloc_node_track_caller", 0],
                ["kmalloc_large", 0],
                ["kmalloc_large_node", 0],
                ["kmalloc_node_trace", 3],
                ["kmalloc_trace", 2],
                ["kmem_cache_alloc", -1],
                ["kmem_cache_alloc_lru", -1],
                ["kmem_cache_alloc_node", -1],
                ["krealloc", 1],
            ]
        elif kversion < "6.11":
            kmalloc_syms = [
                ["__kmalloc_node_noprof", 0],
                ["__kmalloc_noprof", 0],
                ["kmalloc_large_node_noprof", 0],
                ["kmalloc_large_noprof", 0],
                ["kmalloc_node_trace_noprof", 3],
                ["kmalloc_node_track_caller_noprof", 0],
                ["kmalloc_trace_noprof", 2],
                ["kmem_cache_alloc_lru_noprof", -1],
                ["kmem_cache_alloc_node_noprof", -1],
                ["kmem_cache_alloc_noprof", -1],
                ["krealloc_noprof", 1],
            ]
        elif kversion < "6.18":
            kmalloc_syms = [
                ["__kmalloc_cache_node_noprof", 3],
                ["__kmalloc_cache_noprof", 2],
                ["__kmalloc_large_node_noprof", 0],
                ["__kmalloc_large_noprof", 0],
                ["__kmalloc_node_noprof", 0],
                ["__kmalloc_node_track_caller_noprof", 0],
                ["__kmalloc_noprof", 0],
                ["kmem_cache_alloc_lru_noprof", -1],
                ["kmem_cache_alloc_node_noprof", -1],
                ["kmem_cache_alloc_noprof", -1],
                ["krealloc_noprof", 1],
            ]
        elif kversion < "7.2":
            kmalloc_syms = [
                ["__kmalloc_cache_node_noprof", 3],
                ["__kmalloc_cache_noprof", 2],
                ["__kmalloc_large_node_noprof", 0],
                ["__kmalloc_large_noprof", 0],
                ["__kmalloc_node_noprof", 0],
                ["__kmalloc_node_track_caller_noprof", 0],
                ["__kmalloc_noprof", 0],
                ["kmem_cache_alloc_lru_noprof", -1],
                ["kmem_cache_alloc_node_noprof", -1],
                ["kmem_cache_alloc_noprof", -1],
                ["krealloc_node_align_noprof", 1],
                ["kmalloc_nolock_noprof", 0],
            ]
        else:
            kmalloc_syms = [
                ["__kmalloc_cache_node_noprof", 3],
                ["__kmalloc_cache_noprof", 2],
                ["__kmalloc_large_node_noprof", 0],
                ["__kmalloc_large_noprof", 0],
                ["__kmalloc_node_noprof", 0],
                ["__kmalloc_node_track_caller_noprof", 0],
                ["__kmalloc_noprof", 0],
                ["kmem_cache_alloc_lru_noprof", -1],
                ["kmem_cache_alloc_node_noprof", -1],
                ["kmem_cache_alloc_noprof", -1],
                ["krealloc_node_align_noprof", 1],
                ["_kmalloc_nolock_noprof", 0],
            ]

        if kversion < "6.18":
            kfree_syms = [
                ["kfree", 0],
            ]
        elif kversion < "7.3":
            kfree_syms = [
                ["kfree", 0],
                ["kfree_nolock", 0],
            ]
        else:
            kfree_syms = [
                ["kfree", 0],
                ["kfree_nolock", 0],
                ["kfree_call_rcu_nolock", 1],
            ]
        return kmalloc_syms, kfree_syms

    @staticmethod
    def get_page_alloc_syms(kversion):
        """
        [3.0~5.12]
        EXPORT_SYMBOL(__alloc_pages_nodemask);
        [5.13~6.9]
        EXPORT_SYMBOL(__alloc_pages);
        [6.10~6.13]
        EXPORT_SYMBOL(__alloc_pages_noprof);
        [6.14~]
        EXPORT_SYMBOL(__alloc_frozen_pages_noprof);
        """

        # This list may be incomplete.
        # If you know of any memory-allocating functions that may be freed with kfree, please let me know.
        # The number is the argument index of the order.
        if kversion < "5.13":
            return [["__alloc_pages_nodemask", 1]]
        elif kversion < "6.10":
            return [["__alloc_pages", 1]]
        elif kversion < "6.14":
            return [["__alloc_pages_noprof", 1]]
        else:
            # v6.15+: the nolock allocator (e.g. for BPF) takes pages from the freelists by itself.
            # alloc_pages_nolock_noprof() of v6.18+ calls alloc_frozen_pages_nolock_noprof().
            syms = [["__alloc_frozen_pages_noprof", 1]]
            sym, func_addr = KernelAllocTracer.first_resolvable([
                "alloc_frozen_pages_nolock_noprof",
                "alloc_pages_nolock_noprof", "try_alloc_pages_noprof"
            ])
            if sym:
                # (gfp_flags, nid, order) or (nid, order)
                if sym == "alloc_frozen_pages_nolock_noprof":
                    syms.append([sym, 2])
                else:
                    syms.append([sym, 1])
            return syms

    @staticmethod
    def get_page_bulk_alloc_syms(kversion):
        # order-0 pages allocated in bulk (e.g. vmalloc, page_pool) are taken from the pcp lists by itself.
        # [sym, whether page_list comes before page_array]
        if kversion >= "6.14":
            return ["alloc_pages_bulk_noprof", False]
        elif kversion >= "6.10":
            return ["alloc_pages_bulk_noprof", True]
        elif kversion >= "5.13":
            return ["__alloc_pages_bulk", True]
        else:
            return [None, None]

    @staticmethod
    def get_page_free_syms(kversion):
        # Hook the functions reached only after the refcount dropped to zero (not __free_pages,
        # which also runs for a put that does not free). [sym, index of page, index of order or None]
        # make_alloc_exact() of alloc_pages_exact() frees the unused tail pages by __free_pages_ok() directly,
        # which the others also call for a high order (the caller folds it, see is_called_from_hooks).
        if kversion >= "6.14":
            # v6.15+: __free_pages -> ___free_pages -> __free_frozen_pages, skipping free_frozen_pages.
            sym, func_addr = KernelAllocTracer.first_resolvable(["__free_frozen_pages", "free_frozen_pages"])
            if sym:
                return [[sym, 0, 1], ["__free_pages_ok", 0, 1]]
            return [["__free_pages_ok", 0, 1]]
        elif kversion >= "6.10":
            return [["free_unref_page", 0, 1], ["__free_pages_ok", 0, 1]]
        elif kversion >= "5.14":
            return [["free_unref_page", 0, 1], ["__free_pages_ok", 0, 1]]
        elif kversion >= "4.15":
            return [["free_unref_page", 0, None], ["__free_pages_ok", 0, 1]]
        else:
            return [["free_hot_cold_page", 0, None], ["__free_pages_ok", 0, 1]]

    @staticmethod
    def get_page_batch_free_syms(kversion):
        # order-0 pages freed in bulk skip the functions above and go straight to the pcp lists.
        # Before v4.15 free_hot_cold_page_list calls free_hot_cold_page per page, so it needs no hook.
        if kversion >= "6.9":
            return ["free_unref_folios", "folio_batch"]
        elif kversion >= "4.15":
            return ["free_unref_page_list", "list"]
        else:
            return [None, None]

    @staticmethod
    def get_slab_page_syms(allocator, kversion):
        # The function that hands a fresh page to a cache, and the one that gives it back,
        # as ordered candidates (the caller hooks the first that resolves). SLAB uses different
        # symbols than SLUB, and its inner helpers are often inlined, so an outer one is tried too.
        # {sym: how the page is passed (see get_slab_hook_page)}
        if allocator == "SLAB":
            if kversion < "3.13":
                return {"kmem_getpages": "virt"}, {"kmem_freepages": "virt", "slab_destroy": "slab_desc"}
            return {"kmem_getpages": "page", "cache_grow_begin": "page"}, {"kmem_freepages": "page", "slab_destroy": "page"}
        # allocate_slab is often inlined into its only caller new_slab, which takes and returns the same
        return {"allocate_slab": "page", "new_slab": "page"}, {"__free_slab": "page"}

    @staticmethod
    def first_resolvable(syms, match="exact"):
        """Return (sym, address) of the first resolvable one of `syms`, or (None, None).
        With match="split", a clone of gcc is also taken (e.g., `__free_slab.constprop.0`, `__free_pages_ok.part.66`)."""
        for sym in syms:
            func_addrs = Ksym.get_addrs(sym, match=match)
            if func_addrs:
                return sym, func_addrs[0]
        return None, None

    @staticmethod
    def is_called_from_hooks(caller_pc, owner, names, exclude):
        """Return True if `caller_pc` is in a function hooked by an entry breakpoint of `names` of `owner`
        other than `exclude`, i.e., the hooked functions call each other."""
        for bp in GefUtil.get_owned_breakpoints(owner):
            if bp is exclude or bp.__class__.__name__ not in names:
                continue
            for start in GefUtil.get_breakpoint_addresses(bp):
                end = Ksym.get_next_addr(start)
                if end is not None and start <= caller_pc < end:
                    return True
        return False

    @staticmethod
    def get_slab_hook_page(value, page_kind):
        """Return the struct page of `value` passed to a slab hook as `page_kind` (see get_slab_page_syms)."""
        # SLAB before v3.13 passes page_address(page), and its slab_destroy() takes the slab descriptor
        if page_kind == "virt":
            if value:
                return Kernel.virt2page(value)
            return None
        if page_kind == "slab_desc":
            # struct slab { struct list_head list; unsigned long colouroff; void *s_mem; ... }
            colouroff = read_int_from_memory(value + runtime.current_arch.ptrsize * 2)
            s_mem = read_int_from_memory(value + runtime.current_arch.ptrsize * 3)
            return Kernel.virt2page(s_mem - colouroff)
        return value

class KernelAllocTracerOutput:
    """Print what the kernel allocator tracers observe, and set their breakpoints with the progress output.
    These helpers print by design: they run in the stop handlers of the tracer breakpoints, or while a tracer sets
    its breakpoints. The kernel data they print is resolved by KernelAllocTracer."""

    @staticmethod
    def print_backtrace(backtrace):
        if not backtrace:
            return

        try:
            frame = gdb.newest_frame()
            while frame and frame.is_valid():
                addr = frame.pc()
                if not is_valid_addr(addr):
                    break
                gef_print("  " + Symbol.format(addr, missing="NO_SYMBOL", show_address=True, nocolor=True))
                frame = frame.older()
        except gdb.error:
            pass
        return

    @staticmethod
    def dump_chunk(dump, loc):
        if not dump:
            return
        if not is_valid_addr(loc):
            err("Invalid address")
            return
        # the first 0x40 bytes
        gdb.execute("dereference -n {:#x} {:d}".format(loc, 0x40 // runtime.current_arch.ptrsize))
        return

    @staticmethod
    def set_bp_to_kmalloc_kfree(option_info, extra_info):
        from gef.commands.kernel.dynamic import KfreeBreakpoint, KmallocBreakpoint

        kmalloc_syms, kfree_syms = KernelAllocTracer.get_kmalloc_kfree_syms()

        breakpoints = []
        missing = []
        for sym, index_of_size_arg in kmalloc_syms:
            func_addr = Ksym.get_addr(sym)
            if func_addr:
                gef_print(sym + ": ", end="")
                bp = KmallocBreakpoint(func_addr, sym, index_of_size_arg, option_info, extra_info)
                breakpoints.append(bp)
            else:
                missing.append(sym)
        for sym, index_of_addr_arg in kfree_syms:
            func_addr = Ksym.get_addr(sym)
            if func_addr:
                gef_print(sym + ": ", end="")
                bp = KfreeBreakpoint(func_addr, sym, index_of_addr_arg, option_info, extra_info)
                breakpoints.append(bp)
            else:
                missing.append(sym)
        if missing:
            warn("Unresolved hooks: {:s}".format(", ".join(missing)))
        return breakpoints

    @staticmethod
    def set_bp_to_alloc_free_pages(option_info, extra_info):
        from gef.commands.kernel.dynamic import AllocPagesBreakpoint, FreePagesBreakpoint

        # the same hooks as kpage-watch, e.g., the free functions run only after the refcount dropped to zero
        kversion = Kernel.version()
        alloc_pages_sym = KernelAllocTracer.get_page_alloc_syms(kversion)
        free_pages_sym = KernelAllocTracer.get_page_free_syms(kversion)

        breakpoints = []
        missing = []
        for sym, index_of_order_arg in alloc_pages_sym:
            func_addr = Ksym.get_addr(sym)
            if func_addr:
                gef_print(sym + ": ", end="")
                bp = AllocPagesBreakpoint(func_addr, sym, index_of_order_arg, option_info, extra_info)
                breakpoints.append(bp)
            else:
                missing.append(sym)
        bulk_sym, has_page_list = KernelAllocTracer.get_page_bulk_alloc_syms(kversion)
        if bulk_sym:
            func_addr = Ksym.get_addr(bulk_sym)
            if func_addr:
                gef_print(bulk_sym + ": ", end="")
                bp = AllocPagesBulkBreakpoint(func_addr, bulk_sym, has_page_list, option_info, extra_info)
                breakpoints.append(bp)
            else:
                missing.append(bulk_sym)
        for sym, index_of_addr_arg, index_of_order_arg in free_pages_sym:
            # e.g., __free_pages_ok.part.66 of v3.13
            _, func_addr = KernelAllocTracer.first_resolvable([sym], match="split")
            if func_addr:
                gef_print(sym + ": ", end="")
                bp = FreePagesBreakpoint(func_addr, sym, index_of_addr_arg, index_of_order_arg, option_info, extra_info)
                breakpoints.append(bp)
            else:
                missing.append(sym)
        batch_sym, batch_mode = KernelAllocTracer.get_page_batch_free_syms(kversion)
        if batch_sym:
            func_addr = Ksym.get_addr(batch_sym)
            if func_addr:
                gef_print(batch_sym + ": ", end="")
                bp = FreePagesBatchBreakpoint(func_addr, batch_sym, batch_mode, option_info, extra_info)
                breakpoints.append(bp)
            else:
                missing.append(batch_sym)
        if missing:
            warn("Unresolved hooks: {:s}".format(", ".join(missing)))
        return breakpoints

class AllocPagesBulkBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of the bulk page allocator (e.g., alloc_pages_bulk_noprof)."""

    def __init__(self, loc, sym, has_page_list, option, extra):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.has_page_list = has_page_list
        self.option = option
        self.extra = extra
        self.enabled = False
        return

    @staticmethod
    def get_pages(page_list, page_array, nr_pages):
        # the bulk allocator links order-0 pages to page_list by page->lru, or fills the empty slots of page_array
        if page_list:
            offset_lru = KernelPage.get_page_layout()["lru"]
            pages = []
            node = read_int_from_memory(page_list)
            for _ in range(4096):
                if node == page_list or not is_valid_addr(node):
                    break
                pages.append(node - offset_lru)
                node = read_int_from_memory(node)
            return pages
        if not is_valid_addr(page_array) or nr_pages <= 0:
            return []
        data = read_memory(page_array, nr_pages * runtime.current_arch.ptrsize)
        return [page for page in slice_unpack(data, runtime.current_arch.ptrsize) if page]

    def stop(self):
        Cache.reset_gef_caches()

        # filtering by task addr
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.option.target_task and task_addr != self.option.target_task:
            return False

        # filtering by task name
        if self.option.task_name and task_name not in self.option.task_name:
            return False

        # (gfp, preferred_nid, nodemask, int nr_pages, struct list_head *page_list (~v6.13), struct page **page_array)
        nr_pages = u2i(Kernel.get_ith_parameter(3)[1], 32)
        if self.has_page_list:
            page_list = Kernel.get_ith_parameter(4)[1]
            page_array = Kernel.get_ith_parameter(5)[1]
        else:
            page_list = 0
            page_array = Kernel.get_ith_parameter(4)[1]
        # the pages that are already there at the entry are not allocated by this call
        pages_at_entry = AllocPagesBulkBreakpoint.get_pages(page_list, page_array, nr_pages)

        # Use gdb.Breakpoint instead of gdb.FinishBreakpoint because gdb.FinishBreakpoint is buggy
        ret_addr = Kernel.get_return_address()
        AllocPagesBulkRetBreakpoint(
            ret_addr, self.sym, page_list, page_array, nr_pages, pages_at_entry, task_addr, self.option, self.extra,
        )
        return False

class AllocPagesBulkRetBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of the bulk page allocator."""

    def __init__(self, loc, sym, page_list, page_array, nr_pages, pages_at_entry, task_addr, option, extra):
        # Note that specifying temporary=True does not remove the breakpoint if stop() returns False.
        super().__init__("*{:#x}".format(loc), gdb.BP_BREAKPOINT, internal=True)
        self.sym = sym
        self.page_list = page_list
        self.page_array = page_array
        self.nr_pages = nr_pages
        self.pages_at_entry = pages_at_entry
        self.task_addr = task_addr
        self.option = option
        self.extra = extra
        self.call_context = Kernel.get_call_context(task_addr)
        KernelAllocTracer.clear_disabled_breakpoints("AllocPagesBulkRetBreakpoint", owner=self.option)
        return

    def stop(self):
        Cache.reset_gef_caches()

        # check if another thread is detected
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.call_context != Kernel.get_call_context(task_addr, at_return=True):
            return False

        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name))
        size = KernelAddressHeuristicFinder.consts().PAGE_SIZE
        for allocated_page in AllocPagesBulkBreakpoint.get_pages(self.page_list, self.page_array, self.nr_pages):
            if allocated_page in self.pages_at_entry:
                continue
            allocated_virt = Kernel.page2virt(allocated_page)
            if allocated_virt is None:
                allocated_virt = 0
            allocated_virt_s = Color.colorify_hex(
                allocated_virt, Config.get("theme.heap_page_address"),
            )

            # print less info
            gef_print("{:s} {:40s}: {:s} (page: {:#x}, order: {:d}, size: {:#x})".format(
                task_prefix, self.sym, allocated_virt_s, allocated_page, 0, size,
            ))
            KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
            KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, allocated_virt)
        self.enabled = False
        return False

class FreePagesBatchBreakpoint(gdb.Breakpoint):
    """Create a breakpoint to print information of the batched page free (free_unref_folios or free_unref_page_list).
    These paths return order-0 pages (and large folios) to the buddy without the functions of FreePagesBreakpoint."""

    def __init__(self, loc, sym, mode, option, extra):
        super().__init__("*{:#x}".format(Kernel.get_local_entry(loc)), gdb.BP_BREAKPOINT, internal=False)
        self.sym = sym
        self.mode = mode
        self.option = option
        self.extra = extra
        self.enabled = False
        return

    def stop(self):
        Cache.reset_gef_caches()

        # filtering by task addr
        task_addr, task_name = KernelAllocTracer.get_task()
        if self.option.target_task and task_addr != self.option.target_task:
            return False

        # filtering by task name
        if self.option.task_name and task_name not in self.option.task_name:
            return False

        # [(page, order), ...]
        arg0 = Kernel.get_ith_parameter(0)[1]
        to_free_pages = []
        if self.mode == "folio_batch":
            # struct folio_batch { u8 nr; u8 i; bool drained; struct folio *folios[PAGEVEC_SIZE]; }
            nr = read_int8_from_memory(arg0)
            for i in range(min(nr, 31)):
                folio = read_int_from_memory(arg0 + runtime.current_arch.ptrsize + runtime.current_arch.ptrsize * i)
                # a large folio (e.g. THP) is freed here as well
                to_free_pages.append((folio, KernelPage.get_folio_order(folio, KernelPage.get_sizeof_struct_page())))
        else:
            # a list_head of order-0 pages linked by page->lru
            offset_lru = KernelPage.get_page_layout()["lru"]
            node = read_int_from_memory(arg0)
            for _ in range(4096):
                if node == arg0 or not is_valid_addr(node):
                    break
                to_free_pages.append((node - offset_lru, 0))
                node = read_int_from_memory(node)

        task_prefix = Color.boldify("[task:{:#018x} {:16s}]".format(task_addr, task_name))
        for to_free_page, order in to_free_pages:
            to_free_virt = Kernel.page2virt(to_free_page)
            if to_free_virt is None:
                to_free_virt = 0
            to_free_virt_s = Color.colorify_hex(
                to_free_virt, Config.get("theme.heap_page_address"),
            )
            size = KernelAddressHeuristicFinder.consts().PAGE_SIZE * (2 ** order)

            # print less info
            gef_print("{:s} {:40s}: {:s} (page: {:#x}, order: {:d}, size: {:#x})".format(
                task_prefix, self.sym, to_free_virt_s, to_free_page, order, size,
            ))
            KernelAllocTracerOutput.print_backtrace(self.option.backtrace)
            KernelAllocTracerOutput.dump_chunk(self.option.dump_chunk, to_free_virt)
        return False
