"""GEF kernel commands (category 06-g) extracted from the monolithic gef.py.

Qemu-system/KGDB Cooperation - Linux Advanced: kernel module/device/config
inspection (kmod, kblockdevs, kchardevs, kops, ksysctl, kfilesystems,
kclocksource, ktimer, kpcidev, kconfig, kdmesg, syscall-table-view, kpipe,
kbpf, kipcs, kdevio, kdmabuf, kirq, knetdev). Auto-discovered by gef.bootstrap
via pkgutil.walk_packages.
"""
import argparse
import bisect
import collections
import itertools
import os
import re
import struct
import subprocess
import sys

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
from gef.core.address import AddressUtil, Endian
from gef.core.cache import Cache
from gef.core.color import Color, err, info, titlify, warn
from gef.core.config import Config
from gef.core.instruction import Disasm, get_insn, get_insn_next
from gef.core.display import ProgressBar
from gef.core.http import http_get
from gef.core.kernel import (AddrMap, Kernel, KernelDevice, KernelListHead, KernelMapleTree, KernelModule,
                             KernelLsm, KernelNftables, KernelPath, KernelRBTree, KernelRadixTree, KernelResourceLayout,
                             KernelSlab, KernelSlub, KernelSlubTiny,
                             KernelTask, KernelVersion, KernelXArray, Ksym)
from gef.core.memory import (
    hexdump,
    is_ascii_string,
    is_double_link_list,
    is_valid_addr,
    is_valid_addr_addr,
    read_cstring_from_memory,
    read_int16_from_memory,
    read_int32_from_memory,
    read_int64_from_memory,
    read_int8_from_memory,
    read_int_from_memory,
    read_memory,
    u16,
    u32,
    u64,
)
from gef.core.pagewalk import KernelAddressHeuristicFinder, KernelAddressHeuristicFinderUtil
from gef.core.qemu import QemuMonitor
from gef.core.process import (
    ProcessMap,
    get_pagesize,
    get_pagesize_mask_high,
    is_32bit,
    is_64bit,
    is_arm32,
    is_arm64,
    is_hppa32,
    is_kgdb,
    is_m68k,
    is_qemu_system,
    is_riscv32,
    is_riscv64,
    is_sparc32,
    is_sparc32plus,
    is_sparc64,
    is_x86,
    is_x86_32,
    is_x86_64,
)
from gef.core.registers import to_unsigned_long
from gef.core.strings import String
from gef.core.symbols import Symbol
from gef.core.syscall import Syscall
from gef.core.utils import (GEF_TEMP_DIR, GefUtil, align, align_to_ptrsize, slicer, slice_unpack,
                            switch_to_intel_syntax, u2i)


@register_command
class KernelModuleCommand(GenericCommand, BufferingOutput):
    """Display kernel module list."""

    _cmdline_ = "kmod"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("-s", "--resolve-symbol", action="store_true", help="try to resolve symbols.")
    group.add_argument("-a", "--apply-symbol", action="store_true",
                        help="try to apply symbol in the form 'module_name.symbol'.")
    parser.add_argument("--symbol-unsort", action="store_true",
                        help="print resolved symbols without sorting by address.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="REGEXP filter.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n.",
        "",
        "Simplified module structure:",
        "",
        "                   +-module-------------------------+",
        "+-modules-----+    | ...                            |",
        "| list_head   |--->| list                           |--->...",
        "+-------------+    | name[]                         |",
        "                   | ...                            |",
        "                   | mem[] (v6.4~)                  |",
        "                   |     base                       |",
        "                   |     size                       |",
        "                   |     ...                        |",
        "                   | core_layout (v4.5~v6.3)        |",
        "                   |     base                       |",
        "                   |     size                       |",
        "                   |     text_size                  |",
        "                   |     ro_size                    |",
        "                   |     ro_after_init_size (v4.8~) |",
        "                   |     ...                        |",
        "                   | module_core    (~v4.4)         |",
        "                   | init_size      (~v4.4)         |",
        "                   | core_size      (~v4.4)         |",
        "                   | init_text_size (~v4.4)         |  +-->+-mod_kallsyms---+",
        "                   | core_text_size (~v4.4)         |  |   | symtab         |",
        "                   | ...                            |  |   | num_symtab     |",
        "                   | kallsyms                       |--+   | strtab         |",
        "                   | ...                            |      | typetab (v5.2~)|",
        "                   +--------------------------------+      +----------------+",
        "",
        "Since v6.4, each type of mem[] (text, data, rodata, ro_after_init, init_*) is allocated separately,",
        "so each allocated type is displayed on its own line. Before v6.4, the whole core is displayed as `core`,",
        "but PPC32 (CONFIG_ARCH_WANTS_MODULES_DATA_IN_VMALLOC) displays the text as `core` and the data as `data`.",
        "",
        "Notes for -a option:",
        "- You can check the added symbols with the `symbols` command.",
        "- Symbols are applied per region of the module memory. Symbols outside them (e.g., per-cpu variables) are skipped.",
        "- Added symbols are in the format `module_name.symbol` to avoid collisions.",
        "  When used from the command line, they must be enclosed in single quotes.",
        "  e.g., `p 'virtio_net.__this_module'`",
    ])

    def print_symbol(self, entries, symbol_unsort):
        self.out.append(titlify("module symbols"))
        # symbol_unsort is used for debugging.
        if not symbol_unsort:
            entries = sorted(entries)
        # add output
        for sym_addr, sym_type, sym_name in entries:
            self.out.append("{:#018x} {:s} {:s}".format(sym_addr, sym_type, sym_name))
        self.out.append(titlify(""))
        return

    def remove_symbol_elf(self, module_name, region_name):
        sym_elf_path = os.path.join(GEF_TEMP_DIR, "kmod-{:s}-{:s}.elf".format(module_name, region_name))
        # gdb holds the realpath (e.g., TMPDIR via a symlink), which remove-symbol-file also needs
        real_path = os.path.realpath(sym_elf_path)
        for objfile in gdb.objfiles():
            if objfile.filename == real_path:
                gdb.execute("remove-symbol-file {:s}".format(GefUtil.quote_gdb_argument(real_path)), to_string=True)
        if os.path.exists(sym_elf_path):
            os.unlink(sym_elf_path)
        return sym_elf_path

    def apply_symbol_region(self, module_name, region_name, text_base, text_end, entries):
        # remove old file
        sym_elf_path = self.remove_symbol_elf(module_name, region_name)

        # make blank ELF
        text_base &= get_pagesize_mask_high()
        blank_elf = GefUtil.create_blank_elf(text_base, text_end)
        if blank_elf is None:
            self.quiet_err("Failed to create blank ELF")
            return

        # modules often contain the same symbols, such as "__this_module".
        # to avoid collisions, register them in the form "module_name.symbol".
        symbols = [(sym_addr, sym_type, "{:s}.{:s}".format(module_name, sym_name)) for sym_addr, sym_type, sym_name in entries]

        # embedding symbols
        for processed_count in GefUtil.embed_symbols(blank_elf, text_base, symbols):
            self.quiet_info("{:s} ({:s}): {:d} entries were processed".format(module_name, region_name, processed_count))
        os.rename(blank_elf, sym_elf_path)

        # apply
        cmd = "add-symbol-file {:s} {:#x}".format(GefUtil.quote_gdb_argument(sym_elf_path), text_base)
        self.quiet_info("Execute `{:s}`".format(cmd))
        gdb.execute(cmd, to_string=True)
        return

    def apply_symbol(self, module_name, regions, entries):
        # the null symbol
        entries = [entry for entry in entries if entry[0] and entry[2]]
        # the mapping symbols (e.g., `$d` of ARM32 and `.L0 ` of RISC-V) hide the functions in gdb,
        # so they are skipped like is_mapping_symbol() of find_kallsyms_symbol()
        entries = [entry for entry in entries if not entry[2].startswith(("$", ".L", "L0"))]
        if not entries:
            self.quiet_err("No symbols")
            return

        # v6.4~ allocates each region separately, and a lower region may be placed after a higher one,
        # so the symbols are embedded into an ELF per region
        groups = {region_name: [] for region_name, _base, _size in regions}
        skipped = []
        for entry in entries:
            sym_addr = entry[0]
            region_name = next((name for name, base, size in regions if base <= sym_addr < base + size), None)
            if region_name is None:
                # the end marker of a region
                region_name = next((name for name, base, size in regions if sym_addr == base + size), None)
            if region_name is None:
                skipped.append(entry)
                continue
            groups[region_name].append(entry)

        if skipped:
            # e.g., per-cpu variables
            names = ", ".join(sym_name for _sym_addr, _sym_type, sym_name in skipped[:5])
            if len(skipped) > 5:
                names += ", ..."
            self.quiet_warn(
                "{:s}: {:d} symbols outside the module memory were skipped ({:s})".format(module_name, len(skipped), names)
            )

        # the regions freed since the last time (e.g., init_text after the initialization) must not keep
        # the old symbols at the freed addresses
        for region_name in ["core"] + KernelModule.MOD_MEM_TYPES:
            if region_name not in groups:
                self.remove_symbol_elf(module_name, region_name)

        for region_name, base, size in regions:
            if not groups[region_name]:
                continue
            # `entries` is in symtab order, not sorted by address
            text_end = max([base + size] + [entry[0] for entry in groups[region_name]])
            self.apply_symbol_region(module_name, region_name, base, text_end, groups[region_name])
        return

    def parse_module(self):
        if not self.args.apply_symbol:
            if not self.args.quiet:
                fmt = "{:<18s} {:<24s} {:<18s} {:<18s} {:s}"
                legend = ["module", "module->name", "base", "size", "type"]
                self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        progress = not self.args.quiet and not self.args.apply_symbol
        for module in ProgressBar(self.module_addrs, disable=not progress):
            name_string = self.kmod.get_name(module)
            if not GefUtil.matches_regex(name_string, self.args.filter):
                continue

            regions = self.kmod.get_regions(module)

            if not self.args.apply_symbol:
                for region_name, base, size in regions:
                    self.out.append(
                        "{:#018x} {:<24s} {:#018x} {:#018x} {:s}".format(module, name_string, base, size, region_name)
                    )

            if self.args.resolve_symbol:
                entries = self.kmod.parse_kallsyms(module, progress=progress)
                self.print_symbol(entries, self.args.symbol_unsort)

            elif self.args.apply_symbol:
                entries = self.kmod.parse_kallsyms(module)
                self.apply_symbol(name_string, regions, entries)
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
        self.kmod = Kernel.modules()

        # modules
        ret = self.kmod.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kmod.meta):
                func(line)
        if not ret:
            self.quiet_err("Failed to initialize")
            return

        # get module addrs
        self.module_addrs, meta = self.kmod.get_addrs()
        for func, line in Kernel.export_meta(self, meta):
            func(line)
        if self.module_addrs == []:
            self.quiet_err("Could not find any modules")
            return
        self.quiet_info("Num of modules: {:d}".format(len(self.module_addrs)))

        # module->{mem,core_layout,module_core}, and module->kallsyms if needed
        initializers = [(self.kmod.initialize_memory, "memory_meta")]
        if args.resolve_symbol or args.apply_symbol:
            initializers.append((self.kmod.initialize_kallsyms, "kallsyms_meta"))
        for initializer, meta_name in initializers:
            ret = initializer(self.module_addrs)
            if args.meta or not ret:
                for func, line in Kernel.export_meta(self, getattr(self.kmod, meta_name)):
                    func(line)
            if not ret:
                self.quiet_err("Failed to initialize")
                return

        if args.meta:
            return

        # parse modules
        self.out = []
        self.parse_module()
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelBlockDevicesCommand(GenericCommand, BufferingOutput):
    """Display block device list."""

    _cmdline_ = "kbdev"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "If the debug information has struct block_device, block devices are listed from the inodes of the bdev",
        "pseudo filesystem. Otherwise, the bdev_cache dump, which does not include full slabs, is supplemented with",
        "block devices referenced by mounted filesystems. If none are found since v5.11, devices_kset and",
        "gendisk->part0 supply the samples. The others are found by the layout measured with them,",
        "from the block devices in devices_kset (v5.11~) or from the inodes of the bdev pseudo filesystem (~v5.10).",
        "",
        "The name is built from bd_disk->disk_name and the partition number, in the same way as the kernel.",
        "Before v5.11, bd_disk is set only while the block device is opened.",
        "If it cannot be resolved, the name is guessed from the major/minor number and marked as `(guessed)`.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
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

        kbdev = Kernel.block_device()
        if not kbdev.initialize():
            for func, line in Kernel.export_meta(self, kbdev.meta):
                func(line)
            return

        # every source only supplements the others, so get_bdevs() always returns a list. If nothing is found,
        # it is reported below, and the sources that failed are in kbdev.errors and kbdev.meta
        bdevs = kbdev.get_bdevs()
        for func, line in Kernel.export_meta(self, kbdev.errors):
            func(line)
        if args.meta:
            for func, line in Kernel.export_meta(self, kbdev.meta):
                func(line)
            return

        bdevs_with_info = kbdev.get_bdev_infos(bdevs)
        if not bdevs_with_info:
            if bdevs:
                self.quiet_err("Could not find any bdev (after filtering major == 0)")
            else:
                self.quiet_err("Could not find any bdev")
            return

        self.out = []
        if not args.quiet:
            fmt = "{:<18s} {:<18s} {:<6s} {:<6s} {:s}"
            legend = ["bdev", "gendisk", "major", "minor", "name"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for major, minor, bdev, gendisk, name in sorted(bdevs_with_info):
            self.out.append("{:#018x} {:#018x} {:<6d} {:<6d} {:s}".format(bdev, gendisk, major, minor, name))

        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelCharacterDevicesCommand(GenericCommand, BufferingOutput):
    """Display character device list."""

    _cmdline_ = "kcdev"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-N", "--nodes", action="store_true",
                        help="list the device nodes (struct device with devt) instead of the registered ranges.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable verbose mode.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -n",
        "{0:s} -n -v",
        "{0:s} -n --nodes",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "Simplified cdev structure:",
        "",
        "+-chrdevs[255]-+    +-char_device_struct-+",
        "| [0]          |--->| next               |--->...",
        "| ...          |    | major              |",
        "| [254]        |    | baseminor          |           +--->+-cdev--+  +-->+-kobject-+",
        "+--------------+    | minorct            |           |    | kobj  |--+   | name    |",
        "                    | name[64]           |           |    | ...   |      | ...     |",
        "                    | cdev               |-----------+    | ops   |      | parent  |",
        "                    +--------------------+           |    | ...   |      | ...     |",
        "                                                     |    | dev   |      +---------+",
        "+----------+    +-kobj_map----+    +-probe-+         |    | ...   |",
        "| cdev_map |--->| probes[0]   |--->| next  |--->...  |    +-------+",
        "+----------+    | ...         |    | dev   |         |",
        "                | probes[254] |    | ...   |         |",
        "                | lock        |    | data  |---------+",
        "                +-------------+    +-------+",
        "",
        "The character devices are managed at chrdevs[] and cdev_map.",
        "This command uses each of them to get the structure information.",
        "",
        "Each line is a registered range of minors, not a device node.",
        "`name (guessed)` is guessed from the static major/minor table only when the range has a single minor.",
        "`-v` also shows the cdevs registered in the middle of a range (e.g., each tty port).",
        "`--nodes` lists the device nodes from devices_kset with their sysfs names and the cdev that serves each.",
        "Block devices are excluded from them.",
    ])

    def print_meta(self):
        """Print the meta lines that the resolver recorded in the last step."""
        for func, line in Kernel.export_meta(self, self.kcdev.pop_meta()):
            func(line)
        return

    def print_nodes(self, nodes):
        self.out = []
        if not self.args.quiet:
            fmt = "{:<18s} {:<20s} {:<12s} {:<6s} {:<6s} {:<18s} {:<18s} {:<s}"
            legend = ["device", "name (sysfs)", "class", "major", "minor", "chrdev name", "cdev", "cdev->ops"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for device, name, class_name, major, minor, region_name, cdev, ops in nodes:
            self.out.append("{:#018x} {:<20s} {:<12s} {:<6d} {:<6d} {:<18s} {:#018x} {:s}".format(
                device, name, class_name, major, minor, region_name or "-", cdev,
                Symbol.format(ops, show_address=True, nocolor=True),
            ))
        self.print_output(check_terminal_size=True)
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

        self.kcdev = Kernel.char_device()
        self.kcdev.initialize()

        chrdev_addrs = self.kcdev.get_chrdev_list()
        self.print_meta()
        if chrdev_addrs is None:
            return
        cdev_addrs = self.kcdev.get_cdev_list()
        self.print_meta()
        if cdev_addrs is None:
            return

        merged, regions = self.kcdev.merge_devices(chrdev_addrs, cdev_addrs)
        self.print_meta()

        # add ops info
        off_ops = self.kcdev.get_offset_ops([v["cdev"] for k, v in merged.items() if v["cdev"]])
        self.print_meta()
        if off_ops is None:
            return

        self.kcdev.verify_cdevs(cdev_addrs, off_ops)
        self.print_meta()

        if args.nodes:
            nodes = self.kcdev.get_device_nodes(regions, cdev_addrs, off_ops)
            self.print_meta()
            if nodes is None:
                return
            self.print_nodes(nodes)
            return

        self.kcdev.resolve_ops_and_parents(merged, off_ops)

        # print
        self.out = []
        if not args.quiet:
            fmt = "{:<18s} {:<18s} {:<24s} {:<6s} {:<15s} {:<7s} {:<18s} {:<18s} {:18s} {:<s}"
            legend = [
                "chrdev", "name", "name (guessed)", "major", "minor", "count",
                "cdev", "cdev->kobj.parent", "parent_name", "cdev->ops",
            ]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for (major, minor), m in sorted(merged.items()):
            if not args.verbose:
                if m["chrdev"] == 0:
                    continue
            count = m["count"]
            if count == 1:
                minors = "{:d}".format(minor)
                guessed_name = KernelCharDevice.guess_cdev_path(major, minor)
            else:
                last = (major << 20 | minor) + count - 1
                last_major, last_minor = KernelDevice.split_devt(last)
                if last_major == major:
                    minors = "{:d}-{:d}".format(minor, last_minor)
                else:
                    minors = "{:d}-{:d}:{:d}".format(minor, last_major, last_minor)
                guessed_name = "-"
            self.out.append("{:#018x} {:<18s} {:<24s} {:<6d} {:<15s} {:<7d} {:#018x} {:#018x} {:<18s} {:s}".format(
                m["chrdev"], m["name"], guessed_name, major, minors, count,
                m["cdev"], m["parent"], m["parent_name"], Symbol.format(m["ops"], show_address=True, nocolor=True),
            ))

        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelOperationsCommand(GenericCommand, BufferingOutput):
    """Display the members of commonly used function table (like struct file_operations) in the kernel."""

    _cmdline_ = "kops"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    types = [
        "address_space_operations",
        "ata_port_operations",
        "btf_kind_operations",
        "block_device_operations",
        "clk_ops",
        "configfs_item_operations",
        "configfs_group_operations",
        "damon_operations",
        "dentry_operations",
        "dev_pm_ops",
        "dma_buf_ops",
        "export_operations",
        "file_operations",
        "fs_context_operations",
        "inode_operations",
        "kobj_ns_type_operations",
        "media_entity_operations",
        "movable_operations",
        "net_device_ops",
        "page_ext_operations",
        "parport_operations",
        "pernet_operations",
        "pipe_buf_operations",
        "proc_ns_operations",
        "proc_ops",
        "regulator_ops",
        "seq_operations",
        "smp_operations", # ARM only
        "super_operations",
        "tty_ldisc_ops",
        "tty_operations",
        "tty_port_operations",
        "ucsi_operations",
        "vm_operations_struct",
    ]
    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("name", metavar="STRUCT_NAME", choices=types, help="the structure name.")
    parser.add_argument("address", metavar="ADDRESS", nargs="?", type=AddressUtil.parse_address,
                        help="the address interpreted as ops.")
    parser.add_argument("-V", "--version", help="use specific kernel version. (default: detected kernel version)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} file_operations",
        "{0:s} -V 6.6.0 file_operations",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Reading values requires debug information or a known kernel config for conditional members.",
        "Without debug information, CONFIG_RANDSTRUCT=n is required.",
        "",
        "Currently it supports from 3.0 to 7.3.4.",
        "",
        "Supported structure:",
        *["  " + ", ".join(t_grp) + "," for t_grp in slicer(types, 4)],
    ])

    def __init__(self):
        super().__init__(complete="use_user_complete")
        return

    def complete(self, text, word):
        return GefUtil.complete_candidates(self.types, text, word)

    @Cache.cache_this_session(cache_None=False)
    def get_members(self, kversion):
        if kversion.major < 3:
            err("Unsupported before v3.0")
            return None

        members = {}

        def adapt_to_kernel_version(ops):
            out = []
            for entry in ops:
                if len(entry) == 5:
                    typ, name, minver, maxver, enabled = entry
                    if not enabled:
                        continue
                else:
                    typ, name, minver, maxver = entry

                if minver and kversion < minver:
                    continue
                # maxver is exclusive: the first version without the member (usually the next mainline)
                if maxver and maxver <= kversion:
                    continue
                out.append((typ, name))
            return out

        file_operations = [
            # type       name                                       minver     maxver
            ["ptr",      "owner",                                   None,      None],
            ["int",      "fop_flags",                               "6.10.0",  None],
            ["func_ptr", "llseek",                                  None,      None],
            ["func_ptr", "read",                                    None,      None],
            ["func_ptr", "write",                                   None,      None],
            ["func_ptr", "aio_read",                                None,      "4.1.0"],
            ["func_ptr", "aio_write",                               None,      "4.1.0"],
            ["func_ptr", "read_iter",                               "3.16.0",  None],
            ["func_ptr", "write_iter",                              "3.16.0",  None],
            ["func_ptr", "readdir",                                 None,      "3.11.0"],
            ["func_ptr", "iopoll",                                  "5.1.0",   None],
            ["func_ptr", "iterate",                                 "3.11.0",  "6.5.0"],
            ["func_ptr", "iterate_shared",                          "4.7.0",   None],
            ["func_ptr", "poll",                                    None,      None],
            ["func_ptr", "unlocked_ioctl",                          None,      None],
            ["func_ptr", "compat_ioctl",                            None,      None],
            ["func_ptr", "mmap",                                    None,      None],
            ["func_ptr", "mremap",                                  "3.19.0",  "4.3.0"],
            ["ulong",    "mmap_supported_flags",                    "4.15.0",  "6.10.0"],
            ["func_ptr", "open",                                    None,      None],
            ["func_ptr", "flush",                                   None,      None],
            ["func_ptr", "release",                                 None,      None],
            ["func_ptr", "fsync",                                   None,      None],
            ["func_ptr", "aio_fsync",                               None,      "4.9.0"],
            ["func_ptr", "fasync",                                  None,      None],
            ["func_ptr", "lock",                                    None,      None],
            ["func_ptr", "sendpage",                                None,      "6.5.0"],
            ["func_ptr", "get_unmapped_area",                       None,      None],
            ["func_ptr", "check_flags",                             None,      None],
            ["func_ptr", "flock",                                   None,      None],
            ["func_ptr", "splice_write",                            None,      None],
            ["func_ptr", "splice_read",                             None,      None],
            ["func_ptr", "splice_eof",                              "5.15.196", "5.16.0"],
            ["func_ptr", "splice_eof",                              "6.1.72",   "6.2.0"],
            ["func_ptr", "splice_eof",                              "6.5.0",   None],
            ["func_ptr", "setlease",                                None,      None],
            ["func_ptr", "fallocate",                               None,      None],
            ["func_ptr", "show_fdinfo",                             "3.8.0",   None],
            ["func_ptr", "copy_file_range",                         "4.5.0",   None],
            ["func_ptr", "clone_file_range",                        "4.5.0",   "4.20.0"],
            ["func_ptr", "dedupe_file_range",                       "4.5.0",   "4.20.0"],
            ["func_ptr", "remap_file_range",                        "4.20.0",  None],
            ["func_ptr", "fadvise",                                 "4.19.0",  None],
            ["func_ptr", "uring_cmd",                               "5.19.0",  None],
            ["func_ptr", "uring_cmd_iopoll",                        "6.1.0",   None],
            ["func_ptr", "mmap_prepare",                            "6.16.0",  None],
            ["bool",     "may_pollfree",                            "5.4.212", "5.5.0"],
            ["bool",     "may_pollfree",                            "5.10.141", "5.11.0"],
        ]
        members["file_operations"] = adapt_to_kernel_version(file_operations)

        tty_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "lookup",                                  None,      None],
            ["func_ptr", "install",                                 None,      None],
            ["func_ptr", "remove",                                  None,      None],
            ["func_ptr", "open",                                    None,      None],
            ["func_ptr", "close",                                   None,      None],
            ["func_ptr", "shutdown",                                None,      None],
            ["func_ptr", "cleanup",                                 None,      None],
            ["func_ptr", "write",                                   None,      None],
            ["func_ptr", "put_char",                                None,      None],
            ["func_ptr", "flush_chars",                             None,      None],
            ["func_ptr", "write_room",                              None,      None],
            ["func_ptr", "chars_in_buffer",                         None,      None],
            ["func_ptr", "ioctl",                                   None,      None],
            ["func_ptr", "compat_ioctl",                            None,      None],
            ["func_ptr", "set_termios",                             None,      None],
            ["func_ptr", "throttle",                                None,      None],
            ["func_ptr", "unthrottle",                              None,      None],
            ["func_ptr", "stop",                                    None,      None],
            ["func_ptr", "start",                                   None,      None],
            ["func_ptr", "hangup",                                  None,      None],
            ["func_ptr", "break_ctl",                               None,      None],
            ["func_ptr", "flush_buffer",                            None,      None],
            ["func_ptr", "ldisc_ok",                                "6.1.96",  "6.2.0"],
            ["func_ptr", "ldisc_ok",                                "6.6.36",  "6.7.0"],
            ["func_ptr", "ldisc_ok",                                "6.9.7",   None],
            ["func_ptr", "set_ldisc",                               None,      None],
            ["func_ptr", "wait_until_sent",                         None,      None],
            ["func_ptr", "send_xchar",                              None,      None],
            ["func_ptr", "tiocmget",                                None,      None],
            ["func_ptr", "tiocmset",                                None,      None],
            ["func_ptr", "resize",                                  None,      None],
            ["func_ptr", "set_termiox",                             None,      "5.10.37"],
            ["func_ptr", "get_icount",                              None,      None],
            ["func_ptr", "get_serial",                              "4.20.0",  None],
            ["func_ptr", "set_serial",                              "4.20.0",  None],
            ["func_ptr", "show_fdinfo",                             "4.14.0",  None],
            ["func_ptr", "poll_init (CONFIG_CONSOLE_POLL=y)",       None,      None],
            ["func_ptr", "poll_get_char (CONFIG_CONSOLE_POLL=y)",   None,      None],
            ["func_ptr", "poll_put_char (CONFIG_CONSOLE_POLL=y)",   None,      None],
            ["func_ptr", "proc_show",                               "4.18.0",  None],
            ["ptr",      "proc_fops",                               None,      "4.18.0"],
        ]
        members["tty_operations"] = adapt_to_kernel_version(tty_operations)

        tty_ldisc_ops = [
            # type       name                                       minver     maxver      additional_flag
            ["int",      "magic",                                   None,      "5.13.0"],
            ["char*",    "name",                                    None,      None],
            ["int",      "num",                                     "5.16.0",  None],
            ["int",      "num",                                     None,      "5.16.0", is_32bit()],
            ["int",      "flags",                                   None,      "5.16.0", is_32bit()],
            ["int, int", "num, flags",                              None,      "5.16.0", is_64bit()],
            ["func_ptr", "open",                                    None,      None],
            ["func_ptr", "close",                                   None,      None],
            ["func_ptr", "flush_buffer",                            None,      None],
            ["func_ptr", "chars_in_buffer",                         None,      "4.6.0"],
            ["func_ptr", "read",                                    None,      None],
            ["func_ptr", "write",                                   None,      None],
            ["func_ptr", "ioctl",                                   None,      None],
            ["func_ptr", "compat_ioctl",                            None,      None],
            ["func_ptr", "set_termios",                             None,      None],
            ["func_ptr", "poll",                                    None,      None],
            ["func_ptr", "hangup",                                  None,      None],
            ["func_ptr", "receive_buf",                             None,      None],
            ["func_ptr", "write_wakeup",                            None,      None],
            ["func_ptr", "dcd_change",                              None,      None],
            ["func_ptr", "fasync",                                  "3.11.0",  "4.6.0"],
            ["func_ptr", "receive_buf2",                            "3.12.0",  None],
            ["func_ptr", "lookahead_buf",                           "6.0.0",   None],
            ["ptr",      "owner",                                   None,      None],
            ["int",      "refcount",                                None,      "5.14.0"],
        ]
        members["tty_ldisc_ops"] = adapt_to_kernel_version(tty_ldisc_ops)

        seq_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "start",                                   None,      None],
            ["func_ptr", "stop",                                    None,      None],
            ["func_ptr", "next",                                    None,      None],
            ["func_ptr", "show",                                    None,      None],
        ]
        members["seq_operations"] = adapt_to_kernel_version(seq_operations)

        inode_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "lookup",                                  None,      None],
            ["func_ptr", "get_link",                                "4.5.0",   None],
            ["func_ptr", "follow_link",                             None,      "4.5.0"],
            ["func_ptr", "permission",                              None,      None],
            ["func_ptr", "get_inode_acl",                           "6.2.0",   None],
            ["func_ptr", "get_acl",                                 "3.1.0",   "6.2.0"],
            ["func_ptr", "check_acl",                               None,      "3.1.0"],
            ["func_ptr", "readlink",                                None,      None],
            ["func_ptr", "put_link",                                None,      "4.5.0"],
            ["func_ptr", "create",                                  None,      None],
            ["func_ptr", "link",                                    None,      None],
            ["func_ptr", "unlink",                                  None,      None],
            ["func_ptr", "symlink",                                 None,      None],
            ["func_ptr", "mkdir",                                   None,      None],
            ["func_ptr", "rmdir",                                   None,      None],
            ["func_ptr", "mknod",                                   None,      None],
            ["func_ptr", "rename",                                  None,      None],
            ["func_ptr", "truncate",                                None,      "3.8.0"],
            ["func_ptr", "rename2",                                 "3.15.0",  "4.9.0"],
            ["func_ptr", "setattr",                                 None,      None],
            ["func_ptr", "getattr",                                 None,      None],
            ["func_ptr", "setxattr",                                None,      "4.9.0"],
            ["func_ptr", "getxattr",                                None,      "4.9.0"],
            ["func_ptr", "listxattr",                               None,      None],
            ["func_ptr", "removexattr",                             None,      "4.9.0"],
            ["func_ptr", "truncate_range",                          None,      "3.5.0"],
            ["func_ptr", "fiemap",                                  None,      None],
            ["func_ptr", "update_time",                             "3.5.0",   None],
            ["func_ptr", "sync_lazytime",                           "7.0.0",   None],
            ["func_ptr", "atomic_open",                             "3.6.0",   None],
            ["func_ptr", "tmpfile",                                 "3.11.0",  None],
            ["func_ptr", "get_acl",                                 "6.2.0",   None],
            ["func_ptr", "set_acl",                                 "3.14.0",  None],
            ["func_ptr", "dentry_open",                             "3.18.0",  "3.18.23"],
            ["func_ptr", "dentry_open",                             "3.19.0",  "4.1.11"],
            ["func_ptr", "fileattr_set",                            "5.13.0",  None],
            ["func_ptr", "fileattr_get",                            "5.13.0",  None],
            ["func_ptr", "get_offset_ctx",                          "6.6.0",   None],
        ]
        members["inode_operations"] = adapt_to_kernel_version(inode_operations)

        pernet_operations = [
            # type       name                                       minver     maxver
            ["ptr",      "list.next",                               None,      None],
            ["ptr",      "list.prev",                               None,      None],
            ["func_ptr", "init",                                    None,      None],
            ["func_ptr", "pre_exit",                                "4.19.322", "4.20.0"],
            ["func_ptr", "pre_exit",                                "5.3.0",   None],
            ["func_ptr", "exit",                                    None,      None],
            ["func_ptr", "exit_batch",                              None,      None],
            ["func_ptr", "exit_rtnl",                               "6.12.114", "6.13.0"],
            ["func_ptr", "exit_batch_rtnl",                         "5.4.290", "5.5.0"],
            ["func_ptr", "exit_batch_rtnl",                         "5.10.234", "5.11.0"],
            ["func_ptr", "exit_batch_rtnl",                         "5.15.177", "5.16.0"],
            ["func_ptr", "exit_batch_rtnl",                         "6.1.127",  "6.2.0"],
            ["func_ptr", "exit_batch_rtnl",                         "6.6.74",   "6.7.0"],
            ["func_ptr", "exit_batch_rtnl",                         "6.9.0",   "6.16.0"],
            ["func_ptr", "exit_rtnl",                               "6.16.0",  None],
            ["ptr",      "id",                                      None,      None],
            ["ulong",    "size",                                    None,      None],
        ]
        members["pernet_operations"] = adapt_to_kernel_version(pernet_operations)

        address_space_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "writepage",                               None,      "6.16.0"],
            ["func_ptr", "read_folio",                              "5.19.0",  None],
            ["func_ptr", "readpage",                                None,      "5.19.0"],
            ["func_ptr", "writepages",                              None,      None],
            ["func_ptr", "dirty_folio",                             "5.18.0",  None],
            ["func_ptr", "set_page_dirty",                          None,      "5.18.0"],
            ["func_ptr", "readpages",                               None,      "5.18.0"],
            ["func_ptr", "readahead",                               "5.8.0",   None],
            ["func_ptr", "write_begin",                             None,      None],
            ["func_ptr", "write_end",                               None,      None],
            ["func_ptr", "bmap",                                    None,      None],
            ["func_ptr", "invalidate_folio",                        "5.18.0",  None],
            ["func_ptr", "invalidatepage",                          None,      "5.18.0"],
            ["func_ptr", "release_folio",                           "5.19.0",  None],
            ["func_ptr", "releasepage",                             None,      "5.19.0"],
            ["func_ptr", "free_folio",                              "5.19.0",  None],
            ["func_ptr", "freepage",                                None,      "5.19.0"],
            ["func_ptr", "direct_IO",                               None,      None],
            ["func_ptr", "get_xip_mem",                             None,      "4.0.0"],
            ["func_ptr", "migrate_folio",                           "6.0.0",   None],
            ["func_ptr", "migratepage",                             None,      "5.20.0"],
            ["func_ptr", "isolate_page",                            "4.8.0",   "5.20.0"],
            ["func_ptr", "putback_page",                            "4.8.0",   "5.20.0"],
            ["func_ptr", "launder_folio",                           "5.18.0",  None],
            ["func_ptr", "launder_page",                            None,      "5.18.0"],
            ["func_ptr", "is_partially_uptodate",                   None,      None],
            ["func_ptr", "is_dirty_writeback",                      "3.11.0",  None],
            ["func_ptr", "error_remove_page",                       None,      "6.8.0"],
            ["func_ptr", "error_remove_folio",                      "6.8.0",   None],
            ["func_ptr", "swap_activate",                           "3.6.0",   None],
            ["func_ptr", "swap_deactivate",                         "3.6.0",   None],
            ["func_ptr", "swap_rw",                                 "5.19.0",  "7.3.0"],
        ]
        members["address_space_operations"] = adapt_to_kernel_version(address_space_operations)

        vm_operations_struct = [
            # type       name                                            minver     maxver
            ["func_ptr", "open",                                         None,      None],
            ["func_ptr", "close",                                        None,      None],
            ["func_ptr", "mapped",                                       "7.1.0",   None],
            ["func_ptr", "may_split",                                    "5.11.0",  None],
            ["func_ptr", "split",                                        "4.9.67",  "4.10.0"],
            ["func_ptr", "split",                                        "4.14.4",  "5.11.0"],
            ["func_ptr", "mremap",                                       "4.3.0",   None],
            ["func_ptr", "mprotect",                                     "5.11.0",  None],
            ["func_ptr", "fault",                                        None,      None],
            ["func_ptr", "huge_fault",                                   "4.11.0",  None],
            ["func_ptr", "pmd_fault",                                    "4.3.0",   "4.11.0"],
            ["func_ptr", "map_pages",                                    "3.15.0",  None],
            ["func_ptr", "pagesize",                                     "4.17.0",  None],
            ["func_ptr", "page_mkwrite",                                 None,      None],
            ["func_ptr", "pfn_mkwrite",                                  "4.1.0",   None],
            ["func_ptr", "access",                                       None,      None],
            ["func_ptr", "name",                                         "3.16.0",  None],
            ["func_ptr", "set_policy (CONFIG_NUMA=y)",                   None,      None],
            ["func_ptr", "get_policy (CONFIG_NUMA=y)",                   None,      None],
            ["func_ptr", "migrate (CONFIG_NUMA=y)",                      None,      "3.19.0"],
            ["func_ptr", "find_special_page",                            "4.0.0",   "6.18.0"],
            ["func_ptr", "find_normal_page (CONFIG_FIND_NORMAL_PAGE=y)", "6.18.0",  None],
            ["func_ptr", "remap_pages",                                  "3.17.0",  "4.0.0"],
            ["func_ptr", "remap_pages",                                  "3.7.0",   "3.16.59"],
            ["ptr",      "uffd_ops (CONFIG_USERFAULTFD=y)",              "7.1.0",   None],
        ]
        members["vm_operations_struct"] = adapt_to_kernel_version(vm_operations_struct)

        super_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "alloc_inode",                             None,      None],
            ["func_ptr", "destroy_inode",                           None,      None],
            ["func_ptr", "free_inode",                              "5.2.0",   None],
            ["func_ptr", "dirty_inode",                             None,      None],
            ["func_ptr", "write_inode",                             None,      None],
            ["func_ptr", "sync_inode_metadata",                     "7.3.0",   None],
            ["func_ptr", "drop_inode",                              None,      None],
            ["func_ptr", "evict_inode",                             None,      None],
            ["func_ptr", "put_super",                               None,      None],
            ["func_ptr", "write_super",                             None,      "3.6.0"],
            ["func_ptr", "sync_fs",                                 None,      None],
            ["func_ptr", "freeze_super",                            "3.19.0",  None],
            ["func_ptr", "freeze_fs",                               None,      None],
            ["func_ptr", "thaw_super",                              "3.19.0",  None],
            ["func_ptr", "unfreeze_fs",                             None,      None],
            ["func_ptr", "statfs",                                  None,      None],
            ["func_ptr", "remount_fs",                              None,      "7.0.0"],
            ["func_ptr", "umount_begin",                            None,      None],
            ["func_ptr", "show_options",                            None,      None],
            ["func_ptr", "show_devname",                            None,      None],
            ["func_ptr", "show_path",                               None,      None],
            ["func_ptr", "show_stats",                              None,      None],
            ["func_ptr", "quota_read (CONFIG_QUOTA=y)",             None,      None],
            ["func_ptr", "quota_write (CONFIG_QUOTA=y)",            None,      None],
            ["func_ptr", "get_dquots (CONFIG_QUOTA=y)",             "3.19.0",  None],
            ["func_ptr", "bdev_try_to_free_page",                   None,      "5.14.0"],
            ["func_ptr", "nr_cached_objects",                       "3.1.0",   None],
            ["func_ptr", "free_cached_objects",                     "3.1.0",   None],
            ["func_ptr", "remove_bdev",                             "6.17.0",  None],
            ["func_ptr", "shutdown",                                "6.5.0",   None],
            ["func_ptr", "report_error",                            "7.0.0",   None],
        ]
        members["super_operations"] = adapt_to_kernel_version(super_operations)

        dentry_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "d_revalidate",                            None,      None],
            ["func_ptr", "d_weak_revalidate",                       "3.9.0",   None],
            ["func_ptr", "d_hash",                                  None,      None],
            ["func_ptr", "d_compare",                               None,      None],
            ["func_ptr", "d_delete",                                None,      None],
            ["func_ptr", "d_init",                                  "4.8.0",   None],
            ["func_ptr", "d_release",                               None,      None],
            ["func_ptr", "d_prune",                                 "3.2.0",   None],
            ["func_ptr", "d_iput",                                  None,      None],
            ["func_ptr", "d_dname",                                 None,      None],
            ["func_ptr", "d_automount",                             None,      None],
            ["func_ptr", "d_manage",                                None,      None],
            ["func_ptr", "d_select_inode",                          "4.1.11",  "4.8.0"],
            ["func_ptr", "d_real",                                  "4.4.8",   "4.5.0"],
            ["func_ptr", "d_real",                                  "4.5.2",   None],
            ["func_ptr", "d_select_inode",                          "3.18.23", "3.19.0"],
            ["func_ptr", "d_unalias_trylock",                       "6.14.0",  None],
            ["func_ptr", "d_unalias_unlock",                        "6.14.0",  None],
        ]
        members["dentry_operations"] = adapt_to_kernel_version(dentry_operations)

        block_device_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "submit_bio",                              "5.9.0",   None],
            ["func_ptr", "poll_bio",                                "5.18.0",  None],
            ["func_ptr", "open",                                    None,      None],
            ["func_ptr", "release",                                 None,      None],
            ["func_ptr", "rw_page",                                 "3.16.0",  "6.3.0"],
            ["func_ptr", "ioctl",                                   None,      None],
            ["func_ptr", "compat_ioctl",                            None,      None],
            ["func_ptr", "direct_access",                           None,      "4.12.0"],
            ["func_ptr", "check_events",                            None,      None],
            ["func_ptr", "media_changed",                           None,      "4.19.311"],
            ["func_ptr", "media_changed",                           "4.20.0",  "5.9.0"],
            ["func_ptr", "unlock_native_capacity",                  None,      None],
            ["func_ptr", "revalidate_disk",                         None,      "5.13.0"],
            ["func_ptr", "getgeo",                                  None,      None],
            ["func_ptr", "set_read_only",                           "4.19.311", "4.20.0"],
            ["func_ptr", "set_read_only",                           "5.10.214", None],
            ["func_ptr", "free_disk",                               "5.18.0",  None],
            ["func_ptr", "swap_slot_free_notify",                   None,      None],
            ["func_ptr", "report_zones",                            "4.20.0",  None],
            ["func_ptr", "devnode",                                 "5.7.0",   None],
            ["func_ptr", "get_unique_id",                           "5.16.0",  None],
            ["ptr",      "owner",                                   None,      None],
            ["ptr",      "pr_ops",                                  "4.4.0",   None],
            ["func_ptr", "alternative_gpt_sector",                  "5.15.0",  None],
        ]
        members["block_device_operations"] = adapt_to_kernel_version(block_device_operations)

        pipe_buf_operations = [
            # type       name                                       minver     maxver
            ["int",      "can_merge",                               None,      "5.1.0"],
            ["func_ptr", "map",                                     None,      "3.15.0"],
            ["func_ptr", "unmap",                                   None,      "3.15.0"],
            ["func_ptr", "confirm",                                 None,      None],
            ["func_ptr", "release",                                 None,      None],
            ["func_ptr", "steal",                                   None,      "5.8.0"],
            ["func_ptr", "try_steal",                               "5.8.0",   None],
            ["func_ptr", "get",                                     None,      None],
        ]
        members["pipe_buf_operations"] = adapt_to_kernel_version(pipe_buf_operations)

        smp_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "smp_init_cpus (CONFIG_SMP=y)",            "3.7.0",   None],
            ["func_ptr", "smp_prepare_cpus (CONFIG_SMP=y)",         "3.7.0",   None],
            ["func_ptr", "smp_secondary_init (CONFIG_SMP=y)",       "3.7.0",   None],
            ["func_ptr", "smp_boot_secondary (CONFIG_SMP=y)",       "3.7.0",   None],
            ["func_ptr", "cpu_kill (CONFIG_HOTPLUG_CPU=y)",         "3.7.0",   None],
            ["func_ptr", "cpu_die (CONFIG_HOTPLUG_CPU=y)",          "3.7.0",   None],
            ["func_ptr", "cpu_can_disable (CONFIG_HOTPLUG_CPU=y)",  "4.3.0",   None],
            ["func_ptr", "cpu_disable (CONFIG_HOTPLUG_CPU=y)",      "3.7.0",   None],
        ]
        members["smp_operations"] = adapt_to_kernel_version(smp_operations)

        dma_buf_ops = [
            # type         name                                     minver     maxver
            ["bool",       "cache_sgt_mapping",                     "5.7.0",   "6.16.0"],
            ["bool, bool", "cache_sgt_mapping, dynamic_mapping",    "5.5.0",   "5.7.0"],
            ["bool",       "cache_sgt_mapping",                     "5.3.0",   "5.5.0"],
            ["func_ptr",   "attach",                                "3.3.0",   None],
            ["func_ptr",   "detach",                                "3.3.0",   None],
            ["func_ptr",   "pin",                                   "5.7.0",   None],
            ["func_ptr",   "unpin",                                 "5.7.0",   None],
            ["func_ptr",   "map_dma_buf",                           "3.3.0",   None],
            ["func_ptr",   "unmap_dma_buf",                         "3.3.0",   None],
            ["func_ptr",   "release",                               "3.3.0",   None],
            ["func_ptr",   "begin_cpu_access",                      "3.4.0",   None],
            ["func_ptr",   "end_cpu_access",                        "3.4.0",   None],
            ["func_ptr",   "mmap",                                  "5.3.0",   None],
            ["func_ptr",   "map_atomic",                            "4.12.0",  "4.19.0"],
            ["func_ptr",   "unmap_atomic",                          "4.12.0",  "4.19.0"],
            ["func_ptr",   "kmap_atomic",                           "3.4.0",   "4.12.0"],
            ["func_ptr",   "kunmap_atomic",                         "3.4.0",   "4.12.0"],
            ["func_ptr",   "map",                                   "4.12.0",  "5.6.0"],
            ["func_ptr",   "unmap",                                 "4.12.0",  "5.6.0"],
            ["func_ptr",   "kmap",                                  "3.4.0",   "4.12.0"],
            ["func_ptr",   "kunmap",                                "3.4.0",   "4.12.0"],
            ["func_ptr",   "mmap",                                  "3.5.0",   "5.3.0"],
            ["func_ptr",   "vmap",                                  "3.5.0",   None],
            ["func_ptr",   "vunmap",                                "3.5.0",   None],
        ]
        members["dma_buf_ops"] = adapt_to_kernel_version(dma_buf_ops)

        ata_port_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "qc_defer",                                None,      None],
            ["func_ptr", "check_atapi_dma",                         None,      None],
            ["func_ptr", "qc_prep",                                 None,      None],
            ["func_ptr", "qc_issue",                                None,      None],
            ["func_ptr", "qc_fill_rtf",                             None,      None],
            ["func_ptr", "qc_ncq_fill_rtf",                         "6.3.0",   None],
            ["func_ptr", "cable_detect",                            None,      None],
            ["func_ptr", "mode_filter",                             None,      None],
            ["func_ptr", "set_piomode",                             None,      None],
            ["func_ptr", "set_dmamode",                             None,      None],
            ["func_ptr", "set_mode",                                None,      None],
            ["func_ptr", "read_id",                                 None,      None],
            ["func_ptr", "dev_config",                              None,      None],
            ["func_ptr", "freeze",                                  None,      None],
            ["func_ptr", "thaw",                                    None,      None],
            ["func_ptr", "prereset",                                None,      "6.12.118"],
            ["func_ptr", "prereset",                                "6.13.0",  "6.17.0"],
            ["func_ptr", "softreset",                               None,      "6.12.118"],
            ["func_ptr", "softreset",                               "6.13.0",  "6.17.0"],
            ["func_ptr", "hardreset",                               None,      "6.12.118"],
            ["func_ptr", "hardreset",                               "6.13.0",  "6.17.0"],
            ["func_ptr", "postreset",                               None,      "6.12.118"],
            ["func_ptr", "postreset",                               "6.13.0",  "6.17.0"],
            ["func_ptr", "reset.prereset",                          "6.12.118", "6.13.0"],
            ["func_ptr", "reset.prereset",                          "6.17.0",  None],
            ["func_ptr", "reset.softreset",                         "6.12.118", "6.13.0"],
            ["func_ptr", "reset.softreset",                         "6.17.0",  None],
            ["func_ptr", "reset.hardreset",                         "6.12.118", "6.13.0"],
            ["func_ptr", "reset.hardreset",                         "6.17.0",  None],
            ["func_ptr", "reset.postreset",                         "6.12.118", "6.13.0"],
            ["func_ptr", "reset.postreset",                         "6.17.0",  None],
            ["func_ptr", "pmp_prereset",                            None,      "6.12.118"],
            ["func_ptr", "pmp_prereset",                            "6.13.0",  "6.17.0"],
            ["func_ptr", "pmp_softreset",                           None,      "6.12.118"],
            ["func_ptr", "pmp_softreset",                           "6.13.0",  "6.17.0"],
            ["func_ptr", "pmp_hardreset",                           None,      "6.12.118"],
            ["func_ptr", "pmp_hardreset",                           "6.13.0",  "6.17.0"],
            ["func_ptr", "pmp_postreset",                           None,      "6.12.118"],
            ["func_ptr", "pmp_postreset",                           "6.13.0",  "6.17.0"],
            ["func_ptr", "pmp_reset.prereset",                      "6.12.118", "6.13.0"],
            ["func_ptr", "pmp_reset.prereset",                      "6.17.0",  None],
            ["func_ptr", "pmp_reset.softreset",                     "6.12.118", "6.13.0"],
            ["func_ptr", "pmp_reset.softreset",                     "6.17.0",  None],
            ["func_ptr", "pmp_reset.hardreset",                     "6.12.118", "6.13.0"],
            ["func_ptr", "pmp_reset.hardreset",                     "6.17.0",  None],
            ["func_ptr", "pmp_reset.postreset",                     "6.12.118", "6.13.0"],
            ["func_ptr", "pmp_reset.postreset",                     "6.17.0",  None],
            ["func_ptr", "error_handler",                           None,      None],
            ["func_ptr", "lost_interrupt",                          None,      None],
            ["func_ptr", "post_internal_cmd",                       None,      None],
            ["func_ptr", "sched_eh",                                "3.6.0",   None],
            ["func_ptr", "end_eh",                                  "3.6.0",   None],
            ["func_ptr", "scr_read",                                None,      None],
            ["func_ptr", "scr_write",                               None,      None],
            ["func_ptr", "pmp_attach",                              None,      None],
            ["func_ptr", "pmp_detach",                              None,      None],
            ["func_ptr", "set_lpm",                                 None,      None],
            ["func_ptr", "port_suspend",                            None,      None],
            ["func_ptr", "port_resume",                             None,      None],
            ["func_ptr", "port_start",                              None,      None],
            ["func_ptr", "port_stop",                               None,      None],
            ["func_ptr", "host_stop",                               None,      None],
            ["func_ptr", "sff_dev_select (CONFIG_ATA_SFF=y)",       None,      None],
            ["func_ptr", "sff_set_devctl (CONFIG_ATA_SFF=y)",       None,      None],
            ["func_ptr", "sff_check_status (CONFIG_ATA_SFF=y)",     None,      None],
            ["func_ptr", "sff_check_altstatus (CONFIG_ATA_SFF=y)",  None,      None],
            ["func_ptr", "sff_tf_load (CONFIG_ATA_SFF=y)",          None,      None],
            ["func_ptr", "sff_tf_read (CONFIG_ATA_SFF=y)",          None,      None],
            ["func_ptr", "sff_exec_command (CONFIG_ATA_SFF=y)",     None,      None],
            ["func_ptr", "sff_data_xfer (CONFIG_ATA_SFF=y)",        None,      None],
            ["func_ptr", "sff_irq_on (CONFIG_ATA_SFF=y)",           None,      None],
            ["func_ptr", "sff_irq_check (CONFIG_ATA_SFF=y)",        None,      None],
            ["func_ptr", "sff_irq_clear (CONFIG_ATA_SFF=y)",        None,      None],
            ["func_ptr", "sff_drain_fifo (CONFIG_ATA_SFF=y)",       None,      None],
            ["func_ptr", "bmdma_setup (CONFIG_ATA_BMDMA=y)",        None,      None],
            ["func_ptr", "bmdma_start (CONFIG_ATA_BMDMA=y)",        None,      None],
            ["func_ptr", "bmdma_stop (CONFIG_ATA_BMDMA=y)",         None,      None],
            ["func_ptr", "bmdma_status (CONFIG_ATA_BMDMA=y)",       None,      None],
            ["func_ptr", "em_show",                                 None,      None],
            ["func_ptr", "em_store",                                None,      None],
            ["func_ptr", "sw_activity_show",                        None,      None],
            ["func_ptr", "sw_activity_store",                       None,      None],
            ["func_ptr", "transmit_led_message",                    "3.11.0",  None],
            ["func_ptr", "phy_reset",                               None,      "6.6.0"],
            ["func_ptr", "eng_timeout",                             None,      "6.6.0"],
            ["ptr",      "inherits",                                None,      None],
        ]
        members["ata_port_operations"] = adapt_to_kernel_version(ata_port_operations)

        media_entity_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "get_fwnode_pad",                          "4.13.0",  None],
            ["func_ptr", "link_setup",                              None,      None],
            ["func_ptr", "link_validate",                           "3.5.0",   None],
            ["func_ptr", "has_pad_interdep",                        "6.1.0",   None],
        ]
        members["media_entity_operations"] = adapt_to_kernel_version(media_entity_operations)

        configfs_item_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "release",                                 None,      None],
            ["func_ptr", "show_attribute",                          None,      "4.4.0"],
            ["func_ptr", "store_attribute",                         None,      "4.4.0"],
            ["func_ptr", "allow_link",                              None,      None],
            ["func_ptr", "drop_link",                               None,      None],
        ]
        members["configfs_item_operations"] = adapt_to_kernel_version(configfs_item_operations)

        configfs_group_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "make_item",                               None,      None],
            ["func_ptr", "make_group",                              None,      None],
            ["func_ptr", "commit_item",                             None,      "6.2.0"],
            ["func_ptr", "disconnect_notify",                       None,      None],
            ["func_ptr", "drop_item",                               None,      None],
            ["func_ptr", "is_visible",                              "6.11.0",  None],
            ["func_ptr", "is_bin_visible",                          "6.11.0",  None],
        ]
        members["configfs_group_operations"] = adapt_to_kernel_version(configfs_group_operations)

        fs_context_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "free",                                    "5.1.0",   None],
            ["func_ptr", "dup",                                     "5.1.0",   None],
            ["func_ptr", "parse_param",                             "5.1.0",   None],
            ["func_ptr", "parse_monolithic",                        "5.1.0",   None],
            ["func_ptr", "get_tree",                                "5.1.0",   None],
            ["func_ptr", "reconfigure",                             "5.1.0",   None],
        ]
        members["fs_context_operations"] = adapt_to_kernel_version(fs_context_operations)

        export_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "encode_fh",                               None,      None],
            ["func_ptr", "fh_to_dentry",                            None,      None],
            ["func_ptr", "fh_to_parent",                            None,      None],
            ["func_ptr", "get_name",                                None,      None],
            ["func_ptr", "get_parent",                              None,      None],
            ["func_ptr", "commit_metadata",                         None,      None],
            ["func_ptr", "get_uuid",                                "4.0.0",   "6.18.64"],
            ["func_ptr", "get_uuid",                                "6.19.0",  "7.2.0"],
            ["func_ptr", "map_blocks",                              "4.0.0",   "6.18.64"],
            ["func_ptr", "map_blocks",                              "6.19.0",  "7.2.0"],
            ["func_ptr", "commit_blocks",                           "4.0.0",   "6.18.64"],
            ["func_ptr", "commit_blocks",                           "6.19.0",  "7.2.0"],
            ["func_ptr", "fetch_iversion",                          "5.10.220", "5.11.0"],
            ["func_ptr", "fetch_iversion",                          "5.12.0",  "6.3.0"],
            ["func_ptr", "permission",                              "6.14.0",  None],
            ["func_ptr", "open",                                    "6.14.0",  None],
            ["ulong",    "flags",                                   "5.10.220", None],
            ["ptr",      "block_ops (CONFIG_EXPORTFS_BLOCK_OPS=y)", "6.18.64",  "6.19.0"],
            ["ptr",      "block_ops (CONFIG_EXPORTFS_BLOCK_OPS=y)", "7.2.0",    None],
        ]
        members["export_operations"] = adapt_to_kernel_version(export_operations)

        dev_pm_ops = [
            # type       name                                       minver     maxver
            ["func_ptr", "prepare",                                 None,      None],
            ["func_ptr", "complete",                                None,      None],
            ["func_ptr", "suspend",                                 None,      None],
            ["func_ptr", "resume",                                  None,      None],
            ["func_ptr", "freeze",                                  None,      None],
            ["func_ptr", "thaw",                                    None,      None],
            ["func_ptr", "poweroff",                                None,      None],
            ["func_ptr", "restore",                                 None,      None],
            ["func_ptr", "suspend_late",                            "3.4.0",   None],
            ["func_ptr", "resume_early",                            "3.4.0",   None],
            ["func_ptr", "freeze_late",                             "3.4.0",   None],
            ["func_ptr", "thaw_early",                              "3.4.0",   None],
            ["func_ptr", "poweroff_late",                           "3.4.0",   None],
            ["func_ptr", "restore_early",                           "3.4.0",   None],
            ["func_ptr", "suspend_noirq",                           None,      None],
            ["func_ptr", "resume_noirq",                            None,      None],
            ["func_ptr", "freeze_noirq",                            None,      None],
            ["func_ptr", "thaw_noirq",                              None,      None],
            ["func_ptr", "poweroff_noirq",                          None,      None],
            ["func_ptr", "restore_noirq",                           None,      None],
            ["func_ptr", "runtime_suspend",                         None,      None],
            ["func_ptr", "runtime_resume",                          None,      None],
            ["func_ptr", "runtime_idle",                            None,      None],
        ]
        members["dev_pm_ops"] = adapt_to_kernel_version(dev_pm_ops)

        clk_ops = [
            # type       name                                       minver     maxver
            ["func_ptr", "prepare",                                 "3.4.0",   None],
            ["func_ptr", "unprepare",                               "3.4.0",   None],
            ["func_ptr", "is_prepared",                             "3.10.0",  None],
            ["func_ptr", "unprepare_unused",                        "3.10.0",  None],
            ["func_ptr", "init (CONFIG_SH_CLK_CPG_LEGACY=y)",       None,      "3.4.0"],
            ["func_ptr", "enable",                                  None,      None],
            ["func_ptr", "disable",                                 None,      None],
            ["func_ptr", "is_enabled",                              "3.4.0",   None],
            ["func_ptr", "disable_unused",                          "3.8.0",   None],
            ["func_ptr", "save_context",                            "4.20.0",  None],
            ["func_ptr", "restore_context",                         "4.20.0",  None],
            ["func_ptr", "recalc_rate",                             "3.4.0",   None],
            ["func_ptr", "recalc",                                  None,      "3.4.0"],
            ["func_ptr", "round_rate",                              "3.4.0",   "7.1.0"],
            ["func_ptr", "determine_rate",                          "3.12.0",  None],
            ["func_ptr", "set_parent",                              "3.4.0",   None],
            ["func_ptr", "get_parent",                              "3.4.0",   None],
            ["func_ptr", "set_rate",                                None,      None],
            ["func_ptr", "set_rate_and_parent",                     "3.14.0",  None],
            ["func_ptr", "set_spread_spectrum",                     "7.3.0",   None],
            ["func_ptr", "set_parent",                              None,      "3.4.0"],
            ["func_ptr", "round_rate",                              None,      "3.4.0"],
            ["func_ptr", "recalc_accuracy",                         "3.14.0",  None],
            ["func_ptr", "get_phase",                               "3.18.0",  None],
            ["func_ptr", "set_phase",                               "3.18.0",  None],
            ["func_ptr", "get_duty_cycle",                          "4.19.0",  None],
            ["func_ptr", "set_duty_cycle",                          "4.19.0",  None],
            ["func_ptr", "init",                                    "3.4.0",   None],
            ["func_ptr", "terminate",                               "5.6.0",   None],
            ["func_ptr", "debug_init",                              "3.15.0",  None],
        ]
        members["clk_ops"] = adapt_to_kernel_version(clk_ops)

        parport_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "write_data",                              None,      None],
            ["func_ptr", "read_data",                               None,      None],
            ["func_ptr", "write_control",                           None,      None],
            ["func_ptr", "read_control",                            None,      None],
            ["func_ptr", "frob_control",                            None,      None],
            ["func_ptr", "read_status",                             None,      None],
            ["func_ptr", "enable_irq",                              None,      None],
            ["func_ptr", "disable_irq",                             None,      None],
            ["func_ptr", "data_forward",                            None,      None],
            ["func_ptr", "data_reverse",                            None,      None],
            ["func_ptr", "init_state",                              None,      None],
            ["func_ptr", "save_state",                              None,      None],
            ["func_ptr", "restore_state",                           None,      None],
            ["func_ptr", "epp_write_data",                          None,      None],
            ["func_ptr", "epp_read_data",                           None,      None],
            ["func_ptr", "epp_write_addr",                          None,      None],
            ["func_ptr", "epp_read_addr",                           None,      None],
            ["func_ptr", "ecp_write_data",                          None,      None],
            ["func_ptr", "ecp_read_data",                           None,      None],
            ["func_ptr", "ecp_write_addr",                          None,      None],
            ["func_ptr", "compat_write_data",                       None,      None],
            ["func_ptr", "nibble_read_data",                        None,      None],
            ["func_ptr", "byte_read_data",                          None,      None],
            ["ptr",      "owner",                                   None,      None],
        ]
        members["parport_operations"] = adapt_to_kernel_version(parport_operations)

        proc_ns_operations = [
            # type       name                                       minver     maxver
            ["char*",    "name",                                    None,      None],
            ["char*",    "real_ns_name",                            "4.12.0",  None],
            ["int",      "type",                                    None,      "6.18.0"],
            ["func_ptr", "get",                                     None,      None],
            ["func_ptr", "put",                                     None,      None],
            ["func_ptr", "install",                                 None,      None],
            ["func_ptr", "owner",                                   "4.9.0",   None],
            ["func_ptr", "get_parent",                              "4.9.0",   None],
            ["func_ptr", "inum",                                    "3.8.0",   "3.19.0"],
        ]
        members["proc_ns_operations"] = adapt_to_kernel_version(proc_ns_operations)

        net_device_ops = [
            # type       name                                                   minver     maxver
            ["func_ptr", "ndo_init",                                            None,      None],
            ["func_ptr", "ndo_uninit",                                          None,      None],
            ["func_ptr", "ndo_open",                                            None,      None],
            ["func_ptr", "ndo_stop",                                            None,      None],
            ["func_ptr", "ndo_start_xmit",                                      None,      None],
            ["func_ptr", "ndo_features_check",                                  "4.5.0",   None],
            ["func_ptr", "ndo_select_queue",                                    None,      None],
            ["func_ptr", "ndo_change_rx_flags",                                 None,      None],
            ["func_ptr", "ndo_set_rx_mode",                                     None,      None],
            ["func_ptr", "ndo_set_rx_mode_async",                               "6.18.65", "6.19.0"],
            ["func_ptr", "ndo_set_rx_mode_async",                               "7.1.0",   None],
            ["func_ptr", "ndo_work",                                            "7.2.0",   None],
            ["func_ptr", "ndo_set_multicast_list",                              None,      "3.2.0"],
            ["func_ptr", "ndo_set_mac_address",                                 None,      None],
            ["func_ptr", "ndo_validate_addr",                                   None,      None],
            ["func_ptr", "ndo_do_ioctl",                                        None,      None],
            ["func_ptr", "ndo_eth_ioctl",                                       "5.15.0",  None],
            ["func_ptr", "ndo_siocbond",                                        "5.15.0",  None],
            ["func_ptr", "ndo_siocwandev",                                      "5.15.0",  None],
            ["func_ptr", "ndo_siocdevprivate",                                  "5.15.0",  None],
            ["func_ptr", "ndo_set_config",                                      None,      None],
            ["func_ptr", "ndo_change_mtu",                                      None,      None],
            ["func_ptr", "ndo_neigh_setup",                                     None,      None],
            ["func_ptr", "ndo_tx_timeout",                                      None,      None],
            ["func_ptr", "ndo_get_stats64",                                     None,      None],
            ["func_ptr", "ndo_has_offload_stats",                               "4.9.0",   None],
            ["func_ptr", "ndo_get_offload_stats",                               "4.9.0",   None],
            ["func_ptr", "ndo_get_stats",                                       None,      None],
            ["func_ptr", "ndo_vlan_rx_register",                                None,      "3.1.0"],
            ["func_ptr", "ndo_vlan_rx_add_vid",                                 None,      None],
            ["func_ptr", "ndo_vlan_rx_kill_vid",                                None,      None],
            ["func_ptr", "ndo_poll_controller (CONFIG_NET_POLL_CONTROLLER=y)",  None,      None],
            ["func_ptr", "ndo_netpoll_setup (CONFIG_NET_POLL_CONTROLLER=y)",    None,      None],
            ["func_ptr", "ndo_netpoll_cleanup (CONFIG_NET_POLL_CONTROLLER=y)",  None,      None],
            ["func_ptr", "ndo_busy_poll (CONFIG_NET_RX_BUSY_POLL=y)",           "3.11.0",  "4.11.0"],
            ["func_ptr", "ndo_set_vf_mac",                                      None,      None],
            ["func_ptr", "ndo_set_vf_vlan",                                     None,      None],
            ["func_ptr", "ndo_set_vf_rate",                                     "3.16.0",  None],
            ["func_ptr", "ndo_set_vf_tx_rate",                                  None,      "3.16.0"],
            ["func_ptr", "ndo_set_vf_spoofchk",                                 "3.2.0",   None],
            ["func_ptr", "ndo_set_vf_trust",                                    "4.4.0",   None],
            ["func_ptr", "ndo_get_vf_config",                                   None,      None],
            ["func_ptr", "ndo_set_vf_link_state",                               "3.11.0",  None],
            ["func_ptr", "ndo_get_vf_stats",                                    "4.2.0",   None],
            ["func_ptr", "ndo_set_vf_port",                                     None,      None],
            ["func_ptr", "ndo_get_vf_port",                                     None,      None],
            ["func_ptr", "ndo_set_vf_rss_query_en",                             "3.18.23", "3.19.0"],
            ["func_ptr", "ndo_get_vf_guid",                                     "5.5.0",   None],
            ["func_ptr", "ndo_set_vf_guid",                                     "4.6.0",   None],
            ["func_ptr", "ndo_set_vf_rss_query_en",                             "4.1.0",   None],
            ["func_ptr", "ndo_setup_tc",                                        None,      None],
            ["func_ptr", "ndo_fcoe_enable (CONFIG_FCOE=y)",                     None,      None],
            ["func_ptr", "ndo_fcoe_disable (CONFIG_FCOE=y)",                    None,      None],
            ["func_ptr", "ndo_fcoe_ddp_setup (CONFIG_FCOE=y)",                  None,      None],
            ["func_ptr", "ndo_fcoe_ddp_done (CONFIG_FCOE=y)",                   None,      None],
            ["func_ptr", "ndo_fcoe_ddp_target (CONFIG_FCOE=y)",                 None,      None],
            ["func_ptr", "ndo_fcoe_get_hbainfo (CONFIG_FCOE=y)",                "3.3.0",   None],
            ["func_ptr", "ndo_fcoe_get_wwn (CONFIG_LIBFCOE=y)",                 "3.2.0",   None],
            ["func_ptr", "ndo_fcoe_get_wwn (CONFIG_FCOE=y)",                    None,      "3.2.0"],
            ["func_ptr", "ndo_rx_flow_steer (CONFIG_RFS_ACCEL=y)",              None,      None],
            ["func_ptr", "ndo_add_slave",                                       None,      None],
            ["func_ptr", "ndo_del_slave",                                       None,      None],
            ["func_ptr", "ndo_get_xmit_slave",                                  "5.8.0",   None],
            ["func_ptr", "ndo_sk_get_lower_dev",                                "5.12.0",  None],
            ["func_ptr", "ndo_fix_features",                                    None,      None],
            ["func_ptr", "ndo_set_features",                                    None,      None],
            ["func_ptr", "ndo_neigh_construct",                                 "3.3.0",   None],
            ["func_ptr", "ndo_neigh_destroy",                                   "3.3.0",   None],
            ["func_ptr", "ndo_fdb_add",                                         "3.5.0",   None],
            ["func_ptr", "ndo_fdb_del",                                         "3.5.0",   None],
            ["func_ptr", "ndo_fdb_del_bulk",                                    "5.4.301", "5.5.0"],
            ["func_ptr", "ndo_fdb_del_bulk",                                    "5.10.246", "5.11.0"],
            ["func_ptr", "ndo_fdb_del_bulk",                                    "5.15.196", "5.16.0"],
            ["func_ptr", "ndo_fdb_del_bulk",                                    "5.19.0",  None],
            ["func_ptr", "ndo_fdb_dump",                                        "3.5.0",   None],
            ["func_ptr", "ndo_fdb_get",                                         "5.0.0",   None],
            ["func_ptr", "ndo_mdb_add",                                         "6.4.0",   None],
            ["func_ptr", "ndo_mdb_del",                                         "6.4.0",   None],
            ["func_ptr", "ndo_mdb_del_bulk",                                    "6.6.157", "6.7.0"],
            ["func_ptr", "ndo_mdb_del_bulk",                                    "6.8.0",   None],
            ["func_ptr", "ndo_mdb_dump",                                        "6.4.0",   None],
            ["func_ptr", "ndo_mdb_get",                                         "6.6.157", None],
            ["func_ptr", "ndo_bridge_setlink",                                  "3.8.0",   None],
            ["func_ptr", "ndo_bridge_getlink",                                  "3.8.0",   None],
            ["func_ptr", "ndo_bridge_dellink",                                  "3.9.0",   None],
            ["func_ptr", "ndo_change_carrier",                                  "3.9.0",   None],
            ["func_ptr", "ndo_get_phys_port_id",                                "3.12.0",  None],
            ["func_ptr", "ndo_get_port_parent_id",                              "5.1.0",   None],
            ["func_ptr", "ndo_get_phys_port_name",                              "4.1.0",   None],
            ["func_ptr", "ndo_udp_tunnel_add",                                  "4.8.0",   "5.12.0"],
            ["func_ptr", "ndo_udp_tunnel_del",                                  "4.8.0",   "5.12.0"],
            ["func_ptr", "ndo_add_vxlan_port",                                  "3.12.0",  "4.8.0"],
            ["func_ptr", "ndo_del_vxlan_port",                                  "3.12.0",  "4.8.0"],
            ["func_ptr", "ndo_add_geneve_port",                                 "4.5.0",   "4.8.0"],
            ["func_ptr", "ndo_del_geneve_port",                                 "4.5.0",   "4.8.0"],
            ["func_ptr", "ndo_dfwd_add_station",                                "3.13.0",  None],
            ["func_ptr", "ndo_dfwd_del_station",                                "3.13.0",  None],
            ["func_ptr", "ndo_dfwd_start_xmit",                                 "3.13.0",  "4.13.0"],
            ["func_ptr", "ndo_get_lock_subclass",                               "3.14.5",  "5.4.0"],
            ["func_ptr", "ndo_features_check",                                  "3.18.4",  "4.5.0"],
            ["func_ptr", "ndo_gso_check",                                       "3.18.0",  "3.18.4"],
            ["func_ptr", "ndo_set_tx_maxrate",                                  "4.1.0",   None],
            ["func_ptr", "ndo_get_iflink",                                      "4.1.0",   None],
            ["func_ptr", "ndo_switch_parent_id_get (CONFIG_NET_SWITCHDEV=y)",   "3.19.0",  "4.1.0"],
            ["func_ptr", "ndo_switch_port_stp_update (CONFIG_NET_SWITCHDEV=y)", "3.19.0",  "4.1.0"],
            ["func_ptr", "ndo_change_proto_down",                               "4.3.0",   "5.17.0"],
            ["func_ptr", "ndo_fill_metadata_dst",                               "4.3.0",   None],
            ["func_ptr", "ndo_set_rx_headroom",                                 "4.6.0",   None],
            ["func_ptr", "ndo_bpf",                                             "4.15.0",  None],
            ["func_ptr", "ndo_xdp",                                             "4.8.0",   "4.15.0"],
            ["func_ptr", "ndo_xdp_xmit",                                        "4.14.0",  None],
            ["func_ptr", "ndo_xdp_get_xmit_slave",                              "5.15.0",  None],
            ["func_ptr", "ndo_xsk_wakeup",                                      "5.4.0",   None],
            ["func_ptr", "ndo_xsk_async_xmit",                                  "4.18.0",  "5.4.0"],
            ["func_ptr", "ndo_xdp_flush",                                       "4.14.0",  "4.18.0"],
            ["func_ptr", "ndo_get_devlink_port",                                "5.2.0",   "6.2.0"],
            ["func_ptr", "ndo_get_devlink",                                     "5.1.0",   "5.2.0"],
            ["func_ptr", "ndo_tunnel_ctl",                                      "5.8.0",   None],
            ["func_ptr", "ndo_get_peer_dev",                                    "5.10.0",  None],
            ["func_ptr", "ndo_fill_forward_path",                               "5.13.0",  None],
            ["func_ptr", "ndo_get_tstamp",                                      "5.19.0",  None],
            ["func_ptr", "ndo_hwtstamp_get",                                    "6.6.0",   None],
            ["func_ptr", "ndo_hwtstamp_set",                                    "6.6.0",   None],
            ["ptr",      "net_shaper_ops (CONFIG_NET_SHAPER=y)",                "6.13.0",  None],
        ]
        members["net_device_ops"] = adapt_to_kernel_version(net_device_ops)

        page_ext_operations = [
            # type       name                                       minver     maxver
            ["ulong",    "offset",                                  "4.9.0",   None],
            ["ulong",    "size",                                    "4.9.0",   None],
            ["func_ptr", "need",                                    "3.19.0",  None],
            ["func_ptr", "init",                                    "3.19.0",  None],
            ["bool",     "need_shared_flags",                       "6.3.0",   None],
        ]
        members["page_ext_operations"] = adapt_to_kernel_version(page_ext_operations)

        ucsi_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "read_version",                            "6.11.0",  None],
            ["func_ptr", "read_cci",                                "6.11.0",  None],
            ["func_ptr", "poll_cci",                                "6.12.19", "6.13.0"],
            ["func_ptr", "poll_cci",                                "6.13.7",  None],
            ["func_ptr", "read_message_in",                         "6.11.0",  None],
            ["func_ptr", "write_message_out",                       "7.2.0",   None],
            ["func_ptr", "sync_control",                            "6.11.0",  None],
            ["func_ptr", "async_control",                           "6.11.0",  None],
            ["func_ptr", "read",                                    "5.5.0",   "6.11.0"],
            ["func_ptr", "sync_write",                              "5.5.0",   "6.11.0"],
            ["func_ptr", "async_write",                             "5.5.0",   "6.11.0"],
            ["func_ptr", "update_altmodes",                         "5.6.0",   None],
            ["func_ptr", "update_connector",                        "6.6.70",  "6.7.0"],
            ["func_ptr", "update_connector",                        "6.10.0",  None],
            ["func_ptr", "connector_status",                        "6.6.70",  "6.7.0"],
            ["func_ptr", "connector_status",                        "6.10.0",  None],
            ["func_ptr", "add_partner_altmodes",                    "7.0.0",   None],
            ["func_ptr", "remove_partner_altmodes",                 "7.0.0",   None],
        ]
        members["ucsi_operations"] = adapt_to_kernel_version(ucsi_operations)

        movable_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "isolate_page",                            "6.0.0",   None],
            ["func_ptr", "migrate_page",                            "6.0.0",   None],
            ["func_ptr", "putback_page",                            "6.0.0",   None],
        ]
        members["movable_operations"] = adapt_to_kernel_version(movable_operations)

        damon_operations = [
            # type       name                                       minver     maxver
            ["int",      "id",                                      "5.18.0",  None],
            ["func_ptr", "init",                                    "5.18.0",  None],
            ["func_ptr", "update",                                  "5.18.0",  None],
            ["func_ptr", "prepare_access_checks",                   "5.18.0",  None],
            ["func_ptr", "check_accesses",                          "5.18.0",  None],
            ["func_ptr", "apply_probes",                            "7.2.0",   None],
            ["func_ptr", "reset_aggregated",                        "5.18.0",  "6.15.0"],
            ["func_ptr", "get_scheme_score",                        "5.18.0",  None],
            ["func_ptr", "apply_scheme",                            "5.18.0",  None],
            ["func_ptr", "target_valid",                            "5.18.0",  None],
            ["func_ptr", "cleanup_target",                          "6.17.0",  None],
            ["func_ptr", "cleanup",                                 "5.18.0",  "7.0.0"],
        ]
        members["damon_operations"] = adapt_to_kernel_version(damon_operations)

        proc_ops = [
            # type       name                                       minver     maxver
            ["int",      "proc_flags",                              "5.7.0",   None],
            ["func_ptr", "proc_open",                               "5.6.0",   None],
            ["func_ptr", "proc_read",                               "5.6.0",   None],
            ["func_ptr", "proc_read_iter",                          "5.10.0",  None],
            ["func_ptr", "proc_write",                              "5.6.0",   None],
            ["func_ptr", "proc_lseek",                              "5.6.0",   None],
            ["func_ptr", "proc_release",                            "5.6.0",   None],
            ["func_ptr", "proc_poll",                               "5.6.0",   None],
            ["func_ptr", "proc_ioctl",                              "5.6.0",   None],
            ["func_ptr", "proc_compat_ioctl (CONFIG_COMPAT=y)",     "5.6.0",   None],
            ["func_ptr", "proc_mmap",                               "5.6.0",   None],
            ["func_ptr", "proc_get_unmapped_area",                  "5.6.0",   None],
        ]
        members["proc_ops"] = adapt_to_kernel_version(proc_ops)

        regulator_ops = [
            # type       name                                       minver     maxver
            ["func_ptr", "list_voltage",                            None,      None],
            ["func_ptr", "set_voltage",                             None,      None],
            ["func_ptr", "map_voltage",                             "3.5.0",   None],
            ["func_ptr", "set_voltage_sel",                         None,      None],
            ["func_ptr", "get_voltage",                             None,      None],
            ["func_ptr", "get_voltage_sel",                         None,      None],
            ["func_ptr", "set_current_limit",                       None,      None],
            ["func_ptr", "get_current_limit",                       None,      None],
            ["func_ptr", "set_input_current_limit",                 "4.2.0",   None],
            ["func_ptr", "set_over_current_protection",             "4.3.0",   None],
            ["func_ptr", "set_over_voltage_protection",             "5.14.0",  None],
            ["func_ptr", "set_under_voltage_protection",            "5.14.0",  None],
            ["func_ptr", "set_thermal_protection",                  "5.14.0",  None],
            ["func_ptr", "set_active_discharge",                    "4.6.0",   None],
            ["func_ptr", "enable",                                  None,      None],
            ["func_ptr", "disable",                                 None,      None],
            ["func_ptr", "is_enabled",                              None,      None],
            ["func_ptr", "set_mode",                                None,      None],
            ["func_ptr", "get_mode",                                None,      None],
            ["func_ptr", "get_error_flags",                         "4.10.0",  None],
            ["func_ptr", "enable_time",                             None,      None],
            ["func_ptr", "set_ramp_delay",                          "3.6.0",   None],
            ["func_ptr", "set_voltage_time",                        "4.9.0",   None],
            ["func_ptr", "set_voltage_time_sel",                    None,      None],
            ["func_ptr", "set_soft_start",                          "4.2.0",   None],
            ["func_ptr", "get_status",                              None,      None],
            ["func_ptr", "get_optimum_mode",                        None,      None],
            ["func_ptr", "set_load",                                "4.1.0",   None],
            ["func_ptr", "set_bypass",                              "3.7.0",   None],
            ["func_ptr", "get_bypass",                              "3.7.0",   None],
            ["func_ptr", "set_suspend_voltage",                     None,      None],
            ["func_ptr", "set_suspend_enable",                      None,      None],
            ["func_ptr", "set_suspend_disable",                     None,      None],
            ["func_ptr", "set_suspend_mode",                        None,      None],
            ["func_ptr", "resume",                                  "4.19.0",  None],
            ["func_ptr", "resume_early",                            "4.16.0",  "4.19.0"],
            ["func_ptr", "set_pull_down",                           "4.2.0",   None],
        ]
        members["regulator_ops"] = adapt_to_kernel_version(regulator_ops)

        tty_port_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "carrier_raised",                          None,      None],
            ["func_ptr", "dtr_rts",                                 None,      None],
            ["func_ptr", "shutdown",                                None,      None],
            ["func_ptr", "drop",                                    None,      "3.13.0"],
            ["func_ptr", "activate",                                None,      None],
            ["func_ptr", "destruct",                                None,      None],
        ]
        members["tty_port_operations"] = adapt_to_kernel_version(tty_port_operations)

        kobj_ns_type_operations = [
            # type       name                                       minver     maxver
            ["int",      "type",                                    None,      None],
            ["func_ptr", "current_may_mount",                       "3.12.0",  None],
            ["func_ptr", "grab_current_ns",                         None,      None],
            ["func_ptr", "netlink_ns",                              None,      None],
            ["func_ptr", "initial_ns",                              None,      None],
            ["func_ptr", "drop_ns",                                 None,      None],
        ]
        members["kobj_ns_type_operations"] = adapt_to_kernel_version(kobj_ns_type_operations)

        btf_kind_operations = [
            # type       name                                       minver     maxver
            ["func_ptr", "check_meta",                              "4.18.0",  None],
            ["func_ptr", "resolve",                                 "4.18.0",  None],
            ["func_ptr", "check_member",                            "4.18.0",  None],
            ["func_ptr", "check_kflag_member",                      "5.0.0",   None],
            ["func_ptr", "log_details",                             "4.18.0",  None],
            ["func_ptr", "show",                                    "5.10.0",  None],
            ["func_ptr", "seq_show",                                "4.18.0",  "5.10.0"],
        ]
        members["btf_kind_operations"] = adapt_to_kernel_version(btf_kind_operations)

        assert set(members.keys()) == set(self.types)
        return members

    def get_layout(self, name, members):

        def expand_fields(struct_type, prefix, base):
            # a struct or union member is expanded to the names of the static table (e.g., `list.next`)
            layout = []
            for field in struct_type.fields():
                typ = field.type.strip_typedefs()
                if typ.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
                    # the members of an anonymous struct or union have no prefix
                    if field.name is None:
                        child_prefix = prefix
                    else:
                        child_prefix = prefix + field.name + "."
                    child_layout = expand_fields(typ, child_prefix, base + field.bitpos // 8)
                    if child_layout is None:
                        return None
                    layout.extend(child_layout)
                    continue
                offset = GefUtil.member_offset(struct_type, field.name)
                size = GefUtil.type_size(field.type)
                if offset is None or size not in (1, 2, 4, 8):
                    err("Unsupported member: {:s}.{:s}{:s}".format(name, prefix, field.name or "<anonymous>"))
                    return None
                type_name = str(typ)
                if typ.code == gdb.TYPE_CODE_PTR:
                    target = typ.target().strip_typedefs()
                    if target.code == gdb.TYPE_CODE_FUNC:
                        type_name = "func_ptr"
                    elif target.code == gdb.TYPE_CODE_INT and target.sizeof == 1:
                        type_name = "char*"
                    else:
                        type_name = "ptr"
                layout.append((type_name, prefix + field.name, base + offset, size))
            return layout

        struct_type = GefUtil.cached_lookup_type("struct " + name)
        if struct_type is not None and GefUtil.type_size(struct_type):
            return expand_fields(struct_type, "", 0)

        configs = Kernel.config().get_configs()
        if configs and any(configs.get(key) == "y" for key in ("CONFIG_RANDSTRUCT", "CONFIG_GCC_PLUGIN_RANDSTRUCT")):
            err("CONFIG_RANDSTRUCT requires debug information; load matching types with ktypes-load")
            return None

        layout = []
        offset = 0
        for type_names, name in members:
            condition = re.search(r" \((CONFIG_\w+)=y\)$", name)
            if condition:
                if configs is None:
                    err("Unknown {:s}; load matching types with ktypes-load".format(condition.group(1)))
                    return None
                if configs.get(condition.group(1), "n") not in ("y", "m"):
                    continue
                name = name[:condition.start()]
            for type_name, member in zip(type_names.split(", "), name.split(", ")):
                size = {"int": 4, "bool": 1}.get(type_name, runtime.current_arch.ptrsize)
                offset = align(offset, min(size, runtime.current_arch.ptrsize))
                layout.append((type_name, member, offset, size))
                offset += size
        return layout

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        # struct smp_operations is only in arch/arm
        if args.name == "smp_operations" and not is_arm32():
            err("smp_operations exists only on ARM32")
            return

        # parse version
        if args.version:
            r = re.search(r"(\d)\.(\d+)(?:\.(\d+))?", args.version)
            if r:
                major, minor, patch = int(r.group(1)), int(r.group(2)), int(r.group(3) or 0)
            else:
                err("Failed to parse version string")
                return
            kversion = KernelVersion(None, args.version, major, minor, patch)
        else:
            self.quiet_info("Wait for memory scan")
            kversion = Kernel.version()
            if kversion is None:
                err("Could not find Linux kernel")
                return
        self.quiet_info("Kernel version: {:d}.{:d}.{:d}".format(kversion.major, kversion.minor, kversion.patch))

        # get member
        members_table = self.get_members(kversion)
        if members_table is None:
            return
        members = members_table[args.name]
        if args.address:
            layout = self.get_layout(args.name, members)
            if layout is None:
                return
            members = [(type_name, name) for type_name, name, offset, size in layout]
        if not members:
            warn("Not defined in this version")
            return

        # print
        self.out = []
        if args.address:
            # show permission
            if not args.quiet:
                klayout = Kernel.layout()
                entry = AddrMap.find_virtual(args.address, maps=klayout.maps)
                if entry is not None:
                    perm_str = str(entry.permission)
                else:
                    perm_str = "???"
                self.out.append("Address: {:#x} Permission: {:s}".format(args.address, perm_str))

            # get name width
            name_width = max(len(m[1]) for m in members)
            addrs = []
            for _, _, offset, size in layout:
                data = read_memory(args.address + offset, size, safe=True)
                if data is None:
                    self.quiet_err("Memory read error")
                    return
                addrs.append(GefUtil.get_unpack(size)(data))

            # legend
            if not args.quiet:
                fmt = "{:5s} {:<10s} {:<{:d}s} {:s}"
                legend = ["Index", "Type", "Name", name_width, "Value"]
                self.out.append(GefUtil.make_legend(fmt.format(*legend)))

            # each entries
            width = AddressUtil.get_format_address_width()
            for idx, ((type_name, name), address) in enumerate(zip(members, addrs)):
                if type_name == "char*" and address:
                    # None if it is unreadable or not printable
                    sym = read_cstring_from_memory(address)
                    if sym is not None:
                        sym = " {!r}".format(sym)
                    else:
                        sym = ""
                elif type_name in ("func_ptr", "ptr"):
                    sym = Symbol.format(address)
                    if sym:
                        sym = " " + sym
                    else:
                        sym = ""
                else:
                    sym = ""
                self.out.append("{:<5d} {:10s} {:{:d}s} {:#0{:d}x}{:s}".format(
                    idx, type_name, name, name_width, address, width, sym,
                ))
        else:
            # legend
            if not args.quiet:
                fmt = "{:5s} {:<10s} {:s}"
                legend = ["Index", "Type", "Name"]
                self.out.append(GefUtil.make_legend(fmt.format(*legend)))

            # each entries
            for idx, (type_name, name) in enumerate(members):
                self.out.append("{:<5d} {:10s} {:s}".format(idx, type_name, name))

        self.print_output(check_terminal_size=True)
        return




@register_command
class KernelSysctlCommand(GenericCommand, BufferingOutput):
    """Dump the sysctl parameters."""

    _cmdline_ = "ksysctl"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="REGEXP filter.")
    parser.add_argument("-s", "--skip-symlink", action="store_true",
                        help="do not follow the symlinks to the sets of the namespaces (e.g., net.*).")
    parser.add_argument("-e", "--exact", action="store_true", help="use exact match.")
    parser.add_argument("-d", "--decimal", action="store_true", help="display integer values in decimal.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="dump the hidden entries (zero-sized or invalid data), the header, set and proc_handler too.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} --filter modprobe             # filter by parameter name",
        "{0:s} --filter kernel.modprobe -e   # exact match",
        "{0:s} -s                            # skip symlink (improves performance with many net.* and user.* entries)",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "ParamValue is decoded as proc_handler (or the known handler it calls) reads it:",
        "strings, integer vectors in hex (decimal with -d), bit ranges of a bitmap, or `raw:` bytes if unknown.",
        "The unit is the one of the stored value (e.g., `jiffies`), not of /proc/sys. MaxLen of a bitmap is in bits.",
        "",
        "Simplified sysctl_table structure:",
        "",
        "   +-sysctl_table_root-+          +----->+-ctl_dir------+",
        "   | default_set       |          |      | header       |",
        "   |   ...             |          |      |   ctl_table  |---+",
        "   |   dir             |          |      |   ...        |   |",
        "   |     header        |          |      |   parent     |---|-->parent ctl_node",
        "   |       ctl_table   |          |      |   ...        |   |",
        "   |       ...         |          |      | root         |   |",
        "   |       parent      |          |      |   rb_node    |---|-->ctl_node",
        "   |       ...         |          |      +--------------+   |",
        "   |     root          |          |                         |",
        "   |       rb_node     |----+     |   +---------------------+",
        "   |   ...             |    |     |   |",
        "   +-------------------+    |     |   +->+-ctl_table(array)-+",
        "                            |     |      | procname         |-->name[]",
        "+---------------------------+     |      | data             |-->data[max_len]",
        "|                                 |      | maxlen           |",
        "+->+-ctl_node-----+               |      | mode             |",
        "   | rb_node      |               |      | proc_handler     |",
        "   |   color      |               |      +------------------+",
        "   |   right      |--->ctl_node   |      | procname         |-->name[]",
        "   |   left       |--->ctl_node   |      | data             |-->data[max_len]",
        "   | header       |---------------+      | maxlen           |",
        "   +--------------+                      | mode             |",
        "                                         | proc_handler     |",
        "                                         +------------------+",
        "                                         | ...              |",
        "                                         +------------------+",
    ])

    def should_be_print(self, procname):
        if self.args.filter == []:
            return True

        if self.args.exact:
            for filt in self.args.filter:
                if filt.pattern == procname:
                    self.exact_found.add(filt.pattern)
                    return True
            return False

        else:
            for re_pattern in self.args.filter:
                if re_pattern.search(procname):
                    return True
            return False

    def dump_data(self, entry):
        if not self.should_be_print(entry.path):
            return

        data = self.ksysctl.parse_entry(entry, include_namespace=self.args.verbose)
        value = self.ksysctl.get_data_value(data, verbose=self.args.verbose, decimal=self.args.decimal)
        if value is None:
            # otherwise it looks as if it were not found
            if self.args.exact:
                self.quiet_info_add_out("{:s} is hidden (zero-sized or invalid data); use -v".format(entry.path))
            return
        data_addr_str, data_val = value

        handler_info = ""
        header_info = ""
        if self.args.verbose:
            handler_info = " " + Symbol.format(
                data.handler, ksym="prefer", missing="NO_SYMBOL", show_address=True, nocolor=True,
            )
            header_info = "{:#018x} {:#018x} {:<23s} ".format(entry.header, data.ctset, data.namespace)
            data_val = "{:<18s}".format(data_val)

        self.out.append("{:<56s} {:<18s} {:#07x} {:#010o} {:s}{:s}{:s}".format(
            entry.path, data_addr_str, data.maxlen, entry.mode, header_info, data_val, handler_info,
        ))
        return

    def append_legend(self):
        if self.args.quiet:
            return
        fmt = "{:<56s} {:<18s} {:<7s} {:<10s} {:<s}"
        legend = ["ParamName", "ParamAddress", "MaxLen", "Mode", "ParamValue"]
        if self.args.verbose:
            fmt = "{:<56s} {:<18s} {:<7s} {:<10s} {:<18s} {:<18s} {:<23s} {:<18s} {:<s}"
            legend = [
                "ParamName", "ParamAddress", "MaxLen", "Mode", "CtlTableHeader", "CtlTableSet",
                "Namespace", "ParamValue", "ProcHandler",
            ]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        return

    def dump_sysctls(self):
        if self.args.quiet:
            progress = None
        else:
            progress = ProgressBar(total=None)
        try:
            for entry in self.ksysctl.walk(skip_symlink=self.args.skip_symlink, progress=progress):
                self.dump_data(entry)
                # -f can be given more than once
                if self.args.exact and len(self.exact_found) == len({x.pattern for x in self.args.filter}):
                    break
        except gdb.MemoryError:
            self.err_add_out("Memory read error; sysctl scan incomplete")
            return None
        finally:
            if progress is not None:
                progress.close()
        return True

    def initialize(self, force=False):
        self.ksysctl = Kernel.sysctl()
        ret = self.ksysctl.initialize(force=force)
        self.meta = Kernel.export_meta(self, self.ksysctl.meta)
        return ret

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.exact_found = set()
        if args.exact and not args.filter:
            self.quiet_err("Filter string is needed")
            return

        self.quiet_info("Wait for memory scan")
        ret = self.initialize(force=args.rescan)
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret or args.meta:
            return

        self.out = []
        self.append_legend()
        self.dump_sysctls()
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelFileSystemsCommand(GenericCommand, BufferingOutput):
    """Dump filesystems."""

    _cmdline_ = "kfilesystems"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-s", "--skip-mount-path", action="store_true", help="skip resolving path.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "Simplified file_systems structure:",
        "",
        "                  +-->+-file_system_type-+  +-->+-file_system_type-+  +-->...",
        "                  |   | name             |  |   | name             |  |",
        "+--------------+  |   | ...              |  |   | ...              |  |",
        "| file_systems |--+   | next             |--+   | next             |--+",
        "+--------------+      | fs_supers        |--+   | fs_supers        |",
        "                      | ...              |  |   | ...              |",
        "                      +------------------+  |   +------------------+",
        "                                            |",
        "   +----------------------------------------+",
        "   |",
        "   |   +-super_block-+   +-super_block-+             +-mount--------+",
        "   |   | s_list      |   | s_list      |             | ...          |",
        "   |   | ...         |   | ...         |             | mnt          |",
        "   |   | s_mounts    |   | s_mounts    |---------+   |   mnt_root   |",
        "   |   | ...         |   | ...         |         |   |   ...        |",
        "   +-->| s_instances |-->| s_instances |-->...   |   | ...          |",
        "       | ...         |   | ...         |         +-->| mnt_instance |",
        "       +-------------+   +-------------+             | ...          |",
        "                                                     +--------------+",
    ])

    def initialize(self):
        self.meta = []

        self.kfs = Kernel.file_system()
        ret = self.kfs.initialize()
        self.meta.extend(Kernel.export_meta(self, self.kfs.meta))
        if not ret:
            return None
        return True

    def parse_file_systems(self):
        if not self.args.quiet:
            fmt = "{:18s} {:12s} {:18s} {:20s} {:6s} {:6s} {:18s} {:18s} {:s}"
            legend = [
                "file_system_type", "fsname", "super_block", "devname", "major", "minor",
                "s_mount", "(parsed) mount", "mount_point",
            ]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for kind, value in self.kfs.parse_file_systems(self.args.skip_mount_path):
            if kind == "warn":
                self.quiet_warn(value)
                continue
            # the name in a module may be unreadable (e.g., PPC32)
            name = value.name or "???"
            if value.super_block is None:
                self.out.append("{:#018x} {:12s} {:18s} {:20s} {:6s} {:6s} {:18s} {:18s} {:s}".format(
                    value.fst, name, "-", "-", "-", "-", "-", "-", "-",
                ))
                continue
            parsed_mount = value.parsed_mount
            if isinstance(parsed_mount, int):
                parsed_mount = "{:#018x}".format(parsed_mount)
            self.out.append("{:#018x} {:12s} {:#018x} {:20s} {:<6d} {:<6d} {:#018x} {:18s} {:s}".format(
                value.fst, name, value.super_block, value.devname, value.major, value.minor,
                value.mount, parsed_mount, value.mount_point,
            ))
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
        if kversion < "3.3":
            err("Unsupported before v3.3")
            return

        ret = self.initialize()
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret:
            return

        if args.meta:
            return

        self.out = []
        self.parse_file_systems()
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelClockSourceCommand(GenericCommand, BufferingOutput):
    """Dump the clocksource list."""

    _cmdline_ = "kclock-source"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified clocksource structure:",
        "",
        "                        +-clocksource-+",
        "                        | read        |",
        "+-clocksource_list-+    | ...         |",
        "| list_head        |--->| list        |--->...",
        "+------------------+    | ...         |",
        "                        +-------------+",
        "",
        "- The list is sorted by `rating` in descending order. `active` is the one `curr_clocksource` points to.",
        "- `frequency` is derived from `mult` and `shift` (ns = (cycles * mult) >> shift), and `bits` from `mask`.",
        "- `flags`: CONT (IS_CONTINUOUS), VERIFY (MUST_VERIFY), CALIB (CALIBRATED), WD (WATCHDOG),",
        "  HRES (VALID_FOR_HRES), UNSTABLE, NONSTOP (SUSPEND_NONSTOP), RESELECT,",
        "  VERIFY_PERCPU (~v7.0) or INLINE (CAN_INLINE_READ; v7.1~), COUPLED (HAS_COUPLED_CLOCK_EVENT), WDTEST, WDTEST_PERCPU.",
        "- The module is shown for a clocksource registered by a loadable module.",
        "- The member offsets come from the debug information (vmlinux or `ktypes-load`) when available.",
    ])

    FLAGS = [
        (0x1, "CONT"),
        (0x2, "VERIFY"),
        (0x4, "CALIB"),
        (0x10, "WD"),
        (0x20, "HRES"),
        (0x40, "UNSTABLE"),
        (0x80, "NONSTOP"),
        (0x100, "RESELECT"),
        (0x200, "VERIFY_PERCPU"),
        (0x400, "COUPLED"),
        (0x800, "WDTEST"),
        (0x1000, "WDTEST_PERCPU"),
    ]

    def format_frequency(self, mult, shift):
        if not mult or shift > 64:
            return "-"
        hz = (10 ** 9 << shift) / mult
        for unit, scale in (("GHz", 10 ** 9), ("MHz", 10 ** 6), ("kHz", 10 ** 3)):
            if hz >= scale:
                return "{:.3f} {:s}".format(hz / scale, unit)
        return "{:.0f} Hz".format(hz)

    def format_flags(self, flags):
        if flags is None:
            return "-"
        names, unknown = GefUtil.flags_to_names(flags, self.FLAGS)
        if "VERIFY_PERCPU" in names and self.kclocksource.kversion >= "7.1":
            names[names.index("VERIFY_PERCPU")] = "INLINE"
        if unknown:
            names.append("{:#x}".format(unknown))
        return "|".join(names) or "0"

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

        self.kclocksource = Kernel.clocksource()
        ret = self.kclocksource.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kclocksource.meta):
                func(line)
        if not ret:
            return

        incomplete = list(self.kclocksource.incomplete)
        entries = []
        for node in self.kclocksource.nodes:
            entry = self.kclocksource.read_clocksource(node)
            if entry is None:
                incomplete.append("the clocksource of the node {:#x} is corrupted".format(node))
                continue
            entries.append(entry)

        if args.meta:
            for reason in incomplete:
                self.quiet_warn("Incomplete: {:s}".format(reason))
            return

        active = KernelAddressHeuristicFinder.get_current_clocksource(tuple(entry["address"] for entry in entries))

        self.out = []
        width = AddressUtil.get_format_address_width()
        flags_list = [self.format_flags(entry["flags"]) for entry in entries]
        flags_width = max([5] + [len(flags) for flags in flags_list])
        fmt = "{:<{w}s} {:20s} {:8s} {:>6s} {:>13s} {:>4s} {:<{fw}s} "
        if not args.quiet:
            legend = ["address", "name", "status", "rating", "frequency", "bits", "flags"]
            legend = fmt.format(*legend, w=width, fw=flags_width) + "{:<{w}s} {:s}".format("read", "symbol", w=width)
            self.out.append(GefUtil.make_legend(legend))

        for entry, flags in zip(entries, flags_list):
            if entry["address"] == active:
                status = "active"
            else:
                status = ""
            if entry["rating"] is None:
                rating = "-"
            else:
                rating = str(entry["rating"])
            frequency = self.format_frequency(entry["mult"], entry["shift"])
            line = fmt.format(
                "{:#0{:d}x}".format(entry["address"], width), entry["name"], status, rating,
                frequency, str(entry["mask"].bit_length()), flags, w=width, fw=flags_width,
            )
            line += Symbol.format(entry["read"], missing="NO_SYMBOL", show_address=True, nocolor=True)
            if entry["module"]:
                line += "  [module: {:s}]".format(entry["module"])
            self.out.append(line)
        for reason in incomplete:
            self.warn_add_out("Incomplete: {:s}".format(reason))

        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelTimerCommand(GenericCommand, BufferingOutput):
    """Dump the timer."""

    _cmdline_ = "ktimer"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--classic-only", action="store_true", help="dump only classic timers.")
    group.add_argument("--hr-only", action="store_true", help="dump only high-resolution timers.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified timer structure (per-cpu):",
        "",
        "+-timer_bases[0]-----+    +-timer_list--+    +-timer_list--+",
        "| ...                |    | entry       |    | entry       |",
        "| vectors[0]         |--->|   next      |--->|   next      |--->...",
        "| ...                |    |   pprev     |    |   pprev     |",
        "| vectors[511or575]  |    | expires     |    | expires     |",
        "| ...                |    | function    |    | function    |",
        "+-timer_bases[1]-----+    | ...         |    | ...         |",
        "| ...                |    +-------------+    +-------------+",
        "| vectors[0]         |",
        "| ...                |",
        "| vectors[511or575]  |",
        "| ...                |",
        "+-timer_bases[2]-----+ <-- v6.10~",
        "| ...                |",
        "+--------------------+",
        "",
        "Before v4.8, each cpu has one `tvec_base` (pointed to by `tvec_bases` before v4.2) with 512 buckets",
        "(tv1 to tv5; 128 if CONFIG_BASE_SMALL=y). They are `struct list_head` before v4.2, and `struct hlist_head` after.",
        "",
        "Simplified hrtimer structure (per-cpu):",
        "",
        "+-hrtimer_bases------+",
        "| ...                |",
        "| clock_base[0]      |   +--->+-hrtimer-------+",
        "|   ...              |   |    | node          |",
        "|   clockid          |   |    |   node        |",
        "|   ...              |   |    |     color     |",
        "|   active           |   |    |     right     |--->hrtimer",
        "|      rb_root       |   |    |     left      |--->hrtimer",
        "|        rb_root     |---+    |   prev(v7.1~) |--->hrtimer",
        "|        ...         |        |   next(v7.1~) |--->hrtimer",
        "|   get_time(~v6.17) |        |   expires     |",
        "|   ...              |        | ...           |",
        "| ...                |        | function      |",
        "| clock_base[7]      |        | ...           |",
        "|   ...              |        +---------------+",
        "+--------------------+",
        "",
        "- Classic timers are sorted by `time_to_expire`, the signed difference from `jiffies` in unsigned long.",
        "- hrtimers are sorted by `expires`, since they are listed in the order of the rbtree.",
        "- The member offsets come from the debug information (vmlinux or `ktypes-load`) when available.",
        "  They are verified by `timer_base.cpu` and `hrtimer_clock_base.cpu_base` and `index`.",
    ])

    clockid_dict = {
        0: "CLOCK_REALTIME",
        1: "CLOCK_MONOTONIC",
        2: "CLOCK_PROCESS_CPUTIME_ID",
        3: "CLOCK_THREAD_CPUTIME_ID",
        4: "CLOCK_MONOTONIC_RAW",
        5: "CLOCK_REALTIME_COARSE",
        6: "CLOCK_MONOTONIC_COARSE",
        7: "CLOCK_BOOTTIME",
        8: "CLOCK_REALTIME_ALARM",
        9: "CLOCK_BOOTTIME_ALARM",
        10: "CLOCK_SGI_CYCLE",
        11: "CLOCK_TAI",
    }

    def get_cpu_label(self, cpu):
        states = []
        if self.cpu_masks:
            possible = self.cpu_masks.get("possible")
            present = self.cpu_masks.get("present")
            online = self.cpu_masks.get("online")
            if possible is not None:
                if cpu in possible:
                    states.append("possible")
                else:
                    states.append("impossible")
            if present is not None:
                if cpu in present:
                    states.append("present")
                else:
                    states.append("not present")
            if online is not None:
                if cpu in online:
                    states.append("online")
                else:
                    states.append("offline")
        label = "cpu{:d}".format(cpu)
        if states:
            label += " ({:s})".format(", ".join(states))
        return label

    def dump_timer(self):
        jiffies = self.ktimer.read_jiffies()
        if jiffies is None:
            self.err_add_out("jiffies is unreadable")
            return

        timers = {}
        for timer in self.ktimer.collect_classic_timers():
            timers.setdefault((timer["cpu"], timer["base"]), []).append(timer)

        # kernel addresses are full width even while stopping in the user space (e.g., KPTI is disabled)
        width = runtime.current_arch.ptrsize * 2 + 2
        # time_to_expire may be negative, and is as wide as that of the hrtimers
        tte_width = max(width + len("- tick"), len("? (too hard to calc)"))

        # the same bases as collect_classic_timers(), which already recorded the unreadable ones
        for cpu, n, base in self.ktimer.classic_bases:
            if n is None:
                self.out.append(titlify("{:s} tvec_base: {:#x}".format(self.get_cpu_label(cpu), base)))
            else:
                self.out.append(titlify("{:s} timer_base[{:d}]: {:#x}".format(self.get_cpu_label(cpu), n, base)))

            # print legend
            if not self.args.quiet:
                fmt = "{:{w}s}  {:{w}s}  {:{tw}s}  {:{w}s} {:s}"
                legend = ["timer_list", "expires", "time_to_expire", "function", "symbol"]
                self.out.append(GefUtil.make_legend(fmt.format(*legend, w=width, tw=tte_width)))

            entries = timers.get((cpu, n), [])
            for timer in sorted(entries, key=lambda x: self.ktimer.time_to_expire(x["expires"], jiffies)):
                tte = self.ktimer.time_to_expire(timer["expires"], jiffies)
                # zero-pad the absolute value, then add the sign of an expired timer
                if tte < 0:
                    tte_str = "-{:#0{w}x} tick".format(-tte, w=width)
                else:
                    tte_str = "{:#0{w}x} tick".format(tte, w=width)
                self.out.append("{:#0{w}x}  {:#0{w}x}  {:{tw}s}  {:s}".format(
                    timer["timer"], timer["expires"], tte_str,
                    Symbol.format(timer["function"], missing="NO_SYMBOL", show_address=True, nocolor=True),
                    w=width, tw=tte_width,
                ).rstrip())
        return

    def dump_hrtimer(self):
        # kernel addresses are full width even while stopping in the user space (e.g., KPTI is disabled)
        width = runtime.current_arch.ptrsize * 2 + 2
        # time_to_expire is as wide as that of the classic timers
        tte_width = max(width + len("- tick"), len("? (too hard to calc)"))
        for clock_base in self.ktimer.iter_hrtimer_clock_bases():
            cpu, n, htb = clock_base["cpu"], clock_base["index"], clock_base["address"]
            if clock_base["get_time"] is None: # v6.18 or later
                self.out.append(titlify("{:s} hrtimer_clock_base[{:d}]: {:#x}  [{:s}]".format(
                    self.get_cpu_label(cpu), n, htb,
                    self.clockid_dict.get(clock_base["clockid"], "UNKNOWN"),
                )).rstrip())
            else:
                self.out.append(titlify("{:s} hrtimer_clock_base[{:d}]: {:#x}  [{:s}; get_time: {:s}]".format(
                    self.get_cpu_label(cpu), n, htb, self.clockid_dict.get(clock_base["clockid"], "UNKNOWN"),
                    Symbol.format(clock_base["get_time"], missing="NO_SYMBOL", show_address=True, nocolor=True),
                )).rstrip())

            # print legend (expires is ktime_t, which is 64 bits also on 32-bit)
            if not self.args.quiet:
                fmt = "{:{w}s}  {:18s}  {:{tw}s}  {:{w}s} {:s}"
                legend = ["hrtimer", "expires", "time_to_expire", "function", "symbol"]
                self.out.append(GefUtil.make_legend(fmt.format(*legend, w=width, tw=tte_width)))

            for timer in self.ktimer.read_hrtimers(clock_base):
                self.out.append("{:#0{w}x}  {:#018x}  {:{tw}s}  {:s}".format(
                    timer["hrtimer"], timer["expires"], "? (too hard to calc)",
                    Symbol.format(timer["function"], missing="NO_SYMBOL", show_address=True, nocolor=True),
                    w=width, tw=tte_width,
                ).rstrip())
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
            err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            err("Unsupported before v3.0")
            return

        self.quiet_info("Wait for memory scan")

        self.ktimer = Kernel.timer()
        ret = self.ktimer.initialize(classic=not args.hr_only, high_resolution=not args.classic_only)
        meta = Kernel.export_meta(self, self.ktimer.meta)
        self.cpu_masks = self.ktimer.percpu.get_cpu_masks()
        for name, cpus in self.cpu_masks.items():
            if cpus is None:
                value = "unknown"
            else:
                value = ", ".join(str(cpu) for cpu in sorted(cpus)) or "none"
            meta.append((self.quiet_info, "cpu {:s}: {:s}".format(name, value)))
        failed = (
            (not args.hr_only and not self.ktimer.classic_timer_initialized)
            or (not args.classic_only and not self.ktimer.hrtimer_initialized)
        )
        if args.meta or failed:
            for func, line in meta:
                func(line)
        if not ret:
            return

        if args.meta:
            return

        self.out = []
        if self.ktimer.classic_timer_initialized:
            self.dump_timer()
        if self.ktimer.hrtimer_initialized:
            self.dump_hrtimer()
        for reason in self.ktimer.incomplete:
            self.warn_add_out("Incomplete: {:s}".format(reason))
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelPciDeviceCommand(GenericCommand, BufferingOutput):
    """Dump the PCI devices."""

    _cmdline_ = "kpcidev"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable verbose mode.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified pcidev structure:",
        "",
        "+----------------+   +-pci_bus--------+",
        "| pci_root_buses |-->| node.next      |-->...",
        "+----------------+   | node.prev      |",
        "                     | parent         |    +-pci_dev----------+",
        "                     | children.next  | +->| bus_list.next    |-->...",
        "                     | children.prev  | |  | bus_list.prev    |",
        "                     | devices.next   |-+  | ...              |",
        "                     | devices.prev   |    | vendor           |",
        "                     | ...            |    | device           |",
        "                     | dev            |    | subsystem_vendor |",
        "                     |   kobj         |    | subsystem_device |",
        "                     |     name       |    | class            |",
        "                     | ...            |    | revision         |",
        "                     +----------------+    | dev              |",
        "                                           |   kobj           |",
        "                                           |     name         |",
        "                                           | ...              |",
        "                                           | +-resource[0]-+  |",
        "                                           | | start       |  |",
        "                                           | | end         |  |",
        "                                           | | name        |  |",
        "                                           | | flags       |  |",
        "                                           | | ...         |  |",
        "                                           | +-resource[1]-+  |",
        "                                           | | ...         |  |",
        "                                           | +-------------+  |",
        "                                           | | ...         |  |",
        "                                           | +-------------+  |",
        "                                           | ...              |",
        "                                           +------------------+",
    ])

    def get_description(self, base_class, sub_class, prgif, vendor, device, subv, subd):
        class_str, device_str = self.kpci.lookup_description(base_class, sub_class, prgif, vendor, device, subv, subd)
        qemu_device = self.kpci.find_qemu_device(vendor, device, subv, subd)
        if qemu_device is None:
            qemu_monitor_out = ""
        else:
            qemu_monitor_out = " ({:s})".format(Color.boldify(qemu_device))
        return "{:s} / {:s}".format(class_str, device_str) + qemu_monitor_out

    def search_label(self, start, end):
        regions = self.kpci.search_labels(start, end)
        if regions is None:
            return []

        label_list = []
        for s, e, attr, name in regions:
            line = "      -> {:016x}-{:016x} ({:s}): {:s}".format(s, e - 1, attr, name)
            if line not in label_list:
                label_list.append(line)

        if label_list == []:
            label_list.append("      -> No results found from `monitor info mtree -f`")
        return label_list

    def dump_devices(self, devices):
        if not self.args.quiet:
            fmt = "{:18s} {:12s} {:7s} {:10s} {:10s} {:3s} {:s}"
            legend = ["pci_dev", "name", "class", "vendor:dev", "subsystem", "rev", "description"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for entry in devices:
            class_val = entry["class"]
            prgif = class_val & 0xff
            sub_class = (class_val >> 8) & 0xff
            base_class = (class_val >> 16) & 0xff
            vendor, device = entry["vendor"], entry["device"]
            sub_vendor, sub_device = entry["sub_vendor"], entry["sub_device"]
            desc = self.get_description(base_class, sub_class, prgif, vendor, device, sub_vendor, sub_device)
            self.out.append("{:#018x} {:s} {:02x}{:02x}:{:02x} {:04x}:{:04x}  {:04x}:{:04x}  {:02x}  {:s}".format(
                entry["dev"], entry["name"], base_class, sub_class, prgif, vendor, device, sub_vendor, sub_device,
                entry["revision"], desc,
            ))

            if not self.args.verbose:
                continue
            for i, resource_i_start, resource_i_end, resource_i_flags in entry["resources"]:
                resource_i_size = resource_i_end - resource_i_start + 1
                flag_str = KernelResourceLayout.get_flags_str(resource_i_flags)
                if (resource_i_flags & 0x300) == 0x300:
                    type_str = "RegOffs"
                elif resource_i_flags & 0x100:
                    type_str = "I/O-Mem"
                elif resource_i_flags & 0x200:
                    type_str = "PhysMem"
                else:
                    type_str = "???"
                self.out.append("  [{:d}] {:7s}: {:#010x}-{:#010x} (sz:{:#010x}) flags:{:#x} ({:s})".format(
                    i, type_str, resource_i_start, resource_i_end, resource_i_size, resource_i_flags, flag_str,
                ))
                self.out.extend(self.search_label(resource_i_start, resource_i_end))
        return

    def dump_pci(self):
        for bus in self.kpci.walk_buses(resources=self.args.verbose):
            self.out.append(titlify("Bus {:s}: {:#x}".format(bus["name"], bus["bus"])))
            self.dump_devices(bus["devices"])
        if self.kpci.incomplete:
            self.out.extend("Incomplete: {:s}".format(reason) for reason in self.kpci.incomplete)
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

        self.kpci = Kernel.pci_device()
        ret = self.kpci.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kpci.meta):
                func(line)
            if self.kpci.no_devices:
                # unlike the meta lines, it is shown even in quiet mode
                warn("No PCI devices found")
        if not ret:
            return

        if args.meta:
            return

        self.out = []
        self.dump_pci()
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelConfigCommand(GenericCommand, BufferingOutput):
    """Dump the kernel config if available."""

    _cmdline_ = "kconfig"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[],
                        help="REGEXP include filter.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cache.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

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

        if args.rescan:
            Cache.reset_gef_caches(all=True)

        kconfig = Kernel.config()
        kconfig.quiet = args.quiet
        try:
            configs = kconfig.get_config()
        finally:
            kconfig.quiet = True
        for printer, line in Kernel.export_meta(self, kconfig.meta):
            printer(line)
        if configs is None:
            return

        self.out = configs.splitlines()

        if args.filter:
            out = []
            for line in self.out:
                for filt in args.filter:
                    if filt.search(line):
                        out.append(line)
                        break
            self.out = out

        self.print_output()
        return



@register_command
class KernelDmesgCommand(GenericCommand, BufferingOutput):
    """Dump the ring buffer of the dmesg area."""

    _cmdline_ = "kdmesg"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The information such as [T1] or [C0] is the caller context ID.",
        "Originally, this information is displayed when CONFIG_PRINTK_CALLER=y.",
        "However it is displayed whenever the record has it, because it is useful.",
        "",
        "prb points to the active ringbuffer; it may point to storage other than printk_rb_static.",
        "",
        "Simplified dmesg structure (5.10~):",
        "",
        "+-----+",
        "| prb |--+",
        "+-----+  |",
        "         |",
        "+--------+",
        "|",
        "+->+-printk_rb_static-+  +-------------------------->+-prb_desc[]----+",
        "   | desc_ring        |  |                       +---| state_var     |---+",
        "   |   count_bits     |  | +->+-printk_info[]-+  |   | ...           |   |",
        "   |   descs          |--+ |  | seq           |  |   +---------------+   |",
        "   |   infos          |----+  | ts_nsec       |  |   | state_var     |   |",
        "   |   head_id        |       | text_len      |  |   | ...           |   |",
        "   |   tail_id        |       | facility      |  |   +---------------+   |",
        "   |   ...            |       | flags, level  |  |   | ...           |   |",
        "   | text_data_ring   |       | caller_id     |  |   +---------------+<--+",
        "   |   size_bits      |       | dev_info      |  |   | state_var     |",
        "   |   data           |--+    +---------------+  |   | text_blk_lpos |",
        "   |   head_lpos      |  |    | seq           |  |   |   begin       |(=text block start offset)",
        "   |   tail_lpos      |  |    | ts_nsec       |  |   |   next        |(=text block end offset)",
        "   | fail             |  |    | text_len      |  |   +---------------+",
        "   +------------------+  |    | facility      |  |   | state_var     |",
        "                         |    | flags, level  |  |   | text_blk_lpos |",
        "+------------------------+    | caller_id     |  |   |   begin       |",
        "|                             | dev_info      |  |   |   next        |",
        "+->+-printk_record-+          +---------------+  |   +---------------+",
        "   | info          |          | ...           |  |",
        "   | text_buf      |-->text   +---------------+<-+",
        "   | text_buf_size |          | seq           |",
        "   +---------------+          | ...           |",
        "                              +---------------+",
        "* prb_desc and printk_info are accessed in two ways. One is seq number based access which is simply incremented",
        "  and the other is id number based access by lower bit of state_var.",
        "  1-A. (Seq-based prb_desc): Preserving entry state and entry index (=id).",
        "  1-B. (Id-based prb_desc): Preserving begin and next.",
        "  2-A. (Seq-based printk_info): Preserving text data length, time, thread ID, etc. for each entry.",
        "  2-B. (Id-based printk_info): Preserving seq for ring buffer reuse.",
        "",
        "Simplified dmesg structure (3.5~5.9):",
        "",
        "+-----------+",
        "| __log_buf |-------->+-log_buffer-----+   ^     ^",
        "+-----------+         | ts_nsec        |   |     |",
        "                      | len            |-->|     |",
        "                      | text_len       |   |     |",
        "                      | ...            |   |     |",
        "                      | text[text_len] |   |     |",
        "                      +----------------+   v     |",
        "+---------------+     | ...            |         |",
        "| log_first_idx |---->+----------------+         |",
        "+---------------+     | ts_nsec        |         |",
        " =start               | len            |         |    +-------------+",
        "                      | text_len       |         |<---| log_buf_len |",
        "                      | ...            |         |    +-------------+",
        "                      | text[text_len] |         |",
        "                      +----------------+         |",
        "+---------------+     | ...            |         |",
        "| log_next_idx  |---->+----------------+         |",
        "+---------------+     | ts_nsec        |         |",
        " =end                 | len            |         |",
        "                      | text_len       |         |",
        "                      | ...            |         |",
        "                      | text[text_len] |         |",
        "                      +----------------+         v",
        "",
        "Simplified dmesg structure (~3.4):",
        "",
        "+-----------+",
        "| log_buf   |-------->+-log_buffer-----+         ^",
        "+-----------+         | text bytes     |         |",
        "                      | ...            |         |",
        "                      | text bytes     |         |",
        "+-----------+         |                |         |    +-------------+",
        "| log_end   |-------->| next write     |         |<---| log_buf_len |",
        "+-----------+         | text bytes     |         |    +-------------+",
        " % log_buf_len        | ...            |         |",
        "                      | text bytes     |         |",
        "                      +----------------+         v",
        "The buffer is one circular byte array; there are no per-record headers.",
        "log_end is a byte counter; its position in the buffer is log_end % log_buf_len.",
        "log_buf points to active storage, which may differ from the initial __log_buf.",
    ])

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if args.use_cache and not args.meta:
            if hasattr(self, "cache") and self.cache:
                self.out = self.cache[::]
                self.print_output()
                return

        self.quiet_info("Wait for memory scan")

        self.out = []
        kdmesg = Kernel.dmesg()
        ring = kdmesg.get_ring()
        if ring is None:
            # the errors are shown even in quiet mode
            for _level, line in kdmesg.meta:
                err(line)
            return

        if args.meta:
            for message in ring.details:
                self.quiet_info(message)
            for message in ring.warnings:
                self.quiet_warn(message)
            return

        partial = ring.dump()
        self.out = ring.out
        if partial:
            self.warn_add_out(ring.partial_warning)

        if not self.out:
            self.out.append("No retained printk records")
        self.print_output()
        self.cache = self.out[::]
        return



@register_command
class KernelPipeCommand(GenericCommand, BufferingOutput):
    """Dump pipe information."""

    _cmdline_ = "kpipe"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-i", "--inode-filter", type=AddressUtil.parse_address, default=[], action="append",
                        help="filter by specific struct inode.")
    parser.add_argument("-f", "--file-filter", type=AddressUtil.parse_address, default=[], action="append",
                        help="filter by specific struct file.")
    parser.add_argument("-r", "--rescan", action="store_true", help="do not use cached offset.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "A notification pipe (CONFIG_WATCH_QUEUE) can hold more entries than `max`.",
        "",
        "Simplified pipe structure:",
        "",
        "+-task_struct-+  +->+-files_struct-+  +->+-fdtable---+  +->+-files*[]----+  +->+-file------+",
        "| ...         |  |  | ...          |  |  | max_fds   |  |  | [0]         |--+  | ...       |",
        "| files       |--+  | fdt          |--+  | fd        |--+  | ...         |     | f_path    |",
        "| ...         |     | ...          |     | ...       |     | [max_fds-1] |     |   dentry  |---+",
        "+-------------+     +--------------+     +-----------+     +-------------+     | ...       |   |",
        "                                                                               +-----------+   |",
        "                                                                                               |",
        "+----------------------------------------------------------------------------------------------+",
        "|",
        "|  +-dentry---+  +->+-inode-----+  +->+-pipe_inode_info--------+  +->+-pipe_buffer-+",
        "|  | ...      |  |  | ...       |  |  | ...                    |  |  | page        |--->page",
        "+->| d_inode  |--+  | i_pipe    |--+  | head, tail (v5.5~)     |  |  | offset      |",
        "   | ...      |     | ...       |     | max_usage (v5.5~)      |  |  | len         |",
        "   +----------+     +-----------+     | ring_size (v5.5~)      |  |  | ...         |",
        "                                      | nrbufs, curbuf (~v5.4) |  |  +-------------+",
        "                                      | buffers (~v5.4)        |  |  | page        |--->page",
        "                                      | ...                    |  |  | offset      |",
        "                                      | bufs                   |--+  | len         |",
        "                                      | ...                    |     | ...         |",
        "                                      +------------------------+     +-------------+",
        "                                                                     | ...         |",
        "                                                                     +-------------+",
    ])

    def get_flags_str(self, flags_value):
        flags_dic = {
            0x01: "PIPE_BUF_FLAG_LRU",
            0x02: "PIPE_BUF_FLAG_ATOMIC",
            0x04: "PIPE_BUF_FLAG_GIFT",
            0x08: "PIPE_BUF_FLAG_PACKET",
            0x10: "PIPE_BUF_FLAG_CAN_MERGE",
            0x20: "PIPE_BUF_FLAG_WHOLE",
            0x40: "PIPE_BUF_FLAG_LOSS",
        }
        flags, _ = GefUtil.flags_to_names(flags_value, flags_dic)

        flags_str = "|".join(flags)
        if flags_str == "":
            flags_str = "none"
        return flags_str

    def dump_pipe(self, pipe_files, owners):
        heap_page_color = Config.get("theme.heap_page_address")
        freed_address_color = Config.get("theme.heap_chunk_address_freed")
        used_address_color = Config.get("theme.heap_chunk_address_used")

        inodes = {}
        for file, inode in pipe_files:
            inodes.setdefault(inode, []).append(file)

        for inode, files in inodes.items():
            if self.args.inode_filter and inode not in self.args.inode_filter:
                continue

            if self.args.file_filter and not (set(self.args.file_filter) & set(files)):
                continue

            related_files = []
            for file in files:
                fds = ", ".join("{:s}[{:d}] fd={:d}".format(comm, pid, fd) for comm, pid, fd in owners[file])
                related_files.append("{:#x} ({:s})".format(file, fds))
            self.out.append("inode: {:#x} (related struct file: {:s})".format(inode, ", ".join(related_files)))

            pipe = self.kpipe.get_pipe(inode)
            self.out.append("  pipe_inode_info: {:#x}".format(pipe["pipe_inode_info"]))
            self.out.append("    pipe_buffer: {:#x}".format(pipe["bufs"]))
            if self.kpipe.ring_buffer:
                self.out.append("    head: {:d}, tail: {:d}, max: {:d}, ring_size: {:d}".format(
                    pipe["head"], pipe["tail"], pipe["max_usage"], pipe["ring_size"],
                ))
            else:
                self.out.append("    nrbufs: {:d}, curbuf: {:d}, buffers: {:d}".format(
                    pipe["used"], pipe["tail"], pipe["ring_size"],
                ))
            if pipe["buffers"] is None:
                self.err_add_out("Unexpected pipe state")
                continue

            if pipe["watch_queue"]:
                self.out.append("    watch_queue: {:#x} (notification pipe)".format(pipe["watch_queue"]))
            elif pipe["notification"]:
                self.out.append("    notification pipe")

            for item in pipe["buffers"]:
                if item["is_used"]:
                    status = Color.colorify("used", used_address_color)
                else:
                    status = Color.colorify("free", freed_address_color)

                if item["is_head"]:
                    head_marker = "head"
                else:
                    head_marker = "    "

                if item["is_tail"]:
                    tail_marker = "tail"
                else:
                    tail_marker = "    "

                out = "    {:s} {:s} {:s} [{:02d}] page: {:#x}, ".format(
                    head_marker, tail_marker, status, item["index"], item["page"],
                )
                if item["virt"]:
                    colored_virt = Color.colorify_hex(item["virt"], heap_page_color)
                    out += "(virt: {:s}), ".format(colored_virt)
                out += "offset: {:#x}, len: {:#x}, flags: {:#x} ({:s})".format(
                    item["offset"], item["len"], item["flags"], self.get_flags_str(item["flags"]),
                )
                self.out.append(out)
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.quiet_info("Wait for memory scan")

        # the allocator is only used by the fallback heuristics
        allocator = Kernel.get_slab_type()
        if allocator not in ["SLUB", "SLUB_TINY", "SLAB", "SLOB"]:
            err("Unsupported: Unknown allocator")
            return

        # init
        klayout = Kernel.layout()
        if not klayout.is_complete:
            self.quiet_err("The kernel .text area could not be determined correctly")
            return

        self.kpipe = Kernel.pipe()
        pipe_files, owners, error = self.kpipe.get_pipe_files()
        if pipe_files is None:
            self.quiet_err(error)
            return
        if not pipe_files:
            self.quiet_info("Nothing to dump")
            return
        self.quiet_info("Num of pipe: {:d}".format(len({x[1] for x in pipe_files})))

        ret = self.kpipe.initialize(pipe_files, force=args.rescan)
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kpipe.meta):
                func(line)
        if not ret:
            return

        if args.meta:
            return

        # dump
        self.out = []
        self.dump_pipe(pipe_files, owners)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelBpfCommand(GenericCommand, BufferingOutput):
    """Dump the BPF information."""

    _cmdline_ = "kbpf"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-p", "--only-progs", action="store_true", help="print progs only.")
    parser.add_argument("-m", "--only-maps", action="store_true", help="print maps only.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable verbose mode.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n.",
        "",
        "Simplified bpf structure:",
        "",
        "+-prog_idr----+   +--->+-xa_node----------+   +--------->+-bpf_prog-------------+",
        "| idr_rt      |   |    | shift            |   |          | ...                  |",
        "|   xa_lock   |   |    | ...              |   |          | type                 |",
        "|   xa_flags  |   |    | count            |   |          | expected_attach_type |",
        "|   xa_head   |---+    | ...              |   |          | len                  |",
        "| idr_base    |        | slots[0]         |---+          | jited_len            |",
        "| idr_next    |        | slots[1]         |--->xa_node   | tag[8]               |",
        "+-------------+        | ...              |    or        | ...                  |",
        "                       | slots[15 or 63]  |    bpf_prog  | bpf_func             |---> BPF-code",
        "                       | ...              |              | ...                  |",
        "                       +------------------+              | aux                  |",
        "                                                         | ...                  |",
        "                                                         +----------------------+",
        "",
        "+-map_idr-----+   +--->+-xa_node----------+   +--------->+-bpf_array------------+",
        "| idr_rt      |   |    | shift            |   |          | map                  |",
        "|   xa_lock   |   |    | ...              |   |          |   ...                |",
        "|   xa_flags  |   |    | count            |   |          |   map_type           |",
        "|   xa_head   |---+    | ...              |   |          |   key_size           |",
        "| idr_base    |        | slots[0]         |---+          |   value_size         |",
        "| idr_next    |        | slots[1]         |--->xa_node   |   max_entries        |",
        "+-------------+        | ...              |    or        |   ...                |",
        "                       | slots[15 or 63]  |    bpf_array | elem_size            |",
        "                       | ...              |              | index_mask           |",
        "                       +------------------+              | ...                  |",
        "                                                         +----------------------+",
        "                                                         | value[0]             |",
        "                                                         | value[1]             |",
        "                                                         | ...                  |",
        "                                                         | value[max_entries-1] |",
        "                                                         +----------------------+",
    ])

    def dump_bpf_progs_func(self, prog):
        # the progs of prog_idr are eBPF, whose orig_prog (the classic BPF for ceccomp or seccomp-tools) is NULL
        if prog["jited_len"]:
            lines = self.kbpf.disassemble_prog(prog["orig_prog"], prog["bpf_func"], prog["jited_len"])
            if lines is None:
                self.err_add_out("Memory read error")
            else:
                self.out.extend(lines)
            return

        # not JITed (e.g., bpf_jit_enable=0, or SPARC32 without the eBPF JIT), so bpf_func is the interpreter
        insnsi, count = prog["insnsi"], prog["len"]
        self.out.append("Not JITed; {:s} runs insnsi[{:d}] at {:#x}".format(
            Symbol.format(prog["bpf_func"], missing="NO_SYMBOL", show_address=True, nocolor=True), count, insnsi,
        ))
        data = read_memory(insnsi, count * 8, safe=True)
        if data is None:
            self.err_add_out("Memory read error")
            return
        try:
            capstone = __import__("capstone")
        except ImportError:
            capstone = None
        # CS_ARCH_BPF is supported since capstone v5.x
        if capstone is None or not hasattr(capstone, "CS_ARCH_BPF"):
            self.out.extend(hexdump(data, 0x10, show_symbol=False, base=insnsi, unit=1).splitlines())
            return
        insns = Disasm.capstone_disassemble(insnsi, count, code=data.hex(), arch="BPF", mode="BPF_EXTENDED")
        for insn in insns:
            self.out.append(insn.colored_text(8))
        return

    def dump_bpf_progs(self, progs):
        self.out.append(titlify("prog_idr"))
        fmt = "{:3s} {:6s} {:18s} {:16s} {:23s} {:30s} {:16s} {:18s} {:18s} {:9s} {:18s}"
        legend = [
            "#", "id", "bpf_prog", "name", "bpf_prog_type", "bpf_attach_type",
            "tag", "bpf_prog_aux", "bpf_func", "jited_len", "orig_prog",
        ]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        fmt = "{:<3d} {:<6d} {:#018x} {:16s} {:23s} {:30s} {:16s} {:#018x} {:#018x} {:<#9x} {:#018x}"
        for i, prog in enumerate(progs):
            bpf_type = prog["type"]
            bpf_attach_type = prog["expected_attach_type"]
            jited_len = prog["jited_len"]
            orig_prog = prog["orig_prog"]
            if bpf_type < len(self.kbpf.defined_prog_types):
                t1 = self.kbpf.defined_prog_types[bpf_type]
            else:
                t1 = "???"
            if bpf_attach_type is None:
                t2 = "-"
            elif bpf_attach_type < len(self.kbpf.defined_attach_types):
                t2 = self.kbpf.defined_attach_types[bpf_attach_type]
            else:
                t2 = "???"
            tag = prog["tag"]
            aux = prog["aux"]
            bpf_func = prog["bpf_func"]
            name = self.format_name(prog["name"])
            self.out.append(fmt.format(i, prog["id"], prog["address"], name, t1, t2, tag, aux, bpf_func, jited_len, orig_prog))

            if self.args.verbose:
                self.dump_bpf_progs_func(prog)
                self.out.append(titlify(""))
        return

    def dump_bpf_maps(self, maps):
        self.out.append(titlify("map_idr"))
        fmt = "{:3s} {:6s} {:18s} {:16s} {:21s} {:10s} {:10s} {:10s} {:18s}"
        legend = ["#", "id", "bpf_map", "name", "bpf_map_type", "key_size", "value_size", "max_ents", "array"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        fmt = "{:<3d} {:<6d} {:#018x} {:16s} {:21s} {:#010x} {:#010x} {:#010x} {:18s}"
        for i, m in enumerate(maps):
            map_type = m["type"]
            if map_type < len(self.kbpf.defined_map_types):
                t1 = self.kbpf.defined_map_types[map_type]
            else:
                t1 = "???"
            key_size = m["key_size"]
            val_size = m["value_size"]
            max_ents = m["max_entries"]
            union_array = m["union_array"]
            if map_type not in self.kbpf.array_map_types:
                array = "-"
            elif union_array is None:
                array = "???"
            else:
                array = "{:#018x}".format(union_array)
            name = self.format_name(m["name"])
            self.out.append(fmt.format(i, m["id"], m["address"], name, t1, key_size, val_size, max_ents, array).rstrip())

            if self.args.verbose:
                if union_array is not None and map_type == 2: # ARRAY
                    # each element occupies round_up(value_size, 8) bytes
                    count = (align(val_size, 8) * max_ents + runtime.current_arch.ptrsize - 1) // runtime.current_arch.ptrsize
                    res = gdb.execute("dereference -n {:#x} {:#x}".format(union_array, count), to_string=True)
                    self.out.append(res.rstrip())
        return

    @staticmethod
    def format_name(name):
        if name is not None:
            return name
        if "4.15" <= Kernel.version(): # BPF_OBJ_NAME_LEN is introduced from 4.15
            return "???"
        return "-"

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.kbpf = Kernel.bpf()
        self.quiet_info("Wait for memory scan")

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return
        if kversion < "4.13":
            # prog_idr and map_idr are introduced from 4.13
            self.quiet_err("Unsupported before v4.13")
            return

        # None (the syscall table is not found, e.g., s390x ~v4.x) tells nothing, so the idrs are read
        validity = Kernel.syscall().get_validity("bpf")
        if validity is not None and not validity:
            self.quiet_err("bpf syscall is unimplemented")
            return
        elif validity and not all(validity):
            self.quiet_err("bpf syscall is disabled")
            return

        # init
        ret = self.kbpf.initialize()
        progs = maps = None
        if ret:
            try:
                if args.meta or not args.only_maps:
                    progs = self.kbpf.get_progs()
                else:
                    progs = []
                if args.meta or not args.only_progs:
                    maps = self.kbpf.get_maps()
                else:
                    maps = []
            except gdb.MemoryError:
                pass
        if args.meta or not ret:
            meta = self.kbpf.meta[:]
            if maps is not None:
                meta.append(("info", "Num of progs: {:d}".format(len(progs))))
                meta.append(("info", "Num of maps: {:d}".format(len(maps))))
            for func, line in Kernel.export_meta(self, meta):
                func(line)
        if not ret:
            self.quiet_err("Failed to initialize")
            return
        if maps is None:
            self.quiet_err("Not found")
            return

        if args.meta:
            return

        # dump
        self.out = []
        if not args.only_maps:
            self.dump_bpf_progs(progs)
        if not args.only_progs:
            self.dump_bpf_maps(maps)

        self.print_output(check_terminal_size=True)
        return




@register_command
class KernelIpcsCommand(GenericCommand, BufferingOutput):
    """Dump IPCs information (System V semaphore, message queue and shared memory)."""

    _cmdline_ = "kipcs"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-v", "--verbose", action="store_true", help="dump the beginning of msg_msg.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n.",
        "Until v6.17, the IPC namespaces not used by any task (e.g., held only by a file descriptor) are not shown.",
        "",
        "Simplified ipc structure:",
        "",
        "+-task_struct-+  +-->+-nsproxy--+  +-->+-ipc_namespace-+",
        "| ...         |  |   | ...      |  |   | ...           |",
        "| nsproxy     |--+   | ipc_ns   |--+   | ids[0] (sem)  |",
        "| ...         |      | ...      |      |   ...         |",
        "+-------------+      +----------+      |   ipcs_idr    |",
        "                                       |     xa_head   |-->xarray-->+-sem_array-+",
        "                                       |     ...       |            | ...       |",
        "                                       | ids[1] (msg)  |            +-----------+",
        "                                       |   ...         |",
        "                                       |   ipcs_idr    |",
        "                                       |     xa_head   |-->xarray-->+-msg_queue-+",
        "                                       |     ...       |            | ...       |",
        "                                       | ids[2] (shm)  |            +-----------+",
        "                                       |   ...         |",
        "                                       |   ipcs_idr    |",
        "                                       |     xa_head   |-->xarray-->+-shmid_kernel-+",
        "                                       |     ...       |            | ...          |",
        "                                       | ...           |            +--------------+",
        "                                       +---------------+",
    ])

    @staticmethod
    def format_permissions(item):
        values = []
        columns = [
            ("id", "{:<5d}", 5), ("key", "{:#010x}", 10), ("uid", "{:<4d}", 4), ("gid", "{:<4d}", 4), ("mode", "{:#5o}", 5),
        ]
        for name, fmt, width in columns:
            if item[name] is None:
                values.append("{:{w}s}".format("?", w=width))
            else:
                values.append(fmt.format(item[name]))
        return "{:#018x} {:s}".format(item["address"], " ".join(values))

    def dump_ipc_sem_ids(self, ipc_ids_ptr):
        self.out.append(titlify("Semaphore Arrays"))
        fmt = "{:18s} {:5s} {:10s} {:4s} {:4s} {:5s} {:s}"
        legend = ["sem_array", "semid", "key", "uid", "gid", "perms", "nsems"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        result = self.kipcs.get_semaphores(ipc_ids_ptr)
        for item in result["objects"]:
            if item["nsems"] is not None:
                nsems = "{:d}".format(item["nsems"])
            else:
                nsems = "?"
            self.out.append("{:s} {:s}".format(self.format_permissions(item), nsems))
        for reason in result["incomplete"]:
            self.warn_add_out("Incomplete: {:s}".format(reason))
        return

    def dump_ipc_msg_ids(self, ipc_ids_ptr):
        self.out.append(titlify("Message Queues"))
        fmt = "{:18s} {:5s} {:10s} {:4s} {:4s} {:5s} {:10s} {:s}"
        legend = ["msg_queue", "msqid", "key", "uid", "gid", "perms", "used-bytes", "messages"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        result = self.kipcs.get_messages(ipc_ids_ptr)
        for item in result["objects"]:
            if item["q_cbytes"] is not None:
                q_cbytes = "{:<#10x}".format(item["q_cbytes"])
            else:
                q_cbytes = "{:10s}".format("?")
            if item["q_qnum"] is not None:
                q_qnum = "{:<d}".format(item["q_qnum"])
            else:
                q_qnum = "?"
            self.out.append("{:s} {:s} {:s}".format(self.format_permissions(item), q_cbytes, q_qnum))

            if self.args.verbose and item["messages"] is not None:
                messages, incomplete = self.kipcs.get_message_entries(item["messages"], item["q_qnum"])
                for current in messages:
                    self.out.append("msg_msg: {:#x}".format(current))
                    res = gdb.execute("dereference -n {:#x} 8".format(current), to_string=True)
                    self.out.append(res.rstrip())
                for reason in incomplete:
                    self.warn_add_out("Incomplete: {:s}".format(reason))
        for reason in result["incomplete"]:
            self.warn_add_out("Incomplete: {:s}".format(reason))
        return

    def dump_ipc_shm_ids(self, ipc_ids_ptr):
        self.out.append(titlify("Shared Memory Segments"))
        fmt = "{:18s} {:5s} {:10s} {:4s} {:4s} {:5s} {:10s} {:s}"
        legend = ["shmid_kernel", "shmid", "key", "uid", "gid", "perms", "bytes", "nattch"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        result = self.kipcs.get_shared_memory(ipc_ids_ptr)
        for item in result["objects"]:
            if item["segsz"] is not None:
                segsz = "{:<#10x}".format(item["segsz"])
            else:
                segsz = "{:10s}".format("?")
            if item["nattch"] is not None:
                nattch = "{:<d}".format(item["nattch"])
            else:
                nattch = "?"
            self.out.append("{:s} {:s} {:s}".format(self.format_permissions(item), segsz, nattch))
        for reason in result["incomplete"]:
            self.warn_add_out("Incomplete: {:s}".format(reason))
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
        self.kipcs = Kernel.ipcs()

        # every task, including init_task whose nsproxy is init_nsproxy
        self.meta = []
        try:
            task_command = Kernel.task()
            task_ready = task_command.initialize(namespaces=True, threads=True)
            self.meta.extend(Kernel.export_meta(self, task_command.meta))
            if not task_ready:
                task_command = None
        except gdb.MemoryError:
            task_command = None
        offset_nsproxy = getattr(task_command, "offset_nsproxy", None)
        task_addrs = []
        if task_command is not None and offset_nsproxy is not None:
            task_addrs = KernelTask.get_task_list(task_command.init_task, task_command.offset_tasks)
            # a thread may unshare(CLONE_NEWIPC) alone, and the nsproxy of an exited leader is NULL
            if task_command.lwp_available():
                task_addrs = task_command.add_lwp_task(task_addrs)
        else:
            offset_nsproxy = None
        result = self.kipcs.get_all_ipc_ns(task_addrs, offset_nsproxy)
        ipc_ns_list = result["namespaces"]
        if not ipc_ns_list:
            for func, line in self.meta:
                func(line)
            for reason in result["incomplete"]:
                self.quiet_err(reason)
            return

        ret = self.kipcs.initialize(ipc_ns_list[0])
        if args.meta:
            for func, line in self.meta:
                func(line)
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kipcs.meta):
                func(line)
        if not ret:
            if not self.kipcs.sysvipc_disabled and not self.kipcs.sysvipc_uninitialized:
                self.quiet_err("Failed to initialize")
            return

        if args.meta:
            self.quiet_info("Number of ipc_ns: {:d}".format(len(ipc_ns_list)))
            return

        ipc_objects_present = self.kipcs.has_objects(ipc_ns_list)
        if not ipc_objects_present:
            self.quiet_info("SYSVIPC is enabled, but no IPC objects are present")

        metadata_count = len(self.kipcs.meta)
        self.out = []
        for reason in result["incomplete"]:
            self.warn_add_out("Incomplete: {:s}".format(reason))
        for ipc_ns in ipc_ns_list:
            if ipc_ns == ipc_ns_list[0]:
                self.out.append(titlify("init_ipc_ns: {:#x}".format(ipc_ns)))
            else:
                self.out.append(titlify("ipc_ns: {:#x}".format(ipc_ns)))
            dumps = [self.dump_ipc_sem_ids, self.dump_ipc_msg_ids, self.dump_ipc_shm_ids]
            for i, dump in enumerate(dumps):
                ipc_ids_ptr = ipc_ns + self.kipcs.offset_ids + self.kipcs.sizeof_ipc_ids * i
                try:
                    dump(ipc_ids_ptr)
                except gdb.MemoryError:
                    self.warn_add_out("Incomplete: ipc_ids {:#x} is unreadable".format(ipc_ids_ptr))

        for func, line in Kernel.export_meta(self, self.kipcs.meta[metadata_count:]):
            func(line)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelDeviceIOCommand(GenericCommand, BufferingOutput):
    """Dump I/O-port and I/O-memory information."""

    _cmdline_ = "kdevio"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display resource layout information.")
    parser.add_argument("--resource", type=AddressUtil.parse_address, metavar="ADDRESS",
                        help="walk a resource tree at ADDRESS.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
        "{0:s} --resource 0xffff888003c1e800",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified ioport structure:",
        "",
        "         +---------------------------------------+---------------------------+",
        "         v                                       |                           |",
        "+-ioport_resource-+     +-->+-resource--------+  |  +-->+-resource--------+  |",
        "| start           |     |   | start           |  |  |   | start           |  |",
        "| end             |     |   | end             |  |  |   | end             |  |",
        "| name            |     |   | name            |  |  |   | name            |  |",
        "| flags           |     |   | flags           |  |  |   | flags           |  |",
        "| desc (v4.5~)    |     |   | desc (v4.5~)    |  |  |   | desc (v4.5~)    |  |",
        "| parent (NULL)   |     |   | parent          |--+  |   | parent          |--+",
        "| sibling (NULL)  |     |   | sibling         |-----+   | sibling         |--> ...",
        "| child           |-----+   | child           |--> ...  | child           |--> ...",
        "+-----------------+         +-----------------+         +-----------------+",
        "",
        "Simplified iomem structure:",
        "",
        "         +---------------------------------------+---------------------------+",
        "         v                                       |                           |",
        "+-iomem_resource--+     +-->+-resource--------+  |  +-->+-resource--------+  |",
        "| start           |     |   | start           |  |  |   | start           |  |",
        "| end             |     |   | end             |  |  |   | end             |  |",
        "| name            |     |   | name            |  |  |   | name            |  |",
        "| flags           |     |   | flags           |  |  |   | flags           |  |",
        "| desc (v4.5~)    |     |   | desc (v4.5~)    |  |  |   | desc (v4.5~)    |  |",
        "| parent (NULL)   |     |   | parent          |--+  |   | parent          |--+",
        "| sibling (NULL)  |     |   | sibling         |-----+   | sibling         |--> ...",
        "| child           |-----+   | child           |--> ...  | child           |--> ...",
        "+-----------------+         +-----------------+         +-----------------+",
    ])

    def get_resources(self, addr, expected_name=None, expected_flag=None):
        self.layout = KernelResourceLayout.get_layout(addr, expected_name, expected_flag)
        self.incomplete = []
        if self.layout is None:
            return []
        resources, self.incomplete = KernelResourceLayout.walk(addr, self.layout)
        return resources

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

        self.out = []

        if args.resource is not None:
            roots = [("Resource tree", args.resource, None, None)]
        else:
            roots = [
                ("I/O-port", KernelAddressHeuristicFinder.get_ioport_resource(), "PCI IO", 0x100),
                ("I/O-memory", KernelAddressHeuristicFinder.get_iomem_resource(), "PCI mem", 0x200),
            ]

        for title, root, expected_name, expected_flag in roots:
            if not root:
                err("Could not find {:s}".format(title))
                continue
            resources = self.get_resources(root, expected_name, expected_flag)
            if self.layout is None:
                err("Could not recognize struct resource at {:#x}".format(root))
                continue
            if args.meta:
                self.out.append("{:s}: {:#x}".format(title, root))
                self.out.append("struct resource: source={:s}, size={:#x}, resource_size_t={:d}".format(
                    self.layout["source"], self.layout["size"], self.layout["width"],
                ))
                for name in ("start", "end", "name", "flags", "desc", "parent", "sibling", "child"):
                    if self.layout[name] is not None:
                        self.out.append("offsetof(resource, {:s}): {:#x}".format(name, self.layout[name]))
                if self.incomplete:
                    resource_status = "partial"
                else:
                    resource_status = "complete"
                self.out.append("resources: {:d}, status: {:s}".format(len(resources), resource_status))
                self.out.extend("Incomplete: {:s}".format(reason) for reason in self.incomplete)
                continue

            self.quiet_info("{:s}: {:#x}".format(title, root))
            name_width = max((len(res[3]) for res in resources), default=4)
            if title == "I/O-port":
                fmt = "{:18s} {:17s} {:{:d}s} {:s}"
                legend = ["resource", "I/O address", "name", name_width, "flags"]
            else:
                fmt = "{:18s} {:37s} {:{:d}s} {:s}"
                legend = ["resource", "Physical address", "name", name_width, "flags"]
            self.out.append(titlify(title))
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
            if title == "I/O-port":
                line_fmt = "{:#018x} {:#08x}-{:#08x} {:{:d}s} {:#010x} ({:s})"
            else:
                line_fmt = "{:#018x} {:#018x}-{:#018x} {:{:d}s} {:#010x} ({:s})"
            for addr, start, end, name, flags in sorted(resources, key=lambda x: x[1]):
                line = line_fmt.format(addr, start, end, name, name_width, flags, KernelResourceLayout.get_flags_str(flags))
                self.out.append(line)
            self.out.extend("Incomplete: {:s}".format(reason) for reason in self.incomplete)

        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelDmaBufCommand(GenericCommand, BufferingOutput):
    """Dump DMA-BUF information."""

    _cmdline_ = "kdmabuf"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Simplified DMA-BUF structure:",
        "",
        "                     +-dma_buf-----+      +-dma_buf-----+",
        "                     | size        |      | size        |",
        "                     | file        |      | file        |",
        "                     | ...         |      | ...         |",
        "                     | exp_name    |      | exp_name    |",
        "                     | name        |      | name        |",
        "+---------+          | ...         |      | ...         |",
        "| db_list |--------->| list_node   |----->| list_node   |-->...",
        "+---------+          | priv        |--+   | priv        |",
        " v6.10+:debugfs_list | ...         |  |   | ...         |",
        " v6.16+:dmabuf_list  +-------------+  |   +-------------+",
        "                                      |",
        "     +--------------------------------+",
        "     |",
        "     +--->+-system_heap_buffer-+  +-->+-scatterlist--+",
        "          | ...                |  |   | page_link    |----->+------+",
        "          | len                |  |   | offset       |      | page |",
        "          | sg_table           |  |   | length       |      +------+",
        "          |   sgl              |--+   | ...          |",
        "          |   ...              |      +--------------+",
        "          | ...                |      | page_link    |-->page",
        "          +--------------------+      | offset       |   or",
        "                                      | length       |   scatterlist",
        "                                      | ...          |",
        "                                      +--------------+",
        "                                      | ...          |",
        "                                      +--------------+",
    ])

    def dump_sgl(self, sg, nents):
        for item in self.kdmabuf.get_sgl(sg, nents):
            if "error" in item:
                self.out.append("  scatterlist: {:s}".format(item["error"]))
                continue
            page, offset, length = item["page"], item["offset"], item["length"]
            phys = item["phys"]
            if phys is not None:
                phys_str = "{:#018x}".format(phys)
            else:
                phys_str = "???"
            if item["virt"]:
                virt_str = ",".join(hex(x) for x in item["virt"])
            else:
                virt_str = "???"
            self.out.append("  page: {:#018x}  offset: {:#010x}  length: {:#010x}  phys: {:18s}  virt: {:s}".format(
                page, offset, length, phys_str, virt_str,
            ))
        return

    def dump_db_list(self):
        fmt = "{:18s} {:18s} {:16s} {:16s} {:18s} {:18s}"
        legend = ["dma_buf", "size", "exp_name", "name", "file", "priv"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        result = self.kdmabuf.get_buffers()
        for item in result["buffers"]:
            # dump
            priv = item["priv"]
            if priv is not None:
                priv_str = "{:#018x}".format(priv)
            else:
                priv_str = "???"
            self.out.append("{:#018x} {:#018x} {:16s} {:16s} {:#018x} {:18s}".format(
                item["address"], item["size"], item["exp_name"], item["name"], item["file"], priv_str,
            ))

            # dump sgl
            system_heap = item["system_heap"]
            if system_heap is not None:
                self.dump_sgl(system_heap[0], system_heap[1])
        for reason in result["incomplete"]:
            self.warn_add_out("Incomplete: {:s}".format(reason))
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
        self.kdmabuf = Kernel.dmabuf()
        ret = self.kdmabuf.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kdmabuf.meta):
                func(line)
        if not ret:
            return

        if args.meta:
            return

        self.out = []
        self.dump_db_list()
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelIrqCommand(GenericCommand, BufferingOutput):
    """Dump IRQ (interrupt request) information."""

    _cmdline_ = "kirq"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="also show unused IRQs, the count, the flow handler and the affinity.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Each action of a shared IRQ is shown on its own line. `count` is the sum of the per-cpu counts (-v).",
        "The affinity is shown only with the debug information (vmlinux or `ktypes-load`).",
        "",
        "Simplified irq structure:",
        "",
        "+-irq_desc_tree(~6.5)-+   +--->+-radix/xa node---+   +--->+-irq_desc------+",
        "| lock                |   |    | shift           |   |    | ...           |",
        "| flags               |   |    | ...             |   |    | irq_data      |",
        "| rnode/xa_head       |---+    | count           |   |    |   irq         |",
        "+---------------------+        | ...             |   |    |   hwirq       |",
        "                               | slots[0]        |---+    |   chip        |--->name",
        "                               | slots[1]        |   ^    |   ...         |",
        "                               | ...             |   |    | kstat_irqs    |--->per-cpu count",
        "                               | slots[15 or 63] |   |    | handle_irq    |",
        "                               | ...             |   |    | action        |---+",
        "                               +-----------------+   |    | ...           |   |",
        "                                                     |    +---------------+   |",
        "+-sparse_irqs(6.5~)-+   +-->+-maple_node------+      |                        |",
        "| ...               |   |   | ...             |      |    +-irqaction-+<------+",
        "| ma_root           |---+   | mr64|ma64|alloc |      |    | handler   |",
        "| ...               |       |   ...           |      |    | ...       |",
        "+-------------------+       |   slot[]        |------+    | next      |--->irqaction (shared IRQ)",
        "                            +-----------------+      |    | ...       |",
        "                                                     |    | name      |",
        "+-irq_desc[NR_IRQS] (CONFIG_SPARSE_IRQ=n)-+          |    +-----------+",
        "| irq_desc[0], irq_desc[1], ...           |----------+",
        "+-----------------------------------------+",
    ])

    def dump_irq(self, layout):
        entries, complete = self.kirq.read_entries(layout)
        if not complete:
            self.warn_add_out("The walk of the irq_desc container stopped at an unreadable node")

        if not entries:
            self.err_add_out("Could not read any irq_desc")
            return

        width = AddressUtil.get_format_address_width()
        chip_width = max([8] + [len(e["chip"]) for e in entries.values()])
        name_width = max([16] + [len(a[2]) for e in entries.values() for a in e["actions"]])
        fmt = "{:>4s} {:{w}s} {:>8s} {:{cw}s} {:{w}s} {:{nw}s} {:s}"
        legend = ["irq", "irq_desc", "hwirq", "chip", "action", "name", "handler"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend, w=width, cw=chip_width, nw=name_width)))

        if self.args.verbose:
            irqs = range(max(entries) + 1)
        else:
            # list only the requested ones as /proc/interrupts does, whether the container is a tree or
            # the static array (where every descriptor exists)
            irqs = sorted(irq for irq, e in entries.items() if e["actions"])

        for irq in irqs:
            entry = entries.get(irq)
            if entry is None:
                self.out.append(fmt.format(
                    str(irq), "unused", "-", "-", "unused", "-", "-", w=width, cw=chip_width, nw=name_width,
                ).rstrip())
                continue

            desc = entry["desc"]
            if entry["hwirq"] is None:
                hwirq = "-"
            else:
                hwirq = "{:#x}".format(entry["hwirq"])
            extras = []
            if self.args.verbose:
                count = self.kirq.read_count(layout, desc)
                if count is not None:
                    extras.append("count={:d}".format(count))
                flow = self.kirq.read_flow(layout, desc)
                if flow is not None:
                    extras.append("flow=" + Symbol.format(flow, missing="NO_SYMBOL", show_address=True, nocolor=True))
                affinity = self.kirq.read_affinity(layout, desc)
                if affinity is not None:
                    extras.append("affinity={:s}".format(KernelPerCpu.format_cpus(affinity)))
            if extras:
                extras = "  [" + ", ".join(extras) + "]"
            else:
                extras = ""

            columns = [str(irq), "{:#0{:d}x}".format(desc, width), hwirq, entry["chip"]]
            if not entry["actions"]:
                line = fmt.format(*columns, "unused", "-", "-", w=width, cw=chip_width, nw=name_width).rstrip()
                self.out.append(line + extras)
                continue

            for i, (action, handler, name) in enumerate(entry["actions"]):
                if i > 0:
                    # the following actions of a shared IRQ
                    columns = ["", "", "", ""]
                line = fmt.format(
                    *columns, "{:#0{:d}x}".format(action, width), name,
                    Symbol.format(handler, missing="NO_SYMBOL", show_address=True, nocolor=True),
                    w=width, cw=chip_width, nw=name_width,
                ).rstrip()
                if i == 0:
                    self.out.append(line + extras)
                else:
                    self.out.append(line)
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
        self.kirq = Kernel.irq()
        layout = self.kirq.initialize()
        if args.meta or not layout:
            for func, line in Kernel.export_meta(self, self.kirq.meta):
                func(line)
        if not layout:
            return

        if args.meta:
            return

        self.out = []
        self.dump_irq(layout)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelNetDeviceCommand(GenericCommand, BufferingOutput):
    """Dump net device information."""

    _cmdline_ = "knetdev"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display driver and queue details.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Fields whose layout cannot be verified are shown as '-'.",
        "Without type information, the address column may be &net_device.name rather than net_device.",
        "Each network namespace has its own list (net->dev_base_head). The one of init_net is shown.",
        "Use -v to show operations and queue details.",
        "",
        "Simplified net_device structure:",
        "",
        "                     +-net_device--------+    +-net_device--------+",
        "                     | ... (v6.8~)       |    | ... (v6.8~)       |",
        "+-init_net------+    | name[]            |    | name[]            |",
        "| ...           |    | ...               |    | ...               |",
        "| dev_base_head |--->| dev_list          |--->| dev_list          |--->...",
        "| ...           |    | ...               |    | ...               |",
        "+---------------+    +-------------------+    +-------------------+",
    ])

    def dump_net(self, verbose=False):
        if self.knetdev.offset_name is not None:
            address_label = "net_device"
        else:
            address_label = "&net_device.name"
        legend = [address_label, "name", "ifindex", "mtu", "flags", "operstate", "admin", "carrier", "type", "hwaddr"]
        if verbose:
            legend.extend(("netdev_ops", "rx_handler", "txq", "rxq", "napi"))

        rows = []
        for fields in self.knetdev.get_devices(napi=verbose):
            state = fields["state"]
            hwaddr = None
            if fields["hwaddr"] is not None:
                hwaddr = ":".join("{:02x}".format(byte) for byte in fields["hwaddr"])
            name = fields["name"]
            if name is None:
                name = "-"
            parts = ["{:#018x}".format(fields["net_device"]), name]
            for member in ("ifindex", "mtu", "flags", "operstate"):
                value = fields[member]
                if value is None:
                    shown = "-"
                elif member == "flags":
                    shown = "{:#x}".format(value)
                else:
                    shown = str(value)
                parts.append(shown)
            flags = fields["flags"]
            admin = "-"
            if flags is not None:
                admin = "up" if flags & 1 else "down"
            carrier = "-"
            if state is not None:
                carrier = "down" if state & 4 else "up"
            parts.extend((admin, carrier))
            kind = fields["type"]
            parts.append("-" if kind is None else str(kind))
            parts.append(hwaddr or "-")

            if verbose:
                for member in ("netdev_ops", "rx_handler"):
                    value = fields[member]
                    parts.append("-" if value is None else "{:#x}".format(value))
                for member in ("real_num_tx_queues", "real_num_rx_queues"):
                    value = fields[member]
                    parts.append("-" if value is None else str(value))
                napi = fields["napi"]
                parts.append("-" if napi is None else str(len(napi)))
            rows.append(parts)
        widths = [len(label) for label in legend]
        for row in rows:
            for index, value in enumerate(row):
                widths[index] = max(widths[index], len(value))
        header = "  ".join(label.ljust(width) for label, width in zip(legend, widths))
        self.out.append(GefUtil.make_legend(header.rstrip()))
        for row in rows:
            self.out.append("  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip())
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

        self.knetdev = Kernel.netdev()
        ret = self.knetdev.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.knetdev.meta):
                func(line)
        if not ret:
            return

        if args.meta:
            return

        self.out = []
        self.dump_net(args.verbose)
        self.print_output(check_terminal_size=True)
        return



class KernelDmesgRing:
    """Share layout lookup and resolved state across printk ring generations."""

    def __init__(self, vmcoreinfo):
        self.vmcoreinfo = vmcoreinfo
        self.meta = []
        self.address = None
        self.out = []
        self.details = []
        self.warnings = []
        return

    def get_type_layout(self, type_name, members):
        """Get structure offsets and size from DWARF or live VMCOREINFO."""
        if type_name.startswith("struct "):
            name = type_name[7:]
        else:
            name = type_name
        offsets = {}
        sources = set()
        for member in members:
            offset = GefUtil.offsetof(type_name, member)
            if offset is not None:
                offsets[member] = offset
                sources.add("DWARF")
                continue
            offset = self.vmcoreinfo.get(("OFFSET", "{:s}.{:s}".format(name, member)))
            if offset is not None:
                offsets[member] = offset
                sources.add("VMCOREINFO")
        size = GefUtil.sizeof(type_name)
        if size:
            sources.add("DWARF")
        else:
            size = self.vmcoreinfo.get(("SIZE", name))
            if size:
                sources.add("VMCOREINFO")
        if sources:
            source = "/".join(sorted(sources))
        else:
            source = "fallback"
        return offsets, size, source



class KernelDmesgOldestRing(KernelDmesgRing):
    """Read the circular text printk ring used by Linux 3.0 through 3.4."""

    partial_warning = "Partial dump: the legacy printk ring contains unreadable memory"

    def resolve(self):
        """Find and validate the active text ring."""
        log_end_addr, log_buf_len_addr, buffer_pointer_addr, layout_source = (
            KernelAddressHeuristicFinder.get_printk_text_ring_symbols()
        )
        if not log_end_addr or not log_buf_len_addr:
            self.meta.append(("err", "Could not resolve the pre-3.5 printk text ring metadata"))
            return False
        log_buf_len = read_int32_from_memory(log_buf_len_addr, safe=True)
        log_end = read_int32_from_memory(log_end_addr, safe=True)
        if not log_buf_len or log_buf_len > 1 << 30 or log_end is None:
            self.meta.append(("err", "Invalid legacy printk ring metadata"))
            return False
        log_buf_start = KernelAddressHeuristicFinder.get_log_buffer(log_buf_len, buffer_pointer_addr)
        if not log_buf_start:
            self.meta.append(("err", "Could not find the active log_buf"))
            return False
        self.address = log_buf_start
        self.buf_len = log_buf_len
        self.log_end = log_end
        logged_chars_addr = Ksym.get_addr("logged_chars")
        if logged_chars_addr:
            logged_chars = read_int32_from_memory(logged_chars_addr, safe=True)
        else:
            logged_chars = None
        if logged_chars is not None and logged_chars <= log_buf_len:
            self.logged_chars = logged_chars
        else:
            self.logged_chars = None
        if self.logged_chars is None:
            log_start_addr = Ksym.get_addr("log_start")
        else:
            log_start_addr = None
        if not log_start_addr and self.logged_chars is None:
            if is_x86():
                log_start_addr = log_end_addr + 8
            elif is_arm32():
                log_start_addr = log_end_addr + 4
        if log_start_addr:
            log_start = read_int32_from_memory(log_start_addr, safe=True)
        else:
            log_start = None
        if log_start is not None and ((log_end - log_start) & 0xffff_ffff) <= log_buf_len:
            self.log_start = log_start
        else:
            self.log_start = None
        self.details = [
            "active log_buf: {:#x}, size: {:#x}".format(log_buf_start, log_buf_len),
            "legacy printk layout source: {:s}".format(layout_source),
        ]
        return True

    def dump(self):
        """Append retained text lines and report whether memory was unreadable."""
        size = min(self.log_end, self.buf_len)
        if self.log_start is not None:
            size = max(size, min((self.log_end - self.log_start) & 0xffff_ffff, self.buf_len))
        if self.logged_chars is not None:
            size = self.logged_chars
        start = self.log_end - size
        index = start % self.buf_len
        first_size = min(size, self.buf_len - index)
        segments = [(self.address + index, first_size)]
        if first_size < size:
            segments.append((self.address, size - first_size))
        text = b""
        partial = False
        for address, length in segments:
            try:
                text += read_memory(address, length)
            except gdb.error:
                partial = True
        self.out.extend(text.decode("utf-8", errors="backslashreplace").splitlines())
        return partial



class KernelDmesgLegacyRing(KernelDmesgRing):
    """Read the printk_log record ring used by Linux 3.5 through 5.9."""

    partial_warning = "Partial dump: the printk log ring contains unreadable or corrupt records"

    @staticmethod
    def read_log_buf():
        """Return the bytes of the active log_buf found by the heuristic, or None."""
        length_addr = KernelAddressHeuristicFinder.get_log_buf_len()
        if not length_addr:
            return None
        length = read_int32_from_memory(length_addr, safe=True)
        if not length or length > 1 << 30:
            return None
        buf = KernelAddressHeuristicFinder.get_log_buffer(length)
        if not buf:
            return None
        return read_memory(buf, length, safe=True)

    @staticmethod
    def walk_indexes(data, idx):
        """Return the indexes of the records from `idx` in the order of the ring `data` (log_buf), without the layout
        of the header: `u16 len, text_len, dict_len` follow `u64 ts_nsec`, and the header is 16 to 24 bytes long.
        The last one is where the walk stops (not a record), unless the walk comes back to an index."""
        indexes = []
        seen = set()
        while idx not in seen and idx + 16 <= len(data):
            indexes.append(idx)
            seen.add(idx)
            rec_len, text_len, dict_len = slice_unpack(data[idx + 8:idx + 14], 2)
            if rec_len == 0:
                # the wrap marker, or the rest of the ring that is not used yet
                idx = 0
                continue
            if rec_len % 4 or rec_len > len(data) - idx or not 16 <= rec_len - text_len - dict_len < 32:
                break
            idx += rec_len
        return indexes

    def get_legacy_layout(self, buf_start, buf_len, first_idx, next_idx):
        """Resolve and validate the printk_log record header layout."""
        offsets, size, source = self.get_type_layout(
            "struct printk_log", ("ts_nsec", "len", "text_len", "dict_len", "caller_id"),
        )
        offsets.setdefault("dict_len", 12)
        if all(name in offsets for name in ("ts_nsec", "len", "text_len")) and size:
            return {"offsets": offsets, "size": size, "source": source}
        offsets.setdefault("ts_nsec", 0)
        offsets.setdefault("len", 8)
        offsets.setdefault("text_len", 10)
        caller_hint = offsets.get("caller_id") is not None or Ksym.get_addr("print_caller") is not None
        offsets.setdefault("caller_id", 16)
        candidates = ((16, 4), (16, 8), (20, 4), (24, 8))
        scored = []
        for header_size, alignment in candidates:
            score = self.validate_legacy_header(buf_start, buf_len, first_idx, next_idx, offsets, header_size, alignment)
            if score >= 0:
                if caller_hint:
                    preferred = header_size in (20, 24)
                else:
                    preferred = header_size == 16
                scored.append((score, preferred, header_size))
        if not scored:
            return None
        scored.sort(reverse=True)
        return {"offsets": offsets, "size": scored[0][2], "source": "validated fallback"}

    def validate_legacy_header(self, buf_start, buf_len, first_idx, next_idx, offsets, header_size, alignment):
        """Score a header layout against records in the active log buffer."""
        pos = first_idx
        visited = set()
        score = 0
        for _ in range(4):
            if pos == next_idx or pos in visited:
                break
            visited.add(pos)
            try:
                base = buf_start + pos
                rec_len = read_int16_from_memory(base + offsets["len"])
                if rec_len == 0:
                    pos = 0
                    continue
                text_len = read_int16_from_memory(base + offsets["text_len"])
                dict_len = read_int16_from_memory(base + offsets["dict_len"])
                expected_len = (header_size + text_len + dict_len + alignment - 1) & -alignment
                if rec_len != expected_len or rec_len > buf_len - pos:
                    return -1
                if text_len:
                    text = read_memory(base + header_size, min(text_len, 8))
                    if text[0] == 0 or any(byte not in (9, 10, 13) and not 0x20 <= byte <= 0x7e for byte in text[:1]):
                        return -1
                    score += 1
                pos += rec_len
                if pos >= buf_len:
                    pos = 0
            except gdb.error:
                return -1
        if score or first_idx == next_idx:
            return score
        return -1

    def resolve(self):
        """Find the active record ring and its header layout."""
        log_first_idx_ptr = Ksym.get_addr("log_first_idx") or KernelAddressHeuristicFinder.get_log_first_idx()
        log_next_idx_ptr = Ksym.get_addr("log_next_idx") or KernelAddressHeuristicFinder.get_log_next_idx()
        log_buf_len_ptr = Ksym.get_addr("log_buf_len") or KernelAddressHeuristicFinder.get_log_buf_len()
        if not log_first_idx_ptr or not log_next_idx_ptr or not log_buf_len_ptr:
            self.meta.append(("err", "Could not resolve printk log indexes and size"))
            return False
        log_first_idx = read_int32_from_memory(log_first_idx_ptr, safe=True)
        log_next_idx = read_int32_from_memory(log_next_idx_ptr, safe=True)
        log_buf_len = read_int32_from_memory(log_buf_len_ptr, safe=True)
        if log_first_idx is None or log_next_idx is None or not log_buf_len or log_buf_len > 1 << 30:
            self.meta.append(("err", "Invalid legacy printk ring metadata"))
            return False
        if log_first_idx >= log_buf_len or log_next_idx >= log_buf_len:
            self.meta.append(("err", "Legacy printk ring indexes are outside log_buf_len"))
            return False
        log_buf_start = KernelAddressHeuristicFinder.get_log_buffer(log_buf_len)
        if not log_buf_start:
            self.meta.append(("err", "Could not find the active log_buf"))
            return False
        layout = self.get_legacy_layout(log_buf_start, log_buf_len, log_first_idx, log_next_idx)
        if layout is None:
            self.meta.append(("err", "Could not resolve a valid printk_log layout"))
            return False
        self.address = log_buf_start
        self.buf_len = log_buf_len
        self.log_first_idx = log_first_idx
        self.log_next_idx = log_next_idx
        self.layout = layout
        self.details = [
            "active log_buf: {:#x}, size: {:#x}".format(log_buf_start, log_buf_len),
            "printk_log layout source: {:s}".format(layout["source"]),
        ]
        if layout["source"] == "validated fallback":
            self.warnings.append("Using validated printk_log header fallback ({:d} bytes)".format(layout["size"]))
        return True

    def dump(self):
        """Read records from the pre-5.10 printk_log ring.

        struct printk_log {
            u64 ts_nsec;  /* timestamp in nanoseconds */
            u16 len;      /* length of the entire record */
            u16 text_len; /* length of the text */
            u16 dict_len; /* length of the dictionary */
            u8 facility;  /* syslog facility */
            u8 flags:5;   /* internal record flags */
            u8 level:3;   /* syslog level */
        #ifdef CONFIG_PRINTK_CALLER
            u32 caller_id; /* thread ID or processor ID */
        #endif
        };
        """
        log_first_idx = self.log_first_idx
        log_end_idx = self.log_next_idx
        buf_start = self.address
        buf_end = self.address + self.buf_len
        layout = self.layout
        buf_len = buf_end - buf_start
        # caller_id follows the 16-byte header only with CONFIG_PRINTK_CALLER=y (5.1~5.9); VMCOREINFO lacks its offset
        caller_offset = layout["offsets"].get("caller_id", 16)
        if layout["size"] < caller_offset + 4:
            caller_offset = None
        pos = log_first_idx
        visited = set()
        partial = False
        while pos != log_end_idx and pos not in visited and len(visited) <= buf_len // max(layout["size"], 1) + 1:
            visited.add(pos)
            try:
                base = buf_start + pos
                rec_len = read_int16_from_memory(base + layout["offsets"]["len"])
                if rec_len == 0:
                    pos = 0
                    continue
                text_len = read_int16_from_memory(base + layout["offsets"]["text_len"])
                dict_len = read_int16_from_memory(base + layout["offsets"]["dict_len"])
                if rec_len < layout["size"] or rec_len > buf_len - pos or text_len + dict_len > rec_len - layout["size"]:
                    partial = True
                    break
                ts_nsec = read_int64_from_memory(base + layout["offsets"]["ts_nsec"])
                if text_len:
                    text = read_memory(base + layout["size"], text_len)
                else:
                    text = b""
                sec = ts_nsec // 1_000_000_000
                nsec = "{:09d}".format(ts_nsec % 1_000_000_000)[:6]
                if caller_offset is None:
                    header = "[{:5d}.{:s}]".format(sec, nsec)
                else:
                    caller_id = read_int32_from_memory(base + caller_offset)
                    if caller_id & 0x80000000:
                        caller = "C{:d}".format(caller_id & 0x7fffffff)
                    else:
                        caller = "T{:d}".format(caller_id)
                    header = "[{:5d}.{:s}] [{:>6s}]".format(sec, nsec, caller)
                for line in text.decode("utf-8", errors="backslashreplace").splitlines():
                    self.out.append("{:s} {:s}".format(header, line))
                pos += rec_len
                if pos >= buf_len:
                    pos = 0
            except gdb.error:
                partial = True
                break
        if pos != log_end_idx:
            partial = True
        return partial



class KernelDmesgModernRing(KernelDmesgRing):
    """Read the descriptor-based printk ring used by Linux 5.10 and later."""

    partial_warning = "Partial dump: some printk records were unreadable, changing, or corrupt"

    def get_atomic_long_offset(self):
        """Find the counter field within atomic_long_t."""
        offset = self.vmcoreinfo.get(("OFFSET", "atomic_long_t.counter"))
        if offset is not None:
            return offset, "VMCOREINFO"
        offset = GefUtil.member_offset("atomic_long_t", "counter")
        if offset is not None:
            return offset, "DWARF"
        return 0, "fallback"

    def resolve_printk_ring(self, ring_address, source):
        """Validate a ring candidate and return its resolved layout."""
        ptrsize = runtime.current_arch.ptrsize
        word_mask = (1 << (ptrsize * 8)) - 1
        id_mask = (1 << (ptrsize * 8 - 2)) - 1
        ring_offsets, _, ring_source = self.get_type_layout(
            "struct printk_ringbuffer", ("desc_ring", "text_data_ring"),
        )
        desc_offsets, desc_size, desc_source = self.get_type_layout(
            "struct prb_desc_ring",
            ("count_bits", "descs", "infos", "head_id", "tail_id"),
        )
        data_offsets, _, data_source = self.get_type_layout(
            "struct prb_data_ring", ("size_bits", "data"),
        )
        descriptor_offsets, descriptor_size, descriptor_source = self.get_type_layout(
            "struct prb_desc", ("state_var", "text_blk_lpos"),
        )
        lpos_offsets, _, lpos_source = self.get_type_layout(
            "struct prb_data_blk_lpos", ("begin", "next"),
        )
        info_offsets, info_size, info_source = self.get_type_layout(
            "struct printk_info", ("seq", "ts_nsec", "text_len", "caller_id", "caller_id2"),
        )
        atomic_offset, atomic_source = self.get_atomic_long_offset()

        defaults = {
            "count_bits": 0,
            "descs": ptrsize,
            "infos": ptrsize * 2,
            "head_id": ptrsize * 3,
            "tail_id": ptrsize * 4,
        }
        for name, offset in defaults.items():
            desc_offsets.setdefault(name, offset)
        data_defaults = {"size_bits": 0, "data": ptrsize}
        for name, offset in data_defaults.items():
            data_offsets.setdefault(name, offset)
        descriptor_offsets.setdefault("state_var", 0)
        descriptor_offsets.setdefault("text_blk_lpos", ptrsize)
        lpos_offsets.setdefault("begin", 0)
        lpos_offsets.setdefault("next", ptrsize)
        info_defaults = {"seq": 0, "ts_nsec": 8, "text_len": 16, "caller_id": 20}
        for name, offset in info_defaults.items():
            info_offsets.setdefault(name, offset)
        descriptor_size = descriptor_size or ptrsize * 3
        if not info_size:
            info_sizes = [88]
            if info_offsets.get("caller_id2") is not None or (Kernel.version() and Kernel.version() >= "7.0"):
                if is_x86_32():
                    info_sizes.insert(0, 108)
                else:
                    info_sizes.insert(0, 112)

        desc_base = ring_offsets.get("desc_ring", 0)
        text_base = ring_offsets.get("text_data_ring")
        if text_base is not None:
            text_bases = [text_base]
        elif desc_size:
            text_bases = [desc_base + desc_size]
        else:
            text_bases = [desc_base + ptrsize * count for count in (5, 6, 7)]

        for data_base in text_bases:
            try:
                count_bits = read_int32_from_memory(ring_address + desc_base + desc_offsets["count_bits"])
                descs = read_int_from_memory(ring_address + desc_base + desc_offsets["descs"])
                infos = read_int_from_memory(ring_address + desc_base + desc_offsets["infos"])
                head_id = read_int_from_memory(ring_address + desc_base + desc_offsets["head_id"] + atomic_offset) & id_mask
                tail_id = read_int_from_memory(ring_address + desc_base + desc_offsets["tail_id"] + atomic_offset) & id_mask
                size_bits = read_int32_from_memory(ring_address + data_base + data_offsets["size_bits"])
                data = read_int_from_memory(ring_address + data_base + data_offsets["data"])
                if 0 < count_bits <= 24:
                    count = 1 << count_bits
                else:
                    count = 0
                if 1 <= size_bits <= 30:
                    capacity = 1 << size_bits
                else:
                    capacity = 0
                distance = (head_id - tail_id) & id_mask
                if (
                    not count or not capacity or distance >= count or not descs or not infos or not data
                    or any(address % ptrsize for address in (descs, infos, data))
                    or not all(is_valid_addr(address) for address in (descs, infos, data))
                ):
                    continue
                desc_addr = descs + (tail_id & (count - 1)) * descriptor_size
                state = read_int_from_memory(desc_addr + descriptor_offsets["state_var"] + atomic_offset)
                if (state & id_mask) != tail_id:
                    continue
                resolved_info_size = info_size
                if not resolved_info_size:
                    for size in info_sizes:
                        valid = True
                        for offset in range(min(distance + 1, 4)):
                            identifier = (head_id - offset) & id_mask
                            index = identifier & (count - 1)
                            desc_addr = descs + index * descriptor_size
                            state = read_int_from_memory(desc_addr + descriptor_offsets["state_var"] + atomic_offset)
                            if (state & id_mask) != identifier or (state >> (ptrsize * 8 - 2)) not in (1, 2):
                                continue
                            seq = read_int64_from_memory(infos + index * size + info_offsets["seq"], safe=True)
                            if seq is None or (seq & (count - 1)) != index:
                                valid = False
                                break
                        if valid:
                            resolved_info_size = size
                            break
                    if not resolved_info_size:
                        continue
                read_int64_from_memory(infos + (tail_id & (count - 1)) * resolved_info_size + info_offsets["seq"])
            except gdb.error:
                continue
            return {
                "address": ring_address,
                "source": source,
                "desc_base": desc_base,
                "data_base": data_base,
                "desc_offsets": desc_offsets,
                "data_offsets": data_offsets,
                "descriptor_offsets": descriptor_offsets,
                "lpos_offsets": lpos_offsets,
                "info_offsets": info_offsets,
                "atomic_offset": atomic_offset,
                "descriptor_size": descriptor_size,
                "info_size": resolved_info_size,
                "count_bits": count_bits,
                "size_bits": size_bits,
                "descs": descs,
                "infos": infos,
                "data": data,
                "head_id": head_id,
                "tail_id": tail_id,
                "word_mask": word_mask,
                "id_mask": id_mask,
                "layout_source": "/".join(
                    sorted({ring_source, desc_source, data_source, descriptor_source, lpos_source, info_source, atomic_source})
                ),
            }
        return None

    def resolve(self):
        """Find and validate the active descriptor ring."""
        ring = None
        for address, source in KernelAddressHeuristicFinder.get_printk_ring_candidates():
            ring = self.resolve_printk_ring(address, source)
            if ring:
                break
        if ring is None:
            self.meta.append(("err", "Could not resolve a valid active printk ringbuffer"))
            return False
        self.ring = ring
        self.address = ring["address"]
        self.details = [
            "active printk ringbuffer: {:#x}".format(ring["address"]),
            "layout source: {:s}".format(ring["layout_source"]),
            "ring state: count={:d}, size={:#x}, tail_id={:#x}, head_id={:#x}".format(
                1 << ring["count_bits"], 1 << ring["size_bits"], ring["tail_id"], ring["head_id"],
            ),
            "layout offsets: desc_ring={:#x}, text_data_ring={:#x}, descriptor_size={}, info_size={}".format(
                ring["desc_base"], ring["data_base"], ring["descriptor_size"], ring["info_size"],
            ),
        ]
        if ring["layout_source"] == "fallback":
            self.warnings.append("Using validated printk ring layout fallback")
        return True

    def dump(self):
        """Read the active printk ringbuffer.

        struct printk_ringbuffer {
            struct prb_desc_ring {
                unsigned int count_bits;
                struct prb_desc *descs;
                struct printk_info *infos;
                atomic_long_t head_id;
                atomic_long_t tail_id;
                atomic_long_t last_finalized_id;  /* present in later kernels */
                atomic_long_t last_finalized_seq; /* present in later kernels */
            } desc_ring;
            struct prb_data_ring {
                unsigned int size_bits;
                char *data;
                atomic_long_t head_lpos;
                atomic_long_t tail_lpos;
            } text_data_ring;
            atomic_long_t fail;
        };

        struct prb_desc {
            atomic_long_t state_var;
            struct prb_data_blk_lpos {
                unsigned long begin;
                unsigned long next;
            } text_blk_lpos;
        };

        struct printk_info {
            u64 seq;
            u64 ts_nsec;
            u16 text_len;
            u8 facility;
            u8 flags:5;
            u8 level:3;
            u32 caller_id;
        #ifdef CONFIG_PRINTK_EXECUTION_CTX
            u32 caller_id2;
            char comm[TASK_COMM_LEN];
        #endif
            struct dev_printk_info {
                char subsystem[PRINTK_INFO_SUBSYSTEM_LEN];
                char device[PRINTK_INFO_DEVICE_LEN];
            } dev_info;
        };
        """
        ring = self.ring
        ptrsize = runtime.current_arch.ptrsize
        desc_count = 1 << ring["count_bits"]
        data_size = 1 << ring["size_bits"]
        data_mask = data_size - 1
        state_shift = ptrsize * 8 - 2
        identifier = ring["tail_id"]
        traversed = 0
        partial = False
        reached_head = False
        while traversed < desc_count:
            index = identifier & (desc_count - 1)
            desc_addr = ring["descs"] + index * ring["descriptor_size"]
            info_addr = ring["infos"] + index * ring["info_size"]
            try:
                state_var = read_int_from_memory(desc_addr + ring["descriptor_offsets"]["state_var"] + ring["atomic_offset"])
                is_head = identifier == ring["head_id"]
                if (state_var & ring["id_mask"]) != identifier:
                    if not is_head:
                        partial = True
                else:
                    state = (state_var >> state_shift) & 3
                    if state in (1, 2):
                        seq = read_int64_from_memory(info_addr + ring["info_offsets"]["seq"])
                        ts_nsec = read_int64_from_memory(info_addr + ring["info_offsets"]["ts_nsec"])
                        text_len = read_int16_from_memory(info_addr + ring["info_offsets"]["text_len"])
                        caller_id = read_int32_from_memory(info_addr + ring["info_offsets"]["caller_id"])
                        lpos = desc_addr + ring["descriptor_offsets"]["text_blk_lpos"]
                        begin = read_int_from_memory(lpos + ring["lpos_offsets"]["begin"])
                        next_pos = read_int_from_memory(lpos + ring["lpos_offsets"]["next"])
                        if begin & 1:
                            if begin == next_pos == 3 and text_len == 0:
                                entry = ""
                            else:
                                entry = "<lost>"
                                partial = True
                        else:
                            begin_index = begin & data_mask
                            next_index = next_pos & data_mask
                            if begin_index > next_index:
                                data_offset = 0
                            else:
                                data_offset = begin_index
                            text_offset = data_offset + ptrsize
                            available = max(next_index - text_offset, 0)
                            span = (next_pos - begin) & ring["word_mask"]
                            if span > data_size or span < ptrsize + text_len or available < text_len:
                                partial = True
                                text_len = min(text_len, available, max(data_size - text_offset, 0))
                            if text_len:
                                text = read_memory(ring["data"] + text_offset, text_len)
                                entry = text.decode("utf-8", errors="backslashreplace")
                            else:
                                entry = ""
                        if caller_id & 0x80000000:
                            caller = "C{:d}".format(caller_id & 0x7fffffff)
                        else:
                            caller = "T{:d}".format(caller_id)
                        sec = ts_nsec // 1_000_000_000
                        nsec = "{:09d}".format(ts_nsec % 1_000_000_000)[:6]
                        output = "[{:5d}.{:s}] [{:>6s}] {:s}".format(sec, nsec, caller, entry)
                        state_address = desc_addr + ring["descriptor_offsets"]["state_var"] + ring["atomic_offset"]
                        state_after = read_int_from_memory(state_address)
                        seq_after = read_int64_from_memory(info_addr + ring["info_offsets"]["seq"])
                        if state_after != state_var or seq_after != seq:
                            partial = True
                        else:
                            self.out.append(output)
                    elif state == 0 and not is_head:
                        partial = True
            except gdb.error:
                partial = True
            traversed += 1
            if identifier == ring["head_id"]:
                reached_head = True
                break
            identifier = (identifier + 1) & ring["id_mask"]
        if not reached_head:
            partial = True
        return partial


@register_command
class KernelIoUringCommand(GenericCommand, BufferingOutput):
    """Display the kernel-side io_uring object graph."""

    _cmdline_ = "kio-uring"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", nargs="?", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of struct io_ring_ctx, io_kiocb or file.")
    parser.add_argument("-t", "--type", choices=["auto", "ctx", "request", "file"], default="auto",
                        help="the type of ADDRESS. (default: %(default)s)")
    parser.add_argument("-p", "--pid", type=int, help="select rings owned by this pid.")
    parser.add_argument("-f", "--fd", type=int, help="select this ring fd (requires --pid).")
    parser.add_argument("--no-requests", action="store_true", help="do not walk pending request lists.")
    parser.add_argument("--meta", action="store_true", help="display layout and discovery information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="show request flags and user_data.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} --pid 1337 --fd 4",
        "{0:s} --type ctx 0xffff888012340000",
        "{0:s} --type request 0xffff888056780000 -v",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "`iouring-dump` dumps userland io_uring mappings; this command follows kernel objects.",
        "io_uring first appeared in Linux v5.1. Older kernels are detected without scanning.",
        "DWARF is used when available. Without it, ring discovery uses open fd paths and validated ring metadata.",
        "ADDRESS with `--type ctx` or `--type request` needs neither the task list nor the VFS layout.",
        "Live request lists are transient and may be incomplete while another CPU is running.",
        "",
        "Kernel object graph:",
        "",
        "task_struct",
        "  +-- files -> fdtable[fd] -> file (anon_inode:[io_uring])",
        "  |                             +-- private_data -> io_ring_ctx",
        "  +-- io_uring -> io_uring_task",
        "                    +-- last ---------------------> io_ring_ctx",
        "                    +-- registered_rings[] -------> file",
        "                    +-- io_wq --------------------> io-wq workers",
        "",
        "io_ring_ctx",
        "  +-- rings ----------------------> io_rings (SQ / CQ)",
        "  +-- file table -----------------> file / io_rsrc_node",
        "  +-- buffer table ---------------> io_mapped_ubuf / io_rsrc_node",
        "  +-- iopoll/timeout/defer lists -> io_kiocb",
        "  |                                   +-- opcode / state / refs",
        "  |                                   +-- file / buffer node",
        "  |                                   +-- callback / linked request",
        "  +-- submitter / sq thread ------> task_struct",
    ])

    def format_optional(self, value):
        if value is None:
            return "?"
        return "{:#x}".format(value)

    def task_label(self, task):
        if not is_valid_addr(task):
            return "{:#x}".format(task or 0)
        pid, comm = self.kio.task_info(task)
        if pid is None:
            return "{:#x}".format(task)
        return "{:#x} {:s}[{:d}]".format(task, comm, pid)

    def dump_registered_files(self, ctx):
        total, source, files = self.kio.get_registered_files(ctx)
        if total is None:
            self.out.append("  registered files : unavailable (layout information is required)")
            return
        self.out.append("  registered files : {:d} ({:s})".format(total, source or "no table"))
        for index, file, node in files:
            if not file:
                continue
            if node:
                suffix = " node={:#x}".format(node)
            else:
                suffix = ""
            path = self.kio.path_for_file(file)
            self.out.append("    [{:<4d}] file={:#x}{:s} {:s}".format(index, file, suffix, path).rstrip())
        if total > self.kio.MAX_RESOURCES:
            self.warn_add_out("Registered file table truncated at {:d} entries".format(self.kio.MAX_RESOURCES))
        return

    def buffer_description(self, buffer):
        info = self.kio.get_mapped_buffer(buffer)
        if info is None:
            return "buffer={:#x}".format(buffer or 0)
        return "buffer={:#x} addr={:s} len={:s} nr_bvecs={:s}".format(
            buffer, self.format_optional(info["ubuf"]), self.format_optional(info["len"]),
            self.format_optional(info["nr_bvecs"]),
        )

    def dump_registered_buffers(self, ctx):
        total, source, buffers = self.kio.get_registered_buffers(ctx)
        if total is None:
            self.out.append("  registered bufs  : unavailable (layout information is required)")
            return
        self.out.append("  registered bufs  : {:d} ({:s})".format(total, source or "no table"))
        for index, buffer, node in buffers:
            if not buffer:
                continue
            if node:
                suffix = " node={:#x}".format(node)
            else:
                suffix = ""
            self.out.append("    [{:<4d}] {:s}{:s}".format(index, self.buffer_description(buffer), suffix))
        if total > self.kio.MAX_RESOURCES:
            self.warn_add_out("Registered buffer table truncated at {:d} entries".format(self.kio.MAX_RESOURCES))
        return

    def dump_requests(self, requests):
        self.out.append("  requests         : {:d}".format(len(requests)))
        if not requests:
            return
        fmt = "    {:18s} {:10s} {:20s} {:18s} {:18s} {:7s} {:s}"
        self.out.append(GefUtil.make_legend(fmt.format("io_kiocb", "state", "opcode", "file", "buffer", "refs", "callback")))
        for request, state in requests:
            info = self.kio.request_info(request, state)
            if info["opcode"] is not None:
                opcode = "{:d}:{:s}".format(info["opcode"], self.kio.opcode_name(info["opcode"]))
            else:
                opcode = "?"
            file_text = self.format_optional(info["file"])
            buffer_text = self.format_optional(info["buffer"])
            if info["refs"] is None:
                refs_text = "?"
            else:
                refs_text = str(info["refs"])
            self.out.append(fmt.format(
                "{:#x}".format(request), state, opcode,
                file_text, buffer_text, refs_text, info["callback"],
            ))
            if self.args.verbose:
                path = self.kio.path_for_file(info["file"])
                self.out.append("      flags={:s} user_data={:s} file_path={:s}".format(
                    self.format_optional(info["flags"]), self.format_optional(info["user_data"]), path or "?",
                ))
        return

    def dump_workers(self, ctx, owners):
        workers = self.kio.get_workers(ctx)
        io_wq = self.kio.get_io_wq(ctx)
        if io_wq:
            self.out.append("  io_wq            : {:#x} (ctx)".format(io_wq))

        seen_tasks = set()
        for owner in owners:
            task = owner.get("task")
            if not task or task in seen_tasks:
                continue
            seen_tasks.add(task)
            tctx = self.kio.get_task_context(task)
            if tctx is None:
                continue
            self.out.append("  task io_uring    : {:#x} owner={:s} last={:s} io_wq={:s}".format(
                tctx["address"], self.task_label(task), self.format_optional(tctx["last"]),
                self.format_optional(tctx["io_wq"]),
            ))
            for index, ring_file in tctx["registered_rings"]:
                self.out.append("    registered_rings[{:<2d}]={:#x}".format(index, ring_file))

        for member, task in workers:
            self.out.append("  {:16s}: {:s}".format(member, self.task_label(task)))
        return

    def dump_context(self, ctx, owners):
        self.out.append(titlify("struct io_ring_ctx {:#x}".format(ctx)))
        for owner in owners:
            if owner.get("file") and owner.get("task") is None:
                # the file given by ADDRESS; its owner task is not searched
                self.out.append("  file             : {:#x} {:s}".format(owner["file"], owner.get("path", "")).rstrip())
            elif owner.get("file"):
                self.out.append("  owner            : {:s}[{:d}] task={:#x} fd={:d} file={:#x} {:s}".format(
                    owner.get("comm", "???"), owner.get("pid", -1), owner.get("task", 0), owner.get("fd", -1),
                    owner["file"], owner.get("path", ""),
                ).rstrip())
            if owner.get("file") and owner.get("ctx_source"):
                self.out.append("  private_data     : {:s}".format(owner["ctx_source"]))

        flags, int_flags = self.kio.get_flags(ctx)
        flags_text = self.format_optional(flags)
        if int_flags is not None:
            int_flags_text = " int_flags={:s}".format(self.format_optional(int_flags))
        else:
            int_flags_text = ""
        self.out.append("  flags            : {:s}{:s}".format(flags_text, int_flags_text))

        stats = self.kio.ring_stats(ctx)
        if stats is None:
            self.out.append("  rings            : unavailable")
        else:
            if stats.get("cq_address"):
                cq_address = " cq={:#x}".format(stats["cq_address"])
            else:
                cq_address = ""
            if stats.get("heuristic"):
                source = " (validated memory layout)"
            else:
                source = ""
            self.out.append("  rings            : {:#x}{:s}{:s}".format(stats["address"], cq_address, source))
            self.out.append("    SQ head={:s} tail={:s} mask={:s} entries={:s} dropped={:s} flags={:s}".format(
                self.format_optional(stats.get("sq_head")), self.format_optional(stats.get("sq_tail")),
                self.format_optional(stats.get("sq_mask")), self.format_optional(stats.get("sq_entries")),
                self.format_optional(stats.get("dropped")), self.format_optional(stats.get("sq_flags")),
            ))
            self.out.append("    CQ head={:s} tail={:s} mask={:s} entries={:s} overflow={:s} flags={:s}".format(
                self.format_optional(stats.get("cq_head")), self.format_optional(stats.get("cq_tail")),
                self.format_optional(stats.get("cq_mask")), self.format_optional(stats.get("cq_entries")),
                self.format_optional(stats.get("overflow")), self.format_optional(stats.get("cq_flags")),
            ))

        self.dump_workers(ctx, owners)
        self.dump_registered_files(ctx)
        self.dump_registered_buffers(ctx)
        if not self.args.no_requests:
            if not self.kio.has_request_layout():
                self.out.append("  requests         : unavailable (layout information is required)")
            else:
                self.dump_requests(self.kio.collect_requests(ctx))
        return

    def detect_address_type(self, address):
        if self.kio.context_score(address):
            return "ctx"
        if self.kio.request_context(address) and self.kio.context_score(self.kio.request_context(address)):
            return "request"
        if self.kio.is_anon_inode_path(self.kio.path_for_file(address), "io_uring"):
            return "file"
        return None

    def print_meta(self):
        self.quiet_info("kernel version: {!s}".format(self.kio.kversion))
        for type_name in [
            "struct file", "struct io_ring_ctx", "struct io_kiocb", "struct io_uring_task",
            "struct io_mapped_ubuf", "struct io_rsrc_node"
        ]:
            size = GefUtil.type_size(type_name)
            type_label = type_name.replace("struct ", "")
            if size is None:
                size_text = "unavailable"
            else:
                size_text = "{:#x}".format(size)
            self.quiet_info("sizeof({:s}): {:s}".format(type_label, size_text))
        for type_name, member in [
            ("struct file", "private_data"), ("struct io_ring_ctx", "rings"),
            ("struct io_ring_ctx", "file_table"), ("struct io_ring_ctx", "buf_table"),
            ("struct io_ring_ctx", "nr_user_files"), ("struct io_ring_ctx", "nr_user_bufs"),
            ("struct io_kiocb", "opcode"), ("struct io_kiocb", "ctx"),
            ("struct task_struct", "io_uring"),
        ]:
            offset = GefUtil.offsetof(type_name, member)
            type_label = type_name.replace("struct ", "")
            if offset is None:
                offset_text = "unavailable"
            else:
                offset_text = "{:#x}".format(offset)
            self.quiet_info("offsetof({:s}, {:s}): {:s}".format(type_label, member, offset_text))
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
        self.args = args
        if args.fd is not None and args.pid is None:
            err("--fd requires --pid")
            return
        if args.fd is not None and args.fd < 0:
            err("FD must not be negative")
            return
        self.quiet_info("Wait for memory scan")
        self.kio = Kernel.io_uring()
        if not self.kio.initialize():
            for func, line in Kernel.export_meta(self, self.kio.meta):
                func(line)
            self.quiet_err("Failed to initialize")
            return
        if self.kio.kversion < "5.1":
            self.quiet_warn("This kernel predates io_uring, which first appeared in mainline v5.1")
            return
        if args.meta:
            fd_scan = self.kio.get_task_command() is not None and self.kio.get_kpath() is not None
            for func, line in Kernel.export_meta(self, self.kio.meta):
                func(line)
            self.print_meta()
            if fd_scan:
                self.quiet_info("ring discovery from fds: {:s}".format("available"))
            else:
                self.quiet_info("ring discovery from fds: {:s}".format("unavailable"))
            return

        self.out = []
        if args.address is not None:
            if args.type != "auto":
                address_type = args.type
            else:
                address_type = self.detect_address_type(args.address)
            if address_type == "request":
                ctx = self.kio.request_context(args.address)
                if not self.kio.context_score(ctx):
                    self.err_add_out("Could not validate request->ctx for {:#x}".format(args.address))
                else:
                    self.dump_context(ctx, [])
                    self.dump_requests([(args.address, "selected")])
            elif address_type == "file":
                path = self.kio.path_for_file(args.address)
                ctx, source = self.kio.context_from_file(args.address)
                if self.kio.kpath is None:
                    for func, line in Kernel.export_meta(self, self.kio.meta):
                        func(line)
                    self.err_add_out("An io_uring file cannot be verified without the VFS object layout")
                elif not self.kio.is_anon_inode_path(path, "io_uring") or ctx is None:
                    self.err_add_out("Could not interpret {:#x} as an io_uring file".format(args.address))
                else:
                    self.dump_context(ctx, [{"file": args.address, "path": path, "ctx_source": source}])
            elif address_type == "ctx":
                if not self.kio.context_score(args.address):
                    self.err_add_out("Could not validate io_ring_ctx at {:#x}".format(args.address))
                else:
                    self.dump_context(args.address, [])
            else:
                self.err_add_out("Could not identify {:#x} as io_ring_ctx, io_kiocb or io_uring file".format(args.address))
            self.print_output(check_terminal_size=True)
            return

        ring_files = self.kio.find_ring_files(args.pid, args.fd)
        if ring_files is None:
            for func, line in Kernel.export_meta(self, self.kio.meta):
                func(line)
            self.quiet_err("Failed to initialize the fd scan (ADDRESS with --type ctx/request does not need it)")
            return
        contexts = collections.OrderedDict()
        unresolved = []
        for owner in ring_files:
            if owner["ctx"] is None:
                unresolved.append(owner)
            else:
                contexts.setdefault(owner["ctx"], []).append(owner)
        for ctx, owners in contexts.items():
            self.dump_context(ctx, owners)
        for owner in unresolved:
            self.warn_add_out("Found {:s}[{:d}] fd={:d} file={:#x}, but file->private_data could not be resolved".format(
                owner["comm"], owner["pid"], owner["fd"], owner["file"],
            ))
        if not ring_files:
            self.warn_add_out("No open io_uring file descriptors found")
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelUserfaultfdCommand(GenericCommand, BufferingOutput):
    """Display the kernel-side userfaultfd object graph."""

    _cmdline_ = "kuffd"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("address", nargs="?", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of struct userfaultfd_ctx or file.")
    parser.add_argument("-t", "--type", choices=["auto", "ctx", "file"], default="auto",
                        help="the type of ADDRESS. (default: %(default)s)")
    parser.add_argument("-p", "--pid", type=int, help="select contexts owned by this pid.")
    parser.add_argument("--meta", action="store_true", help="display layout and discovery information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} --pid 1337",
        "{0:s} --type ctx 0xffff888012340000",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "userfaultfd first appeared in Linux v4.3. Older kernels are detected without scanning.",
        "DWARF is used when available. Without it, the layout is validated with the back pointers.",
        "ADDRESS with `--type ctx` skips the fd scan.",
        "The wait queues are transient and may be incomplete while another CPU is running.",
        "Only page faults are listed. The waiters of the other events (fork, remap, remove, unmap) on event_wqh are not.",
        "A registered range with neither MISSING nor WP is shown as MINOR, so MINOR combined with them is not shown.",
        "",
        "Simplified userfaultfd structure:",
        "",
        "+-task_struct-+  +->+-files_struct-+  +->+-fdtable---+  +->+-files*[]----+  +->+-file---------+",
        "| ...         |  |  | ...          |  |  | max_fds   |  |  | [0]         |--+  | ...          |",
        "| files       |--+  | fdt          |--+  | fd        |--+  | ...         |     | private_data |--+",
        "| ...         |     | ...          |     | ...       |     | [max_fds-1] |     | ...          |  |",
        "+-------------+     +--------------+     +-----------+     +-------------+     +--------------+  |",
        "                                                                                                 |",
        "+------------------------------------------------------------------------------------------------+",
        "|",
        "|  +-userfaultfd_ctx------+     +->+-userfaultfd_wait_queue--+",
        "+->| fault_pending_wqh    |     |  | msg                     |",
        "   |   lock               |     |  |   event                 |",
        "   |   head (unread)      |-----+  |   arg.pagefault.flags   |",
        "   | fault_wqh            |     |  |   arg.pagefault.address |",
        "   |   lock               |     |  | wq                      |",
        "   |   head (read)        |-----+  |   flags                 |",
        "   | fd_wqh               |        |   private               |--->task_struct (faulting thread)",
        "   | event_wqh (v4.11~)   |        |   func                  |",
        "   | refile_seq           |        |   entry                 |--->next userfaultfd_wait_queue",
        "   | refcount             |        | ctx                     |--->userfaultfd_ctx (back pointer)",
        "   | ...                  |        +-------------------------+",
        "   | mm                   |--+",
        "   +----------------------+  |",
        "                             |",
        "   +-------------------------+",
        "   |",
        "   |  +-mm_struct-------+     +->+-vm_area_struct-----+",
        "   +->| ...             |     |  | vm_start           |",
        "      | mmap (~v6.0)    |-----+  | vm_end             |",
        "      | mm_mt (v6.1~)   |        | vm_flags           |",
        "      | ...             |        | ...                |",
        "      +-----------------+        | vm_userfaultfd_ctx |--->userfaultfd_ctx (registered range)",
        "                                 +--------------------+",
    ])

    PAGEFAULT_FLAGS = {
        0x1: "WRITE",
        0x2: "WP",
        0x4: "MINOR",
    }
    # vm_area_struct->vm_flags bits (stable across v4.x~v6.x); MINOR varies, so it is inferred.
    VM_UFFD_FLAGS = {
        0x0200: "MISSING",
        0x1000: "WP",
    }

    def task_name(self, task):
        info = self.kuffd.task_infos.get(task)
        if info is None:
            return "?"
        return "{:s}[{:d}]".format(info["comm"], info["pid"])

    def task_columns(self, task):
        """Return the task, pid and task->comm cells like ktask."""
        info = self.kuffd.task_infos.get(task)
        if info is None:
            return "{:#018x}".format(task or 0), "?", "?"
        return "{:#018x}".format(task), str(info["pid"]), info["comm"]

    def dump_context(self, ctx, owners):
        # each ctx gets a bold title like the per-task sections of ktask, and each registered range a plain one
        self.out.append(titlify("userfaultfd_ctx {:#x}".format(ctx), color="bold", msg_color="bold"))

        mm = self.kuffd.find_ctx_mm(ctx)
        if mm is None:
            mm_text = "?"
        else:
            mm_text = "{:#018x}".format(mm)
        fmt = "{:18s} {:7s} {:16s} {:4s} {:18s} {:s}"
        legend = ["owner task", "pid", "task->comm", "fd", "file", "mm"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        # an extra owner of the same ctx (a passed or inherited fd) gets its own row
        for index, owner in enumerate(owners or [{}]):
            if owner.get("task") is None:
                task_text, pid_text, comm_text, fd_text = "-", "-", "-", "-"
            else:
                task_text, pid_text, comm_text = self.task_columns(owner["task"])
                fd_text = str(owner["fd"])
            if owner.get("file") is None:
                file_text = "-"
            else:
                file_text = "{:#018x}".format(owner["file"])
            if index == 0:
                row_mm_text = mm_text
            else:
                row_mm_text = ""
            self.out.append(fmt.format(task_text, pid_text, comm_text, fd_text, file_text, row_mm_text).rstrip())

        offset_head = self.kuffd.find_pending_head(ctx)
        if offset_head is None:
            faults = None
        else:
            pending, fault = self.kuffd.collect_waiters(ctx, offset_head)
            for waiter in pending:
                waiter["state"] = "unread"
            for waiter in fault:
                waiter["state"] = "read"
            faults = pending + fault

        ranges = self.kuffd.registered_ranges(ctx, mm)
        for message in Kernel.mm().pop_warnings():
            self.quiet_warn(message)
        sections = []
        for entry in ranges or []:
            start = entry["start"] or 0
            end = entry["end"] or 0
            if entry["flags"] is None:
                mode = "?"
            else:
                names, _ = GefUtil.flags_to_names(entry["flags"], self.VM_UFFD_FLAGS)
                # VM_UFFD_MINOR varies by version (bit 37/38/41); a registered VMA with neither classic bit is MINOR
                mode = "|".join(names) or "MINOR"
            title = "registered range: {:#018x}-{:#018x} / {:s}".format(start, end, mode)
            waiters = [waiter for waiter in faults or [] if start <= (waiter["address"] or 0) < end]
            sections.append((title, waiters))
        # a fault outside every listed VMA (or any fault, when the VMAs cannot be read) is still shown
        listed = [id(waiter) for _, waiters in sections for waiter in waiters]
        rest = [waiter for waiter in faults or [] if id(waiter) not in listed]
        if ranges is None:
            sections.append(("registered range: unavailable (mm layout is required)", rest))
        elif rest:
            sections.append(("registered range: unknown", rest))
        elif not ranges:
            self.out.append(titlify("registered range: none"))
            return

        fmt = "  {:6s} {:18s} {:7s} {:16s} {:18s} {:s}"
        legend = ["fault", "task", "pid", "task->comm", "address", "flags"]
        for title, waiters in sections:
            self.out.append(titlify(title))
            if faults is None:
                self.out.append("  faults: unavailable (ctx layout is required)")
                continue
            if not waiters:
                self.out.append("  faults: none")
                continue
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
            for waiter in waiters:
                if waiter["flags"] is None:
                    flags_text = "?"
                else:
                    names, _ = GefUtil.flags_to_names(waiter["flags"], self.PAGEFAULT_FLAGS)
                    flags_text = "|".join(names) or "-"
                task_text, pid_text, comm_text = self.task_columns(waiter["task"])
                address_text = "{:#018x}".format(waiter["address"] or 0)
                self.out.append(fmt.format(waiter["state"], task_text, pid_text, comm_text, address_text, flags_text))
        return

    def detect_address_type(self, address):
        if self.kuffd.context_score(address):
            return "ctx"
        if self.kuffd.is_anon_inode_path(self.kuffd.path_for_file(address), "userfaultfd"):
            return "file"
        return None

    def print_meta(self):
        self.quiet_info("kernel version: {!s}".format(self.kuffd.kversion))
        for type_name in ["userfaultfd_ctx", "userfaultfd_wait_queue", "uffd_msg"]:
            size = GefUtil.type_size("struct " + type_name)
            if size is None:
                size_text = "unavailable"
            else:
                size_text = "{:#x}".format(size)
            self.quiet_info("sizeof({:s}): {:s}".format(type_name, size_text))
        for type_name, member in [
            ("file", "private_data"), ("userfaultfd_ctx", "fault_pending_wqh.head"), ("userfaultfd_ctx", "mm"),
            ("vm_area_struct", "vm_userfaultfd_ctx"),
        ]:
            offset = GefUtil.offsetof(type_name, member)
            if offset is None:
                offset_text = "unavailable"
            else:
                offset_text = "{:#x}".format(offset)
            self.quiet_info("offsetof({:s}, {:s}): {:s}".format(type_name, member, offset_text))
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
        self.kuffd = Kernel.userfaultfd()
        if not self.kuffd.initialize():
            for func, line in Kernel.export_meta(self, self.kuffd.meta):
                func(line)
            self.quiet_err("Failed to initialize")
            return
        if self.kuffd.kversion < "4.3":
            self.quiet_warn("This kernel predates userfaultfd, which first appeared in mainline v4.3")
            return

        if args.meta:
            for func, line in Kernel.export_meta(self, self.kuffd.meta):
                func(line)
            self.print_meta()
            if self.kuffd.get_kpath() is None:
                self.quiet_info("ctx discovery from fds: unavailable")
                return
            self.quiet_info("ctx discovery from fds: available")
            # how file->private_data was resolved, shown for the first open userfaultfd file
            for owner in self.kuffd.find_uffd_files(args.pid):
                if owner["ctx_source"]:
                    self.quiet_info("file->private_data: {:s} (fd {:d} of {:s})".format(
                        owner["ctx_source"], owner["fd"], self.task_name(owner["task"])))
                    break
            return

        self.out = []
        if args.address is not None:
            if args.type != "auto":
                address_type = args.type
            else:
                address_type = self.detect_address_type(args.address)
            if address_type == "file":
                path = self.kuffd.path_for_file(args.address)
                ctx, _ = self.kuffd.context_from_file(args.address)
                if self.kuffd.get_kpath() is None:
                    for func, line in Kernel.export_meta(self, self.kuffd.meta):
                        func(line)
                    self.err_add_out("A userfaultfd file cannot be verified without the VFS object layout")
                elif not self.kuffd.is_anon_inode_path(path, "userfaultfd") or ctx is None:
                    self.err_add_out("Could not interpret {:#x} as a userfaultfd file".format(args.address))
                else:
                    self.dump_context(ctx, [{"file": args.address}])
            elif address_type == "ctx":
                if not self.kuffd.context_score(args.address):
                    self.err_add_out("Could not validate userfaultfd_ctx at {:#x}".format(args.address))
                else:
                    self.dump_context(args.address, [])
            else:
                self.err_add_out("Could not identify {:#x} as userfaultfd_ctx or userfaultfd file".format(args.address))
            self.print_output(check_terminal_size=True)
            return

        uffd_files = self.kuffd.find_uffd_files(args.pid)
        if uffd_files is None:
            for func, line in Kernel.export_meta(self, self.kuffd.meta):
                func(line)
            self.quiet_err("Failed to initialize the fd scan (ADDRESS with --type ctx does not need it)")
            return
        contexts = collections.OrderedDict()
        unresolved = []
        for owner in uffd_files:
            if owner["ctx"] is None:
                unresolved.append(owner)
            else:
                contexts.setdefault(owner["ctx"], []).append(owner)
        for ctx, owners in contexts.items():
            self.dump_context(ctx, owners)
        for owner in unresolved:
            self.warn_add_out("Found {:s} (task: {:#x}, fd: {:d}, file: {:#x}), but private_data is unresolved".format(
                self.task_name(owner["task"]), owner["task"], owner["fd"], owner["file"]))
        if not uffd_files:
            self.warn_add_out("No open userfaultfd file descriptors found")
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelEpitemCommand(GenericCommand, BufferingOutput):
    """Display the epitems of the epoll instances, and the counters of the watched eventfd and timerfd."""

    _cmdline_ = "kepitem"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("address", nargs="?", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of struct eventpoll, epitem or file.")
    parser.add_argument("-t", "--type", choices=["auto", "eventpoll", "epitem", "file"], default="auto",
                        help="the type of ADDRESS. (default: %(default)s)")
    parser.add_argument("-p", "--pid", type=int, help="select epoll instances owned by this pid.")
    parser.add_argument("-T", "--task-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="select epoll instances owned by this task_struct address.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="comm string REGEXP filter.")
    parser.add_argument("--meta", action="store_true", help="display layout and discovery information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} --pid 1337",
        "{0:s} --filter systemd",
        "{0:s} --type epitem 0xffff888012340000",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "eventpoll is found from file->private_data of an epoll fd, and its epitems from rbr.",
        "DWARF is used when available. Without it, the layout is validated with the back pointers.",
        "ADDRESS with `--type eventpoll` or `--type epitem` skips the fd scan.",
        "`ready` means that the epitem is on the ready list (rdllist), which epoll_wait() reports from.",
        "The watched eventfd and timerfd are read from wqh that eppoll_entry->whead points to,",
        "and `kobj WHEAD` shows eventfd_ctx or timerfd_ctx containing it.",
        "`expires` is the absolute time on the clock of clockid, and it is kept after the timer stops.",
        "",
        "Simplified epoll structure:",
        "",
        "+-task_struct-+  +->+-files_struct-+  +->+-fdtable---+  +->+-files*[]----+  +->+-file---------+",
        "| ...         |  |  | ...          |  |  | max_fds   |  |  | [0]         |--+  | ...          |",
        "| files       |--+  | fdt          |--+  | fd        |--+  | ...         |     | private_data |--+",
        "| ...         |     | ...          |     | ...       |     | [max_fds-1] |     | ...          |  |",
        "+-------------+     +--------------+     +-----------+     +-------------+     +--------------+  |",
        "                                                                                                 |",
        "+------------------------------------------------------------------------------------------------+",
        "|",
        "|  +-eventpoll---+     +->+-epitem----------------+",
        "+->| mtx         |     |  | rbn                   |--->epitem (the children, sorted by ffd)",
        "   | wq          |     |  | rdllink               |--->eventpoll.rdllist (while ready)",
        "   | poll_wait   |     |  | next                  |",
        "   | rdllist     |     |  | ffd                   |",
        "   | lock        |     |  |   file                |--->file (the watched one)",
        "   | rbr         |-----+  |   fd                  |",
        "   | ovflist     |        | pwqlist               |--------------------------------+",
        "   | ws          |        | ep                    |--->eventpoll (back pointer)    |",
        "   | user        |        | fllink                |                                |",
        "   | file        |        | ws                    |                                |",
        "   | ...         |        | event                 |                                |",
        "   +-------------+        |   events              |                                |",
        "                          |   data                |                                |",
        "                          +-----------------------+                                |",
        "                                                                                   |",
        "   +-------------------------------------------------------------------------------+",
        "   |",
        "   |  +-eppoll_entry-------+",
        "   +->| llink (~v5.10)     |--->eppoll_entry (the next one)",
        "      | next (v5.11~)      |--->eppoll_entry (the next one)",
        "      | base               |--->epitem (back pointer)",
        "      | wait               |",
        "      |   flags            |",
        "      |   private          |",
        "      |   func             |--->ep_poll_callback",
        "      |   entry            |",
        "      | whead              |--+",
        "      +--------------------+  |",
        "                              |",
        "      +-----------------------+---------------+",
        "      |                                       |",
        "      |  +-eventfd_ctx-+                      |  +-timerfd_ctx-------+",
        "      |  | kref        |                      |  | t                 |",
        "      +->| wqh         |                      |  |   tmr (hrtimer)   |",
        "         | count       |                      |  |     ...           |",
        "         | ...         |                      |  |     _softexpires  |",
        "         +-------------+                      |  |     function      |--->timerfd_tmrproc",
        "                                              |  | tintv             |",
        "                                              |  | moffs             |",
        "                                              +->| wqh               |",
        "                                                 | ticks             |",
        "                                                 | clockid           |",
        "                                                 | ...               |",
        "                                                 +-------------------+",
    ])

    EPOLL_EVENTS = {
        0x0000_0001: "IN",
        0x0000_0002: "PRI",
        0x0000_0004: "OUT",
        0x0000_0008: "ERR",
        0x0000_0010: "HUP",
        0x0000_0020: "NVAL",
        0x0000_0040: "RDNORM",
        0x0000_0080: "RDBAND",
        0x0000_0100: "WRNORM",
        0x0000_0200: "WRBAND",
        0x0000_0400: "MSG",
        0x0000_2000: "RDHUP",
        0x0800_0000: "URING_WAKE",
        0x1000_0000: "EXCLUSIVE",
        0x2000_0000: "WAKEUP",
        0x4000_0000: "ONESHOT",
        0x8000_0000: "ET",
    }

    def format_watched(self, watched):
        if watched is None:
            return "-"
        if watched["type"] == "eventfd":
            if watched["count"] is None:
                return "eventfd: count=?"
            return "eventfd: count={:d}".format(watched["count"])
        texts = []
        for name in ["ticks", "interval", "expires", "clockid"]:
            value = watched[name]
            if value is None:
                texts.append("{:s}=?".format(name))
            elif name == "clockid":
                texts.append("{:s}={:s}".format(name, KernelTimerCommand.clockid_dict.get(value, str(value))))
            elif name == "ticks":
                texts.append("{:s}={:d}".format(name, value))
            else:
                # ktime_t is in nanoseconds
                texts.append("{:s}={:d}.{:09d}s".format(name, value // 1_000_000_000, value % 1_000_000_000))
        return "timerfd: " + ", ".join(texts)

    def dump_epitems(self, ep):
        layout = self.kepoll.get_layout(ep)
        if layout is None:
            self.out.append(titlify("epitem: none"))
            return
        items = self.kepoll.read_epitems(ep, layout)
        if not items:
            self.out.append(titlify("epitem: none"))
            return

        fmt = "{:18s} {:4s} {:18s} {:5s} {:18s} {:20s} {:s}"
        legend = ["epitem", "fd", "file", "ready", "data", "events", "path"]
        self.out.append(titlify("epitem"))
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        wait_fmt = "{:18s} {:4s} {:18s} {:18s} {:s}"
        waits = []
        for item in items:
            epitem_text = "{:#018x}".format(item["epitem"])
            if item["fd"] is None:
                fd_text = "?"
            else:
                fd_text = str(item["fd"])
            if item["file"] is None:
                file_text = "?"
            else:
                file_text = "{:#018x}".format(item["file"])
            if item["ready"] is None:
                ready_text = "?"
            elif item["ready"]:
                ready_text = "yes"
            else:
                ready_text = "no"
            if item["events"] is None:
                data_text, events_text = "?", "?"
            else:
                data_text = "{:#018x}".format(item["data"] or 0)
                names, _ = GefUtil.flags_to_names(item["events"], self.EPOLL_EVENTS)
                events_text = "|".join(names) or "-"
            self.out.append(fmt.format(
                epitem_text, fd_text, file_text, ready_text, data_text, events_text, item["path"] or "?",
            ).rstrip())

            # the watched file usually has one wait queue, but some have more (e.g., a tty for read and write)
            if item["pwqs"] is None:
                waits.append(wait_fmt.format(epitem_text, fd_text, "?", "?", "?"))
                continue
            if not item["pwqs"]:
                waits.append(wait_fmt.format(epitem_text, fd_text, "-", "-", "-"))
                continue
            for index, pwq in enumerate(item["pwqs"]):
                if index == 0:
                    watched_text = self.format_watched(item["watched"])
                else:
                    watched_text = ""
                whead_text = "{:#018x}".format(pwq["whead"] or 0)
                waits.append(wait_fmt.format(
                    epitem_text, fd_text, "{:#018x}".format(pwq["pwq"]), whead_text, watched_text,
                ).rstrip())

        self.out.append(titlify("wait queue"))
        legend = ["epitem", "fd", "eppoll_entry", "whead", "watched"]
        self.out.append(GefUtil.make_legend(wait_fmt.format(*legend)))
        self.out.extend(waits)
        return

    def dump_eventpoll(self, ep, owners):
        # each eventpoll gets a bold title like kuffd, and its epitems and their wait queues get plain ones
        self.out.append(titlify("eventpoll {:#x}".format(ep), color="bold", msg_color="bold"))
        fmt = "{:18s} {:7s} {:16s} {:4s} {:s}"
        legend = ["owner task", "pid", "task->comm", "fd", "file"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        # without the fd scan, ep->file is shown instead
        if not owners:
            owners = [{"file": self.kepoll.find_ep_file(ep)}]
        # an extra owner of the same eventpoll (a passed or inherited fd) gets its own row
        for owner in owners:
            if owner.get("task") is None:
                task_text, pid_text, comm_text, fd_text = "-", "-", "-", "-"
            else:
                task_text = "{:#018x}".format(owner["task"])
                pid_text, comm_text, fd_text = str(owner["pid"]), owner["comm"], str(owner["fd"])
            if owner.get("file") is None:
                file_text = "-"
            else:
                file_text = "{:#018x}".format(owner["file"])
            self.out.append(fmt.format(task_text, pid_text, comm_text, fd_text, file_text))
        self.dump_epitems(ep)
        return

    def resolve_address(self, address, address_type):
        """Return (the eventpoll of ADDRESS, its owners), or (None, None) after adding the error."""
        if address_type == "auto":
            if self.kepoll.context_score(address):
                address_type = "eventpoll"
            elif self.kepoll.is_anon_inode_path(self.kepoll.path_for_file(address), "eventpoll"):
                address_type = "file"
            elif self.kepoll.epitem_context(address) is not None:
                address_type = "epitem"
            else:
                self.err_add_out("Could not identify {:#x} as eventpoll, epitem or epoll file".format(address))
                return None, None

        if address_type == "eventpoll":
            if not self.kepoll.context_score(address):
                self.err_add_out("Could not validate eventpoll at {:#x}".format(address))
                return None, None
            return address, []

        if address_type == "epitem":
            ep = self.kepoll.epitem_context(address)
            if ep is None:
                self.err_add_out("Could not find the eventpoll of epitem {:#x}".format(address))
                return None, None
            return ep, []

        if self.kepoll.get_kpath() is None:
            for func, line in Kernel.export_meta(self, self.kepoll.meta):
                func(line)
            self.err_add_out("An epoll file cannot be verified without the VFS object layout")
            return None, None
        if not self.kepoll.is_anon_inode_path(self.kepoll.path_for_file(address), "eventpoll"):
            self.err_add_out("Could not interpret {:#x} as an epoll file".format(address))
            return None, None
        # private_data is resolved with the files of the processes, and only with ADDRESS if they have no epoll file
        self.kepoll.find_epoll_files()
        self.kepoll.resolve_private_data([address], [])
        ep = self.kepoll.file_private_data(address)
        if not ep or not self.kepoll.context_score(ep):
            self.err_add_out("Could not find the eventpoll of the epoll file {:#x}".format(address))
            return None, None
        return ep, [{"file": address}]

    def print_meta(self, args):
        for func, line in Kernel.export_meta(self, self.kepoll.meta):
            func(line)
        self.quiet_info("kernel version: {!s}".format(self.kepoll.kversion))
        for type_name in ["eventpoll", "epitem", "eppoll_entry", "eventfd_ctx", "timerfd_ctx"]:
            size = GefUtil.type_size("struct " + type_name)
            if size is None:
                size_text = "unavailable"
            else:
                size_text = "{:#x}".format(size)
            self.quiet_info("sizeof({:s}): {:s}".format(type_name, size_text))

        epoll_files = self.kepoll.find_epoll_files(args.pid, args.task_filter, args.filter)
        if epoll_files is None:
            self.quiet_info("eventpoll discovery from fds: unavailable")
            return
        self.quiet_info("eventpoll discovery from fds: available")
        # how the layout was resolved, shown for the first epoll instance that has an epitem
        for owner in epoll_files:
            if owner["ep"] is None:
                continue
            layout = self.kepoll.get_layout(owner["ep"])
            if layout is None:
                continue
            self.quiet_info("file->private_data: {:s} (fd {:d} of {:s}[{:d}])".format(
                owner["ep_source"], owner["fd"], owner["comm"], owner["pid"]))
            for key, type_name, member in [
                ("rbr", "eventpoll", "rbr"), ("ep", "epitem", "ep"), ("pwqlist", "epitem", "pwqlist"),
                ("events", "epitem", "event"), ("whead", "eppoll_entry", "whead"),
            ]:
                if layout[key] is None:
                    offset_text = "unavailable"
                else:
                    offset_text = "{:#x} ({:s})".format(layout[key], layout["source"])
                self.quiet_info("offsetof({:s}, {:s}): {:s}".format(type_name, member, offset_text))
            return
        self.quiet_info("layout: unavailable (no epoll instance has an epitem)")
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
        self.kepoll = Kernel.epoll()
        if not self.kepoll.initialize():
            for func, line in Kernel.export_meta(self, self.kepoll.meta):
                func(line)
            self.quiet_err("Failed to initialize")
            return

        if args.meta:
            self.print_meta(args)
            return

        self.out = []
        if args.address is not None:
            ep, owners = self.resolve_address(args.address, args.type)
            if ep is not None:
                self.dump_eventpoll(ep, owners)
            self.print_output(check_terminal_size=True)
            return

        epoll_files = self.kepoll.find_epoll_files(args.pid, args.task_filter, args.filter)
        if epoll_files is None:
            for func, line in Kernel.export_meta(self, self.kepoll.meta):
                func(line)
            self.quiet_err("Failed to initialize the fd scan (ADDRESS with --type eventpoll does not need it)")
            return
        eventpolls = collections.OrderedDict()
        unresolved = []
        for owner in epoll_files:
            if owner["ep"] is None:
                unresolved.append(owner)
            else:
                eventpolls.setdefault(owner["ep"], []).append(owner)
        for ep, owners in eventpolls.items():
            self.dump_eventpoll(ep, owners)
        for owner in unresolved:
            self.warn_add_out("Found {:s}[{:d}] fd={:d} file={:#x}, but private_data is unresolved".format(
                owner["comm"], owner["pid"], owner["fd"], owner["file"]))
        if not epoll_files:
            self.warn_add_out("No open epoll file descriptors found")
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelKvmCommand(GenericCommand, BufferingOutput):
    """Display the KVM virtual machines, vcpus, VMCS (VMCB) and EPT (NPT) roots of the L1 kernel."""

    _cmdline_ = "kkvm"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-p", "--pid", type=int, help="select VMs owned by this pid.")
    parser.add_argument("-w", "--walk", action="store_true", help="pass the EPT (NPT) root of each VM to pagewalk.")
    parser.add_argument("--meta", action="store_true", help="display layout and discovery information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} --pid 1337",
        "{0:s} --walk",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The VMs and vcpus are found from file->private_data of the fds of KVM (anon_inode:kvm-vm and kvm-vcpu).",
        "DWARF is used when available. Without it, the layout is validated with the back pointers.",
        "The EPT (NPT) root translates the guest physical addresses to the physical addresses of this (L1) kernel.",
        "It is `-` until the vcpu runs. `--walk` passes it to `pagewalk` (with `--ept` for EPT).",
        "Only the address of the VMCS is shown, since the processor keeps its contents in its own format.",
        "`shadow` means the shadow paging (ept=0 or npt=0), whose root depends on the page table of the guest.",
        "A CPU running a vcpu shows the registers of the guest (L2) to gdb, so select another CPU (`thread N`) first.",
        "",
        "Simplified KVM structure:",
        "",
        "+-task_struct-+  +->+-files_struct-+  +->+-fdtable---+  +->+-files*[]----+  +->+-file---------+",
        "| ...         |  |  | ...          |  |  | max_fds   |  |  | [0]         |--+  | ...          |",
        "| files       |--+  | fdt          |--+  | fd        |--+  | ...         |     | private_data |--+",
        "| ...         |     | ...          |     | ...       |     | [max_fds-1] |     | ...          |  |",
        "+-------------+     +--------------+     +-----------+     +-------------+     +--------------+  |",
        "                                                                                                 |",
        "   +-------------------(anon_inode:kvm-vm)-------------------+------(anon_inode:kvm-vcpu:N)------+",
        "   |                                                         |",
        "   |  +-kvm--------+     +-vcpu_vmx------------------------+ |     +-vcpu_svm-------------+",
        "   +->| mmu_lock   |<-+  | vcpu (struct kvm_vcpu)          |<+---->| vcpu                 |",
        "      | slots_lock |  +--|   kvm                           |       |   ...                |",
        "      | mm         |     |   vcpu_id                       |       | vmcb                 |--->VMCB",
        "      | ...        |     |   arch                          |       | ...                  |    nested_cr3 (NPT root)",
        "      +------------+     |     root_mmu (mmu ~v4.19)       |       +----------------------+",
        "                         |       root.hpa (root_hpa ~v5.17)|--->EPT root (physical)",
        "                         |   ...                           |",
        "                         | vmcs01                          |<-+",
        "                         |   vmcs                          |--|--->VMCS",
        "                         |   ...                           |  |",
        "                         | loaded_vmcs                     |--+ (vmcs02 for the nested guest)",
        "                         | ...                             |",
        "                         +---------------------------------+",
        "",
        "The root is validated with the back pointer from its kvm_mmu_page:",
        "",
        "EPT root (physical)",
        "  |",
        "  |  +-page----+     +-kvm_mmu_page-+",
        "  +->| ...     |  +->| link         |",
        "     | private |--+  | ...          |",
        "     | ...     |     | role         | (level: 4 or 5)",
        "     +---------+     | gfn          |",
        "                     | spt          |--->the root table (virtual address)",
        "                     | ...          |",
        "                     +--------------+",
    ])

    def dump_vm(self, kvm, owners, vcpus):
        self.out.append(titlify("kvm {:#x}".format(kvm), color="bold", msg_color="bold"))
        fmt = "{:18s} {:7s} {:16s} {:4s} {:18s} {:s}"
        legend = ["owner task", "pid", "task->comm", "fd", "file", "mm"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        mm = self.kkvm.find_kvm_mm(kvm)
        if mm is None:
            mm_text = "?"
        else:
            mm_text = "{:#018x}".format(mm)
        if not owners:
            # only the vcpu fds are open
            self.out.append(fmt.format("-", "-", "-", "-", "-", mm_text))
        # an extra owner of the same VM (a passed or inherited fd) gets its own row
        for index, owner in enumerate(owners):
            if index == 0:
                row_mm_text = mm_text
            else:
                row_mm_text = ""
            row = [
                "{:#018x}".format(owner["task"]), str(owner["pid"]), owner["comm"], str(owner["fd"]),
                "{:#018x}".format(owner["file"]), row_mm_text,
            ]
            self.out.append(fmt.format(*row).rstrip())

        if not vcpus:
            self.out.append("vcpus: none")
            return
        vendor = None
        for info in vcpus:
            if info["vendor"] is not None:
                vendor = info["vendor"]
                break
        if vendor == "SVM":
            control_name, root_name = "VMCB", "NPT root"
        elif vendor == "VMX":
            control_name, root_name = "VMCS", "EPT root"
        else:
            control_name, root_name = "VMCS/VMCB", "root"
        fmt = "{:6s} {:4s} {:18s} {:18s} {:18s} {:18s} {:s}"
        legend = ["vcpu", "fd", "kvm_vcpu", control_name, control_name + " (phys)", root_name + " (phys)", "mode"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        commands = []
        for info in vcpus:
            if info["vcpu_id"] is None:
                vcpu_id_text = "?"
            else:
                vcpu_id_text = str(info["vcpu_id"])
            if info["control"] is None:
                control_text, phys_text = "?", "?"
            else:
                control_text = "{:#018x}".format(info["control"])
                phys_text = "{:#018x}".format(info["control"] - self.kkvm.page_offset)
            if info["root"] is None:
                root_text = "-"
            else:
                root_text = "{:#018x}".format(info["root"])
                # the root of NPT and the shadow paging is in the format of the paging of this kernel
                if is_x86_64():
                    command = "pagewalk x64"
                else:
                    command = "pagewalk x86"
                if info["mode"] == "EPT":
                    command += " --ept"
                    if info["levels"] is not None:
                        command += " --ept-levels {:d}".format(info["levels"])
                command += " --cr3 {:#x}".format(info["root"])
                if command not in commands:
                    commands.append(command)
            if info["mode"] is None:
                mode_text = "-"
            elif info["mode"] == "EPT" and info["levels"] is not None:
                mode_text = "EPT ({:d}-level)".format(info["levels"])
            else:
                mode_text = info["mode"]
            vcpu_text = "{:#018x}".format(info["vcpu"])
            row = [vcpu_id_text, str(info["fd"]), vcpu_text, control_text, phys_text, root_text, mode_text]
            self.out.append(fmt.format(*row))
        for command in commands:
            if not self.args.walk:
                self.quiet_info_add_out("Walk the root with `{:s}`".format(command))
                continue
            self.out.append(titlify(command))
            # the output is captured, so the pager and the progress bars (in the output) are disabled
            try:
                result = gdb.execute(command + " -q -n", to_string=True)
            except gdb.error as e:
                self.err_add_out("{}".format(e))
                continue
            self.out.append(result.rstrip("\n"))
        return

    def print_meta(self, vm_files, vcpu_files):
        self.quiet_info("kernel version: {!s}".format(self.kkvm.kversion))
        for owner in vm_files + vcpu_files:
            if owner["source"] is not None:
                self.quiet_info("file->private_data: {:s} (fd {:d} of {:s}[{:d}])".format(
                    owner["source"], owner["fd"], owner["comm"], owner["pid"]))
                break
        # the layout of the first vcpu
        for owner in vcpu_files:
            if owner["vcpu"] is None:
                continue
            info = self.kkvm.get_vcpu_info(owner["vcpu"])
            self.quiet_info("vcpu: {:#x} (size {:#x})".format(info["vcpu"], info["size"]))
            if info["vendor"] == "SVM":
                member = "vcpu_svm->vmcb"
            else:
                member = "vcpu_vmx->loaded_vmcs"
            for name, offset in [(member, info["offset_control"]), ("root of the MMU", info["offset_root"])]:
                if offset is None:
                    self.quiet_info("offset of {:s}: unavailable".format(name))
                else:
                    self.quiet_info("offset of {:s}: {:#x}".format(name, offset))
            if info["root"] is not None:
                sp, offset_spt = self.kkvm.shadow_page(info["root"])
                if sp is not None:
                    self.quiet_info("kvm_mmu_page of the root: {:#x} (spt: +{:#x})".format(sp, offset_spt))
            return
        self.quiet_info("layout: unavailable (no vcpu is found)")
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.quiet_info("Wait for memory scan")
        self.kkvm = Kernel.kvm()
        if not self.kkvm.initialize():
            for func, line in Kernel.export_meta(self, self.kkvm.meta):
                func(line)
            self.quiet_err("Failed to initialize")
            return

        vm_files, vcpu_files = self.kkvm.find_kvm_files(args.pid)
        if vm_files is None:
            for func, line in Kernel.export_meta(self, self.kkvm.meta):
                func(line)
            self.quiet_err("Failed to initialize the fd scan")
            return
        if args.meta:
            for func, line in Kernel.export_meta(self, self.kkvm.meta):
                func(line)
            self.print_meta(vm_files, vcpu_files)
            return

        self.out = []
        vms = collections.OrderedDict()
        for owner in vm_files:
            if owner["kvm"] is None:
                self.warn_add_out("Found {:s}[{:d}] fd={:d} file={:#x}, but private_data is unresolved".format(
                    owner["comm"], owner["pid"], owner["fd"], owner["file"]))
                continue
            vms.setdefault(owner["kvm"], ([], collections.OrderedDict()))[0].append(owner)
        for owner in vcpu_files:
            if owner["kvm"] is None:
                self.warn_add_out("Found {:s}[{:d}] fd={:d} file={:#x}, but the vcpu is unresolved".format(
                    owner["comm"], owner["pid"], owner["fd"], owner["file"]))
                continue
            _, vcpus = vms.setdefault(owner["kvm"], ([], collections.OrderedDict()))
            # a dup()'ed fd shares the vcpu
            if owner["vcpu"] not in vcpus:
                info = self.kkvm.get_vcpu_info(owner["vcpu"])
                info["fd"] = owner["fd"]
                vcpus[owner["vcpu"]] = info
        for kvm, (owners, vcpus) in vms.items():
            self.dump_vm(kvm, owners, list(vcpus.values()))
        if not vm_files and not vcpu_files:
            self.warn_add_out("No open KVM file descriptors found")
        self.print_output(check_terminal_size=True)
        return





@register_command
class KernelLsmCommand(GenericCommand, BufferingOutput):
    """Dump the registered Linux Security Module hooks."""

    _cmdline_ = "klsm"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("hook", metavar="HOOK", nargs="*", help="the hook point name, or a part of it. (e.g., file_open)")
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-a", "--all", action="store_true", help="also show the hook points that have no callback.")
    parser.add_argument("--task", action="store_true", help="show the LSM security blobs of each task instead of the hooks.")
    parser.add_argument("-p", "--pid", type=lambda x: int(x, 0), help="with --task, filter by task pid.")
    parser.add_argument("-T", "--task-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="with --task, filter by specific task_struct address.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[],
                        help="with --task, comm string REGEXP filter.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="with --task, decode the blobs of the open files of each task too.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}                   # list every hook point that has a callback",
        "{0:s} file_open         # list the callbacks of the hook points matching `file_open`",
        "{0:s} -a                # list every hook point including the empty ones",
        "{0:s} --task            # list the security blob and the LSM labels of each task",
        "{0:s} --task -p 1337    # decode the blobs of the task, its cred and its open files and inodes",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The layout of the LSM framework changed twice, and all three are supported:",
        "",
        "  ~v4.1  : a single `struct security_operations` pointed to by `security_ops`",
        "  v4.2~  : `security_hook_heads`, an array of the lists of `struct security_hook_list`",
        "  v6.12~ : one static call slot per (hook point, LSM), `__SCK__lsm_static_call_*`",
        "",
        "+-security_ops(~v4.1)-+",
        "| name[]              |",
        "| ptrace_access_check |--> callback",
        "| ptrace_traceme      |--> callback",
        "| ...                 |",
        "+---------------------+",
        "",
        "+-security_hook_heads(v4.2~)-+     +-security_hook_list--+",
        "| ptrace_access_check        |---->| list                |--> next hook_list",
        "| ptrace_traceme             |     | head                |--> the head at the left",
        "| ...                        |     | hook                |--> callback",
        '+----------------------------+     | lsm (v4.12~)        |--> "selinux"',
        "                                   +---------------------+",
        "",
        "+-__SCK__lsm_static_call_<hook>_<N>(v6.12~)-+",
        "| func                                      |--> callback",
        "+-------------------------------------------+",
        "",
        "Before v6.12, hook point names are recovered from each `security_*` dispatcher and",
        "the head or member offset it references. A head that no dispatcher pointed at is",
        "shown as `hook[NN]`. On v6.12 and later, names are read from generated static-call",
        "symbols such as `__SCK__lsm_static_call_<hook>_<N>`.",
        "",
        "When CONFIG_KALLSYMS_ALL=n removes these data symbols, x86 and PPC32 decode the trampolines",
        "`__SCT__lsm_static_call_<hook>_<N>` (text symbols), and the other architectures take",
        "the keys each `security_*` dispatcher loads. The latter names a hook point after its",
        "dispatcher and misses the ones no dispatcher calls (e.g., inode_free_security_rcu).",
        "",
        "`--task` follows the security blobs instead. Until v5.0 the active major LSM owns each",
        "blob as a whole. From v5.1 the LSMs share one blob per object, and the offset of each",
        "part is read from `<lsm>_blob_sizes`; without the symbol it is guessed from the samples.",
        "",
        "+-task_struct-+                    +-cred-----+     +-file-------+    +-inode------+",
        "| security    |--> blob (v5.1~)    | ...      |     | ...        |    | i_sb       |",
        "| cred        |------------------->| security |-+   | f_security |-+  | i_mapping  |",
        "+-------------+                    +----------+ |   +------------+ |  | i_security |-+",
        "                                                |                  |  +------------+ |",
        "   +-blob--------------+ <----------------------+------------------+-----------------+",
        "   | part of LSM A     | <-- offset from <lsmA>_blob_sizes.lbs_*",
        "   | part of LSM B     | <-- offset from <lsmB>_blob_sizes.lbs_*",
        "   +-------------------+",
        "",
        "SELinux, Smack, AppArmor, TOMOYO and Landlock parts are decoded. This mode requires",
        "CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
    ])

    @staticmethod
    def format_addr(value):
        return Color.colorify(AddressUtil.format_address(value), "bold blue")

    def dump_static_calls(self):
        source, resolved, lsms = self.klsm.get_static_calls()
        if source is None:
            self.err_add_out("Could not find the static calls of the hook points")
            return
        self.quiet_info_add_out("LSM framework: static calls (v6.12 or later)")
        self.quiet_info_add_out("Static calls resolved from: {:s}".format(source))
        self.quiet_info_add_out("Number of the hook points: {:d}".format(len(resolved)))
        if source == "the static call trampolines":
            where = "trampoline"
        else:
            where = "key"

        self.dump_lsm_list(lsms)

        for hook in sorted(resolved):
            callbacks = resolved[hook]
            if not callbacks and not self.args.all:
                continue
            if not self.match_filter(hook):
                continue
            self.out.append("{:s} ({:d} callbacks)".format(hook, len(callbacks)))
            for slot, addr, func, name in callbacks:
                line = "    {:s} <{:s}>".format(self.format_addr(func), name or "NO_SYMBOL")
                lsm = self.klsm.lsm_of_callback(name)
                if lsm:
                    line += " [{:s}]".format(lsm)
                if self.args.meta:
                    line += "  (slot {:d}, {:s} {:s})".format(slot, where, self.format_addr(addr))
                self.out.append(line)
        return

    def dump_hook_heads(self):
        ptrsize = runtime.current_arch.ptrsize
        heads = self.klsm.get_hook_heads()
        if heads is None:
            self.err_add_out("Could not find `security_hook_heads`")
            return
        start, end, off_head, stride = heads.start, heads.end, heads.off_head, heads.stride

        self.quiet_info_add_out("LSM framework: security_hook_heads (v4.2 - v6.11)")
        self.quiet_info_add_out("security_hook_heads: {:s}-{:s}".format(self.format_addr(start), self.format_addr(end)))
        self.quiet_info_add_out("Number of the recovered hook point names: {:d}".format(heads.nr_names))
        if self.args.meta:
            self.quiet_info_add_out("offsetof(security_hook_list, head): {:#x}".format(off_head * ptrsize))

        if self.args.meta:
            if heads.is_list_head:
                head_kind = "list_head"
            else:
                head_kind = "hlist_head"
            self.quiet_info_add_out("sizeof(each head): {:#x} ({:s})".format(stride, head_kind))

        if self.args.meta and heads.node_size is not None:
            if heads.has_lsm:
                suffix = ""
            else:
                suffix = " (no `lsm` member)"
            self.quiet_info_add_out("sizeof(security_hook_list): {:#x}{:s}".format(heads.node_size, suffix))

        self.dump_lsm_list(heads.lsms)

        for i, head, name, broken, callbacks in heads.rows:
            if not callbacks and not broken and not self.args.all:
                continue
            label = name or "hook[{:d}]".format(i)
            if not self.match_filter(label):
                continue
            if broken:
                line = "{:s} (broken list)".format(label)
            else:
                line = "{:s} ({:d} callbacks)".format(label, len(callbacks))
            if self.args.meta:
                line += "  (head {:s})".format(self.format_addr(head))
            self.out.append(line)
            for node, func, func_name, lsm in callbacks:
                line = "    {:s} <{:s}>".format(self.format_addr(func), func_name or "NO_SYMBOL")
                if lsm:
                    line += " [{:s}]".format(lsm)
                if self.args.meta:
                    line += "  (hook_list {:s})".format(self.format_addr(node))
                self.out.append(line)
        return

    def dump_security_ops(self):
        security_ops = self.klsm.get_security_ops()
        if security_ops is None:
            self.err_add_out("Could not find `security_ops`; this kernel may be CONFIG_SECURITY=n")
            return

        addr, ops, lsm, rows = security_ops
        self.quiet_info_add_out("LSM framework: security_ops (v4.1 or earlier)")
        self.quiet_info_add_out("security_ops: {:s} -> {:s}{:s}".format(
            self.format_addr(addr), self.format_addr(ops),
            " " + Symbol.format(ops, ksym="prefer", missing="NO_SYMBOL"),
        ))
        if lsm:
            self.dump_lsm_list({lsm})
        else:
            self.dump_lsm_list(set())

        self.quiet_info_add_out("Number of the registered hooks: {:d}".format(len(rows)))
        for disp, func, func_name, name, hook_lsm in rows:
            label = name or "hook[{:#x}]".format(disp)
            if not self.match_filter(label):
                continue
            line = "{:s}".format(label)
            if self.args.meta:
                line += " (+{:#x})".format(disp)
            self.out.append(line)
            formatted_func = self.format_addr(func)
            if hook_lsm:
                hook_label = " [{:s}]".format(hook_lsm)
            else:
                hook_label = ""
            self.out.append("    {:s} <{:s}>{:s}".format(
                formatted_func, func_name or "NO_SYMBOL", hook_label,
            ))
        return

    def format_parts(self, kind, obj, blob, indent):
        lines = []
        if blob:
            blob_entries = self.klsm.blob_layout.get(kind, [])
        else:
            blob_entries = []
        for lsm, offset, _how in blob_entries:
            decodable = kind in KernelLsm.DECODABLE_BLOBS.get(lsm, ())
            if offset is None:
                if decodable:
                    lines.append("{:s}[{:s} +?] (unknown offset)".format(indent, lsm))
                continue
            label = "{:s}[{:s} +{:#x}]".format(indent, lsm, offset)
            decoded = self.klsm.decode_blob(lsm, kind, blob + offset, obj)
            if decoded is not None:
                lines.append("{:s} {:s}".format(label, decoded[1]))
                continue
            words = [read_int_from_memory(blob + offset + i * runtime.current_arch.ptrsize, safe=True) for i in range(2)]
            formatted_words = []
            for word in words:
                if word is None:
                    formatted_words.append("?")
                else:
                    formatted_words.append(AddressUtil.format_address(word))
            raw = " ".join(formatted_words)
            if decodable:
                lines.append("{:s} {:s} {:s}".format(label, "(could not decode)", raw))
            else:
                lines.append("{:s} {:s} {:s}".format(label, "raw:", raw))
        return lines

    def get_labels(self, task, cred, cred_blob, task_blob):
        """Return the short labels of a task, decoded from the blobs of its cred and task_struct."""
        labels = []
        for kind, obj, blob in [("cred", cred, cred_blob), ("task", task, task_blob)]:
            if blob:
                blob_entries = self.klsm.blob_layout.get(kind, [])
            else:
                blob_entries = []
            for lsm, offset, _how in blob_entries:
                if offset is None:
                    decoded = None
                else:
                    decoded = self.klsm.decode_blob(lsm, kind, blob + offset, obj)
                if decoded and decoded[0]:
                    labels.append("{:s}:{:s}".format(lsm, decoded[0]))
        return labels

    def dump_task_detail(self, entry):
        task, pid, comm, cred, cred_blob, task_blob = entry
        offsets = self.klsm.security_offsets
        self.out.append('task: {:s} (pid: {:d}, comm: "{:s}")'.format(AddressUtil.format_address(task), pid, comm))
        self.out.append(
            "    cred->security  {:s} (cred: {:s})".format(
                AddressUtil.format_address(cred_blob or 0), AddressUtil.format_address(cred),
            )
        )
        self.out.extend(self.format_parts("cred", cred, cred_blob, " " * 8))
        if "task" in offsets:
            self.out.append("    task->security  {:s}".format(AddressUtil.format_address(task_blob or 0)))
            self.out.extend(self.format_parts("task", task, task_blob, " " * 8))
        if "file" in offsets or "inode" in offsets:
            for fd, file in self.klsm.get_task_files(task):
                inode = self.klsm.get_file_inode(file)
                self.out.append(
                    "    fd {:<3d} {:s} (file: {:s}, inode: {:s})".format(
                        fd,
                        self.klsm.task_command.kpath.get_file_path(file),
                        AddressUtil.format_address(file),
                        AddressUtil.format_address(inode or 0),
                    )
                )
                for kind, member, obj in [("file", "f_security", file), ("inode", "i_security", inode)]:
                    if kind in offsets and obj:
                        blob = read_int_from_memory(obj + offsets[kind], safe=True)
                        self.out.append("        {:s}  {:s}".format(member, AddressUtil.format_address(blob or 0)))
                        self.out.extend(self.format_parts(kind, obj, blob, " " * 12))
        self.out.append("")
        return

    def dump_task_table(self, entries):
        width = 2 + runtime.current_arch.ptrsize * 2
        fmt = "{:%ds} {:>7s} {:16s} {:%ds} {:%ds} {:s}" % (width, width, width)
        if not self.args.quiet:
            legend = ["task", "pid", "comm", "cred->security", "task->security", "labels"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for task, pid, comm, cred, cred_blob, task_blob in entries:
            if "task" not in self.klsm.security_offsets:
                task_blob_str = "-"
            else:
                task_blob_str = AddressUtil.format_address(task_blob or 0)
            self.out.append(fmt.format(
                AddressUtil.format_address(task), str(pid), comm, AddressUtil.format_address(cred_blob or 0), task_blob_str,
                " ".join(self.get_labels(task, cred, cred_blob, task_blob)),
            ))
        return

    def dump_task_blobs(self, kversion):
        args = self.args
        detail = bool(args.verbose or args.pid is not None or args.task_filter or args.filter)
        task_ready = self.klsm.initialize_tasks(files=detail)
        if args.meta or not task_ready:
            for func, line in Kernel.export_meta(self, self.klsm.meta):
                func(line)
        if not task_ready:
            return
        lsms, entries = self.klsm.collect_task_blobs(kversion, detail)
        if entries is None:
            self.err_add_out("Could not find cred->security; this kernel may be CONFIG_SECURITY=n")
            return
        offsets = self.klsm.security_offsets

        self.dump_lsm_list(lsms)
        members = {
            "task": "task_struct, security",
            "cred": "cred, security",
            "file": "file, f_security",
            "inode": "inode, i_security",
        }
        for kind in ("task", "cred", "file", "inode"):
            if args.meta and kind in offsets:
                self.quiet_info_add_out("offsetof({:s}): {:#x}".format(members[kind], offsets[kind]))
        for kind in ("task", "cred", "file", "inode"):
            parts = self.klsm.blob_layout.get(kind)
            if parts:
                labels = []
                for lsm, offset, how in parts:
                    if offset is None:
                        offset_label = "+?"
                    else:
                        offset_label = "+{:#x}".format(offset)
                    labels.append("{:s} {:s} ({:s})".format(lsm, offset_label, how))
                layout = ", ".join(labels)
                self.quiet_info_add_out("The {:s} blob: {:s}".format(kind, layout))

        selected = [
            e
            for e in entries
            if (args.pid is None or e[1] == args.pid)
            and (not args.task_filter or e[0] in args.task_filter)
            and GefUtil.matches_regex(e[2], args.filter)
        ]
        if not selected:
            self.err_add_out("No task matched")
            return
        if detail:
            for entry in selected:
                self.dump_task_detail(entry)
        else:
            self.dump_task_table(selected)
        return

    def dump_lsm_list(self, lsms):
        if lsms:
            self.quiet_info_add_out("LSMs detected or inferred from hooks: {:s}".format(", ".join(sorted(lsms))))
        return

    def match_filter(self, name):
        if not self.args.hook:
            return True
        return any(h in name for h in self.args.hook)

    def dump_hooks(self, kversion):
        kind = self.klsm.get_hook_kind(kversion)
        if kind == "static_calls":
            self.dump_static_calls()
        elif kind is None:
            self.err_add_out("No LSM dispatcher was found; this kernel may be CONFIG_SECURITY=n")
        elif kind == "hook_heads":
            self.dump_hook_heads()
        else:
            self.dump_security_ops()
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    @switch_to_intel_syntax
    def do_invoke(self, args):
        # the kernel version and the memory layout are resolved below and both are slow,
        # so tell the user before anything starts
        self.out = []
        self.quiet_info("Wait for memory scan")

        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return

        self.klsm = Kernel.lsm()
        self.klsm.initialize()

        if args.task:
            self.dump_task_blobs(kversion)
        else:
            self.dump_hooks(kversion)

        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelCfiHashCommand(GenericCommand, BufferingOutput):
    """List the functions that share a kCFI type hash with a given call target."""

    _cmdline_ = "kcfi-hash"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?",
                        help="the call target (function pointer) address or kallsyms name.")
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-H", "--hash", type=lambda x: int(x, 16) & 0xffffffff, default=None,
                        help="list the functions carrying this 32-bit type hash instead.")
    parser.add_argument("-l", "--limit", type=lambda x: int(x, 0), default=0x40,
                        help="stop after this many matching functions. 0 means unlimited. (default: %(default)s)")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} commit_creds          # hash of commit_creds and every function sharing it",
        "{0:s} 0xffffffff81234560    # same, by call-target address",
        "{0:s} -H 0xe039e52a         # list every function carrying this hash",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "kCFI (CONFIG_CFI_CLANG) places a 32-bit type hash just before every address-taken function.",
        "An indirect call verifies the target's hash against the one expected for the pointer's type, so a",
        "function sharing that hash may be substituted for the original even while CFI is enforced. This",
        "shows the hash of a call target and every function that carries the same one.",
        "",
        "The preamble is located from the `__cfi_<func>` prefix symbol and decoded by its first bytes, which",
        "covers both the plain kCFI form and the FineIBT form installed by boot-time patching when the CPU",
        "supports IBT:",
        "",
        "  kCFI                        FineIBT",
        "  +-__cfi_func-------+        +-__cfi_func-------+",
        "  | movl $hash, %eax |--hash  | endbr64          |",
        "  | nop * 11         |        | sub  $hash, reg  |--hash",
        "  +------------------+        | jne  func+N      |",
        "  | func: ...        |        +------------------+",
        "  +------------------+        | func: ...        |",
        "                              +------------------+",
        "",
        "- FineIBT re-hashes each type with a per-boot seed; its values differ from a kCFI boot but stay",
        "  consistent within one boot, so comparing functions is valid in either mode.",
        "- x86-64 only. On a kernel without CONFIG_CFI_CLANG there is no hash to read.",
    ])

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=("x86_64",))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.out = []
        if args.location is None and args.hash is None:
            err("Specify a function (LOCATION) or --hash")
            return

        self.quiet_info("Wait for memory scan")
        if Kernel.version() is None:
            err("Could not find Linux kernel")
            return

        self.kcfi = Kernel.cfi()
        offset = self.kcfi.cfi_offset()
        if offset is None:
            err("No `__cfi_` symbols; the kernel lacks CONFIG_CFI_CLANG or CONFIG_KALLSYMS_ALL")
            return

        if args.hash is not None:
            want = args.hash
        else:
            func = self.kcfi.resolve_location(args.location)
            if func is None:
                err("Could not resolve: {:s}".format(args.location))
                return
            want, mode = self.kcfi.hash_of_func(func, offset)
            if want is None:
                err("No kCFI preamble at {:#x} ({:s}); not an address-taken function entry?".format(func, mode))
                return
            name = Symbol.format(func, ksym="prefer", bracket="") or "{:#x}".format(func)
            self.quiet_info_add_out("Target: {:s}  {:#x}".format(name, func))
            self.quiet_info_add_out("Type hash: {:#010x}  (mode: {:s}, cfi_get_offset: {:d})".format(want, mode, offset))

        hashes = self.kcfi.collect_hashes()
        peers = hashes.get(want, [])
        if args.hash is not None:
            self.quiet_info_add_out("Type hash: {:#010x}  (cfi_get_offset: {:d})".format(want, offset))

        if not peers:
            self.info_add_out("No function carries this hash")
            self.print_output(check_terminal_size=True)
            return

        if args.limit and len(peers) > args.limit:
            shown = peers[:args.limit]
            note = " (showing {:d})".format(len(shown))
        else:
            shown = peers
            note = ""
        self.quiet_info_add_out("Functions with this hash: {:d}{:s}".format(len(peers), note))
        for name in shown:
            addr = Ksym.get_addr(name)
            if addr is None:
                self.out.append("  {:s}".format(name))
            else:
                self.out.append("  {:s}  {:s}".format(AddressUtil.format_address(addr), name))
        self.print_output(check_terminal_size=True)
        return




@register_command
class KernelMountCommand(GenericCommand, BufferingOutput):
    """Dump the mount tree of each mount namespace."""

    _cmdline_ = "kmount"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-p", "--pid", type=int, help="dump the mount namespace of this pid.")
    parser.add_argument("-T", "--task", type=AddressUtil.parse_address, help="dump the mount namespace of this task_struct.")
    parser.add_argument("-a", "--all", action="store_true", help="dump every mount namespace.")
    parser.add_argument("-t", "--tasks", action="store_true", help="list the tasks of each mount namespace.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="also show mnt_id, peer_group, mnt_master and propagation.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} --pid 1337",
        "{0:s} --all --tasks",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "- Walks `mnt_mounts/mnt_child`, so all mounts in the namespace are shown, including bind mounts sharing a `super_block`.",
        "  `kfilesystems` instead shows filesystem types and all their `super_block`s, mounted or not.",
        "- Mount namespaces are inferred from mounts reachable through tasks, so namespaces with no task are invisible.",
        "- Without `--pid/--task`, the whole namespace is shown with absolute paths.",
        "  With either option, output is rooted at `task->fs->root`; unreachable mounts are marked `outside-root`.",
        "",
        "Simplified mount tree structure:",
        "",
        "+-task_struct--+     +-fs_struct-+     +-path----+",
        "| ...          |     | ...       |     | mnt     |--+",
        "| fs           |---->| root      |---->| dentry  |  |",
        "| ...          |     | pwd       |     +---------+  |",
        "+--------------+     +-----------+                  |",
        "                                                    |",
        "    +-----------------------------------------------+",
        "    |",
        "    v",
        "+-mount----------+<-+     +-mount----------+<-+     +-mount----------+",
        "| mnt_parent     |--+<----| mnt_parent     |  +<----| mnt_parent     |",
        "| mnt_mountpoint |     +--| mnt_mountpoint |     +--| mnt_mountpoint |",
        "| mnt (vfsmount) |     |  | mnt (vfsmount) |     |  | mnt (vfsmount) |",
        "|   mnt_root     |     |  |   mnt_root     |     |  |   mnt_root     |",
        "|   mnt_sb       |-+   |  |   mnt_sb       |     |  |   mnt_sb       |",
        "|   mnt_flags    | |   |  |   mnt_flags    |     |  |   mnt_flags    |",
        "| mnt_mounts     |-|-+ |  | mnt_mounts     |--+  |  | mnt_mounts     |",
        "| mnt_child      | | +-|->| mnt_child      |  +--|->| mnt_child      |",
        "| mnt_devname    | |   |  | mnt_devname    |     |  | mnt_devname    |",
        "+----------------+ |   |  +----------------+     |  +----------------+",
        "                   |   +-->dentry                +-->dentry",
        "                   v",
        "            +-super_block-+     +-file_system_type-+",
        '            | ...         |     | name             |-->"ext4"',
        "            | s_type      |---->| ...              |",
        "            | ...         |     +------------------+",
        "            +-------------+",
    ])

    def initialize(self):
        self.kmount = Kernel.mount()
        ret = self.kmount.initialize(threads=self.args.pid is not None)
        self.meta = Kernel.export_meta(self, self.kmount.meta)
        return ret

    def make_row(self, info, mark):
        path = info.path_info.path or "???"
        if info.path_info.status != "normal":
            path += " ({:s})".format(info.path_info.status)

        row = [
            "{:#018x}".format(info.mount), "{:#018x}".format(info.vfsmnt), "{:#018x}".format(info.mnt_root),
            "{:#018x}".format(info.super_block), info.fstype or "???", info.devname or "???", mark + path, info.flags,
        ]
        if not self.args.verbose:
            return row

        if info.mnt_id is None:
            mount_id = "?"
        else:
            mount_id = str(info.mnt_id)
        if info.group_id is None:
            group_id = "?"
        else:
            group_id = str(info.group_id)
        if info.master is None:
            master = "?"
        elif info.master == 0:
            master = "none"
        else:
            master = "{:#x}".format(info.master)
        row += [mount_id, group_id, master, info.propagation]
        return row

    def dump_namespace(self, root_mount, tree_root, root):
        kmount = self.kmount
        info = kmount.get_namespace(root_mount)
        if info["mnt_ns"] is not None:
            title = "mount namespace {:#x}".format(info["mnt_ns"])
        else:
            title = "mount namespace of root mount {:#x}".format(root_mount)
        self.out.append(titlify(title))

        tasks = info["tasks"]
        if tasks:
            comm = kmount.get_sample_comm(tasks)
            self.quiet_info_add_out('root mount: {:#018x}, tasks: {:d} (e.g. "{:s}")'.format(root_mount, len(tasks), comm))
            if self.args.tasks:
                for task in tasks:
                    pid, comm = kmount.task_command.get_pid_comm(task)
                    self.out.append('  task: {:#018x} (pid: {:d}, comm: "{:s}")'.format(task, pid, comm))
        else:
            self.quiet_info_add_out("root mount: {:#018x}, tasks: 0".format(root_mount))

        if tree_root != root_mount:
            self.quiet_info_add_out("the tree starts at the mount of task->fs->root: {:#018x}".format(tree_root))

        legend = ["mount", "vfsmount", "mnt_root", "super_block", "fstype", "devname", "mount_point", "mnt_flags"]
        if self.args.verbose:
            legend += ["mnt_id", "peer_group", "mnt_master", "propagation"]
        rows = []
        tree, error = kmount.walk_tree(tree_root)
        for mount, mark in tree:
            mount_info = kmount.get_mount_info(mount, root, self.args.verbose)
            if mount_info is None:
                self.warn_add_out("Unreadable mount: {:#x}".format(mount))
                continue
            rows.append(self.make_row(mount_info, mark))
        if error is not None:
            self.err_add_out(error)
        widths = [max(len(row[i]) for row in [legend] + rows) for i in range(len(legend))]
        fmt = " ".join("{{:{:d}s}}".format(width) for width in widths)
        if not self.args.quiet:
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for row in rows:
            self.out.append(fmt.format(*row).rstrip())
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

        ret = self.initialize()
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret:
            return

        if args.meta:
            return

        targets, root, error = self.kmount.resolve_targets(args.pid, args.task, args.all)
        if error is not None:
            err(error)
            return

        if args.pid is None and args.task is None and len(self.kmount.namespaces) > len(targets):
            rest = len(self.kmount.namespaces) - len(targets)
            if rest == 1:
                self.quiet_info("1 more mount namespace exists; use --all")
            else:
                self.quiet_info("{:d} more mount namespaces exist; use --all".format(rest))

        self.out = []
        for i, (root_mount, tree_root) in enumerate(targets):
            if i > 0:
                self.out.append("")
            self.dump_namespace(root_mount, tree_root, root)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelNftablesCommand(GenericCommand, BufferingOutput):
    """Dump the nftables (netfilter) object graph."""

    _cmdline_ = "knft"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", nargs="?", type=AddressUtil.parse_address,
                        help="reverse-lookup: report an exact/containing known nftables object, or the nearest known object.")
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-R", "--no-rules", action="store_true", help="do not decode or render rules and expressions.")
    parser.add_argument("-E", "--no-elements", action="store_true", help="do not decode or render set elements.")
    parser.add_argument("-F", "--family", help="only show tables of this family (inet, ip, ip6, arp, bridge, netdev).")
    parser.add_argument("-T", "--table", metavar="NAME", help="only show tables with this name.")
    parser.add_argument("-k", "--kind", action="append", choices=["chain", "set", "object", "flowtable"],
                        help="only show this kind of table child. It can be specified multiple times.")
    parser.add_argument("-N", "--name", help="only show chains, sets, objects and flowtables with this name.")
    parser.add_argument("-H", "--handle", type=AddressUtil.parse_address,
                        help="only show the rule with this handle (implies `-k chain`).")
    parser.add_argument("--net", type=AddressUtil.parse_address,
                        help="only show the network namespace with this struct net address or ns inode number.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show object attributes, hooks and expression contents (mostly needs type information).")
    parser.add_argument("--meta", action="store_true", help="display discovery information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}                          # dump the whole nftables object graph",
        "{0:s} -R                       # dump the graph without rules and expressions",
        "{0:s} -E                       # dump the graph without set elements",
        "{0:s} -F inet -T filter -k set # show only the sets of the inet table `filter`",
        "{0:s} -T filter -N input -v    # show chain `input` with attributes, hook and expressions",
        "{0:s} -T filter -H 12 -v       # show rule handle 12 and its decoded expressions",
        "{0:s} --net 4026531840         # show only the network namespace net:[4026531840]",
        "{0:s} 0xffff888012345600       # find which nftables object owns this address",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Walks table -> chain -> rule -> expr and table -> set -> element / object / flowtable.",
        "The mainline location of the table list changed over time:",
        "",
        "  v3.13~v4.15 : net.nft.af_info -> nft_af_info.tables (one list per family)",
        "  v4.16~v5.12 : net.nft.tables (one list for every family)",
        "  v5.13~      : net_generic(net, nf_tables_net_id) -> nftables_pernet.tables",
        "",
        "nftables first appeared in mainline v3.13. Older kernels have no nftables object graph.",
        "",
        "+-nftables_pernet-+   +-nft_table---+   +-nft_chain--+   +-nft_rule_blob-+",
        "| tables          |-->| list        |   | blob_gen_0 |-->| size          |",
        "| ...             |   | chains      |-->| list       |   | data[]        |",
        "+-----------------+   | sets        |   | name       |   +-------+-------+",
        "                      | objects     |   +------------+           |  (one nft_rule_dp per rule)",
        "                      | flowtables  |                            v",
        "                      | name        |                     +-nft_rule_dp-+",
        "                      +-------------+                     | is_last     |",
        "                                                          | dlen,handle |",
        "                                                          | data[]      |--> +-nft_expr-+",
        "                                                          +-------------+    | ops      |--> type->name",
        "                                                                             +----------+",
        "",
        "On v4.16 and later, chains / sets / objects / flowtables hang off nft_table as four",
        "consecutive list_head fields; legacy tables have the lists available in that kernel release.",
        "Table discovery first validates this list topology and child->table back-references, then",
        "uses rule/expression decoding only for the actual chains instead of for every table candidate.",
        "",
        "Rule headers, blob fields, set extensions and backend layouts prefer kernel type information.",
        "Stripped targets use versioned layout fallbacks; --meta reports the selected source and offsets.",
        "Broken walks keep validated entries where possible and mark the output as partial.",
        "nftables names may be up to 255 bytes; identifier-like names are preferred only as a heuristic",
        "and are not a kernel validity rule. The datapath representation changed from linked nft_rule objects before",
        "v5.17 to a contiguous nft_rule_blob in mainline v5.17 and later; the control-plane rule list",
        "still exists on newer kernels, and both representations are understood where applicable.",
        "",
        "Filters are applied after the table list is discovered; only the selected chains and sets are",
        "decoded. With -v, the table handle/flags/genmask/owner come from the validated nft_table layout",
        "and the rule genmask/userdata from the rule header even on stripped kernels. The chain, base",
        "chain hook, set, object and flowtable attributes and the expression private data are printed",
        "only when type information (e.g., vmlinux and nf_tables.ko debug info) is loaded.",
    ])

    FAMILY_NAMES = {"inet": 1, "ip": 2, "ipv4": 2, "arp": 3, "netdev": 5, "bridge": 7, "ip6": 10, "ipv6": 10}

    TABLE_FLAGS = {0x1: "dormant", 0x2: "owner", 0x4: "persist"}
    CHAIN_FLAGS = {0x1: "base", 0x2: "hw-offload", 0x4: "binding"}
    SET_FLAGS = {
        0x1: "anonymous", 0x2: "constant", 0x4: "interval", 0x8: "map", 0x10: "timeout",
        0x20: "eval", 0x40: "object", 0x80: "concat", 0x100: "expr",
    }
    FLOWTABLE_FLAGS = {0x1: "hw-offload", 0x2: "counter"}
    SET_POLICIES = {0: "performance", 1: "memory"}
    CHAIN_POLICIES = {0: "drop", 1: "accept"}
    OBJECT_TYPES = {
        1: "counter", 2: "quota", 3: "ct helper", 4: "limit", 5: "connlimit", 6: "tunnel",
        7: "ct timeout", 8: "secmark", 9: "ct expectation", 10: "synproxy",
    }
    HOOK_NAMES = {
        None: ("prerouting", "input", "forward", "output", "postrouting", "ingress"),
        3: ("input", "output", "forward"),
        5: ("ingress", "egress"),
    }
    SET_UDATA = {
        0: "keybyteorder", 1: "databyteorder", 2: "merge_elements", 3: "key_typeof", 4: "data_typeof",
        5: "expr", 6: "data_interval", 7: "comment",
    }

    def table_selected(self, table):
        if self.family_filter is not None and table["family"] != self.family_filter:
            return False
        return self.args.table is None or table["name"] == self.args.table

    def kind_selected(self, kind):
        if self.args.handle is not None:
            return kind == "chains"
        if not self.args.kind:
            return True
        return kind[:-1] in self.args.kind

    def get_table_children(self, table, net):
        # Apply the child filters before any set element is decoded; rules are decoded only for
        # chains whose name matched.
        children = []
        for kind in ("chains", "sets", "objects", "flowtables"):
            if kind not in table["kinds"] or not self.kind_selected(kind):
                continue
            for entry in table["kinds"][kind]["entries"]:
                name = self.knft.entry_name(entry, kind, table=table["address"], net=net)
                if self.args.name is not None and name != self.args.name:
                    continue
                rules, status = None, None
                if kind == "chains" and not self.args.no_rules:
                    rules, status = self.knft.rules.chain_rules(entry, net)
                    if self.args.handle is not None and not any(rule["handle"] == self.args.handle for rule in rules or []):
                        continue
                children.append({
                    "kind": kind,
                    "address": entry,
                    "name": name,
                    "rules": rules,
                    "status": status,
                })
        return children

    def get_object_ranges(self, net, label, nftables):
        # Type information provides exact object ranges; stripped targets retain exact/nearest semantics.
        nodes = []
        for table in nftables["tables"]:
            if not self.table_selected(table):
                continue
            table_start, table_end = self.knft.table_range(table)
            nodes.append({
                "address": table_start, "end": table_end,
                "description": 'table "{:s}" ({:s})'.format(table["name"], label or "net {:#x}".format(net)),
            })
            for kind, child_list in table["kinds"].items():
                if not self.kind_selected(kind):
                    continue
                for entry in child_list["entries"]:
                    name = self.knft.entry_name(entry, kind, table=table["address"], net=net)
                    if self.args.name is not None and name != self.args.name:
                        continue
                    object_start, object_end = self.knft.entry_object_range(entry, kind)
                    nodes.append({
                        "address": object_start, "end": object_end,
                        "description": '{:s} "{:s}" in table "{:s}"'.format(kind[:-1], name, table["name"]),
                    })
                    if kind == "chains":
                        base_range = self.knft.rules.base_chain_range(entry)
                        if base_range is not None:
                            nodes.append({
                                "address": base_range[0], "end": base_range[1],
                                "description": 'base chain "{:s}" in table "{:s}"'.format(name, table["name"]),
                            })
                    if kind == "sets" and not self.args.no_elements:
                        info = self.knft.sets.parse_set(entry)
                        for element in info["elements"]:
                            key = "0x" + element["key"].hex()
                            nodes.append({
                                "address": element["address"], "end": element["end"],
                                "description": 'set element key={:s} in set "{:s}"'.format(key, name),
                            })
                    if kind != "chains" or self.args.no_rules:
                        continue

                    blob_range = self.knft.rules.chain_blob_range(entry, net)
                    if blob_range is not None:
                        nodes.append({
                            "address": blob_range[0], "end": blob_range[1],
                            "description": 'rule blob of chain "{:s}"'.format(name)
                        })
                    rules, status = self.knft.rules.chain_rules(entry, net)
                    if status and "control-plane" in status:
                        source = "control-plane "
                    else:
                        source = ""
                    for rule in rules or []:
                        if self.args.handle is not None and rule["handle"] != self.args.handle:
                            continue
                        nodes.append({
                            "address": rule["address"], "end": rule["end"],
                            "description": '{:s}rule handle={:d} in chain "{:s}"'.format(
                                source, rule["handle"], name)
                        })
                        for expr in rule["exprs"]:
                            nodes.append({
                                "address": expr["address"], "end": expr["end"],
                                "description": '{:s}expression "{:s}" in rule handle={:d} of chain "{:s}"'.format(
                                    source, expr["name"], rule["handle"], name)
                            })
        return nodes

    @staticmethod
    def flags_str(value, names):
        if value is None:
            return None
        parts, rest = GefUtil.flags_to_names(value, sorted(names.items()))
        if rest:
            parts.append("{:#x}".format(rest))
        result = "{:#x}".format(value)
        if parts:
            result += "({:s})".format(",".join(parts))
        return result

    @staticmethod
    def attrs_str(attrs):
        return " ".join("{:s}={}".format(key, value) for key, value in attrs if value is not None)

    def hook_name(self, family, hooknum):
        if hooknum is None:
            return None
        names = self.HOOK_NAMES.get(family, self.HOOK_NAMES[None])
        if 0 <= hooknum < len(names):
            return "{:s}({:d})".format(names[hooknum], hooknum)
        return str(hooknum)

    @staticmethod
    def udata_string(data, names=None):
        # libnftnl stores userdata as {u8 type, u8 len, value[len]} records; type 0 is a comment
        # except for sets.
        if names is None:
            names = {0: "comment"}
        items = []
        pos = 0
        while pos + 2 <= len(data):
            kind, length = data[pos], data[pos + 1]
            value = data[pos + 2:pos + 2 + length]
            if len(value) != length:
                break
            name = names.get(kind)
            if value.endswith(b"\0"):
                text = value[:-1]
            else:
                text = value
            if name == "comment" and text and all(0x20 <= char < 0x7f for char in text):
                items.append('comment="{:s}"'.format(text.decode()))
            elif name is not None and length == 4:
                items.append("{:s}={:d}".format(name, u32(value)))
            else:
                items.append("{:s}=0x{:s}".format(name or "udata[{:d}]".format(kind), value.hex()))
            pos += 2 + length
        if pos != len(data) or not items:
            return "udata=0x" + data.hex()
        return " ".join(items)

    def table_detail(self, table, nftables):
        attrs = self.knft.get_table_attrs(table, nftables)
        if attrs is None:
            return None
        text = self.attrs_str([
            ("handle", attrs["handle"]),
            ("flags", self.flags_str(attrs["flags"], self.TABLE_FLAGS)),
            ("genmask", attrs["genmask"]),
            ("nlpid", attrs["nlpid"]),
        ])
        if attrs["udata"]:
            text += " " + self.udata_string(attrs["udata"])
        return text

    def chain_detail(self, entry, family):
        attrs = self.knft.rules.get_chain_attrs(entry)
        if attrs is None:
            return []
        text = self.attrs_str([
            ("handle", attrs["handle"]),
            ("use", attrs["use"]),
            ("level", attrs["level"]),
            ("flags", self.flags_str(attrs["flags"], self.CHAIN_FLAGS)),
            ("bound", attrs["bound"]),
            ("genmask", attrs["genmask"]),
        ])
        if attrs["udata"]:
            text += " " + self.udata_string(attrs["udata"])
        lines = [text]

        hook = attrs["hook"]
        if hook is None:
            return lines
        text = self.attrs_str([
            ("type", hook["type"]),
            ("hook", self.hook_name(family, hook["hooknum"])),
            ("priority", hook["priority"]),
            ("policy", self.CHAIN_POLICIES.get(hook["policy"], hook["policy"])),
            ("base-chain", Color.colorify_hex(hook["base_chain"], "blue")),
        ])
        if hook["devices"]:
            text += " devices={:s}".format(",".join(hook["devices"]))
        lines.append("hook: " + text)
        return lines

    def set_detail(self, entry):
        attrs = self.knft.sets.get_set_attrs(entry)
        if attrs is None:
            return []
        if attrs["concat"] is not None:
            concat = ",".join(str(length) for length in attrs["concat"]) or None
        else:
            concat = None
        flag_text = self.flags_str(attrs["flags"], self.SET_FLAGS)
        if attrs["dtype"] is None:
            dtype_text = None
        else:
            dtype_text = "{:#x}".format(attrs["dtype"])
        text = self.attrs_str([
            ("handle", attrs["handle"]),
            ("flags", flag_text),
            ("ktype", attrs["ktype"]),
            ("klen", attrs["klen"]),
            ("dtype", dtype_text),
            ("dlen", attrs["dlen"]),
            ("objtype", attrs["objtype"]),
            ("policy", self.SET_POLICIES.get(attrs["policy"], attrs["policy"])),
            ("size", attrs["size"]),
            ("timeout", attrs["timeout"]),
            ("gc_int", attrs["gc_int"]),
            ("use", attrs["use"]),
            ("nelems", attrs["nelems"]),
            ("genmask", attrs["genmask"]),
            ("concat", concat),
        ])
        if attrs["udata"]:
            text += " " + self.udata_string(attrs["udata"], self.SET_UDATA)
        lines = [text]
        for expr in attrs["exprs"]:
            lines += self.expr_detail(expr)
        return lines

    def object_detail(self, entry):
        attrs = self.knft.get_object_attrs(entry)
        if attrs is None:
            return []
        text = self.attrs_str([
            ("handle", attrs["handle"]),
            ("type", self.OBJECT_TYPES.get(attrs["type"], attrs["type"])),
            ("use", attrs["use"]),
            ("genmask", attrs["genmask"]),
        ])
        if attrs["udata"]:
            text += " " + self.udata_string(attrs["udata"])
        return [text]

    def flowtable_detail(self, entry):
        attrs = self.knft.get_flowtable_attrs(entry)
        if attrs is None:
            return []
        text = self.attrs_str([
            ("handle", attrs["handle"]),
            ("use", attrs["use"]),
            ("flags", self.flags_str(attrs["flags"], self.FLOWTABLE_FLAGS)),
            ("genmask", attrs["genmask"]),
            ("hook", self.hook_name(5, attrs["hooknum"])),
            ("priority", attrs["priority"]),
        ])
        if attrs["devices"]:
            text += " devices={:s}".format(",".join(attrs["devices"]))
        return [text]

    def rule_detail(self, rule):
        attrs = self.knft.rules.get_rule_attrs(rule)
        if attrs is None:
            return None
        text = self.attrs_str([("genmask", attrs["genmask"])])
        if attrs["udata"]:
            text += " " + self.udata_string(attrs["udata"])
        return text

    def expr_detail(self, expr):
        if expr["end"] is None:
            return ["expr ? {:s}".format(Color.colorify_hex(expr["address"], "blue"))]
        size = expr["end"] - expr["address"]
        lines = ["expr {:s} {:s} size={:#x}".format(expr["name"], Color.colorify_hex(expr["address"], "blue"), size)]
        xt = expr["xt"]
        if xt is not None:
            info_text = "?"
            if xt["info"] is not None:
                info_text = "0x" + xt["info"].hex()
                if xt["size"] > len(xt["info"]):
                    info_text += "..."
            lines[0] += " {:s} {:s} rev={} size={:#x} info={:s}".format(
                xt["type"], xt["name"], xt["revision"], xt["size"], info_text)
            return lines
        if expr["value"] is None:
            return lines
        try:
            lines[0] += " {:s} {:s}".format(expr["type_name"].split()[1], expr["value"].format_string(
                pretty_structs=False, pretty_arrays=False, array_indexes=False))
        except gdb.error:
            return lines
        for nested in expr["nested"]:
            lines += ["  " + line for line in self.expr_detail(nested)]
        return lines

    def dump_meta(self, nets):
        for func, line in self.meta:
            func(line)
        for net, label in nets:
            nftables = self.knft.parse_tables(net)
            meta = self.knft.get_net_meta(net, label, nftables, elements=not self.args.no_elements)
            for func, line in Kernel.export_meta(self, meta):
                func(line)
        return

    def dump_table(self, table, prefix, children):
        for index, child in enumerate(children):
            kind = child["kind"]
            entry = child["address"]
            name = child["name"]
            rules = child["rules"]
            status = child["status"]
            entry_last = index == len(children) - 1
            if entry_last:
                connector = "└─ "
            else:
                connector = "├─ "
            if entry_last:
                extension = "   "
            else:
                extension = "│  "
            if kind == "chains":
                if rules is None:
                    rules_text = ""
                elif status and "limit" in status:
                    rules_text = " rules>={:d} [scan limit]".format(len(rules))
                else:
                    rules_text = " rules={:d}".format(len(rules))
                    if status and "broken" in status:
                        rules_text += " [corrupt]"
                if status and "control-plane" in status:
                    rules_text += " [control-plane; active datapath unavailable]"
                self.out.append(prefix + connector + "chain {:s} {:s}{:s}".format(
                    Color.colorify(name, "bold green"), Color.colorify_hex(entry, "blue"), rules_text))
                if self.args.handle is not None:
                    rules = [rule for rule in rules if rule["handle"] == self.args.handle]
                control = None
                if self.args.verbose:
                    for line in self.chain_detail(entry, table["family"]):
                        if rules:
                            self.out.append(prefix + extension + "│  " + line)
                        else:
                            self.out.append(prefix + extension + "   " + line)
                    if rules:
                        control = self.knft.rules.control_rules(entry) or {}
                for rule_index, rule in enumerate(rules or []):
                    names = [expr["name"] for expr in rule["exprs"]]
                    rule_last = rule_index == len(rules) - 1
                    if rule_last:
                        rule_connector = "└─ "
                    else:
                        rule_connector = "├─ "
                    if names:
                        suffix = " [{:s}]".format(", ".join(names))
                    else:
                        suffix = ""
                    self.out.append(prefix + extension + rule_connector + "rule handle={:d}".format(rule["handle"]) + suffix)
                    if control is None:
                        continue
                    detail_lines = []
                    if rule["handle"] in control:
                        text = self.rule_detail(control[rule["handle"]])
                        if text:
                            detail_lines.append(text)
                    for expr in rule["exprs"]:
                        expr_info = self.knft.rules.get_expr_info(expr["address"], expr["end"], expr["name"])
                        detail_lines += self.expr_detail(expr_info)
                    for line in detail_lines:
                        if rule_last:
                            self.out.append(prefix + extension + "   " + "   " + line)
                        else:
                            self.out.append(prefix + extension + "│  " + "   " + line)
            elif kind == "sets":
                info = self.knft.sets.parse_set(entry, elements=not self.args.no_elements)
                expected = info["nelems"]
                count = len(info["elements"])
                if info["status"] == "disabled":
                    element_text = ""
                elif expected is not None and expected != count:
                    element_text = " elements={:d}/{:d}".format(count, expected)
                else:
                    element_text = " elements={:d}".format(count)
                if info["status"] not in ("ok", "empty", "disabled"):
                    element_text += " [{:s}]".format(info["status"])
                if info["backend"]:
                    backend_text = " type={:s}".format(info["backend"])
                else:
                    backend_text = ""
                self.out.append(prefix + connector + "set {:s} {:s}{:s}{:s}".format(
                    Color.colorify(name, "bold green"), Color.colorify_hex(entry, "blue"), backend_text, element_text))
                if self.args.verbose:
                    for line in self.set_detail(entry):
                        if info["elements"]:
                            self.out.append(prefix + extension + "│  " + line)
                        else:
                            self.out.append(prefix + extension + "   " + line)
                for element_index, element in enumerate(info["elements"]):
                    element_last = element_index == len(info["elements"]) - 1
                    if element_last:
                        element_conn = "└─ "
                    else:
                        element_conn = "├─ "
                    key = "0x" + element["key"].hex()
                    if element["key_end"] is not None:
                        key += "-0x" + element["key_end"].hex()
                    suffix = ""
                    if element["data"] is not None:
                        suffix += " data=0x" + element["data"].hex()
                    if element["flags"] is not None and element["flags"] & 1:
                        suffix += " [interval-end]"
                    self.out.append(prefix + extension + element_conn + "element {:s} key={:s}{:s}".format(
                        Color.colorify_hex(element["address"], "blue"), key, suffix))
            else:
                self.out.append(prefix + connector + "{:s} {:s} {:s}".format(
                    kind[:-1], Color.colorify(name, "bold green"), Color.colorify_hex(entry, "blue")))
                if self.args.verbose:
                    if kind == "objects":
                        detail_lines = self.object_detail(entry)
                    elif kind == "flowtables":
                        detail_lines = self.flowtable_detail(entry)
                    else:
                        detail_lines = []
                    for line in detail_lines:
                        self.out.append(prefix + extension + "   " + line)
        return

    def dump_net(self, net, label, nftables):
        header = "net {:s}".format(Color.colorify_hex(net, "blue"))
        if label:
            header += " ({:s})".format(label)
        if self.args.verbose:
            inum = self.knft.net_inum(net)
            if inum is not None:
                header += " inum={:d}".format(inum)

        selected = []
        for table in nftables["tables"]:
            if not self.table_selected(table):
                continue
            children = self.get_table_children(table, net)
            if self.child_filter and not children:
                continue
            selected.append((table, children))
        if not selected:
            return

        self.out.append(header)
        for table_index, (table, children) in enumerate(selected):
            table_last = table_index == len(selected) - 1
            if table_last:
                table_connector = "└─ "
            else:
                table_connector = "├─ "
            if table_last:
                text = "  "
            else:
                text = "│ "
            meta = []
            if table["family"] is not None:
                meta.append(KernelNftables.FAMILIES.get(table["family"], "family{:d}".format(table["family"])))
            if table["use"] is not None:
                meta.append("use={:d}".format(table["use"]))
            if meta:
                suffix = " [{:s}]".format(" ".join(meta))
            else:
                suffix = ""
            self.out.append("{:s}table {:s} {:s}".format(
                table_connector, Color.colorify(table["name"], "bold"), Color.colorify_hex(table["address"], "blue")) + suffix)
            if self.args.verbose:
                detail = self.table_detail(table, nftables)
                if detail:
                    if children:
                        self.out.append(text + "│  " + detail)
                    else:
                        self.out.append(text + "   " + detail)
            self.dump_table(table, text, children)
        return

    def dump_reverse_lookup(self, addr, all_nodes):
        exact = [node for node in all_nodes if node["address"] == addr]
        if exact:
            for node in exact:
                self.out.append("{:s} is {:s}".format(Color.colorify_hex(addr, "blue"), node["description"]))
            return

        containing = [node for node in all_nodes if node["end"] is not None and node["address"] <= addr < node["end"]]
        if containing:
            node = max(containing, key=lambda node: node["address"])
            start, desc = node["address"], node["description"]
            self.out.append("{:s} is +{:#x} into {:s} ({:s})".format(
                Color.colorify_hex(addr, "blue"), addr - start, desc, Color.colorify_hex(start, "blue")))
            return

        below = [node for node in all_nodes if node["address"] <= addr]
        if not below:
            self.err_add_out("{:#x} does not match any known nftables object".format(addr))
            return
        node = max(below, key=lambda node: node["address"])
        start, desc = node["address"], node["description"]
        self.out.append("{:s}: nearest known nftables object below is {:s} at {:s} (+{:#x})".format(
            Color.colorify_hex(addr, "blue"), desc, Color.colorify_hex(start, "blue"), addr - start,
        ))
        return

    def dump(self, nets):
        all_nodes = []
        for net, label in nets:
            nftables = self.knft.parse_tables(net)
            if nftables is None or not nftables["tables"]:
                continue
            if self.args.address is None:
                self.dump_net(net, label, nftables)
            else:
                all_nodes += self.get_object_ranges(net, label, nftables)

        if self.args.address is not None:
            self.dump_reverse_lookup(self.args.address, all_nodes)
        elif self.out:
            return
        elif self.family_filter is not None or self.args.table is not None or self.child_filter:
            self.warn_add_out("No nftables object matched the filter")
        else:
            self.warn_add_out("No nftables tables found (is CONFIG_NF_TABLES enabled and any table created?)")
            if self.knft.kversion < "3.13":
                self.warn_add_out("This kernel predates nftables, which first appeared in mainline v3.13")
        return

    def setup(self, args):
        self.args = args
        self.family_filter = None
        if args.family is not None:
            self.family_filter = self.FAMILY_NAMES.get(args.family.lower())
            if self.family_filter is None:
                err("Unknown family: {:s} (choose from {:s})".format(args.family, ", ".join(self.FAMILY_NAMES)))
                return
        if args.handle is not None:
            args.no_rules = False
        self.child_filter = bool(args.kind) or args.name is not None or args.handle is not None
        return True

    def initialize(self):
        self.knft = Kernel.nftables()
        ret = self.knft.initialize()
        self.meta = Kernel.export_meta(self, self.knft.meta)
        return ret

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if not self.setup(args):
            return
        self.quiet_info("Wait for memory scan")

        ret = self.initialize()
        if not ret:
            for func, line in self.meta:
                func(line)
            return

        nets = self.knft.nets
        if args.net is not None:
            nets = [(net, label) for net, label in nets if net == args.net or self.knft.net_inum(net) == args.net]
            if not nets:
                err("Could not find the network namespace {:#x} ({:d})".format(args.net, args.net))
                return
        if args.verbose and GefUtil.cached_lookup_type("struct nft_chain") is None:
            self.quiet_info(
                "No nftables type information; chain/set/object/flowtable attributes and expression contents are omitted"
            )

        self.out = []
        if args.meta:
            self.dump_meta(nets)
        else:
            self.dump(nets)
        if self.knft.partial_reasons:
            self.warn_add_out("Partial result: {:s}".format(", ".join(sorted(self.knft.partial_reasons))))
        self.print_output(check_terminal_size=not args.meta)
        return




@register_command
class KernelPathCommand(GenericCommand, BufferingOutput):
    """Reconstruct the pathname of a dentry, path, file or mount."""

    _cmdline_ = "kpath"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of struct dentry, path, file, mount or vfsmount.")
    parser.add_argument("-t", "--type", choices=["auto", "dentry", "path", "file", "mount", "vfsmount"],
                        default="auto", help="the type of ADDRESS. (default: %(default)s)")
    parser.add_argument("-p", "--pid", type=int, help="resolve the path as the task of this pid sees it.")
    parser.add_argument("-T", "--task", type=AddressUtil.parse_address, help="resolve the path as this task_struct sees it.")
    parser.add_argument("-a", "--all", action="store_true", help="print every mount the dentry is reachable through.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff888003b0a000",
        "{0:s} --pid 1 0xffff888003b0a000",
        "{0:s} --all 0xffff888003b0a000",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "- Without `--pid/--task`, paths are resolved to the mount-namespace root.",
        "  With either option, resolution stops at `task->fs->root`; `outside-root` means the target lies outside it.",
        "- A bare dentry has no mount information. If multiple mounts match, `ambiguous` is shown; use `--all` to list them.",
        "- The target mount namespace is searched first, then other namespaces reachable through scanned tasks.",
        "  `no-mount` means no matching reachable mount was found, which is normal for pseudo-filesystems or unmounted mounts.",
        "- Only a bare dentry and `--pid/--task` need the task list. The other types are resolved from the object alone.",
        "",
        "Simplified path structure:",
        "",
        "+-file-----------+     +-path----+",
        "| ...            |     | mnt     |--+",
        "| f_path         |---->| dentry  |--|--+",
        "| ...            |     +---------+  |  |",
        "+----------------+                  |  |",
        "                                    |  |",
        "    +-------------------------------+  |",
        "    |                                  |",
        "    v                                  v",
        "+-mount----------+<-+     +----------->+-dentry-----+",
        "| mnt_hash       |  |     |            | ...        |",
        "| mnt_parent     |--+     |            | d_parent   |-->dentry",
        "| mnt_mountpoint |--------+            | ...        |",
        "| mnt (vfsmount) |                     | d_name     |",
        '|   mnt_root     |-------------------->|   name     |-->"foo"',
        "|   mnt_sb       |-->super_block       | d_inode    |-->inode",
        "| ...            |                     | d_iname    |",
        "| mnt_mounts     |--+                  +------------+",
        "| mnt_child      |  |",
        "+----------------+  +-->child mounts",
    ])

    def initialize(self):
        self.meta = []
        self.task_command = None
        self.task_tried = False
        self.task_ready = None

        kversion = Kernel.version()
        if kversion is None:
            self.meta.append((self.quiet_err, "Could not find Linux kernel"))
            return None

        self.kpath = Kernel.path()
        self.kmount = Kernel.mount()
        ret, self.task_command, meta = self.kpath.bootstrap(
            kversion, self.args.type, self.args.address, threads=self.args.pid is not None,
        )
        self.meta.extend(Kernel.export_meta(self, meta))
        if not ret:
            return None

        if self.args.meta:
            self.initialize_tasks()
        return True

    def initialize_tasks(self):
        """Resolve what walking the tasks needs. Only a bare dentry and --pid/--task need it."""
        if self.task_tried:
            return self.task_ready
        self.task_tried = True

        self.task_ready = self.kmount.initialize_task_roots(self.task_command, threads=self.args.pid is not None)
        self.meta.extend(Kernel.export_meta(self, self.kmount.meta))
        return self.task_ready

    def resolve_root(self):
        """Return (ok, root, task). `root` is None when the path must be resolved absolutely."""
        args = self.args
        if args.pid is None and args.task is None:
            return True, None, None

        n = len(self.meta)
        if not self.initialize_tasks():
            for func, line in self.meta[n:]:
                func(line)
            err("Could not resolve task_struct->fs->root, which --pid/--task needs")
            return False, None, None

        root, task, error = self.kmount.find_task_root(args.pid, args.task, safe=True)
        if error is not None:
            err(error)
            return False, None, None
        return True, root, task

    def resolve_targets(self, address, kind, task_root=None):
        if kind in ("path", "file", "mount", "vfsmount"):
            # an explicit type is trusted even if the parent of the dentry is unreadable, which the walk reports
            return self.kpath.resolve_object(address, kind, strict=self.args.type == "auto")

        try:
            if not self.initialize_tasks():
                return []
            return self.kmount.find_mounts_for_dentry(address, task_root)
        except (gdb.MemoryError, OverflowError, RuntimeError):
            return []

    def dump(self, targets, root):
        kpath = self.kpath

        if not self.args.quiet:
            fmt = "{:18s} {:18s} {:18s} {:12s} {:s}"
            legend = ["dentry", "mount", "vfsmount", "status", "path"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for vfsmnt, dentry in targets:
            path_info = kpath.prepend_path(dentry, vfsmnt, root)
            status = path_info.status
            if len(targets) > 1 and status == "normal":
                status = "ambiguous"
            path = kpath.decorate_path(path_info, dentry) or "???"
            if kpath.is_unlinked(dentry):
                path += " (deleted)"
            self.out.append(
                "{:#018x} {:#018x} {:#018x} {:12s} {:s}".format(dentry, vfsmnt - kpath.offset_mount_mnt, vfsmnt, status, path)
            )
            if not self.args.all and len(targets) > 1:
                if len(targets) == 2:
                    self.quiet_info_add_out("1 more mount can reach this dentry; use --all")
                else:
                    self.quiet_info_add_out("{:d} more mounts can reach this dentry; use --all".format(len(targets) - 1))
                break
        return

    def dump_without_mount(self, dentry):
        if not self.args.quiet:
            fmt = "{:18s} {:18s} {:18s} {:12s} {:s}"
            legend = ["dentry", "mount", "vfsmount", "status", "path"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        path_info = self.kpath.get_dentry_path_info(dentry)
        path = self.kpath.decorate_path(path_info, dentry) or "???"
        if self.kpath.is_unlinked(dentry):
            path += " (deleted)"
        self.out.append("{:#018x} {:18s} {:18s} {:12s} {:s}".format(dentry, "-", "-", path_info.status, path))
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

        ret = self.initialize()
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret:
            return

        if args.meta:
            return

        if not is_valid_addr(args.address):
            err("Unreadable address: {:#x}".format(args.address))
            return

        ok, root, _task = self.resolve_root()
        if not ok:
            return

        kind = args.type
        if kind == "auto":
            kind = self.kpath.detect_object_type(args.address)
            if kind is None:
                err("Could not tell what {:#x} points to; specify it with --type".format(args.address))
                return
        self.quiet_info("Interpreted ADDRESS as struct {:s}".format(kind))

        targets = self.resolve_targets(args.address, kind, root)

        self.out = []
        if not targets:
            if kind == "dentry":
                if not self.task_ready:
                    self.quiet_warn("Could not walk the tasks, so no mount was searched (see --meta)")
                else:
                    self.quiet_warn("Could not find a mount holding this dentry")
                self.dump_without_mount(args.address)
            else:
                err("Could not interpret {:#x} as struct {:s}".format(args.address, kind))
                return
        else:
            self.dump(targets, root)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelRefsCommand(GenericCommand, BufferingOutput):
    """Search the kernel pointers that reference the specified address."""

    _cmdline_ = "krefs"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    @staticmethod
    def parse_range(text):
        """Parse `START-END` or `START+SIZE` into (start, size)."""
        for sep in ("-", "+"):
            lhs, found, rhs = text.partition(sep)
            if not found:
                continue
            start = AddressUtil.parse_address(lhs)
            value = AddressUtil.parse_address(rhs)
            if sep == "-":
                size = value - start
            else:
                size = value
            if size <= 0:
                raise ValueError("empty range: {:s}".format(text))
            return start, size
        raise ValueError("invalid range: {:s}".format(text))

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address which the found pointers refer to.")
    parser.add_argument("-d", "--data", action="store_true",
                        help="scan the static data of the kernel image. (default if no area is given)")
    parser.add_argument("-p", "--percpu", action="store_true", help="scan the per-cpu areas.")
    parser.add_argument("-c", "--cache", action="append", default=[], help="scan the slab pages of this kmem_cache.")
    parser.add_argument("-o", "--object", action="append", type=AddressUtil.parse_address, default=[],
                        help="scan the slab object that contains this address. (e.g., a task_struct)")
    parser.add_argument("-r", "--range", action="append", type=parse_range.__func__, default=[],
                        help="scan this address range. (START-END or START+SIZE)")
    parser.add_argument("-M", "--kernel-writable", "--physmap", dest="physmap", action="store_true",
                        help="scan every writable kernel mapping. (--physmap is a legacy alias; very slow)")
    parser.add_argument("-t", "--tolerance", type=AddressUtil.parse_address, default=0,
                        help="also report the pointers into [ADDRESS, ADDRESS+TOLERANCE].")
    parser.add_argument("-l", "--limit", type=lambda x: int(x, 0), default=0x100,
                        help="stop after this many hits. 0 means unlimited. (default: %(default)s)")
    parser.add_argument("--no-owner", action="store_true", help="do not resolve the owner of each hit.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff888012345600                        # scan the static data of the kernel image",
        "{0:s} -p 0xffff888012345600                     # scan the per-cpu areas too",
        "{0:s} -c filp 0xffff888012345600                # scan the slab pages of the filp cache", # codespell:ignore
        "{0:s} -o 0xffff888045670000 0xffff888012345600  # scan one slab object (e.g. a task_struct)",
        "{0:s} -r 0xffff888012340000+0x1000 0xffff888012345600",
        "{0:s} -t 0x100 0xffff888012345600               # also catch the interior pointers",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "- Full-memory scans are too slow over a gdb stub, so the default search is limited to kernel static data,",
        "  where global object references commonly live.",
        "- Hits are annotated with their likely context: the preceding kallsyms symbol, per-cpu variable and CPU,",
        "  or slab cache and object boundary. Kallsyms ownership is only a heuristic.",
        "- Only pointer-size-aligned raw pointers are found; encoded, tagged, XORed, mangled, or unaligned pointers are missed.",
        "- `-c` scans the slab pages reachable from the per-cpu and per-node lists and the sheaves.",
        "  SLUB links no full slab without CONFIG_SLUB_DEBUG, and SLOB has no slab page owned by a cache.",
        "- Overlapping virtual ranges are scanned once. Physical aliases are reported at each virtual address.",
        "- The slab cache of a hit is resolved on x86 and ARM only.",
        "- Use `kobj ADDRESS` to identify the referenced object.",
    ])

    def get_image_symbols(self):
        """Return the kallsyms entries as a sorted ([addr, ...], [name, ...])."""
        if self.image_symbols is not None:
            return self.image_symbols
        ret = Ksym.get_kallsyms()
        if ret is None:
            self.image_symbols = [], []
            return self.image_symbols
        kallsyms, _kallsyms_map = ret
        entries = sorted({(a, n) for a, n, _typ in kallsyms})
        self.image_symbols = [a for a, _n in entries], [n for _a, n in entries]
        return self.image_symbols

    def lookup_image_symbol(self, addr):
        """Return the nearest preceding kallsyms symbol as `name+0x..`, or ''."""
        addrs, names = self.get_image_symbols()
        if not addrs:
            return ""
        i = bisect.bisect_right(addrs, addr) - 1
        if i < 0:
            return ""
        sym_addr, name = addrs[i], names[i]
        if addr == sym_addr:
            return name
        # a kernel without CONFIG_KALLSYMS_ALL has no data symbol at all, so the nearest
        # preceding one can be megabytes away and means nothing
        if addr - sym_addr > 0x20000:
            return ""
        return "{:s}+{:#x}".format(name, addr - sym_addr)

    def collect_cache_ranges(self, name):
        """Return the slab page ranges of the kmem_cache `name`."""
        pagesize = Kernel.slab_page_size()
        allocator, kmem_caches = Kernel.get_slab_caches([name])
        if kmem_caches is None:
            self.err_add_out("Could not parse the kmem_caches (allocator: {!s})".format(allocator))
            return []
        if not kmem_caches:
            self.err_add_out("The cache `{:s}` was not found".format(name))
            return []
        if allocator == "SLOB":
            self.err_add_out("SLOB has no slab page owned by a kmem_cache")
            return []

        kmem_cache = kmem_caches[0]
        pages = []
        if allocator == "SLUB":
            pages = [(p.get("virt_addr"), p.get("num_pages")) for p, _ in KernelSlub.get_cache_pages(kmem_cache)]
            # v6.18~: a sheaf holds freed objects whose slab no list may reach
            for chunk in KernelSlub.get_sheaf_objects(kmem_cache):
                if not isinstance(chunk, int) or not chunk:
                    continue
                if any(vaddr and num_pages and vaddr <= chunk < vaddr + num_pages * pagesize for vaddr, num_pages in pages):
                    continue
                obj = Kernel.get_slab_object(chunk)
                if obj and obj["name"] == name:
                    pages.append((obj["base"], obj["num_pages"]))
                else:
                    pages.append((chunk & -pagesize, 1))
        elif allocator == "SLUB_TINY":
            pages = [(p.get("virt_addr"), p.get("num_pages")) for p in KernelSlubTiny.get_cache_pages(kmem_cache)]
        elif allocator == "SLAB":
            pages = [(p.get("s_mem_base"), kmem_cache["pagesperslab"]) for p in KernelSlab.get_cache_pages(kmem_cache)]

        seen = set()
        for vaddr, num_pages in pages:
            if vaddr and num_pages and 0 < num_pages <= 0x1000:
                seen.update(range(vaddr, vaddr + num_pages * pagesize, pagesize))
        ranges = []
        for vaddr in sorted(seen):
            if ranges and ranges[-1][0] + ranges[-1][1] == vaddr:
                ranges[-1] = (ranges[-1][0], ranges[-1][1] + pagesize, ranges[-1][2])
            else:
                ranges.append((vaddr, pagesize, "slab:{:s}".format(name)))
        if not ranges:
            self.err_add_out("No slab page was found for the cache `{:s}`".format(name))
        return ranges

    def collect_object_range(self, addr):
        """Return the range of the slab object that contains `addr`."""
        obj = Kernel.get_slab_object(addr)
        if obj is None or obj["object_base"] is None:
            self.err_add_out("{:#x} is not in a slab object".format(addr))
            return []
        return [(obj["object_base"], obj["chunk_size"], "object:{:s}".format(obj["name"]))]

    def collect_physmap_ranges(self):
        """Return every writable kernel mapping."""
        klayout = Kernel.layout()
        if not klayout.maps:
            self.err_add_out("Could not resolve the kernel memory map")
            return []
        ranges = []
        for entry in klayout.maps:
            if not entry.is_writable():
                continue
            ranges.append((entry.vstart, entry.vsize, "mapped"))
        return ranges

    def collect_ranges(self):
        """Return the [(start, size, label), ...] to scan."""
        args = self.args
        ranges = []

        if args.data or not (args.percpu or args.cache or args.object or args.range or args.physmap):
            klayout = Kernel.layout()
            found = False
            if klayout.ro_base and klayout.ro_size:
                ranges.append((klayout.ro_base, klayout.ro_size, "kernel .rodata"))
                found = True
            if klayout.rw_base and klayout.rw_size:
                ranges.append((klayout.rw_base, klayout.rw_size, "kernel .data/.bss"))
                found = True
            if not found:
                self.err_add_out("Could not resolve the kernel memory map")

        if args.percpu:
            units = Kernel.per_cpu().unit_ranges()
            for cpu, (start, end) in enumerate(units):
                ranges.append((start, end - start, "per-cpu cpu{:d}".format(cpu)))
            if not units:
                self.err_add_out("Could not resolve the per-cpu areas")

        for name in args.cache:
            ranges += self.collect_cache_ranges(name)

        for addr in args.object:
            ranges += self.collect_object_range(addr)

        for start, size in args.range:
            ranges.append((start, size, "user range"))

        if args.physmap:
            ranges += self.collect_physmap_ranges()

        unique_ranges = []
        for start, size, label in ranges:
            fragments = [(start, start + size)]
            for previous_range in unique_ranges:
                previous = previous_range[0]
                previous_end = previous + previous_range[1]
                remaining = []
                for first, last in fragments:
                    if last <= previous or previous_end <= first:
                        remaining.append((first, last))
                    else:
                        if first < previous:
                            remaining.append((first, previous))
                        if previous_end < last:
                            remaining.append((previous_end, last))
                fragments = remaining
                if not fragments:
                    break
            unique_ranges.extend((first, last - first, label) for first, last in fragments)
        return unique_ranges

    def scan_block(self, addr, data, label):
        """Yield the pointers inside `data` that hit the target."""
        ptrsize = runtime.current_arch.ptrsize
        for i, value in enumerate(slice_unpack(data, ptrsize)):
            if self.lo <= value <= self.hi:
                yield addr + i * ptrsize, value, label
        return

    def scan_range(self, start, size, label, bar):
        """Yield (location, value, label) of the pointers inside [start, start+size)."""
        ptrsize = runtime.current_arch.ptrsize
        page = get_pagesize()
        if start % ptrsize:
            pos = align(start, ptrsize)
        else:
            pos = start
        end = start + size
        while pos < end:
            n = min(0x10000, end - pos)
            n -= n % ptrsize
            if n <= 0:
                break
            data = read_memory(pos, n, safe=True)
            if data is None:
                # A range may begin in the middle of a page.  Bound each retry at
                # the next page boundary; otherwise an unreadable following page
                # makes us discard the readable tail of the current one as well.
                sub = pos
                block_end = pos + n
                while sub < block_end:
                    next_page = (sub & ~(page - 1)) + page
                    m = min(next_page - sub, block_end - sub)
                    m -= m % ptrsize
                    if m > 0:
                        data = read_memory(sub, m, safe=True)
                        if data is not None:
                            yield from self.scan_block(sub, data, label)
                    sub = next_page
                bar.update(n)
                pos += n
                continue
            yield from self.scan_block(pos, data, label)
            bar.update(n)
            pos += n
        return

    def resolve_owner(self, addr):
        """Return a short description of what holds the pointer at `addr`."""
        if self.args.no_owner:
            return ""

        image = KernelAddressHeuristicFinderUtil.get_kernel_image_range()
        if image and image[0] <= addr < image[1]:
            name = self.lookup_image_symbol(addr)
            if name:
                return "<{:s}>".format(name)
            return ""

        pc = Kernel.per_cpu()
        ret = pc.resolve(addr)
        if ret is not None:
            cpu, _static_addr, sym = ret
            if sym is None:
                return "cpu{:d} (dynamic per-cpu)".format(cpu)
            return "cpu{:d} <{:s}+{:#x}>".format(cpu, sym[0], sym[1])

        obj = Kernel.get_slab_object(addr)
        if obj is not None:
            if obj["object_base"] is None:
                return "cache: {:s}".format(obj["name"])
            return "cache: {:s}  object: {:#x}+{:#x}".format(obj["name"], obj["object_base"], obj["offset"])
        return ""

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        if args.tolerance < 0:
            err("The tolerance must not be negative")
            return

        self.image_symbols = None
        self.lo = args.address
        self.hi = args.address + args.tolerance
        self.out = []
        # resolving the kernel version and the scan areas already takes a while
        self.quiet_info("Wait for memory scan")

        if Kernel.version() is None:
            err("Could not find Linux kernel")
            return

        ranges = self.collect_ranges()
        if not ranges:
            self.print_output()
            return

        total = sum(size for _start, size, _label in ranges)
        if args.tolerance:
            self.quiet_info_add_out("Target: {:#x}{:s}".format(args.address, "-{:#x}".format(self.hi)))
        else:
            self.quiet_info_add_out("Target: {:#x}{:s}".format(args.address, ""))
        for start, size, label in ranges:
            self.quiet_info_add_out("Scan area: {:<18s} {:#x}-{:#x}".format(label, start, start + size))

        hits = []
        truncated = False
        bar = ProgressBar(total=total, disable=args.quiet)
        try:
            for start, size, label in ranges:
                for hit in self.scan_range(start, size, label, bar):
                    if args.limit and len(hits) >= args.limit:
                        truncated = True
                        break
                    hits.append(hit)
                if truncated:
                    break
        finally:
            bar.close()

        if not hits:
            self.info_add_out("No reference was found")
            self.print_output(check_terminal_size=True)
            return

        if truncated:
            truncation = " (truncated by --limit)"
        else:
            truncation = ""
        self.quiet_info_add_out("Number of references: {:d}{:s}".format(len(hits), truncation))
        for addr, value, label in hits:
            owner = self.resolve_owner(addr)
            line = "{:s} -> {:s}  [{:s}]".format(AddressUtil.format_address(addr), AddressUtil.format_address(value), label)
            if owner:
                line += "  " + owner
            self.out.append(line)

        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelSkbCommand(GenericCommand, BufferingOutput):
    """Parse a single sk_buff and show its buffer layout, refcount and fragment information."""

    _cmdline_ = "kskb"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("skb", metavar="SKB_ADDR", nargs="?", type=AddressUtil.parse_address,
                        help="a `struct sk_buff` address.")
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-d", "--dump", action="store_true",
                        help="hexdump the first 64 bytes of the linear packet data.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff888012345000",
        "{0:s} -d 0xffff888012345000",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified sk_buff structure:",
        "",
        "+-sk_buff----+",
        "| next, prev |  list linkage (rbnode/list in a union)",
        "| ...        |",
        "| len        |  total length (headlen + data_len)",
        "| data_len   |  bytes held in fragments (nonlinear)",
        "| ...        |",
        "| tail       |  offset of the end of packet data",
        "| end        |  offset of skb_shared_info",
        "| head       |  start of the allocated buffer",
        "| data       |  start of packet data",
        "| truesize   |",
        "| users      |  refcount",
        "| ...        |",
        "+------------+",
        "",
        "head       data          head+tail  head+end",
        "|          |             |          |",
        "v          v             v          v",
        "+----------+-------------+----------+-----------------+",
        "| headroom | packet data | tailroom | skb_shared_info |",
        "+----------+-------------+----------+-----------------+",
        "|<------- tail --------->|          |",
        "|<--------------- end ------------->|",
        "",
        "skb_shared_info (at head + end) holds nr_frags, frag_list, frags[] ...",
        "On 64-bit, tail/end are u32 offsets from head; on 32-bit they are absolute pointers.",
        "The offsets are taken from the debug information if available, otherwise probed from the memory.",
        "frags[] is decoded only with the debug information.",
        "truesize is an accounting value (e.g., 2 for a local TCP pure ACK), not the buffer size.",
    ])

    def dump_frags(self, shinfo, nr_frags):
        for item in self.kskb.get_frags(shinfo, nr_frags):
            i = item["index"]
            if "error" in item:
                self.out.append("    frags[{:d}]: ??? (unreadable)".format(i))
                continue
            page, offset, size, virt = item["page"], item["offset"], item["size"], item["virt"]
            out = "    frags[{:d}]: page: {:#x}, ".format(i, page)
            if virt:
                out += "(virt: {:#x}), ".format(virt)
            out += "offset: {:#x}, size: {:#x}".format(offset, size)
            self.out.append(out)
        return

    def dump_shared_info(self, head, end, source_skb):
        shinfo = head + end
        self.out.append("  skb_shared_info: {:#018x}".format(shinfo))
        layout = self.kskb.resolve_shared_info_layout(shinfo, trust_dwarf=source_skb == "DWARF")
        if layout is None:
            self.out.append("    nr_frags: ??? (layout could not be resolved)")
            return
        nr_frags, frag_list, nr_offset, max_frags, source = layout
        if max_frags is None:
            limit = ""
        else:
            # the older kernels (e.g., v6.1) have no CONFIG_MAX_SKB_FRAGS, so the macro name is used
            limit = ", MAX_SKB_FRAGS={:d}".format(max_frags)
        self.out.append("    nr_frags: {:d}  (offset +{:#x}, {:s}{:s})".format(
            nr_frags, nr_offset, source, limit,
        ))
        if source == "DWARF" and nr_frags > max_frags:
            self.out.append("    [!] nr_frags exceeds the size of frags[] (broken or freed?)")
        elif source == "DWARF":
            self.dump_frags(shinfo, nr_frags)
        if frag_list == 0:
            self.out.append("    frag_list: (none)")
        elif is_valid_addr(frag_list):
            self.out.append("    frag_list: {:#018x}".format(frag_list))
        else:
            self.out.append("    frag_list: {:#018x} (invalid)".format(frag_list))
        return

    def dump_skb(self, skb, layout):
        info = self.kskb.get_skb(skb, layout)
        head = layout["head_value"]
        data = layout["data_value"]
        tail = layout["tail_value"]
        end = layout["end_value"]

        self.out.append("sk_buff: {:#018x}".format(skb))
        # next / prev (list linkage at offset 0)
        nxt, prv = info["next"], info["prev"]
        self.out.append("  next: {:#018x}  prev: {:#018x}".format(nxt, prv))
        self.out.append("  head: {:#018x}".format(head))
        self.out.append("  data: {:#018x}  (headroom: {:#x})".format(data, data - head))
        if layout["tail_is_offset"]:
            self.out.append("  tail: {:#x}  (-> {:#018x})".format(tail, head + tail))
            self.out.append("  end:  {:#x}  (-> {:#018x})".format(end, head + end))
        else:
            # the pointers of 32-bit are held as the offsets from head by read_layout()
            self.out.append("  tail: {:#018x}  (head+{:#x})".format(head + tail, tail))
            self.out.append("  end:  {:#018x}  (head+{:#x})".format(head + end, end))

        # headlen from the buffer geometry (skb->len - skb->data_len)
        headlen = tail - (data - head)
        len_v, data_len = info["len"], info["data_len"]
        if len_v is not None:
            self.out.append("  len: {:#x} ({:d})  data_len: {:#x}  (headlen: {:#x})".format(
                len_v, len_v, data_len, headlen))
            if len_v - data_len != headlen:
                self.out.append("  [!] len - data_len does not match tail - (data - head)")
        else:
            self.out.append("  headlen (tail - data): {:#x} ({:d})".format(headlen, headlen))

        if info["truesize"] is not None:
            truesize = info["truesize"]
            if truesize == 2:
                note = " (local TCP pure ACK)"
            else:
                note = ""
            self.out.append("  truesize: {:#x} ({:d}){:s}".format(truesize, truesize, note))
        if info["users"] is not None:
            users = info["users"]
            self.out.append("  users: {:d}".format(users))

        dtor = info["destructor"]
        if dtor:
            p, nm, off = dtor
            if nm:
                self.out.append("  destructor: {:#018x} <{:s}> (at +{:#x})".format(p, nm, off))
            else:
                self.out.append("  destructor: {:#018x} (at +{:#x})".format(p, off))

        self.dump_shared_info(head, end, layout["source"])

        if self.args.dump:
            for line in self.kskb.get_data_dump(self.kskb.get_data(layout)):
                self.out.append("  " + line)
        return

    def dump_meta(self, layout):
        source = layout["source"]
        for member in ["len", "data_len", "tail", "end", "head", "data", "truesize", "users", "destructor"]:
            if layout[member] is not None:
                self.quiet_info("offsetof(sk_buff, {:s}): {:#x} ({:s})".format(member, layout[member], source))
        if layout["tail_is_offset"]:
            self.quiet_info("sk_buff_data_t: {:s} ({:s})".format("offset", source))
        else:
            self.quiet_info("sk_buff_data_t: {:s} ({:s})".format("pointer", source))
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
        skb = args.skb
        self.out = []
        if skb is None:
            self.usage()
            return
        if not is_valid_addr(skb):
            err("Invalid address: {:#x}".format(skb))
            return

        self.kskb = Kernel.skb()
        layout = self.kskb.resolve_layout(skb)
        if layout is None:
            err("Could not resolve the sk_buff layout at {:#x}".format(skb))
            return
        if layout["dwarf_mismatch"]:
            self.quiet_warn("The debug info of struct sk_buff does not match the memory; fall back to heuristic")
        if layout["candidates"] > 1:
            self.quiet_warn(
                "{:d} candidates of the sk_buff layout are found; the first one is used".format(layout["candidates"])
            )
        if args.meta:
            self.dump_meta(layout)

        self.dump_skb(skb, layout)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelSocketCommand(GenericCommand, BufferingOutput):
    """Walk from a file descriptor (or a raw struct sock) through socket, sock and its skb queues."""

    _cmdline_ = "ksock"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("sock", metavar="SOCK_ADDR", nargs="?", type=AddressUtil.parse_address,
                        help="a raw `struct sock` address to inspect directly.")
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-F", "--fd", type=lambda x: int(x, 0), default=None,
                        help="filter by this file descriptor number.")
    parser.add_argument("-T", "--task-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by specific task_struct address.")
    parser.add_argument("-f", "--comm-filter", action="append", type=re.compile, default=[],
                        help="comm string REGEXP filter.")
    parser.add_argument("-l", "--list-skb", action="store_true", help="list each skb address in the queues.")
    parser.add_argument("-d", "--dump", action="store_true",
                        help="hexdump the first 64 bytes of each listed skb's linear packet data (implies --list-skb).")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
        "{0:s} --fd 5",
        "{0:s} -d --fd 5",
        "{0:s} 0xffff888012345000",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "Simplified socket structure:",
        "",
        "+-file---------+  +->+-socket----+  +->+-sock--------------------+",
        "| ...          |  |  | state     |  |  | (sock_common)           |",
        "| private_data |--+  | type      |  |  |   skc_daddr             |",
        "| ...          |     | flags     |  |  |   skc_rcv_saddr         |",
        "+--------------+     | file      |  |  |   skc_dport, skc_num    |",
        "                     | sk        |--+  |   skc_family            |",
        "                     | ops       |     |   skc_state             |",
        "                     | ...       |     |   skc_prot              |--->struct proto (name)",
        "                     +-----------+     |   ...                   |",
        "                                       |   skc_v6_daddr          |",
        "                                       |   skc_v6_rcv_saddr      |",
        "                                       | ...                     |",
        "                                       | sk_receive_queue        |--->skb->skb->...",
        "                                       | sk_write_queue          |--->skb->skb->...",
        "                                       | sk_error_queue          |--->skb->skb->...",
        "                                       | sk_state_change         |",
        "                                       | sk_data_ready           |",
        "                                       | sk_write_space          |",
        "                                       | sk_error_report         |",
        "                                       | ...                     |",
        "                                       | sk_destruct             |",
        "                                       +-------------------------+",
        "",
        "The skc_state value is protocol-dependent; TCP_* names are shown only when the",
        "resolved protocol is TCP-like. The offsets are taken from the debug information if available,",
        "otherwise recovered heuristically because struct sock varies with the kernel version and configuration.",
        "The protocol is shown only when its `struct proto` is verified.",
        "",
        "Use `kskb ADDR` to inspect a single sk_buff in detail.",
    ])

    def add_meta(self, name, value, source):
        if not self.args.meta:
            return
        values = self.meta.setdefault(name, set())
        item = (value, source)
        if item in values:
            return
        line = "{:s}: {:#x} ({:s})".format(name, value, source)
        if values:
            line += " [{:s}]".format(self.meta_context)
        values.add(item)
        self.out.append(line)
        return

    def dump_queue(self, sk, name, off):
        queue = self.ksocket.get_queue(sk, off)
        head, qlen, skbs = queue["address"], queue["qlen"], queue["skbs"]
        if qlen:
            self.out.append("     ├─ {:<14s} {:#018x} ({:d} skb)".format(name, head, qlen))
        else:
            self.out.append("     ├─ {:<14s} {:#018x} ({:d} skb)".format(name, head, 0))
        if self.args.list_skb and skbs:
            for idx, skb in enumerate(skbs):
                self.out.append("     │    [{:d}] {:#018x}".format(idx, skb))
                if self.args.dump:
                    self.dump_skb_data(skb, "     │        ")
            if queue["truncated"]:
                self.out.append("     │    ... (truncated by 4096-skb limit; qlen={:d})".format(qlen))
        return

    def dump_skb_data(self, skb, prefix):
        """Hexdump the first 64 bytes of the linear packet data of an skb (shares kskb's layout resolver)."""
        kskb = Kernel.skb()
        layout = kskb.resolve_layout(skb)
        if layout is None:
            self.out.append("{:s}data: ??? (the sk_buff layout could not be resolved)".format(prefix))
            return
        for line in KernelSkbuff.get_data_dump(kskb.get_data(layout)):
            self.out.append(prefix + line)
        return

    def dump_sock(self, info, header):
        for name, value, source in info["meta"]:
            self.add_meta(name, value, source)
        if self.args.meta:
            return
        sk, socket, file = info["sock"], info["socket"], info["file"]
        if header:
            self.out.append(header)
        parts = ["sock: {:#018x}".format(sk)]
        if socket:
            parts.insert(0, "socket: {:#018x}".format(socket))
        if file:
            parts.insert(0, "file: {:#018x}".format(file))
        self.out.append("  " + "  ".join(parts))
        self.out.append("  └─ sock {:#018x}".format(sk))

        # family / state
        fam = info["family"]
        if fam is not None:
            self.out.append("     ├─ {:<14s} {:s}".format("family", self.ksocket.AF_FAMILY.get(fam, str(fam))))
            st = info["state"]
            proto_name = (info["protocol_name"] or info["protocol_symbol"] or "").lower()
            if proto_name.startswith(("tcp", "mptcp")):
                state = self.ksocket.SK_STATE.get(st)
            else:
                state = None
            self.out.append("     ├─ {:<14s} {:s}".format("state", state or "{:#x}".format(st)))

        # local / peer
        if info["addresses"]:
            local, peer = info["addresses"]
            self.out.append("     ├─ {:<14s} {:s}".format("local", local))
            self.out.append("     ├─ {:<14s} {:s}".format("peer", peer))

        # socket->{type,state}
        if socket:
            stype, sstate = info["type"], info["socket_state"]
            # MIPS swaps SOCK_STREAM (2) and SOCK_DGRAM (1)
            if is_mips() and stype in (1, 2):
                stype = 3 - stype
            self.out.append("     ├─ {:<14s} {:s}".format("type", self.ksocket.SOCK_TYPE.get(stype, str(stype))))
            self.out.append("     ├─ {:<14s} {:s}".format(
                "socket_state", self.ksocket.SS_STATE.get(sstate, str(sstate)),
            ))

        # protocol
        prot, prot_sym, prot_iname = info["protocol"], info["protocol_symbol"], info["protocol_name"]
        if prot is not None:
            if prot_iname:
                proto_disp = prot_iname
            else:
                proto_disp = self.ksocket.PROTO_SYMBOL_RE.sub("", prot_sym).upper() or prot_sym
            if prot_sym:
                annot = " <{:s}>".format(prot_sym)
            else:
                annot = ""
            self.out.append("     ├─ {:<14s} {:s} ({:#x}{:s})".format("protocol", proto_disp, prot, annot))

        # queues
        queues = info["queues"]
        if not queues:
            self.out.append("     ├─ {:<14s} ??? (layout could not be resolved)".format("queues"))
        for name in ("receive_queue", "write_queue", "error_queue"):
            if name in queues:
                self.dump_queue(sk, name, queues[name])

        # callbacks
        if info["callbacks"]:
            self.out.append("     └─ callbacks")
            for label, p, nm, _, _ in info["callbacks"]:
                if nm:
                    self.out.append("        {:<16s} {:#018x} <{:s}>".format(label, p, nm))
                else:
                    self.out.append("        {:<16s} {:#018x}".format(label, p))
        self.out.append("")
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
        self.out = []
        if args.dump:
            args.list_skb = True  # dumping data only makes sense together with the skb listing

        self.ksocket = Kernel.socket()
        self.ksocket.initialize()
        self.meta = {}

        # direct mode: a raw struct sock address was given.
        if args.sock is not None:
            sk = args.sock
            if not is_valid_addr(sk):
                err("Invalid address: {:#x}".format(sk))
                return
            self.meta_context = "sock {:#x}".format(sk)
            info = self.ksocket.get_socket(sk=sk, details=not args.meta)
            self.dump_sock(info, "[direct] struct sock {:#018x}".format(sk))
            for func, line in Kernel.export_meta(self, self.ksocket.meta):
                func(line)
            self.print_output(check_terminal_size=True)
            return

        self.quiet_info("Wait for memory scan")
        socks = self.ksocket.collect_socket_files()
        if socks is None:
            for func, line in Kernel.export_meta(self, self.ksocket.meta):
                func(line)
            return
        if not socks:
            self.quiet_info("Nothing to dump")
            return

        # apply filters
        matched = []
        for s in socks:
            if args.fd is not None and s["fd"] != args.fd:
                continue
            if args.task_filter and s["task"] not in args.task_filter:
                continue
            if args.comm_filter and not any(r.search(s["comm"] or "") for r in args.comm_filter):
                continue
            matched.append(s)
        if not matched:
            self.quiet_info("Nothing to dump")
            return

        for s in matched:
            self.meta_context = "pid {:d}, fd {:d}, file {:#x}".format(s["pid"] or 0, s["fd"], s["file"])
            info = self.ksocket.get_socket(file=s["file"], details=not args.meta)
            if info["socket"] is None:
                self.out.append("[pid {:d}] {:s}  fd {:d}  file {:#018x}  socket: <not found>".format(
                    s["pid"] or 0, s["comm"] or "?", s["fd"], s["file"]))
                self.out.append("")
                continue
            header = "[pid {:d}] {:s}  fd {:d}".format(s["pid"] or 0, s["comm"] or "?", s["fd"])
            self.dump_sock(info, header)

        for func, line in Kernel.export_meta(self, self.ksocket.meta):
            func(line)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelSyscallsCommand(GenericCommand, BufferingOutput):
    """Display syscall_table entries."""

    _cmdline_ = "ksyscalls"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"
    _aliases_ = ["kst", "syscall-table-view"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="REGEXP syscall name filter.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} --filter write",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "On x86, Linux v6.9 and later dispatch syscalls via switch statements.",
        "This command shows a table for readability; remaining syscall tables are used for tracing, not dispatch.",
    ])

    def dump_one_syscall_table(self, table):
        # check syscall_list
        if table["syscall_list"] is None:
            self.quiet_add_out(titlify(table["title"]))
            self.quiet_add_out("{} {}".format(Color.colorify("[!]", "bold red"), "Could not find the syscall table"))
            return

        # check sys_call_table_addr
        if table["address"] is None:
            self.quiet_add_out(titlify(table["title"]))
            removed_table = {
                "x86_32": ("ia32_sys_call_table", "ia32_sys_call"),
                "x86_x32": ("x32_sys_call_table", "x32_sys_call"),
            }.get(table["abi"])
            kversion = Kernel.version()
            if removed_table and Ksym.get_addr(removed_table[1]):
                self.quiet_add_out("{:s} is replaced by `{:s}()`.".format(*removed_table))
                self.quiet_add_out("Each entry is embedded in `{:s}()` as a call instruction.".format(removed_table[1]))
            elif table["abi"] == "x86_x32" and kversion and kversion < "5.4":
                self.quiet_add_out("The x32 entries are at 512~ of sys_call_table (x64).")
            elif removed_table and kversion and "6.6.26" <= kversion:
                self.quiet_add_out("`{:s}()` is unavailable; the corresponding ABI may be disabled.".format(removed_table[1]))
            else:
                self.quiet_add_out("{} {}".format(Color.colorify("[!]", "bold red"), "Could not find the symbol"))
            return

        self.quiet_add_out(titlify(table["title"]))

        # print legend
        if not self.args.quiet:
            fmt = "{:8s} {:5s} {:7s} {:30s} {:18s} {:18s} {:s}"
            legend = ["ABI", "Index", "IsValid", "Syscall Name", "Table Address", "Function Address", "Symbol"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        # print
        for entry in table["entries"]:
            fmt = "{:8s} [{:03d}] {:7s} {:30s} {:#018x} {:#018x} {:s}"
            if entry["valid"]: # valid entry
                msg = fmt.format(
                    table["abi"], entry["index"], "valid", entry["name"], entry["address"], entry["function"], entry["symbol"]
                )
            else: # invalid entry
                msg = fmt.format(
                    table["abi"], entry["index"], "invalid", entry["name"], entry["address"], entry["function"], entry["symbol"]
                )
                msg = Color.grayify(msg)
            self.out.append(msg)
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
        self.out = []
        for table in Kernel.syscall().get_tables(args.filter):
            self.dump_one_syscall_table(table)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelVfsCommand(GenericCommand, BufferingOutput):
    """Display the VFS object graph of a file descriptor or VFS object."""

    _cmdline_ = "kvfs"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("address", nargs="?", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of struct file, dentry or inode.")
    parser.add_argument("-t", "--type", choices=["auto", "file", "dentry", "inode"], default="auto",
                        help="the type of ADDRESS. (default: %(default)s)")
    parser.add_argument("-p", "--pid", type=int, help="select a file descriptor from this pid.")
    parser.add_argument("-f", "--fd", type=int, help="select this file descriptor (requires --pid).")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} --pid 1337 --fd 3",
        "{0:s} 0xffff888003b0a000",
        "{0:s} --type inode 0xffff888003b0a000",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "ADDRESS is detected as struct file, dentry or inode unless --type is specified.",
        "The path of a dentry is the one inside its filesystem (e.g., `/1/status` of procfs), which crosses no mount.",
        "The filesystem type and mount device are best-effort when debug information is unavailable.",
        "",
        "Simplified VFS object graph:",
        "",
        "+-file-----+",
        "| ...      |",
        "| f_path   |",
        "|   mnt    |    +-dentry--+",
        "|   dentry |--->| d_name  |    +-inode-+",
        "| ...      |    | d_inode |--->| i_ino |    +-super_block-+",
        "+----------+    +---------+    | i_sb  |--->| s_type      |",
        "                               +-------+    | s_dev       |",
        "                                            +-------------+",
    ])

    def initialize(self):
        self.meta = []

        kversion = Kernel.version()
        if kversion is None:
            self.meta.append((self.quiet_err, "Could not find Linux kernel"))
            return None

        self.task_command = None
        fd_mode = self.args.pid is not None or self.args.fd is not None
        if fd_mode:
            self.task_command = Kernel.task()
            task_ready = self.task_command.initialize(files=True, threads=True)
            self.meta.extend(Kernel.export_meta(self, self.task_command.meta))
            if not task_ready:
                self.task_command = None
            if self.task_command is None:
                return None

        self.kpath = Kernel.path()
        ret, meta = self.kpath.initialize_vfs(self.args.type, self.args.address, fd_mode)
        self.meta.extend(Kernel.export_meta(self, meta))
        return ret

    def dump_inode(self, inode, prefix, mount=None):
        info = self.kpath.get_inode_info(inode, mount)
        self.out.append(prefix + "struct inode {:#018x}".format(inode))
        self.out.append(prefix + "├─ i_ino {:d} ({:#x})".format(info.ino, info.ino))
        self.out.append(prefix + "├─ i_mode 0{:06o} ({:s})".format(info.mode, KernelPath.mode_string(info.mode)))
        self.out.append(prefix + "└─ struct super_block {:#018x}".format(info.super_block))
        self.out.append(prefix + "   ├─ filesystem {:s}".format(info.fstype or "???"))
        self.out.append(prefix + "   ├─ s_dev {:d}:{:d} ({:#x})".format(info.major, info.minor, info.dev))
        self.out.append(prefix + "   └─ mount source {:s}".format(info.devname or "???"))
        return

    def dump_dentry(self, dentry, prefix="", mount=None, path=None):
        kpath = self.kpath
        inode = read_int_from_memory(dentry + kpath.offset_d_inode)
        name = kpath.get_dentry_name(dentry, "???")
        if path is None:
            # the pathname inside the filesystem, which does not cross any mount (e.g., `/1/status` of procfs)
            path = kpath.decorate_path(kpath.get_dentry_path_info(dentry), dentry) or "???"
            if kpath.is_unlinked(dentry):
                path += " (deleted)"
        self.out.append(prefix + "struct dentry {:#018x}".format(dentry))
        self.out.append(prefix + "├─ d_name {!r}".format(name))
        self.out.append(prefix + "├─ path {!r}".format(path))
        if not kpath.is_inode(inode):
            self.out.append(prefix + "└─ d_inode {:#018x} (unreadable or negative dentry)".format(inode))
            return
        self.out.append(prefix + "└─ d_inode")
        self.dump_inode(inode, prefix + "   ", mount)
        return

    def dump_file(self, file):
        kpath = self.kpath
        vfsmnt = read_int_from_memory(file + kpath.offset_file_mnt)
        dentry = read_int_from_memory(file + kpath.offset_file_dentry)
        mount = vfsmnt - kpath.offset_mount_mnt
        path = kpath.get_file_path(file) or "???"
        self.out.append("struct file {:#018x}".format(file))
        self.out.append("└─ struct path f_path {:#018x}".format(file + kpath.offset_file_mnt))
        self.out.append("   ├─ struct vfsmount {:#018x}".format(vfsmnt))
        self.out.append("   └─ dentry")
        self.dump_dentry(dentry, "      ", mount, path)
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

        ret = self.initialize()
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret or args.meta:
            return

        fd_mode = args.pid is not None or args.fd is not None
        if fd_mode:
            if args.pid is None or args.fd is None:
                err("--pid and --fd must be used together")
                return
            if args.address is not None:
                err("ADDRESS cannot be used with --pid/--fd")
                return
            address, error = self.task_command.get_file_by_fd(args.pid, args.fd)
            if address is None:
                self.quiet_err(error)
                return
            kind = "file"
            self.quiet_info("pid {:d}, fd {:d}: struct file {:#x}".format(args.pid, args.fd, address))
        else:
            if args.address is None:
                err("Specify ADDRESS or both --pid and --fd")
                return
            address = args.address
            if not is_valid_addr(address):
                err("Unreadable address: {:#x}".format(address))
                return
            kind = args.type
            if kind == "auto":
                kind = self.kpath.detect_vfs_type(address)
                if kind is None:
                    err("Could not tell what {:#x} points to; specify it with --type".format(address))
                    return
            self.quiet_info("Interpreted ADDRESS as struct {:s}".format(kind))

        self.out = []
        try:
            if kind == "file" and self.kpath.is_file(address):
                self.dump_file(address)
            elif kind == "dentry" and self.kpath.is_dentry(address):
                self.dump_dentry(address)
            elif kind == "inode" and self.kpath.is_inode(address):
                self.dump_inode(address, "")
            else:
                err("Could not interpret {:#x} as struct {:s}".format(address, kind))
                return
        except (gdb.MemoryError, OverflowError):
            err("Memory read error while walking the VFS graph")
            return
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelWorkqueueCommand(GenericCommand, BufferingOutput):
    """Dump workqueue items and inspect embedded work_struct objects."""

    _cmdline_ = "kworkqueue"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--object", type=AddressUtil.parse_address,
                        help="the address of the object to inspect (e.g. the head of a heap object), "
                             "scanned for an embedded work_struct/delayed_work.")
    parser.add_argument("--size", type=AddressUtil.parse_address, default=None,
                        help="the size of the range scanned by --object (default: 0x1000).")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}",
        "{0:s} --object 0xffff888012340000",
        "{0:s} --object 0xffff888012340000 --size 0x400",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified workqueue structures (`==>` shows where each column comes from):",
        "",
        "                   +-workqueue_struct-+",
        "+-workqueues-+     | pwqs             |--+",
        "| list       |<--->| list             |<--->...",
        "+------------+     | name             |  |      ==> `queue`",
        "                   | ...              |  |",
        "                   +------------------+  |",
        "                     ^                   |",
        "                     |                   |",
        "                     |                   v",
        "                     |       +-pool_workqueue-+",
        "                     |       | pool           |---+",
        "                     +-------| wq             |   |",
        "                             | inactive_works |   |  ==> state `inactive`",
        "                             +----------------+   |",
        "                               ^                  |",
        "       work_struct.data -------+                  |",
        "       & WORK_STRUCT_PWQ_MASK (pwq)               |",
        "                    +-work_struct-+               v",
        "                    | data        |         +-worker_pool-+",
        "                    | entry       |-------->| worklist    |  ==> state `pending`",
        "                    | func        |         | busy_hash   |  ==> state `running`",
        "                    +-------------+         | cpu         |  ==> `cpu`",
        "                      ^                     +-------------+",
        "                      |",
        "                    +-delayed_work-+",
        "                    | work         |",
        "                    | timer        |<--- per-cpu timer wheel  ==> state `delayed`",
        "                    | wq           |",
        "                    +--------------+",
        "",
        "- `running` means the work is held in `worker.current_work`.",
        "- When `WORK_STRUCT_PWQ` is set, `queue` and `cpu` are decoded from `work_struct.data`; off-queue work uses it differently.",
        "- For `delayed` work, `cpu` is the CPU whose timer wheel holds the timer.",
        "- `--object` scans `[object, object+size)` for initialized `work_struct`s, including unqueued `idle` work.",
        "  `delayed_work` is recognized by its `delayed_work_timer_fn` timer when available.",
        "  It does not need the workqueue list, though `queue` is then unknown.",
        "- The running work is found from `worker_pool.busy_hash` (`global_cwq` before v3.9).",
        "  A running work that is queued again shows both states (e.g., `running+pending`).",
        "- `delayed` needs the `ktimer` layout; other states are listed without it.",
        "- The member offsets come from the debug information (vmlinux or `ktypes-load`) when available.",
    ])

    def print_records(self, records, object_address=None):
        # kernel addresses are full width even while stopping in the user space (e.g., KPTI is disabled)
        width = runtime.current_arch.ptrsize * 2 + 2
        work_width = max(width, len("work_struct"))
        queue_width = max([24] + [len(record["owner"]["name"]) for record in records.values() if record["owner"] is not None])
        state_width = max([10] + [len(record["state"]) for record in records.values()])
        offset_width = max(12, len("object+{:#x}".format(self.args.size)))
        fmt = "{:<{ww}s}  {:<{sw}s}  {:<5s}  {:<{qw}s}  {:<{w}s}  {:<{w}s}  "
        legend = ["work_struct", "state", "cpu", "queue", "timer", "expires"]
        if object_address is not None:
            fmt += "{:<{ow}s}  "
            legend.append("offset")
        if not self.args.quiet:
            header = fmt + "{:<{w}s} {:s}"
            self.out.append(GefUtil.make_legend(header.format(
                *legend, "function", "symbol", w=width, ww=work_width, sw=state_width, qw=queue_width, ow=offset_width,
            )))

        state_order = {"running": 0, "pending": 1, "inactive": 2, "delayed": 3, "idle": 4}
        def sort_key(item):
            if item["cpu"] is None:
                cpu = 0x1_0000
            else:
                cpu = item["cpu"]
            return state_order.get(item["state"].split("+")[0], 9), cpu, item["work"]

        for record in sorted(records.values(), key=sort_key):
            owner = record["owner"]
            if owner is not None:
                queue = owner["name"]
            else:
                queue = "???"
            if record["cpu"] is None or record["cpu"] < 0:
                cpu = "-"
            else:
                cpu = str(record["cpu"])
            cells = ["{:#0{w}x}".format(record["work"], w=width), record["state"], cpu, queue]
            for name in ("timer", "expires"):
                if record[name] is None:
                    cells.append("-")
                else:
                    cells.append("{:#0{w}x}".format(record[name], w=width))
            if object_address is not None:
                cells.append("object+{:#x}".format(record["work"] - object_address))
            line = fmt.format(*cells, w=width, ww=work_width, sw=state_width, qw=queue_width, ow=offset_width)
            line += Symbol.format(
                record["function"], missing="NO_SYMBOL", ksym="prefer", show_address=True, nocolor=True,
            )
            self.out.append(line)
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
            err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            err("Unsupported before v3.0")
            return
        if args.size is None:
            args.size = 0x1000
        elif args.object is None:
            err("--size needs --object")
            return
        if args.size <= 0:
            err("--size must be positive")
            return

        self.quiet_info("Wait for memory scan")
        kworkqueue = Kernel.workqueue()
        ret = kworkqueue.initialize()
        # --object inspects the given range, so the workqueue list is optional for it
        if not ret and (args.meta or args.object is None):
            for func, line in Kernel.export_meta(self, kworkqueue.meta):
                func(line)
            return

        if args.object is not None:
            records = {}
            if ret:
                records = kworkqueue.collect_records()
                end = AddressUtil.normalize_address(args.object + args.size)
                records = {work: record for work, record in records.items() if args.object <= work < end}
            kworkqueue.scan_address_range(records, args.object, args.size)
        else:
            records = kworkqueue.collect_records()

        if args.meta:
            for func, line in Kernel.export_meta(self, kworkqueue.meta):
                func(line)
            self.quiet_info("record count: {:d}".format(len(records)))
            for reason in kworkqueue.incomplete:
                self.quiet_warn("Incomplete: {:s}".format(reason))
            return

        self.out = []
        self.print_records(records, args.object)
        if not records:
            self.quiet_info_add_out("No pending or running work items found")
        for reason in kworkqueue.incomplete:
            self.warn_add_out("Incomplete: {:s}".format(reason))
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelWalkCommand(GenericCommand, BufferingOutput):
    """The base command to dump the entries held by the well-known kernel data structures."""

    _cmdline_ = "kwalk"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", required=False)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("list")
    subparsers.add_parser("rbtree")
    subparsers.add_parser("radix")
    subparsers.add_parser("xarray")
    subparsers.add_parser("maple")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Which sub-command holds the index-to-pointer mapping depends on the kernel version:",
        "",
        "  ~v4.19: radix_tree -> `kwalk radix`",
        "  v4.20~: xarray     -> `kwalk xarray` (radix-tree API remains as a compatibility interface)",
        "  v6.1~ : maple_tree -> `kwalk maple`  (only where it replaced the rbtree or the xarray)",
        "",
        "`kwalk list` and `kwalk rbtree` work on any version, and also outside the kernel.",
        "",
        "Simplified structures:",
        "",
        "+-list_head---+              +-rb_root-------------+",
        "| next        |--> entry     | rb_node             |--+",
        "| prev        |--> entry     +---------------------+  |",
        "+-------------+                                       v",
        "                                   +-rb_node-------------+",
        "                                   | __rb_parent_color   |",
        "                                   | rb_right            |--> sub-tree",
        "                                   | rb_left             |--> sub-tree",
        "                                   +---------------------+",
        "",
        "+-radix_tree_root(~v4.19)-+  +-xarray(v4.20~)-+",
        "| height (~v4.6)          |  | xa_lock        |",
        "| gfp_mask                |  | xa_flags       |",
        "| rnode                   |  | xa_head        |",
        "+-------------------------+  +----------------+",
        "             |                        |",
        "             +------------+-----------+",
        "                          v",
        "           +-radix_tree_node / xa_node-+",
        "           | shift                     |",
        "           | offset                    |",
        "           | count                     |",
        "           | ...                       |",
        "           | slots[0]                  |--> entry",
        "           | slots[1]                  |--> entry or sub-node",
        "           | ...                       |",
        "           | slots[15 or 63]           |",
        "           +---------------------------+",
        "",
        "+-maple_tree(v6.1~)-+  +-->+-maple_node------+",
        "| ma_lock           |  |   | ...             |",
        "| ma_flags          |  |   | mr64|ma64|alloc |",
        "| ma_root           |--+   |   ...           |",
        "+-------------------+      |   slot[]        |--> entry or sub-node",
        "                           +-----------------+",
    ])

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        complete = kwargs.get("complete", gdb.COMPLETE_NONE)
        super().__init__(prefix=prefix, complete=complete)
        return

    @staticmethod
    def add_common_arguments(parser):
        """Add the arguments which are shared by all sub-commands."""
        parser.add_argument("-C", "--container-of", type=AddressUtil.parse_address, default=0,
                            help="also displays each entry minus this offset, like container_of().")
        parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
        parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
        return parser

    def add_entry_out(self, idx, entry):
        """Append the resolved entry to self.out."""
        la = ProcessMap.lookup(entry)
        if self.args.container_of:
            la_container = ProcessMap.lookup(entry - self.args.container_of)
            self.out.append("[{:d}] -> {!s} (container: {!s})".format(idx, la, la_container))
        else:
            self.out.append("[{:d}] -> {!s}".format(idx, la))
        return

    def dump_entries(self, entries, broken=None):
        """Append the resolved entries to self.out."""
        entries = list(entries)
        if broken:
            for node, reason in broken.items():
                self.err_add_out("Tree is broken at {:#x} ({:s}); results are incomplete".format(node, reason))
            self.info_add_out("Partial entries: {:d}".format(len(entries)))
        elif not entries:
            self.info_add_out("No entry was found")
            return
        else:
            self.quiet_info_add_out("Num of entries: {:d}".format(len(entries)))
        for idx, entry in enumerate(entries, start=1):
            self.add_entry_out(idx, entry)
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        self.usage(simple=True)
        return



@register_command
class KernelWalkListCommand(KernelWalkCommand):
    """Walk the link list."""

    _cmdline_ = "kwalk list"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"
    _aliases_ = ["walk-link-list", "chain", "list-dump"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-o", dest="next_offset", type=AddressUtil.parse_address, default=0,
                        help="offset of the next(or prev) pointer in the target structure.")
    parser.add_argument("-A", dest="dump_bytes_after", type=AddressUtil.parse_address, default=0,
                        help="dump bytes after link-list location.")
    parser.add_argument("-B", dest="dump_bytes_before", type=AddressUtil.parse_address, default=0,
                        help="dump bytes before link-list location.")
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="start address to walk.")
    KernelWalkCommand.add_common_arguments(parser)
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff9c60800597e0                      # walk list_head.next",
        "{0:s} -o 8 0xffff9c60800597e0                 # walk list_head.prev",
        "{0:s} --container-of 0x10 0xffff9c60800597e0  # also show each entry as container_of()",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "`-o` is the offset of the pointer to follow, so it is 0 for list_head.next,",
        "the pointer size for list_head.prev, and offsetof(the struct, next) for a",
        "singly linked list of the structs.",
        "ADDRESS is the starting node or head; the first displayed entry is the pointer",
        "read from ADDRESS+OFFSET, not ADDRESS itself. NULL and a returning sentinel head",
        "are therefore also shown as the final entry.",
    ])

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def walk_link_list(self, head, offset):
        indent = " " * 12
        current = head
        seen = {current}
        idx = 1
        while True:
            flink = read_int_from_memory(AddressUtil.normalize_address(current + offset), safe=True)
            if flink is None:
                self.err_add_out("memory corrupted")
                return
            for start, size in (
                (current - self.args.dump_bytes_before, self.args.dump_bytes_before),
                (current, self.args.dump_bytes_after)
            ):
                if not size:
                    continue
                try:
                    source = read_memory(start, size)
                except gdb.error:
                    self.err_add_out("unreadable dump range {:#x}-{:#x}".format(start, start + size))
                    continue
                dump = hexdump(source, base=start, unit=runtime.current_arch.ptrsize)
                for line in dump.splitlines():
                    self.out.append(indent + line)
            self.add_entry_out(idx, flink)
            if flink == 0:
                break
            if flink == head:
                self.out[-1] += " (head)"
                break
            if flink in seen:
                self.err_add_out("loop detected")
                break
            seen.add(flink)
            current = flink
            idx += 1
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if args.dump_bytes_before < 0 or args.dump_bytes_after < 0:
            err("Dump size must be >= 0")
            return
        self.out = []
        self.quiet_info_add_out("head address: {:#x}".format(args.address))
        self.quiet_info_add_out("next pointer offset: {:#x}".format(args.next_offset))
        self.walk_link_list(args.address, args.next_offset)
        self.print_output()
        return



@register_command
class KernelWalkRbtreeCommand(KernelWalkCommand):
    """Dump the nodes of the red-black tree."""

    _cmdline_ = "kwalk rbtree"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"
    _aliases_ = ["rbtree-dump"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of the struct rb_root (or rb_root_cached).")
    parser.add_argument("-r", "--rb-node", action="store_true",
                        help="treat ADDRESS as a struct rb_node instead of a struct rb_root.")
    KernelWalkCommand.add_common_arguments(parser)
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff9c6081b3d7a0        # dump the rb_nodes under the rb_root",
        "{0:s} -r 0xffff9c6081b3d7a8     # dump the rb_nodes under the rb_node",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The entries are dumped in pre-order, not sorted by key.",
        "struct rb_root_cached starts with a struct rb_root, so pass its address as is.",
    ])

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if not is_valid_addr(args.address):
            err("Invalid address")
            return

        rb = KernelRBTree(args.address)
        try:
            if args.rb_node:
                nodes = rb.parse_node(args.address)
            else:
                nodes = rb.parse()
        except gdb.MemoryError:
            err("Memory error while walking the tree")
            return

        self.out = []
        if args.rb_node:
            self.quiet_info_add_out("rb_{:s}: {:#x}".format("node", args.address))
        else:
            self.quiet_info_add_out("rb_{:s}: {:#x}".format("root", args.address))
        self.dump_entries(nodes, rb.broken)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelWalkRadixTreeCommand(KernelWalkCommand):
    """Dump the entries of the radix tree."""

    _cmdline_ = "kwalk radix"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"
    _aliases_ = ["radix-dump"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of the struct including the radix_tree_root.")
    parser.add_argument("-o", "--rnode-offset", type=AddressUtil.parse_address,
                        help="offsetof(the struct, rnode). it is searched if not given.")
    parser.add_argument("-m", "--max-offset", type=AddressUtil.parse_address,
                        help="the search range of offsetof(the struct, rnode). (default: ptrsize*0x20)")
    KernelWalkCommand.add_common_arguments(parser)
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffffffff82640e60        # dump the entries of irq_desc_tree",
        "{0:s} -o 8 0xffffffff82640e60   # skip searching offsetof(the struct, rnode)",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The radix_tree_root is renamed to xarray at v4.20, so use `kwalk xarray` for v4.20 and later.",
        "A tree holding only one item keeps it in rnode without the tag, which is indistinguishable",
        "from any other pointer. Pass `--rnode-offset` explicitly for such a tree.",
    ])

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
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
            err("Could not find Linux kernel")
            return
        if kversion >= "4.20":
            err("Unsupported since v4.20, use `kwalk xarray` instead")
            return

        if not is_valid_addr(args.address):
            err("Invalid address")
            return

        max_offset = args.max_offset or runtime.current_arch.ptrsize * 0x20
        rt = KernelRadixTree(args.address, args.rnode_offset)
        try:
            if rt.find_rnode_offset(max_offset) is None:
                err("Could not find rnode. (maybe uninitialized?)")
                return
            entries = rt.parse()
        except gdb.MemoryError:
            err("Memory error while walking the tree")
            return

        self.out = []
        self.quiet_info_add_out("offsetof(the struct, rnode): {:#x}".format(rt.rnode_offset))
        self.quiet_info_add_out("rnode: {:#x}".format(rt.rnode))
        if rt.height is not None:
            self.quiet_info_add_out("height: {:d}".format(rt.height))
        if rt.offset_slots is not None:
            self.quiet_info_add_out("offsetof(radix_tree_node, count): {:#x}".format(rt.offset_count))
            self.quiet_info_add_out("offsetof(radix_tree_node, slots): {:#x}".format(rt.offset_slots))
            self.quiet_info_add_out("RADIX_TREE_MAP_SIZE: {:d}".format(rt.num_slots))
        self.dump_entries(entries, rt.broken)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelWalkXArrayCommand(KernelWalkCommand):
    """Dump the entries of the xarray."""

    _cmdline_ = "kwalk xarray"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"
    _aliases_ = ["xarray-dump"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of the struct including the xarray.")
    parser.add_argument("-o", "--head-offset", type=AddressUtil.parse_address,
                        help="offsetof(the struct, xa_head). it is searched if not given.")
    parser.add_argument("-m", "--max-offset", type=AddressUtil.parse_address,
                        help="the search range of offsetof(the struct, xa_head). (default: ptrsize*0x20)")
    KernelWalkCommand.add_common_arguments(parser)
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffffffff82640e60        # dump the entries of irq_desc_tree",
        "{0:s} -o 8 0xffffffff82640e60   # skip searching offsetof(the struct, xa_head)",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The xarray is introduced at v4.20, so use `kwalk radix` for v4.19 and earlier.",
        "struct idr starts with a struct radix_tree_root (or xarray), so pass its address as is.",
        "An empty tree or one holding a single entry stored directly in xa_head cannot be",
        "auto-detected, because no internal node proves the offset; pass `--head-offset` for it.",
    ])

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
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
            err("Could not find Linux kernel")
            return
        if kversion < "4.20":
            err("Unsupported before v4.20, use `kwalk radix` instead")
            return

        if not is_valid_addr(args.address):
            err("Invalid address")
            return

        max_offset = args.max_offset or runtime.current_arch.ptrsize * 0x20
        xa = KernelXArray(args.address, args.head_offset)
        try:
            if xa.find_head_offset(max_offset) is None:
                err("Could not find xa_head. Pass --head-offset (required for an empty or single-entry tree) "
                    "or a larger --max-offset.")
                return
            entries = xa.parse()
        except gdb.MemoryError:
            err("Memory error while walking the tree")
            return

        self.out = []
        self.quiet_info_add_out("offsetof(the struct, xa_head): {:#x}".format(xa.head_offset))
        self.dump_entries(entries, xa.broken)
        self.print_output(check_terminal_size=True)
        return



@register_command
class KernelWalkMapleTreeCommand(KernelWalkCommand):
    """Dump the entries of the maple tree."""

    _cmdline_ = "kwalk maple"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"
    _aliases_ = ["maple-dump"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the address of the struct including the maple_tree.")
    parser.add_argument("-o", "--root-offset", type=AddressUtil.parse_address,
                        help="offsetof(the struct, ma_root). it is searched if not given.")
    parser.add_argument("-m", "--max-offset", type=AddressUtil.parse_address,
                        help="the search range of offsetof(the struct, ma_root). (default: ptrsize*0x40)")
    KernelWalkCommand.add_common_arguments(parser)
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0xffff972801b78a00          # dump the vm_area_structs of mm_struct.mm_mt",
        "{0:s} -o 0x48 0xffff972801b78a00  # skip searching offsetof(the struct, ma_root)",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "The maple_tree is introduced at v6.1 for mm_struct.mm_mt, and v6.5 for sparse_irqs.",
        "A tree holding a single entry stored directly in ma_root cannot be auto-detected;",
        "pass `--root-offset` for it. With the offset given, the single entry is shown correctly.",
    ])

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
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
            err("Could not find Linux kernel")
            return
        if kversion < "6.1":
            err("Unsupported before v6.1")
            return

        if not is_valid_addr(args.address):
            err("Invalid address")
            return

        max_offset = args.max_offset or runtime.current_arch.ptrsize * 0x40
        mt = KernelMapleTree(args.address, args.root_offset)
        try:
            if mt.find_root_offset(max_offset) is None:
                err("Could not find ma_root. Pass --root-offset (required for an empty or single-entry tree).")
                return
            entries = mt.parse()
        except gdb.MemoryError:
            err("Memory error while walking the tree")
            return

        self.out = []
        self.quiet_info_add_out("offsetof(the struct, ma_root): {:#x}".format(mt.root_offset))
        if mt.ma_root is not None and mt.ma_flags is not None:
            self.quiet_info_add_out("ma_root: {:#x}, ma_flags: {:#x}, max_depth: {:d}".format(
                mt.ma_root, mt.ma_flags, mt.max_depth,
            ))
        self.dump_entries(entries, mt.broken)
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelBinderCommand(GenericCommand, BufferingOutput):
    """Display the binder_proc, binder_thread, binder_node, binder_ref and binder_transaction of Android binder."""

    _cmdline_ = "kbinder"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-p", "--pid", type=int, help="select the binder_proc of this pid.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
        "{0:s} --pid 1337",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "binder_proc is found from file->private_data of a binder fd, and the others are linked from proc_node.",
        "The transactions are the ones on the stack of each thread, and the pending ones in the todo of each proc and",
        "thread and in the async_todo of each node, like /sys/kernel/debug/binder/state.",
        "The binder written in Rust (CONFIG_ANDROID_BINDER_IPC_RUST=y) is not supported.",
        "",
        "Simplified binder structure:",
        "",
        "+-file---------+     +-binder_proc-----+       +-binder_thread-----+     +-binder_transaction-+",
        "| ...          |  +->| proc_node       |  +--->| proc              |  +->| debug_id           |",
        "| private_data |--+  | threads         |--+    | rb_node           |  |  | work               |",
        "| ...          |     | nodes           |----+  | pid               |  |  | from               |--->binder_thread",
        "+--------------+     | refs_by_desc    |--+ |  | looper            |  |  | from_parent        |",
        "                     | refs_by_node    |  | |  | transaction_stack |--+  | to_proc            |--->binder_proc",
        "                     | waiting_threads |  | |  | todo              |     | to_thread          |--->binder_thread",
        "                     | pid             |  | |  +-------------------+     | to_parent          |",
        "                     | tsk             |  | |                            | buffer             |--->binder_buffer",
        "                     | todo            |  | |                            | code               |",
        "                     | ...             |  | |                            | flags              |",
        "                     | context         |  | |                            +--------------------+",
        "                     +-----------------+  | |",
        "                                          | |",
        "      +-----------------------------------+ |",
        "      |                                     |",
        "      |  +-binder_ref-------+               |  +-binder_node-------+",
        "      +->| data             |               +->| debug_id          |",
        "         |   debug_id       |                  | work              |",
        "         |   desc           |                  | rb_node           |",
        "         |   strong, weak   |                  | proc              |--->binder_proc",
        "         | rb_node_desc     |                  | refs              |--->node_entry of binder_ref",
        "         | rb_node_node     |                  | ...               |",
        "         | node_entry       |                  | ptr, cookie       |",
        "         | proc             |--->binder_proc   | async_todo        |",
        "         | node             |--->binder_node   +-------------------+",
        "         | death            |",
        "         +------------------+",
        "",
        "threads, nodes and refs_by_desc are rb-trees, and each entry points back to binder_proc with proc.",
        "waiting_threads (v4.14~) and context (v4.11~) are not in old kernels. Until v4.13, binder_node has no lock before",
        "work, and the members of data are in binder_ref itself (debug_id first, desc, strong and weak after node).",
    ])

    LOOPER_FLAGS = {
        0x01: "REGISTERED",
        0x02: "ENTERED",
        0x04: "EXITED",
        0x08: "INVALID",
        0x10: "WAITING",
    }

    def dump_proc(self, proc, info):
        quiet = self.args.quiet
        comm = self.kbinder.task_infos.get(info["tsk"], {}).get("comm") or "?"
        title = "binder_proc {:#x}: pid {:d} ({:s})".format(proc, info["pid"] or 0, comm)
        if info["context"] is not None:
            title += " context {:s}".format(info["context"])
        self.out.append(titlify(title, color="bold", msg_color="bold"))

        fmt = "{:18s} {:>7s} {:16s} {:>4s} {:18s} {:s}"
        if not quiet:
            self.out.append(GefUtil.make_legend(fmt.format("owner task", "pid", "task->comm", "fd", "file", "path")))
        for owner in info["owners"]:
            task_info = self.kbinder.task_infos.get(owner["task"], {})
            self.out.append(fmt.format(
                "{:#018x}".format(owner["task"]), str(task_info.get("pid", "?")),
                task_info.get("comm") or "?", str(owner["fd"]), "{:#018x}".format(owner["file"]), owner["path"]
            ))
        if not info["owners"]:
            self.out.append("(no fd; it is being released or the fd is not found)")

        threads = sorted((self.kbinder.thread_pid(thread), thread) for thread in info["threads"])
        self.out.append(titlify("threads"))
        fmt = "{:18s} {:>7s} {:6s} {:s}"
        if not quiet and threads:
            self.out.append(GefUtil.make_legend(fmt.format("binder_thread", "pid", "looper", "looper flags")))
        for pid, thread in threads:
            looper = self.kbinder.thread_looper(thread)
            names, _ = GefUtil.flags_to_names(looper, self.LOOPER_FLAGS)
            self.out.append(fmt.format("{:#018x}".format(thread), str(pid), "{:#04x}".format(looper), "|".join(names) or "-"))
        if not threads:
            self.out.append("none")

        nodes = [self.kbinder.read_node(node) for node in info["nodes"]]
        self.out.append(titlify("nodes"))
        fmt = "{:18s} {:>6s} {:18s} {:18s} {:>2s} {:>2s} {:>4s} {:>4s} {:>4s} {:s}"
        if not quiet and nodes:
            legend = ["binder_node", "id", "ptr", "cookie", "hs", "hw", "ls", "lw", "is", "refs (proc)"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for entry in sorted(nodes, key=lambda entry: (entry["id"], entry["node"])):
            procs = entry["procs"]
            refs_text = str(len(procs))
            if procs:
                refs_text += " ({:s})".format(" ".join(str(x) for x in procs))
            self.out.append(fmt.format(
                "{:#018x}".format(entry["node"]), str(entry["id"]), "{:#018x}".format(entry["ptr"]),
                "{:#018x}".format(entry["cookie"]), str(entry["flags"] & 1),
                str(entry["flags"] >> 2 & 1), *[str(x) for x in entry["counters"]], refs_text))
        if not nodes:
            self.out.append("none")

        refs = [self.kbinder.read_ref(ref) for ref in info["refs"]]
        self.out.append(titlify("refs"))
        fmt = "{:18s} {:>6s} {:>6s} {:>6s} {:>9s} {:>4s} {:>4s} {:s}"
        if not quiet and refs:
            legend = ["binder_ref", "id", "desc", "node", "node pid", "s", "w", "death"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for entry in sorted(refs, key=lambda entry: (entry["desc"], entry["ref"])):
            if entry["node_pid"] is None:
                node_pid = "dead"
            else:
                node_pid = str(entry["node_pid"])
            self.out.append(fmt.format(
                "{:#018x}".format(entry["ref"]), str(entry["id"]), str(entry["desc"]), str(entry["node_id"]), node_pid,
                str(entry["strong"]), str(entry["weak"]), "{:#018x}".format(entry["death"])))
        if not refs:
            self.out.append("none")

        self.out.append(titlify("transactions"))
        if "t_to_proc" not in self.kbinder.layout:
            self.out.append("none")
            return
        transactions, others = self.kbinder.collect_works(proc, info, threads)
        fmt = "{:18s} {:>6s} {:12s} {:8s} {:>13s} {:>13s} {:>10s} {:>6s} {:>5s} {:s}"
        if not quiet and transactions:
            legend = ["binder_transaction", "id", "where", "state", "from", "to", "code", "flags", "node", "size"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for t, where, state in transactions:
            entry = self.kbinder.read_transaction(t)
            self.out.append(fmt.format(
                "{:#018x}".format(t), str(entry["id"]), where, state, entry["from"], entry["to"],
                "{:#x}".format(entry["code"]), "{:#x}".format(entry["flags"]), entry["node"], entry["size"]
            ))
        if not transactions:
            self.out.append("none")
        if others:
            self.out.append(titlify("other works"))
            fmt = "{:18s} {:12s} {:s}"
            if not quiet:
                self.out.append(GefUtil.make_legend(fmt.format("binder_work", "where", "type")))
            for work, where, name in others:
                self.out.append(fmt.format("{:#018x}".format(work), where, name))
        return

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64"))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        self.args = args
        self.quiet_info("Wait for memory scan")
        self.kbinder = Kernel.binder()
        ret = self.kbinder.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kbinder.meta):
                func(line)
        if not ret or args.meta:
            return

        self.out = []
        procs = sorted((info["pid"] or 0, proc) for proc, info in self.kbinder.procs.items())
        matched = False
        for pid, proc in procs:
            if args.pid is not None and pid != args.pid:
                continue
            matched = True
            self.dump_proc(proc, self.kbinder.procs[proc])
        for message in self.kbinder.warnings:
            self.warn_add_out(message)
        if args.pid is not None and not matched:
            self.warn_add_out("No binder_proc of pid {:d}".format(args.pid))
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelCgroupCommand(GenericCommand, BufferingOutput):
    """Display the cgroup hierarchies, the cgroups of each task and the settings of the main controllers."""

    _cmdline_ = "kcgroup"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "The hierarchies are found from init_task->cgroups (init_css_set), which is linked to the root of each hierarchy.",
        "Hierarchy 0 is the default hierarchy (cgroup v2) since v3.15, and the dummy hierarchy before it.",
        "The settings of cpuset, cpu, memory, pids, devices and freezer are decoded. Only the processes are listed.",
        "",
        "Simplified cgroup structure:",
        "",
        "+-task_struct-+     +-css_set----+     +-cgrp_cset_link-+     +-cgroup---------+",
        "| ...         |  +->| subsys[]   |--+  | cgrp           |---->| self (v3.16~)  |",
        "| cgroups     |--+  | ...        |  |  | cset           |     |   cgroup       |",
        "| cg_list     |     | cgrp_links |---->| cset_link      |     |   ss           |",
        "| ...         |     | ...        |  |  | cgrp_link      |     |   sibling      |",
        "+-------------+     +------------+  |  +----------------+     |   children     |--->sibling of the children",
        "                                    |                         |   parent       |",
        "                                    |                         | kn             |--->kernfs_node (name)",
        "                                    |                         | subsys[]       |--->css of each controller",
        "                                    |                         | root           |--->cgroup_root (hierarchy_id)",
        "                                    |                         +----------------+",
        "                                    |  +-cpuset, task_group, mem_cgroup, ...-+",
        "                                    +->| css                                 |",
        "                                       |   cgroup                            |",
        "                                       |   ss                                |--->cgroup_subsys (name)",
        "                                       | (the settings of the controller)    |",
        "                                       +-------------------------------------+",
        "",
        "init_task->cgroups is init_css_set, which is linked to the root cgroup of every hierarchy.",
        "Until v3.15, struct cgroup has sibling, children and parent itself, and the name is cgroup->kn (v3.15),",
        "cgroup->name (v3.10~v3.14) or cgroup->dentry. Until v3.12, the link is cg_cgroup_link {cgrp_link_list, cgrp,",
        "cg_link_list, cg}, and until v3.10, the controllers are linked to cgroupfs_root->subsys_list.",
    ])

    def dump_hierarchy(self, hierarchy):
        counts = collections.Counter(cgroup for info in self.memberships for cgroup in info["cgroups"] or [])
        base = hierarchy["base"] or hierarchy["cgrp"]
        self.out.append(titlify("{:s}: (root: {:#x})".format(hierarchy["label"], base)))
        width = max(len(entry["label"]) for entry in hierarchy["cgroups"])
        fmt = "{:18s} {:>5s} {:" + str(max(width, 16)) + "s} {:s}"
        if not self.args.quiet:
            self.out.append(GefUtil.make_legend(fmt.format("cgroup", "tasks", "name", "controllers")))
        for entry in hierarchy["cgroups"]:
            names = []
            for index in range(self.kcg.layout["nr_subsys"]):
                if self.kcg.get_css(entry["cgroup"], index):
                    names.append(self.kcg.subsys_names[index])
            line = fmt.format(
                "{:#018x}".format(entry["cgroup"]), str(counts[entry["cgroup"]]), entry["label"], ",".join(names) or "-"
            )
            self.out.append(line)
        return

    def dump_settings(self):
        self.out.append(titlify("controller settings"))
        width = max(len(entry["path"]) for hierarchy in self.kcg.hierarchies for entry in hierarchy["cgroups"])
        fmt = "{:18s} {:>4s} {:10s} {:" + str(max(width, 16)) + "s} {:s}"
        if not self.args.quiet:
            self.out.append(GefUtil.make_legend(fmt.format("css", "hier", "controller", "path", "settings")))
        for hierarchy in self.kcg.hierarchies:
            for entry in hierarchy["cgroups"]:
                for controller in self.kcg.CONTROLLERS:
                    index = self.kcg.subsys_index.get(controller)
                    if index is None:
                        continue
                    css = self.kcg.get_css(entry["cgroup"], index)
                    if css is None:
                        continue
                    settings = self.kcg.get_settings(controller, css)
                    if settings is None:
                        settings = "(the layout is unknown)"
                    hierarchy_id = hierarchy["label"].split(":")[0]
                    self.out.append(fmt.format("{:#018x}".format(css), hierarchy_id, controller, entry["path"], settings))
        return

    def dump_tasks(self):
        self.out.append(titlify("tasks"))
        fmt = "{:18s} {:>7s} {:16s} {:18s} {:s}"
        if not self.args.quiet:
            self.out.append(GefUtil.make_legend(fmt.format("task", "pid", "comm", "css_set", "cgroups (id:path)")))
        order = {hierarchy["cgrp"]: index for index, hierarchy in enumerate(self.kcg.hierarchies)}
        for info in self.memberships:
            items = []
            for cgroup in info["cgroups"] or []:
                hierarchy, path = self.kcg.paths.get(cgroup, (None, None))
                if hierarchy is None:
                    items.append((len(order), "?:{:#x}".format(cgroup or 0)))
                else:
                    items.append((order[hierarchy["cgrp"]], "{:s}:{:s}".format(hierarchy["label"].split(":")[0], path)))
            cgroups = " ".join(text for _, text in sorted(items))
            if info["cgroups"] is None:
                cgroups = "(broken css_set)"
            self.out.append("{:#018x} {:7d} {:16s} {:#018x} {:s}".format(
                info["task"], info["pid"], info["comm"], info["cset"] or 0, cgroups
            ))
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
        self.args = args
        self.quiet_info("Wait for memory scan")
        self.kcg = Kernel.cgroup()
        ret = self.kcg.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kcg.meta):
                func(line)
        if not ret or args.meta:
            return

        self.memberships = self.kcg.get_memberships()
        self.out = []
        for message in self.kcg.warnings:
            self.warn_add_out(message)
        for hierarchy in self.kcg.hierarchies:
            self.dump_hierarchy(hierarchy)
        self.dump_settings()
        self.dump_tasks()
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelLocksCommand(GenericCommand, BufferingOutput):
    """Display mutex/rwsem owners and the locks held by each task. Useful for investigating hangs and deadlocks."""

    _cmdline_ = "klocks"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-p", "--pid", type=int, help="select the held locks of this task pid (including threads).")
    parser.add_argument("-T", "--task-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="select the held locks of this task_struct address.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="comm string REGEXP filter.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}                              # list task->held_locks",
        "{0:s} --pid 1337",
        "{0:s} -f getty",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Lists task lock records and resolves mutex/rwsem owners and waiters automatically (CONFIG_LOCKDEP=y).",
        "Unknown lock types keep their records; a reader-owned rwsem has no single owner.",
        "State: held=holding the lock, waiting=waiting to acquire it, ?=unknown.",
        "",
        "Simplified lock structures:",
        "",
        "                               +--->+-task_struct-----------------+",
        "+-mutex/rw_semaphore-+         |    | pid, comm                   |",
        "| owner              |---------+    | lockdep_depth               |",
        "| ...                |              | held_locks[]                |",
        "| dep_map            |<---------+   |   +-held_lock------------+  |",
        "+--------------------+          +---|---| instance             |  |",
        "                                    |   | acquire_ip           |--|-->acquisition site",
        "                                    |   | read, trylock        |  |",
        "                                    |   +----------------------+  |",
        "                                    +-----------------------------+",
        "",
        "With PREEMPT_RT, the owner is in mutex.rtmutex or rw_semaphore.rwbase.rtmutex.",
    ])

    def add_wrapped(self, text):
        import textwrap
        width = max(1, GefUtil.get_terminal_size()[1])
        lines = textwrap.wrap(text, width, subsequent_indent=" " * min(4, width - 1), break_on_hyphens=False)
        self.out.extend(lines)
        return

    def get_task_entries(self):
        ktask = Kernel.task()
        if not ktask.initialize(threads=True):
            for func, line in Kernel.export_meta(self, ktask.meta):
                func(line)
            return None
        if not ktask.lwp_available():
            self.warn_add_out("Could not resolve the thread layout; only process leaders are shown")
        entries = ktask.get_task_entries(threads=True)
        self.tasks = {task: (pid, comm) for task, pid, comm in entries}
        return entries

    def dump_tasks(self):
        resolver = Kernel.locks()
        if not resolver.lockdep_enabled():
            self.info_add_out("lockdep is disabled (CONFIG_LOCKDEP=n)")
            return
        entries = self.get_task_entries()
        if entries is None:
            return
        if resolver.held_layout(entries) is None:
            self.err_add_out("Could not resolve the lockdep layout")
            return
        entries = KernelTask.filter_task_entries(
            entries, pid=self.args.pid, task_filter=self.args.task_filter, comm_filter=self.args.filter,
        )
        if not entries:
            self.err_add_out("No task matched")
        total = 0
        for task, pid, comm in entries:
            total += self.dump_task_locks(task, pid, comm)
        self.quiet_info_add_out("Number of lockdep records: {:d}".format(total))
        return

    def dump_task_locks(self, task, pid, comm):
        resolver = Kernel.locks()
        layout = resolver.held
        depth = read_int32_from_memory(task + layout["depth"], safe=True)
        if depth is None:
            self.warn_add_out("Could not read held_locks of task {:#x}".format(task))
            return 0
        if depth > 48:
            self.warn_add_out("Invalid lockdep_depth {:d} of task {:#x}".format(depth, task))
            return 0
        entries = []
        for index in range(depth):
            entry = resolver.read_held_lock(task + layout["base"] + index * layout["size"])
            if entry is None:
                self.warn_add_out("Could not read held_locks[{:d}] of task {:#x}".format(index, task))
            else:
                key = entry["instance"], entry["ip"]
                if key not in self.locks:
                    self.locks[key] = resolver.resolve_lock(entry, self.tasks)
                entry["lock"] = self.locks[key]
                entries.append((index, entry))
        if not entries:
            return 0
        title = "PID {:d} ({:s}), task {:#x}".format(pid, comm, task)
        if len(title) + 2 <= GefUtil.get_terminal_size()[1]:
            self.out.append(titlify(title, color="bold", msg_color="bold"))
        else:
            self.add_wrapped(title)
        if not self.args.quiet:
            legend = ["#", "lockdep_map", "kind", "state", "mode", "trylock", "context", "owner", "acquire_ip"]
            self.out.append(GefUtil.make_legend(self.fmt.format(*legend)))
        for index, entry in entries:
            self.dump_held_lock(entry, index, task)
        return len(entries)

    def dump_held_lock(self, entry, index, task):
        mode = {0: "exclusive", 1: "read", 2: "read-recursive"}.get(entry["read"], "?")
        state = {"acquired": "held", "waiting": "waiting"}.get(entry["state"], "?")
        kind, owner = "?", "-"
        info = entry["lock"]
        if info is not None:
            kind = info["kind"]
            if task in info["waiters"]:
                state = "waiting"
            elif info["task"] == task:
                state = "held"
            if info["task"]:
                owner = "{:d}/{:s}".format(*self.tasks[info["task"]])
            elif info["state"] == "readers":
                owner = "shared"
        cells = [str(index), AddressUtil.format_address(entry["instance"]), kind, state, mode]
        context = {0: "task", 1: "softirq", 2: "hardirq", 3: "soft+hardirq"}[entry["irq_context"]]
        trylock = "no"
        if entry["trylock"]:
            trylock = "yes"
        acquire_ip = Symbol.format(entry["ip"], ksym="prefer", show_address=True, nocolor=True)
        self.out.append(self.fmt.format(*cells, trylock, context, owner, acquire_ip))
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
        self.args = args
        self.locks = {}
        width = max(11, AddressUtil.get_format_address_width())
        self.fmt = "{:>3s} {:%ds} {:5s} {:7s} {:14s} {:7s} {:12s} {:24s} {:s}" % width
        self.quiet_info("Wait for memory scan")
        if not (is_kgdb() and GefUtil.sizeof("task_struct") is not None):
            if Kernel.version() is None:
                err("Could not find Linux kernel")
                return
        self.out = []
        self.dump_tasks()
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelPacketCommand(GenericCommand, BufferingOutput):
    """Display the rings (pg_vec) of AF_PACKET sockets and the AF_NETLINK sockets."""

    _cmdline_ = "kpacket"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-p", "--pid", type=int, help="select the sockets of this pid.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
        "{0:s} --pid 1337",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "Simplified AF_PACKET structure:",
        "",
        "+-packet_sock--------+     +-pgv[]--+     +-block (2^pg_vec_order pages)-+",
        "| sk                 |  +->| buffer |---->| frame (frame_size)           |",
        "| ...                |  |  | buffer |--+  | frame                        |",
        "| rx_ring            |  |  | ...    |  |  | ...                          |",
        "|   pg_vec           |--+  +--------+  |  +------------------------------+",
        "|   head             |                 +->+-block------------------------+",
        "|   frames_per_block |                    | ...                          |",
        "|   frame_size       |                    +------------------------------+",
        "|   frame_max        |",
        "|   pg_vec_order     |",
        "|   pg_vec_pages     |",
        "|   pg_vec_len       |",
        "|   ...              |",
        "| tx_ring            |",
        "|   ...              |",
        "| ...                |",
        "| tp_version         |",
        "| ...                |",
        "| prot_hook          |",
        "|   func             |--->packet_rcv, tpacket_rcv (while rx_ring is set up) or packet_rcv_spkt",
        "|   af_packet_priv   |--->packet_sock",
        "|   ...              |",
        "+--------------------+",
        "",
        "pg_vec is the kmalloc()ed array of struct pgv, and the blocks are from __get_free_pages() or vzalloc().",
        "TPACKET_V3 uses the blocks of rx_ring instead of the frames.",
        "",
        "Simplified AF_NETLINK structure:",
        "",
        "+-netlink_sock----+",
        "| sk              |",
        "|   ...           |",
        "|   sk_protocol   |",
        "|   ...           |",
        "| flags (v6.6~)   |",
        "| portid          |",
        "| dst_portid      |",
        "| dst_group       |",
        "| ...             |",
        "| ngroups         |",
        "| groups          |--->unsigned long[] (the bitmap of the subscribed groups)",
        "| ...             |",
        "| wait            |",
        "| ...             |",
        "+-----------------+",
        "",
        "Only AF_PACKET and AF_NETLINK sockets are shown. Use `ksock` for the others such as TCP and UDP,",
        "e.g., `ksock -d --fd 3` hexdumps the skbs queued in the socket of fd 3.",
    ])

    def dump_packet(self, entry):
        info = self.kpacket.read_packet(entry["sock"])
        title = "packet_sock {:#x}: pid {:d} ({:s}) fd {:d}".format(
            entry["sock"], entry["pid"] or 0, entry["comm"] or "?", entry["fd"],
        )
        if info["version"] is not None:
            title += ", {:s}".format(self.kpacket.TPACKET_VERSIONS.get(info["version"], str(info["version"])))
        self.out.append(titlify(title, color="bold", msg_color="bold"))

        PAGE_SIZE = KernelAddressHeuristicFinder.consts().PAGE_SIZE
        fmt = "{:7s} {:18s} {:>6s} {:>10s} {:>5s} {:>10s} {:>8s} {:>9s} {:>8s}"
        if not self.args.quiet:
            legend = ["ring", "pg_vec", "blocks", "block size", "order", "frame size", "frames", "per block", "head"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for name, ring in info["rings"]:
            if ring is None or not ring["pg_vec"]:
                self.out.append("{:7s} none".format(name))
                continue
            self.out.append(fmt.format(
                name, "{:#018x}".format(ring["pg_vec"]), str(ring["pg_vec_len"]),
                "{:#x}".format(ring["pg_vec_pages"] * PAGE_SIZE), str(ring["pg_vec_order"]),
                "{:#x}".format(ring["frame_size"]), str(ring["frame_max"] + 1), str(ring["frames_per_block"]),
                str(ring["head"]),
            ))

        for name, ring in info["rings"]:
            if ring is None or not ring["pg_vec"]:
                continue
            self.out.append(titlify("{:s} blocks".format(name)))
            if ring["blocks"] is None:
                self.out.append("??? (pg_vec is not readable)")
                continue
            fmt = "{:>6s} {:18s} {:18s}"
            if not self.args.quiet:
                self.out.append(GefUtil.make_legend(fmt.format("index", "&pg_vec[index]", "buffer")))
            for index, block in enumerate(ring["blocks"]):
                slot = ring["pg_vec"] + index * runtime.current_arch.ptrsize
                self.out.append(fmt.format(str(index), "{:#018x}".format(slot), "{:#018x}".format(block)))
            if ring["pg_vec_len"] > len(ring["blocks"]):
                self.out.append("... ({:d} blocks in total)".format(ring["pg_vec_len"]))
        return

    def dump_netlinks(self, entries):
        self.out.append(titlify("netlink_sock", color="bold", msg_color="bold"))
        fmt = "{:18s} {:>7s} {:>4s} {:16s} {:22s} {:>10s} {:>10s} {:>9s} {:s}"
        if not self.args.quiet:
            legend = ["netlink_sock", "pid", "fd", "comm", "protocol", "portid", "dst_portid", "dst_group", "groups (ngroups)"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for entry in entries:
            info = self.kpacket.read_netlink(entry["sock"])
            protocol = "?"
            if info["protocol"] is not None:
                protocol = self.kpacket.NETLINK_PROTOCOLS.get(info["protocol"], str(info["protocol"]))
            groups = "-"
            if info["groups"] is not None:
                groups = "{:s} ({:d})".format(",".join("{:#x}".format(x) for x in info["groups"]), info["ngroups"])
            self.out.append(fmt.format(
                "{:#018x}".format(entry["sock"]), str(entry["pid"] or 0), str(entry["fd"]), entry["comm"] or "?",
                protocol, str(info["portid"]), str(info["dst_portid"]), str(info["dst_group"]), groups,
            ))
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
        self.args = args
        self.quiet_info("Wait for memory scan")
        self.kpacket = Kernel.packet()
        ret = self.kpacket.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kpacket.meta):
                func(line)
        if not ret or args.meta:
            return

        self.out = []
        packets = []
        for entry in self.kpacket.packets:
            if args.pid is not None and entry["pid"] != args.pid:
                continue
            packets.append(entry)
        netlinks = []
        for entry in self.kpacket.netlinks:
            if args.pid is not None and entry["pid"] != args.pid:
                continue
            netlinks.append(entry)
        if not packets and not netlinks:
            self.quiet_info("Nothing to dump")
            return

        if packets:
            if self.kpacket.packet_layout is None:
                self.err_add_out("Could not resolve the layout of packet_sock")
            else:
                for entry in packets:
                    self.dump_packet(entry)
        if netlinks:
            if self.kpacket.netlink_layout is None:
                self.err_add_out("Could not resolve the layout of netlink_sock")
            else:
                self.dump_netlinks(netlinks)
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelProcfsCommand(GenericCommand, BufferingOutput):
    """Display the proc_dir_entry tree. It helps to find the entries a rootkit hides."""

    _cmdline_ = "kprocfs"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "The tree is read from proc_root instead of readdir, so an entry hidden by hooking readdir or lookup is listed.",
        "/proc/<pid>, /proc/self (except v3.8), /proc/thread-self and the entries under /proc/sys are not proc_dir_entry.",
        "/proc/net is another tree for each network namespace (net->proc_net). The one of init_net is shown.",
        "proc_ops is proc_fops before v5.6, and proc_dir_ops for a directory since v5.6. Use `kops` to see the handlers.",
        "",
        "Simplified proc_dir_entry structure:",
        "",
        "[v3.19~]",
        "+-proc_root-----+        +-proc_dir_entry-+        +-proc_dir_entry-+",
        "| proc_iops     |        | proc_iops      |        | ...            |",
        "| proc_ops      |        | proc_ops       |        | parent         |",
        "| ...           |        | ...            |        | subdir         |",
        "| parent        |        | parent         |        | subdir_node    |<-+",
        "| subdir        |---+    | subdir         |        |   ...          |  |",
        "| subdir_node   |   +--->| subdir_node    |        | name           |  |",
        "| name          |        |   rb_right     |---+    | mode           |  |",
        "| mode          |        |   rb_left      |   |    +----------------+  |",
        "+---------------+        | name           |   |                        |",
        "                         | mode           |   +------------------------+",
        "                         +----------------+",
        "",
        "The parent of each entry points back to its directory.",
        "Until v3.18, subdir points to the first child, and next links the siblings.",
        "",
        "+-init_net-+       +-proc_dir_entry-+",
        "| ...      |  +--->| ...            |",
        "| proc_net |--+    | parent         |--->proc_root (but not linked from proc_root)",
        "| ...      |       | subdir         |--->the tree of /proc/net",
        "+----------+       | name           |--->\"net\"",
        "                   +----------------+",
    ])

    def append_entry(self, pde, path, label, prefix):
        mode = self.kprocfs.read_mode(pde)
        if mode is None:
            mode_text = "?"
        else:
            mode_text = KernelPath.mode_string(mode)
        cells = []
        for key in ["proc_iops", "proc_ops"]:
            value = read_int_from_memory(pde + self.kprocfs.layout[key], safe=True)
            if value is None:
                cells.append("?")
            else:
                cells.append("{:#018x}".format(value))
        iops_text, ops_text = cells
        self.out.append("{:#018x} {:10s} {:18s} {:18s} {:s}".format(pde, mode_text, iops_text, ops_text, label))
        self.seen.add(pde)

        children, broken = self.kprocfs.read_children(pde)
        if broken:
            self.warn_add_out("The children of {:s} are incomplete".format(path))
        entries = sorted((self.kprocfs.read_name(child) or "?", child) for child in children)
        for index, (name, child) in enumerate(entries):
            if len(self.seen) >= KernelProcfs.MAX_ENTRIES:
                self.warn_add_out("Stopped at the entry limit ({:#x})".format(KernelProcfs.MAX_ENTRIES))
                return
            if index == len(entries) - 1:
                tree, next_prefix = "└── ", prefix + "    "
            else:
                tree, next_prefix = "├── ", prefix + "│   "
            parent = read_int_from_memory(child + self.kprocfs.layout["parent"], safe=True)
            if parent != pde or child in self.seen:
                # not followed; the child is not linked consistently
                self.out.append("{:#018x} {:10s} {:18s} {:18s} {:s}{:s}{:s} [broken link]".format(
                    child, "?", "?", "?", prefix, tree, name))
                continue
            self.append_entry(child, path + "/" + name, prefix + tree + name, next_prefix)
        return

    def dump_tree(self, root, path, title):
        self.out.append(titlify("{:s}: {:#x}".format(title, root)))
        if not self.args.quiet:
            fmt = "{:18s} {:10s} {:18s} {:18s} {:s}"
            legend = ["proc_dir_entry", "mode", "proc_iops", self.kprocfs.ops_name, "name"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        self.append_entry(root, path, path, "")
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
        self.args = args
        self.quiet_info("Wait for memory scan")
        self.kprocfs = Kernel.procfs()
        ret = self.kprocfs.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, self.kprocfs.meta):
                func(line)
        if not ret or args.meta:
            return

        self.out = []
        self.seen = set()
        self.dump_tree(self.kprocfs.proc_root, "/proc", "proc_root")
        if self.kprocfs.proc_net is not None:
            self.dump_tree(self.kprocfs.proc_net, "/proc/net", "init_net->proc_net")
        elif KernelAddressHeuristicFinderUtil.has_networking_symbols() is not False:
            self.warn_add_out("Could not find init_net->proc_net, so /proc/net is not shown")
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelRcuCommand(GenericCommand, BufferingOutput):
    """Display the RCU callbacks waiting for a grace period. Useful for tracing delayed frees."""

    _cmdline_ = "krcu"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Lists the callbacks of call_rcu(), call_srcu() and call_rcu_tasks*(), and the objects of kfree_rcu() and",
        "kvfree_rcu(). They are freed after a grace period (GP) ends, which is later than the call.",
        "",
        "state:",
        "  done                : the GP has ended, and the callback is invoked soon.",
        "  wait                : waiting for the current GP.",
        "  next-ready          : waiting for the next GP.",
        "  next                : no GP is assigned yet.",
        "  bypass, nocb        : queued for an offloaded cpu (rcu_nocbs=).",
        "  queue, check0/1     : the batches of SRCU before Tree SRCU, which are processed in this order.",
        "  batch               : kvfree_rcu() has not requested a GP yet.",
        "object: the slab object that contains rcu_head, or the pointer that kfree_rcu() and kvfree_rcu() free.",
        "",
        "Simplified callback list (rcu_data, srcu_data and rcu_tasks_percpu are per-cpu):",
        "",
        "+-rcu_data----+      +-rcu_head-+    +-rcu_head-+    +-rcu_head-+",
        "| ...         |  +-->| next     |--->| next     |--->| next     |--->NULL",
        "| cblist      |  |   | func     |    | func     |    | func     |",
        "|   head      |--+   +----------+    +----------+    +----------+",
        "|   tails[0]  |--+         ^                               ^",
        "|   tails[1]  |--|---------+                               |",
        "|   tails[2]  |--|-----------------------------------------+",
        "|   tails[3]  |--|-----------------------------------------+",
        "| ...         |  +--->&cblist.head while the segment is empty",
        "+-------------+",
        "",
        "Each tail points to the last callback of its segment: done, wait, next-ready and next.",
        "",
        "Simplified kvfree_rcu() batches:",
        "",
        "+-krc (per-cpu)-------+",
        "| head                |--->rcu_head--->rcu_head--->...       ==> state `batch`",
        "| bulk_head[2]        |--->kvfree_rcu_bulk_data.records[]    ==> state `batch`",
        "| krw_arr[2]          |",
        "|   rcu_work          |--->queued as a callback (rcu_work_rcufn)",
        "|   head_free         |--->rcu_head--->rcu_head--->...       ==> state `wait`",
        "|   bulk_head_free[2] |--->kvfree_rcu_bulk_data.records[]    ==> state `wait`",
        "|   krcp              |",
        "| monitor_work        |",
        "+---------------------+",
        "",
        "+-kmem_cache--+     +-slub_percpu_sheaves-+     +-slab_sheaf-+",
        "| cpu_sheaves |---->| main                |     | rcu_head   |--->queued as a callback (rcu_free_sheaf)",
        "| ...         |     | spare               |     | cache      |    when it is full",
        "+-------------+     | rcu_free            |---->| size       |",
        "                    +---------------------+     | objects[]  |--->objects  ==> state `batch`",
        "                                                +------------+",
    ])

    # the order of the queues to display
    KIND_ORDER = {"rcu": 0, "tiny": 1, "srcu": 2, "tasks": 3, "krc": 4, "sheaf": 5}

    def resolve_object(self, address):
        """Return (the slab object that contains `address`, the name of its cache), or (None, None)."""
        obj = Kernel.get_slab_object(address)
        if obj is None:
            return None, None
        if obj["object_base"] is None:
            return None, None
        return obj["object_base"], obj["name"]

    def dump_queue(self, queue):
        width = AddressUtil.get_format_address_width()
        rows = []
        for entry in queue["entries"]:
            if entry["rcu_head"] is None:
                rcu_head = "-"
            else:
                rcu_head = "{:#0{w}x}".format(entry["rcu_head"], w=width)
            # the object to be freed is given, or it contains rcu_head
            if entry["object"] is not None:
                _, cache = self.resolve_object(entry["object"])
                obj = entry["object"]
            else:
                obj, cache = self.resolve_object(entry["rcu_head"])
            if cache is None:
                cache = "-"
            if obj is None:
                obj = "-"
            else:
                obj = "{:#0{w}x}".format(obj, w=width)
            # what kvfree_rcu() batches is not a callback
            if entry["func"] is None:
                if queue["kind"] == "sheaf":
                    callback = "kfree_rcu"
                else:
                    callback = "kvfree_rcu"
            elif entry["func"] < KernelRcu.KFREE_OFFSET_MAX:
                callback = "kfree_rcu (rcu_head at +{:#x})".format(entry["func"])
            else:
                callback = Symbol.format(entry["func"], missing="NO_SYMBOL", ksym="prefer", show_address=True, nocolor=True)
            rows.append([rcu_head, entry["state"], obj, cache, callback])

            # the objects of kfree_rcu() in a full sheaf wait with it
            if "sheaf_objects" in entry:
                for pointer in entry["sheaf_objects"]:
                    obj = "{:#0{w}x}".format(pointer, w=width)
                    rows.append(["-", entry["state"], obj, entry["sheaf_cache"], "kfree_rcu (in the sheaf)"])

        if queue["cpu"] is None:
            title = "{:s}: {:#x}".format(queue["name"], queue["address"])
        else:
            title = "cpu{:d} {:s}: {:#x}".format(queue["cpu"], queue["name"], queue["address"])
        self.out.append(titlify("{:s} (entries: {:d})".format(title, len(queue["entries"]))))
        cache_width = max([20] + [len(row[3]) for row in rows])
        fmt = "{:<{w}s} {:<10s} {:<{w}s} {:<{cw}s} {:s}"
        if not self.args.quiet:
            legend = ["rcu_head", "state", "object", "cache", "callback"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend, w=width, cw=cache_width)))
        for row in rows:
            self.out.append(fmt.format(*row, w=width, cw=cache_width).rstrip())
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
        self.args = args
        # the version is detected at the first command, which takes a while
        self.quiet_info("Wait for memory scan")
        kversion = Kernel.version()
        if kversion is None:
            err("Could not find Linux kernel")
            return
        if kversion < "3.0":
            err("Unsupported before v3.0")
            return

        krcu = Kernel.rcu()
        ret = krcu.initialize()
        if args.meta or not ret:
            for func, line in Kernel.export_meta(self, krcu.meta):
                func(line)
        if not ret:
            err("Could not find any queue of RCU")
            return

        if args.meta:
            counts = {}
            for queue in krcu.queues:
                counts[queue["kind"]] = counts.get(queue["kind"], 0) + 1
            for kind in sorted(counts, key=lambda x: self.KIND_ORDER[x]):
                self.quiet_info("{:s} queues: {:d}".format(kind, counts[kind]))
            for reason in krcu.incomplete:
                self.quiet_warn("Incomplete: {:s}".format(reason))
            return

        def sort_key(queue):
            if queue["cpu"] is None:
                cpu = -1
            else:
                cpu = queue["cpu"]
            return self.KIND_ORDER[queue["kind"]], queue["name"], cpu

        self.out = []
        total = 0
        for queue in sorted(krcu.queues, key=sort_key):
            if not queue["entries"]:
                continue
            self.dump_queue(queue)
            total += len(queue["entries"])
        self.quiet_info_add_out("{:d} entries in {:d} queues".format(total, len(krcu.queues)))
        for reason in krcu.incomplete:
            self.warn_add_out("Incomplete: {:s}".format(reason))
        self.print_output(check_terminal_size=True)
        return
