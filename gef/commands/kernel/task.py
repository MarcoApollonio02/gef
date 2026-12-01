"""GEF kernel commands (category 06-f) extracted from the monolithic gef.py.

Qemu-system/KGDB Cooperation - Linux Task: the `ktask`/`kfiles` task-state
family (task, files, saved-regs, signals, namespaces). Auto-discovered by
gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import collections
import os
import re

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
    switch_to_intel_syntax,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Permission
from gef.core.cache import Cache
from gef.core.color import Color, err, info, titlify, warn
from gef.core.config import Config
from gef.core.instruction import Disasm
from gef.core.display import ProgressBar
from gef.core.kernel import (
    AddrMap,
    Kernel,
    KernelListHead,
    KernelMM,
    KernelSeccomp,
    KernelSighand,
    KernelTask,
    KernelText,
    Ksym,
)
from gef.core.memory import (
    hexdump,
    is_ascii_string,
    is_double_link_list,
    is_valid_addr,
    is_valid_addr_addr,
    p32,
    p64,
    read_cstring_from_memory,
    read_int16_from_memory,
    read_int32_from_memory,
    read_int64_from_memory,
    read_int_from_memory,
    read_memory,
)
from gef.core.pagewalk import KernelAddressHeuristicFinder, KernelAddressHeuristicFinderUtil
from gef.core.process import (
    LinuxSignal,
    get_pagesize,
    is_arm,
    is_32bit,
    is_64bit,
    is_arm32,
    is_arm64,
    is_kdb,
    is_kgdb,
    is_loongarch64,
    is_mips,
    is_ppc,
    is_riscv,
    is_s390x,
    is_sparc32,
    is_x86,
    is_x86_32,
    is_x86_64,
)
from gef.core.registers import get_register, to_unsigned_long
from gef.core.strings import String
from gef.core.syscall import Syscall
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil, align, align_to_ptrsize, slice_unpack


@register_command
class KernelTaskCommand(GenericCommand, BufferingOutput):
    """Display process list."""

    _cmdline_ = "ktask"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="comm string REGEXP filter.")
    parser.add_argument("-T", "--task-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="task address filter.")
    parser.add_argument("-m", "--print-maps", action="store_true", help="print memory map for each user-land process.")
    parser.add_argument("-r", "--print-regs", action="store_true",
                        help="print general registers saved on kstack for each user-land process.")
    parser.add_argument("-i", "--print-all-id", action="store_true", help="print suid, sgid, euid, egid, fsuid and fsgid.")
    parser.add_argument("-t", "--print-thread", action="store_true", help="display by thread (LWP), not by process.")
    parser.add_argument("-F", "--print-fd", action="store_true", help="print file descriptors for each user process.")
    parser.add_argument("-s", "--print-sighand", action="store_true", help="print signal handlers for each user process.")
    parser.add_argument("-S", "--print-seccomp", action="store_true",
                        help="dump the seccomp filter. If the tool is available, it dumps orig_prog; "
                             "otherwise, it disassembles bpf_func.")
    parser.add_argument("-N", "--print-namespace", action="store_true", help="print namespaces for each user process.")
    parser.add_argument("-u", "--user-process-only", action="store_true", help="display user-land process (+ thread) only.")
    parser.add_argument("--no-current", action="store_true", help="ignore the current task of each CPU (for kdiff).")
    parser.add_argument("--init-task", type=AddressUtil.parse_address, help="specifies the address of init_task.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("--all", action="store_true", help="enable all options.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -T 0xffff888012345000  # task address filter",
        "{0:s} -f bash                # comm string filter",
        "{0:s} --all                  # it means -mritFsSN",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "Simplified task_struct structure:",
        "",
        "    +-init_task-+",
        "    | list_head |---+    +-->+-kstack----------+    +--->+-vm_area_struct--+",
        "    +-----------+   |    |   | (thread_info)   |    |    | vm_start        |",
        "                    |    |   | STACK_END_MAGIC |    |    | vm_end          |",
        "+-------------------+    |   | ...             |    |    | vm_next (~6.0)  |",
        "|                        |   | ...             |    |    | ...             |",
        "|   +-task_struct---+    |   | ...             |    |    | vm_flags        |",
        "|   | (thread_info) |    |   | ...             |    |    | vm_file         |-----+",
        "|   | ...           |    |   | pt_regs         |    |    | ...             |     |",
        "|   | stack         |----+   +-----------------+    |    +-----------------+     |",
        "|   | ...           |                               |                            |",
        "+-->| tasks         |-->...               +---------+<------------------------+  |",
        "    | ...           |                     |                                   |  |",
        "    | mm            |-->+-mm_struct----+  |  +-------->+-maple_node(6.1~)--+  |  |",
        "    | ...           |   | mmap (~6.0)  |--+  |         | ...               |  |  |",
        "    | pid           |   | ...          |     |         | mr64|ma64|alloc   |  |  |",
        "    | tgid          |   | mm_mt (6.1~) |     |         |   ...             |  |  |",
        "    | ...           |   |   ma_root    |-----+         |   slot[]          |--+  |",
        "    | stack_canary  |   | ...          |               +-------------------+     |",
        "    | ...           |   +--------------+                                         |",
        "    | group_leader  |                                         +------------------+       +-mount----------+",
        "    | ...           |         +-->+-cred--------------+       |                          | ...            |",
        "    | thread_group  |-->...   |   | ...               |       |                          | mnt_parent     |-->mount",
        "    | ...           |         |   | uid, gid          |       |                          | mnt_mountpoint |-->dentry",
        "    | cred          |---------+   | suid, sgid        |       |                       +->| mnt (vfsmount) |",
        "    | ...           |             | euid, egid        |       |                       |  |   mnt_root     |-->dentry",
        "    | comm[16]      |             | fsuid, fsgid      |       |                       |  |   ...          |",
        "    | ...           |             | ..., user_ns, ... |       |                       |  | ...            |",
        "    | files         |--+          +-------------------+       |                       |  +----------------+",
        "    | ...           |  |                                      |                       |",
        "    | nsproxy       |------->+-nsproxy----------------+       |                       | +--->+-dentry-----+",
        "    | ...           |  |     | count                  |       |                       | |    | ...        |",
        "    | sighand       |-----+  | uts_ns, ipc_ns, mnt_ns |       |                       | |    | d_parent   |-->dentry",
        "    | ...           |  |  |  | pid_ns_for_children    |       |                       | |    | ...        |",
        "    | seccomp       |  |  |  | net_ns, time_ns, ...   |       |                       | |    | d_inode    |--+",
        "    | ...           |  |  |  +------------------------+       |                       | |    | d_iname    |  |",
        "    +---------------+  |  |                                   |                       | |    | ...        |  |",
        "                       |  +->+-sighand_struct----+            |                       | |    +------------+  |",
        "                       |     | ...               |            v                       | |                    |",
        "                       |     | action[64]        |            +-->+-file-----------+  | | +------------------+",
        "+----------------------+     +-------------------+            |   | ...            |  | | |",
        "|                                                             |   | f_path         |  | | v",
        "+-->+-files_struct-+  +-->+-fdtable---+  +-->+-file*[]-----+  |   |   mnt          |--+ | +->+-inode------+",
        "    | ...          |  |   | max_fds   |  |   | [0]         |--+   |   dentry       |----+ |  | ...        |",
        "    | fdt          |--+   | fd        |--+   | ...         |      | f_inode (3.9~) |------+  | i_ino      |",
        "    | ...          |      | ...       |      | [max_fds-1] |      | ...            |         | ...        |",
        "    +--------------+      +-----------+      +-------------+      +----------------+         +------------+",
        "",
        "This command will only track tasks that can be tracked from `init_task` or the result of `kcurrent` command.",
        "Other tasks (such as `swapper/1` if thread 1 is running some task) will not be detected.",
    ])

    def show_init_task_recovery_hint(self, init_task):
        if init_task is not None:
            return

        if self.ktask.init_task is not None:
            try:
                klayout = Kernel.layout()
            except (gdb.error, gdb.MemoryError):
                klayout = None
            if klayout is None:
                image_starts = []
            else:
                image_starts = [x for x in (klayout.text_base, klayout.ro_base, klayout.rw_base) if x]
            if klayout is None:
                image_ends = []
            else:
                image_ends = [x for x in (klayout.text_end, klayout.ro_end, klayout.rw_end) if x]
            if image_starts and image_ends:
                image_start = min(image_starts)
                image_end = max(image_ends)
                if image_start <= self.ktask.init_task < image_end:
                    return
                # not quiet, since the shortcuts (e.g., kfiles) always pass --quiet
                warn("Hint: init_task looks outside the kernel image (kbase: {:#x} - {:#x}).".format(
                    image_start, image_end,
                ))

        warn("Retry with: ktask --init-task <addr>")
        return

    def append_task_legend(self):
        if self.args.quiet:
            return
        fmt = "{:<18s} {:7s} {:3s} {:<7s} {:<16s} {:<18s} [{:s}] {:<8s} {:<18s} {:<18s}"
        if self.args.print_all_id:
            id_names = ["uid", "gid", "suid", "sgid", "euid", "egid", "fsuid", "fsgid"]
            ids_fmt = "{:>5s} {:>5s} {:>5s} {:>5s} {:>5s} {:>5s} {:>5s} {:>5s}"
        else:
            id_names = ["uid", "gid"]
            ids_fmt = "{:>5s} {:>5s}"
        legend = [
            "task", "current", "K/U", "lwpid", "task->comm", "task->cred",
            ids_fmt.format(*id_names), "seccomp", "kstack", "kcanary",
        ]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        return

    def get_namespace_detail(self, ns_type, ns, context):
        info = self.ktask.get_namespace_info(ns_type, ns, context)
        if info["inum"] is None:
            inum = "-"
        else:
            inum = "{:s}:[{:d}]".format(ns_type, info["inum"])
        detail = ""
        if info["level"] is not None:
            if ns_type == "pid":
                detail = "level={:d} parent={:#x}".format(info["level"], info["parent"])
            else:
                detail = "level={:d} owner={:d} parent={:#x}".format(info["level"], info["owner"], info["parent"])
        return inum, detail

    def dump_maps(self, task, comm_string):
        maps = self.ktask.kmm.get_task_maps(task)
        for message in self.ktask.kmm.pop_warnings():
            self.quiet_warn(message)
        if not maps:
            return False
        self.out.append(titlify("memory map of `{:s}`".format(comm_string)))
        for vm_area in maps:
            self.out.append("{:#018x}-{:#018x} {:s} {:s}".format(
                vm_area.start, vm_area.end, vm_area.flags, vm_area.file,
            ).rstrip())
        return True

    def dump_regs(self, kstack, comm_string):
        try:
            regs = self.ktask.get_regs(kstack, self.ktask.offset_ptregs)
        except gdb.MemoryError:
            # PPC32 may not read the kstack of a sleeping task in the vmalloc area (see get_offset_stack)
            self.warn_add_out("Could not read the registers of `{:s}` at kstack {:#x}".format(comm_string, kstack))
            return True
        if not regs:
            return False
        self.out.append(titlify("registers of `{:s}`".format(comm_string)))
        nr_table = Syscall.get_syscall_table().nr_table
        syscall_nr_regs = ["orig_rax", "orig_eax", "x8", "v0", "g1"]
        # r7, r0 and a7 are general registers of the other arches too
        if is_arm32():
            syscall_nr_regs.append("r7")
        elif is_ppc():
            syscall_nr_regs.append("r0")
        elif is_riscv() or is_loongarch64():
            syscall_nr_regs.append("a7")
        # a compat task uses the numbers of the 32-bit table, and AArch32 passes it in r7 (x7)
        if is_x86_64() and regs["cs"] & 0xffff == 0x23: # __USER32_CS
            nr_table = Syscall.get_syscall_table("X86", "Emulated-32").nr_table
        elif is_arm64() and regs["pstate"] & 0x10: # PSR_MODE32_BIT
            nr_table = Syscall.get_syscall_table("ARM", "Emulated-32").nr_table
            syscall_nr_regs = ["x7"]
        for name, value in regs.items():
            if name in syscall_nr_regs and value in nr_table:
                self.out.append("{:16s}: {:s} ({:s})".format(
                    name, AddressUtil.format_address(value, long_fmt=True), nr_table[value].name,
                ))
            else:
                self.out.append("{:16s}: {:s}".format(
                    name, AddressUtil.format_address(value, long_fmt=True),
                ))
        return True

    def dump_files(self, task, comm_string):
        self.out.append(titlify("file descriptors of `{:s}`".format(comm_string)))
        fmt = "{:4s} {:7s} {:18s} {:18s} {:18s} {:s}"
        legend = ["fd", "cloexec", "struct file", "struct dentry", "struct inode", "path"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        entries, warnings = self.ktask.get_file_details(task)
        for entry in entries:
            if entry["cloexec"] is None:
                cloexec_str = "?"
            else:
                cloexec_str = str(entry["cloexec"])
            self.out.append("{:<4d} {:7s} {:#018x} {:#018x} {:#018x} {:s}".format(
                entry["fd"], cloexec_str, entry["file"], entry["dentry"], entry["inode"], entry["path"],
            ))
        for warning in warnings:
            self.warn_add_out(warning)
        return

    def dump_sighands(self, task, comm_string):
        info = self.ktask.get_sighands(task)
        for message in Kernel.mm().pop_warnings():
            self.quiet_warn(message)
        libc = info["libc"]
        nsig = KernelSighand.get_nsig()
        if nsig == 128:
            libc_names = LinuxSignal.get_libc_names(libc, rtmax=127) # the libc leaves the 128th signal unused
        else:
            libc_names = LinuxSignal.get_libc_names(libc)
        if libc:
            self.out.append(titlify("sighandlers of `{:s}` ({:s})".format(comm_string, libc)))
        else:
            self.out.append(titlify("sighandlers of `{:s}`".format(comm_string)))
        flags_list = [LinuxSignal.format_flags(action["flags"], self.ktask.sa_flags_extra) for action in info["actions"]]
        # SA_RESTORER and the flags only the kernel sees can make the flags wider than the legend
        flags_width = max([42] + [len(flags) for flags in flags_list])
        # MIPS has 128 signals
        fmt = "{:15s} {:11s} {:18s} {:18s} {:18s} {:{:d}s} {:s}"
        legend = ["sig", "libc name", "sigaction", "handler", "restorer", "flags", flags_width, "mask"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for action, flags in zip(info["actions"], flags_list):
            number = action["number"]
            signame = self.ktask.signame_list.get(number, "???")
            handler = action["handler"]
            if handler == 0:
                handler = "SIG_DFL"
            elif handler == 1:
                handler = "SIG_IGN"
            elif handler == AddressUtil.get_vmem_end_mask():
                handler = "SIG_ERR"
            else:
                handler = "{:#018x}".format(handler)
            if action["restorer"] is None:
                restorer = "-"
            else:
                restorer = "{:#018x}".format(action["restorer"])
            self.out.append("{:<3d} {:11s} {:11s} {:#018x} {:18s} {:18s} {:{:d}s} {:s}".format(
                number, signame, libc_names.get(number, "-"), action["address"], handler, restorer, flags, flags_width,
                LinuxSignal.format_mask(action["mask"], self.ktask.signame_list, compact=True, nsig=nsig),
            ).rstrip())
        return

    def dump_namespace(self, task, comm_string, namespace_context):
        self.out.append(titlify("namespace of `{:s}`".format(comm_string)))
        fmt = "{:30s} {:18s} {:8s} {:24s} {:s}"
        legend = ["name", "value", "init_ns?", "inum", "detail"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))
        for entry in self.ktask.get_namespace_entries(task, namespace_context):
            value = entry["value"]
            if value is None:
                self.out.append("{:30s} {:18s} {:8s}".format(entry["name"], "unknown", "-").rstrip())
                continue
            if entry["is_init"] is None:
                is_init = "-"
            else:
                is_init = str(entry["is_init"])
            inum, detail = "-", ""
            if entry["type"] is not None:
                inum, detail = self.get_namespace_detail(entry["type"], value, namespace_context)
            self.out.append("{:30s} {:#018x} {:8s} {:24s} {:s}".format(
                entry["name"], value, is_init, inum, detail,
            ).rstrip())
        return

    def dump_seccomp(self, task, comm_string):
        if not KernelSeccomp.is_enabled(task, self.ktask.offset_stack):
            return False
        self.out.append(titlify("seccomp of `{:s}`".format(comm_string)))
        fmt = "{:18s} {:25s} {:12s} {:18s}"
        legend = ["&task.seccomp", "mode", "filter_count", "filter"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        task_info = self.ktask.kseccomp.parse_task(task)
        mode_str = "{:d} ({:s})".format(task_info.mode, task_info.mode_name)
        self.out.append("{:#018x} {:25s} {:<12d} {:#018x}".format(
            task_info.address, mode_str, task_info.filter_count, task_info.first_filter,
        ))

        filters = iter(self.ktask.kseccomp.iter_filters(task_info))
        for i in ProgressBar(range(task_info.filter_count), desc="filter", disable=self.args.quiet):
            filter_info = next(filters, None)
            if filter_info is None:
                break
            self.out.append("")
            self.out.append(
                "[{:d}/{:d}] filter:{:#x} prev:{:#x} prog:{:#x} bpf_func:{:#x} jited_len:{:#x} orig_prog:{:#x}".format(
                    i + 1, task_info.filter_count, filter_info.address, filter_info.previous,
                    filter_info.prog, filter_info.bpf_func, filter_info.jited_len, filter_info.orig_prog,
                )
            )
            disassembly = self.ktask.kseccomp.disassemble(filter_info)
            if disassembly is None:
                self.warn_add_out("Could not read seccomp filter {:#x}".format(filter_info.address))
            else:
                self.out.extend(disassembly)
        return True

    def dump_task_details(self, task_info, namespace_context):
        task = task_info["task"]
        comm_string = task_info["comm"]
        is_user = not task_info["is_kthread"]
        additional = False

        if self.args.print_maps:
            additional = self.dump_maps(task, comm_string) or additional
        # an exited task may have freed its kstack (NULL)
        if is_user and self.args.print_regs and task_info["kstack"] and self.ktask.offset_ptregs is not None:
            additional = self.dump_regs(task_info["kstack"], comm_string) or additional
        if is_user and self.args.print_fd:
            additional = True
            self.dump_files(task, comm_string)
        if is_user and self.args.print_sighand:
            additional = True
            self.dump_sighands(task, comm_string)
        if is_user and self.args.print_namespace:
            additional = True
            self.dump_namespace(task, comm_string, namespace_context)
        if is_user and self.args.print_seccomp:
            additional = self.dump_seccomp(task, comm_string) or additional

        if additional:
            self.out.append(titlify(""))
        return

    def dump_task(self, info):
        task = info["task"]
        comm_string = info["comm"]
        pid, cred, kstack = info["pid"], info["cred"], info["kstack"]
        if info["is_kthread"]:
            proctype = "K"
        else:
            proctype = "U"
        if self.args.print_thread and info["is_thread"]:
            proctype += "T"
        if self.args.print_all_id:
            ids_fmt = "{:>5d},{:>5d},{:>5d},{:>5d},{:>5d},{:>5d},{:>5d},{:>5d}"
        else:
            ids_fmt = "{:>5d},{:>5d}"
        ids_str = ids_fmt.format(*info["ids"])
        if kstack is None:
            kstack_str = "-"
        else:
            kstack_str = "{:#018x}".format(kstack)
        if info["kcanary"] is None:
            kcanary = "None"
        else:
            kcanary = "{:#018x}".format(info["kcanary"])
        seccomp_enabled = info["seccomp_enabled"]
        if seccomp_enabled is None:
            seccomp = "Unknown"
        elif seccomp_enabled:
            seccomp = "Enabled"
        else:
            seccomp = "Disabled"
        self.out.append("{:#018x} {:<7s} {:<3s} {:<7d} {:<16s} {:#018x} [{:s}] {:<8s} {:<18s} {:<18s}".format(
            task, info["current"] or "-", proctype, pid, comm_string, cred,
            ids_str, seccomp, kstack_str, kcanary,
        ).rstrip())
        if pid:
            self.dump_task_details(info, info["namespace_context"])
        return

    def dump(self):
        tasks = self.ktask.get_tasks(
            include_current=not self.args.no_current, threads=self.args.print_thread, all_ids=self.args.print_all_id,
            comm_filter=self.args.filter, task_filter=self.args.task_filter, user_only=self.args.user_process_only,
        )
        self.append_task_legend()
        for task in ProgressBar(tasks, desc="task", disable=self.args.quiet):
            self.dump_task(task)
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

        if args.all:
            args.print_maps = True
            args.print_regs = True
            args.print_all_id = True
            args.print_thread = True
            args.print_fd = True
            args.print_sighand = True
            args.print_seccomp = True
            args.print_namespace = True

        # initialize
        self.ktask = Kernel.task(args.init_task)
        ret = self.ktask.initialize(**{name: getattr(args, option) for name, option in KernelTask.OPTIONS.items()})
        self.meta = Kernel.export_meta(self, self.ktask.meta)
        for name, reason in self.ktask.disabled.items():
            setattr(args, KernelTask.OPTIONS[name], False)
            # not quiet, since the shortcuts (e.g., kfiles) always pass --quiet
            if not args.meta:
                option = KernelTask.OPTIONS[name].replace("_", "-")
                warn("Disabled --{:s}: {:s} (see `ktask --{:s} --meta`)".format(option, reason, option))

        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret:
            # the reason is not quiet, since the shortcuts (e.g., kfiles) always pass --quiet
            if args.quiet:
                for level, line in self.ktask.meta:
                    if level == "err":
                        err(line)
            self.show_init_task_recovery_hint(args.init_task)
            return

        # skip real parse if specified --meta option
        if args.meta:
            return

        # parse
        self.out = []
        self.dump()
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelBacktraceCommand(GenericCommand, BufferingOutput):
    """Scan the saved kernel stacks of inactive tasks for text addresses."""

    _cmdline_ = "kbt"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("target", metavar="PID|TASK_ADDRESS", nargs="?",
                        help="select a task by its pid or task_struct address.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="comm string REGEXP filter.")
    parser.add_argument("-t", "--print-thread", action="store_true", help="display by thread (LWP), not by process.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}            # scan the saved kernel stack of each inactive process",
        "{0:s} 1          # select PID 1",
        "{0:s} -t -f ssh  # include threads and filter by comm",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "+-task_struct------+      +-kernel stack----+",
        "| stack            |----->| (thread_info)   |",
        "| ...              |      | ...             |",
        "| thread.sp        |----->| saved context   |",
        "+------------------+      | text addresses  |",
        "                          | ...             |",
        "                          | saved pt_regs   |",
        "                          +-----------------+",
        "",
        "ARM uses thread_info.cpu_context.sp, ARM64 thread.cpu_context.sp, MIPS thread.reg29, PPC and s390x",
        "thread.ksp, LoongArch thread.reg03, and SPARC32 thread_info.ksp. The saved pc/ra is also shown on",
        "ARM, RISC-V, MIPS, LoongArch and SPARC32. Running tasks are skipped because their saved",
        "context is stale. Text addresses are candidates, including stale values and function pointers;",
        "this is a stack scan, not a frame unwinder. User registers are available with `ktask -r`.",
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
    ])

    @switch_to_intel_syntax
    def initialize(self):
        self.ktask = Kernel.task()
        ret = self.ktask.initialize(threads=self.args.print_thread)
        self.meta = Kernel.export_meta(self, self.ktask.meta)
        if not ret:
            return None
        if self.ktask.offset_stack is None:
            self.meta.append((self.err_add_out, "Could not find task_struct->stack"))
            return None
        self.kstack_size = self.ktask.get_kstack_size()
        if self.kstack_size is None:
            self.meta.append((self.err_add_out, "Could not resolve the kernel stack size"))
            return None
        self.meta.append((self.info_add_out, "kstack size: {:#x}".format(self.kstack_size)))
        self.tasks = self.ktask.get_tasks(include_current=True, threads=self.ktask.enabled["threads"])
        self.text = KernelText(Kernel.layout())
        ptrsize = runtime.current_arch.ptrsize
        candidates = []

        # fast path
        if is_arm32():
            offset = GefUtil.offsetof("task_struct", "thread_info.cpu_context.sp")
            if offset is not None:
                candidates.append(("task", offset))
            offset = GefUtil.offsetof("thread_info", "cpu_context.sp")
            if offset is not None:
                candidates.append(("stack", offset))
        elif is_sparc32():
            # thread_info is at the bottom of the kernel stack
            offset = GefUtil.offsetof("thread_info", "ksp")
            if offset is not None:
                candidates.append(("stack", offset))
        else:
            if is_arm64():
                member = "thread.cpu_context.sp"
            elif is_mips():
                member = "thread.reg29"
            elif is_ppc() or is_s390x():
                member = "thread.ksp"
            elif is_loongarch64():
                member = "thread.reg03"
            else:
                member = "thread.sp"
            offset = GefUtil.offsetof("task_struct", member)
            if offset is not None:
                candidates.append(("task", offset))

        # slow path: the instructions that save sp identify the member, independently of the kernel version.
        if not candidates:
            if is_x86():
                names = ("__switch_to_asm", "__schedule", "schedule")
            elif is_arm64():
                names = ("cpu_switch_to",)
            elif is_mips():
                names = ("resume",)
            elif is_s390x():
                names = ("__switch_to_asm", "__switch_to")
            elif is_sparc32():
                # switch_to() is inlined after `flush_patch_switch`, a global label of prepare_arch_switch() in __schedule
                names = ("flush_patch_switch", "__schedule", "schedule")
            else:
                names = ("__switch_to",)
            for name in names:
                for addr in Ksym.get_addrs(name, match="split"):
                    res = KernelAddressHeuristicFinderUtil.disassemble_until_next_symbol(addr, 2000)
                    if is_x86():
                        pattern = r"\bmov\s+(?:QWORD|DWORD) PTR \[\w+\+0x([0-9a-f]+)\],(?:rsp|esp)\b"
                        candidates.extend(("task", int(m, 16)) for m in re.findall(pattern, res))
                    elif is_arm64():
                        # `mov x10, #THREAD_CPU_CONTEXT` and `add x8, x0, x10` (e.g., v4.9),
                        # or `add x8, x0, #THREAD_CPU_CONTEXT` (e.g., v3.10 and v4.1)
                        for m in re.findall(r"\bmov\s+x10,\s*#(0x[0-9a-f]+|\d+)", res):
                            candidates.append(("task", int(m, 0) + ptrsize * 11))
                        for m in re.findall(r"\badd\s+x8,\s*x0,\s*#(0x[0-9a-f]+|\d+)", res):
                            candidates.append(("task", int(m, 0) + ptrsize * 11))
                    elif is_arm32():
                        for m in re.findall(r"\badd\s+(?:ip|r12),\s*r1,\s*#(0x[0-9a-f]+|\d+)", res):
                            offset = int(m, 0) + ptrsize * 8
                            candidates.extend([("task", offset), ("stack", offset)])
                    elif is_riscv():
                        for m in re.findall(r"\b(?:sd|sw)\s+sp,\s*(\d+)\(a0\)", res):
                            candidates.append(("task", int(m)))
                        for m in re.findall(r"\bli\s+a4,\s*(\d+)", res):
                            candidates.append(("task", int(m) + ptrsize))
                        pattern = r"\blui\s+a4,(0x[0-9a-f]+).*?\baddiw?\s+a4,a4,(-?\d+)"
                        for high, low in re.findall(pattern, res, re.DOTALL):
                            candidates.append(("task", (int(high, 16) << 12) + int(low) + ptrsize))
                    elif is_mips():
                        # 0x80125d88 <resume+40>: sw sp,1592(a0)
                        for m in re.findall(r"\b(?:sw|sd)\s+sp,(\d+)\(a0\)", res):
                            candidates.append(("task", int(m)))
                    elif is_ppc():
                        # `ksp` is the head of thread_struct, which is passed to `_switch()` as `&prev->thread`.
                        # The same offset makes the thread of the next task too.
                        # 0xc000c2a4 <__switch_to+4>:  addi r9,r4,1632
                        # 0xc000c2b4 <__switch_to+20>: addi r9,r2,1632
                        counts = collections.Counter(re.findall(r"\baddi\s+r\d+,r\d+,(\d+)", res))
                        for m, count in counts.most_common():
                            if count >= 2 and int(m) >= 0x100:
                                candidates.append(("task", int(m)))
                    elif is_s390x():
                        # 0x18fbba2 <__switch_to_asm+10>: lghi %r1,7472     <-- thread
                        # 0x18fbbaa <__switch_to_asm+18>: stg  %r15,64(%r1,%r2)
                        # ~v4.x: `aghi %r1,THREAD` and `stg %r15,KSP(%r1)`
                        pattern = r"\b[la]ghi\s+%r1,(\d+)\n.*?\bstg\s+%r15,(\d+)\(%r1[,)]"
                        for thread, ksp in re.findall(pattern, res, re.DOTALL):
                            candidates.append(("task", int(thread) + int(ksp)))
                    elif is_loongarch64():
                        # 0x9000000000260e50 <__switch_to+48>: stptr.d $sp, $a0, 3400
                        for m in re.findall(r"\b(?:st|stptr)\.d\s+\$sp,\s*\$a0,\s*(\d+)", res):
                            candidates.append(("task", int(m)))
                    elif is_sparc32():
                        # switch_to() saves sp and the return address (o7) of the thread_info (g6) at once
                        # 0xf05de4d8 <__schedule+820>: std %sp, [ %g6 + 0x20 ]
                        for m in re.findall(r"\bstd\s+%sp,\s*\[\s*%g6\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]", res):
                            candidates.append(("stack", int(m, 0)))
                if candidates:
                    break

        self.sp_base, self.offset_sp = None, None
        samples = [task for task in self.tasks if task["kstack"] and not task["current"]]
        for base, offset in dict.fromkeys(candidates):
            checked = 0
            for task in samples:
                if base == "stack":
                    address = task["kstack"]
                else:
                    address = task["task"]
                sp = read_int_from_memory(address + offset, safe=True)
                if not sp:
                    continue
                if sp % ptrsize or not task["kstack"] <= sp < task["kstack"] + self.kstack_size:
                    break
                checked += 1
            else:
                if checked:
                    self.sp_base, self.offset_sp = base, offset
                    break
        if self.offset_sp is None:
            self.meta.append((self.err_add_out, "Could not resolve the saved kernel stack pointer"))
            return None
        self.meta.append((self.info_add_out, "saved sp: {:s}+{:#x}".format(self.sp_base, self.offset_sp)))
        return True

    @parse_args
    @only_if_gdb_running
    @only_if_specific_gdb_mode(mode=("qemu-system", "vmware", "kgdb"))
    @only_if_specific_arch(arch=(
        "x86_32", "x86_64", "ARM32", "ARM64", "RISCV32", "RISCV64", "MIPS32", "MIPS64", "PPC32", "PPC64",
        "S390X", "LOONGARCH64", "SPARC32",
    ))
    @only_if_in_kernel_or_kpti_disabled
    def do_invoke(self, args):
        # TARGET is parsed before the memory scan
        target = None
        if args.target is not None:
            if args.target.isdigit():
                target = int(args.target)
            else:
                try:
                    target = AddressUtil.parse_address(args.target)
                except gdb.error:
                    err("Invalid PID or address: {:s}".format(args.target))
                    return

        self.quiet_info("Wait for memory scan")
        self.out = []
        ret = self.initialize()
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret or args.meta:
            self.print_output(check_terminal_size=True)
            return

        tasks = [task for task in self.tasks if GefUtil.matches_regex(task["comm"], args.filter)]
        if target is not None:
            tasks = [task for task in tasks if target in (task["pid"], task["task"])]
            if not tasks:
                err("No task matched `{:s}`".format(args.target))
                return

        # The task running on a CPU whose current task is unknown (e.g., in the user mode) is not skipped
        for label, task, reason in KernelTask.get_current_tasks():
            if task is not None:
                continue
            if label is None:
                label = "cpu0"
            msg = "The current task of {:s} is unavailable".format(label)
            if reason is not None:
                msg += " ({:s})".format(reason)
            self.warn_add_out(msg + "; the task running there may be shown with a stale context")

        # the kernel PAC is in bits 63..VA_BITS, i.e., ptrauth_kernel_pac_mask() is GENMASK_ULL(63, vabits_actual)
        pac_mask = None
        if is_arm64():
            va_bits = KernelAddressHeuristicFinder.consts().CONFIG_ARM64_VA_BITS
            if va_bits is None:
                va_bits = 48 # TCR_EL1 is unreadable
            pac_mask = (0xffff_ffff_ffff_ffff >> va_bits) << va_bits

        for task in ProgressBar(tasks, desc="task", disable=args.quiet):
            self.out.append(titlify("PID {:d} ({:s}) task={:#x}".format(task["pid"], task["comm"], task["task"])))
            if task["current"]:
                self.info_add_out("Running on {:s}; saved context is stale, skipped".format(task["current"]))
                continue
            kstack = task["kstack"]
            if not kstack:
                self.warn_add_out("Kernel stack is unavailable")
                continue
            if self.sp_base == "stack":
                address = kstack + self.offset_sp
            else:
                address = task["task"] + self.offset_sp
            sp = read_int_from_memory(address, safe=True)
            if sp is None or sp % runtime.current_arch.ptrsize or not kstack <= sp < kstack + self.kstack_size:
                self.warn_add_out("Saved kernel stack pointer is unavailable or outside the stack")
                continue
            self.out.append("saved sp={:#x}, stack={:#x}-{:#x}".format(sp, kstack, kstack + self.kstack_size))
            # the saved pc/ra next to the saved sp. PPC and s390x save it in the stack frame.
            slots = []
            if is_arm() or is_sparc32():
                pc = read_int_from_memory(address + runtime.current_arch.ptrsize, safe=True)
                slots.append((address + runtime.current_arch.ptrsize, pc))
            elif is_riscv() or is_loongarch64():
                pc = read_int_from_memory(address - runtime.current_arch.ptrsize, safe=True)
                slots.append((address - runtime.current_arch.ptrsize, pc))
            elif is_mips():
                # reg29 (sp), reg30 (fp), reg31 (ra)
                pc = read_int_from_memory(address + runtime.current_arch.ptrsize * 2, safe=True)
                slots.append((address + runtime.current_arch.ptrsize * 2, pc))
            data = read_memory(sp, kstack + self.kstack_size - sp, safe=True)
            if data is None:
                self.warn_add_out("Failed to read the saved kernel stack")
                continue
            slots.extend((sp + i * runtime.current_arch.ptrsize, pc) for i, pc in enumerate(slice_unpack(data, runtime.current_arch.ptrsize)))
            count = 0
            for slot, pc in slots:
                if not pc:
                    continue
                if is_arm32():
                    pc &= ~1
                elif is_arm64() and (pc >> 55) & 1:
                    pc |= pac_mask
                if not self.text.in_kernel_text(pc) and not self.text.in_module_text(pc):
                    continue
                self.out.append("#{:<3d} [{:#x}] {:s}".format(
                    count, slot, Symbol.format(pc, missing="NO_SYMBOL", show_address=True),
                ))
                count += 1
            if not count:
                self.info_add_out("No text addresses found on the saved kernel stack")
            self.out.append("")
        if not tasks:
            self.quiet_info("Nothing to dump")
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelFilesCommand(GenericCommand):
    """Display open files for each process (shortcut for `ktask -quF`)."""

    _cmdline_ = "kfiles"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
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
        info("Redirect to `ktask -quF`")

        if args.no_pager:
            no_pager = "--no-pager"
        else:
            no_pager = ""
        gdb.execute("ktask --user-process-only --print-fd --quiet {:s}".format(no_pager))
        return


@register_command
class KernelSavedRegsCommand(GenericCommand):
    """Display saved registers for each process (shortcut for `ktask -qur`)."""

    _cmdline_ = "kregs"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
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
        info("Redirect to `ktask -qur`")

        if args.no_pager:
            no_pager = "--no-pager"
        else:
            no_pager = ""
        gdb.execute("ktask --user-process-only --print-regs --quiet {:s}".format(no_pager))
        return


@register_command
class KernelSignalsCommand(GenericCommand):
    """Display signal handlers for each process (shortcut for `ktask -qus`)."""

    _cmdline_ = "ksighands"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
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
        info("Redirect to `ktask -qus`")

        if args.no_pager:
            no_pager = "--no-pager"
        else:
            no_pager = ""
        gdb.execute("ktask --user-process-only --print-sighand --quiet {:s}".format(no_pager))
        return


@register_command
class KernelNamespacesCommand(GenericCommand):
    """Display namespaces for each process (shortcut for `ktask -quN`)."""

    _cmdline_ = "knamespaces"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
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
        info("Redirect to `ktask -quN`")

        if args.no_pager:
            no_pager = "--no-pager"
        else:
            no_pager = ""
        gdb.execute("ktask --user-process-only --print-namespace --quiet {:s}".format(no_pager))
        return


@register_command
class KernelCredCommand(GenericCommand, BufferingOutput):
    """Dump the credentials of each task."""

    _cmdline_ = "kcred"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("pid", metavar="PID", nargs="?", type=lambda x: int(x, 0), help="the pid of the task to display.")
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("-T", "--task-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="task address filter.")
    parser.add_argument("-c", "--cred-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="cred address filter.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="comm string REGEXP filter.")
    parser.add_argument("-s", "--shared", action="store_true",
                        help="list the tasks that share the same cred, instead of dumping each cred.")
    parser.add_argument("-v", "--verbose", action="store_true", help="dump each cred in detail even if no task is specified.")
    parser.add_argument("-t", "--print-thread", action="store_true", help="display by thread (LWP), not by process.")
    parser.add_argument("-u", "--user-process-only", action="store_true", help="display user-land process (+ thread) only.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -q",
        "{0:s} 1337",
        "{0:s} 1337 --shared",
        "{0:s} -f 'sh$' -v",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "Simplified credential structure:",
        "",
        "+-task_struct---+    +--->+-cred--------------------+",
        "| ...           |    |    | usage                   |",
        "| real_cred     |----+    | uid, gid                |",
        "| cred          |----+    | suid, sgid              |",
        "| comm[16]      |         | euid, egid              |",
        "| ...           |         | fsuid, fsgid            |",
        "+---------------+         | securebits              |",
        "                          | cap_inheritable         |",
        "                          | cap_permitted           |",
        "                          | cap_effective           |",
        "                          | cap_bset                |",
        "                          | cap_ambient (v4.3~)     |",
        "                          | (keyrings; CONFIG_KEYS) |",
        "                          | security                |--->LSM blob",
        "                          | user                    |",
        "                          | user_ns                 |--->user_namespace",
        "                          | ucounts (branch/config) |",
        "                          | group_info              |--->+-group_info-+",
        "                          | ...                     |    | usage      |",
        "                          +-------------------------+    | ngroups    |",
        "                                                         | gid[]      |",
        "                                                         +------------+",
        "",
        "`real_cred` is the objective credential, `cred` is the subjective one. They differ only",
        "while the task acts on behalf of another (e.g., inside override_creds()).",
    ])

    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def initialize(self, print_thread):
        self.meta = []

        task_command = Kernel.task()
        task_ready = task_command.initialize(threads=print_thread)
        self.meta.extend(Kernel.export_meta(self, task_command.meta))
        if not task_ready:
            task_command = None
        if task_command is None:
            return None
        self.task_command = task_command

        self.kcred = task_command.kcred
        if self.kcred.offset_cap is None:
            self.meta.append((self.quiet_err, "Could not find cred->cap_inheritable"))
            return None
        return True

    def dump_cred(self, task, pid, comm, cred, real_cred):
        kcred = self.kcred
        info = kcred.parse(cred)
        if info is None:
            self.err_add_out("Failed to read cred {:#x} of task {:#x}".format(cred, task))
            return

        self.out.append('task: {:#018x} (pid: {:d}, comm: "{:s}")'.format(task, pid, comm))
        self.out.append("  └─ cred " + Symbol.format(cred, ksym="prefer", show_address=True, nocolor=True))

        lines = []
        lines.append(("real_cred", Symbol.format(real_cred, ksym="prefer", show_address=True, nocolor=True)))
        lines.append(("usage", "{:d}".format(info.usage)))
        for i, name in enumerate(["uid/gid", "suid/sgid", "euid/egid", "fsuid/fsgid"]):
            lines.append((name, "{:d}/{:d}".format(info.ids[i * 2], info.ids[i * 2 + 1])))
        lines.append(("securebits", "{:#010x} ({:s})".format(info.securebits, kcred.securebits_to_str(info.securebits))))
        for name, value in zip(kcred.cap_members, info.caps):
            lines.append((name, "{:#018x} ({:s})".format(value, kcred.cap_to_str(value))))
        if info.security is not None:
            lines.append(("security", Symbol.format(info.security, ksym="prefer", show_address=True, nocolor=True)))
        if info.user_ns is not None:
            lines.append(("user_ns", Symbol.format(info.user_ns, ksym="prefer", show_address=True, nocolor=True)))
        if info.group_info is not None:
            value = Symbol.format(info.group_info, ksym="prefer", show_address=True, nocolor=True)
            groups = kcred.get_groups_str(info.group_info)
            if groups:
                value += " ({:s})".format(groups)
            lines.append(("group_info", value))

        for i, (name, value) in enumerate(lines):
            if i == len(lines) - 1:
                mark = "└─"
            else:
                mark = "├─"
            self.out.append("     {:s} {:<15s} {:s}".format(mark, name, value))
        self.out.append("")
        return

    def dump_table(self, entries):
        if not self.args.quiet:
            fmt = "{:18s} {:>7s} {:16s} {:18s} {:18s} {:>7s} {:>6s} {:>6s} {:>6s} {:>6s} {:s}"
            legend = ["task", "pid", "comm", "cred", "real_cred", "usage", "uid", "gid", "euid", "egid", "cap_effective"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for task, pid, comm, cred, real_cred in entries:
            info = self.kcred.parse(cred)
            if info is None:
                self.err_add_out("Failed to read cred {:#x} of task {:#x}".format(cred, task))
                continue
            self.out.append("{:#018x} {:>7d} {:16s} {:#018x} {:#018x} {:>7d} {:>6d} {:>6d} {:>6d} {:>6d} {:#018x}".format(
                task, pid, comm, cred, real_cred, info.usage,
                info.ids[0], info.ids[1], info.ids[4], info.ids[5], info.caps[2],
            ))
        return

    def dump_shared(self, entries, cred_map):
        seen = []
        for _task, _pid, _comm, cred, _real_cred in entries:
            if cred not in seen:
                seen.append(cred)

        for cred in seen:
            sharers = cred_map.get(cred, [])
            info = self.kcred.parse(cred)
            if info is None:
                usage = "?"
            else:
                usage = "{:d}".format(info.usage)
            self.out.append("cred: {:s} (usage: {:s}, tasks: {:d})".format(
                Symbol.format(cred, ksym="prefer", show_address=True, nocolor=True), usage, len(sharers),
            ))
            for task, pid, comm, _cred, real_cred in sharers:
                if real_cred == cred:
                    note = ""
                else:
                    note = " (real_cred: {:#x})".format(real_cred)
                self.out.append('     {:#018x} pid: {:<7d} comm: "{:s}"{:s}'.format(task, pid, comm, note))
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
        self.quiet_info("Wait for memory scan")

        ret = self.initialize(args.print_thread)
        if args.meta or not ret:
            for func, line in self.meta:
                func(line)
        if not ret:
            return

        if args.meta:
            return

        entries = self.task_command.get_task_entries(
            threads=args.print_thread, user_only=args.user_process_only, cred=True,
        )
        if not entries:
            self.quiet_info("Nothing to dump")
            return

        selected = KernelTask.filter_task_entries(
            entries, pid=args.pid, task_filter=args.task_filter, cred_filter=args.cred_filter, comm_filter=args.filter,
        )
        if not selected:
            err("No task matched")
            return

        self.out = []
        if args.shared:
            cred_map = {}
            for entry in entries:
                cred_map.setdefault(entry[3], []).append(entry)
            self.dump_shared(selected, cred_map)
        elif args.verbose or len(selected) != len(entries):
            for task, pid, comm, cred, real_cred in selected:
                self.dump_cred(task, pid, comm, cred, real_cred)
        else:
            self.dump_table(selected)
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelKeyringCommand(GenericCommand, BufferingOutput):
    """Display the keyrings referenced by tasks, or inspect an arbitrary struct key."""

    _cmdline_ = "kkeyring"
    _category_ = "06-g. Qemu-system/KGDB Cooperation - Linux Advanced"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-hh", "--help-simple", action="store_true", help="show help without ASCII diagram.")
    parser.add_argument("key", metavar="KEY_ADDR", nargs="?", type=AddressUtil.parse_address,
                        help="inspect this `struct key` directly instead of walking task credentials.")
    parser.add_argument("-p", "--pid", type=lambda x: int(x, 0), help="filter by task pid.")
    parser.add_argument("-T", "--task-filter", action="append", type=AddressUtil.parse_address, default=[],
                        help="filter by specific task_struct address.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="comm string REGEXP filter.")
    parser.add_argument("-d", "--max-depth", type=lambda x: int(x, 0), default=6,
                        help="maximum nested keyring depth (default: 6).")
    parser.add_argument("--max-keys", type=lambda x: int(x, 0), default=0x1000,
                        help="maximum number of keys to walk (default: 0x1000).")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display ownership and internal key details.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -p 1337",
        "{0:s} -p 1337 -v",
        "{0:s} -f 'bash$'",
        "{0:s} 0xffff888012345000",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Simplified keyring structures:",
        "",
        "[v3.8~]",
        "+-task_struct-+    +-cred-------------+",
        "| cred        |--->| session_keyring  |----+",
        "+-------------+    | process_keyring  |----+",
        "                   | thread_keyring   |----+--->struct key",
        "                   | request_key_auth |----+",
        "                   +------------------+",
        "[~v3.7]",
        "+-task_struct-+    +-cred-------------+",
        "| cred        |--->| thread_keyring   |---------------------------->struct key",
        "+-------------+    | request_key_auth |---------------------------->struct key",
        "                   | tgcred           |--->+-thread_group_cred-+",
        "                   +------------------+    | session_keyring   |--->struct key",
        "                                           | process_keyring   |--->struct key",
        "                                           +-------------------+",
        "+-key----------------------------+",
        "| usage                          |",
        "| serial                         |",
        "| type (~v3.12)                  |",
        "| expiry                         |",
        "| uid, gid, perm                 |",
        "| datalen                        |",
        "| state (v4.14~)                 |",
        "| flags                          |",
        "| type (v3.13~)                  |",
        "| description                    |",
        "| payload.subscriptions (~v3.12) |---->struct keyring_list",
        "| payload.data[0] (auth key)     |---->struct request_key_auth",
        "| keys.root (v3.13~)             |---->assoc_array_ptr",
        "+--------------------------------+",
        "",
        "+-request_key_auth------+",
        "| rcu (v5.3~)           |",
        "| usage (v7.2~, stable) |",
        "| target_key            |---->struct key (being constructed)",
        "| dest_keyring          |---->struct key",
        "| cred                  |---->struct cred (requester)",
        "| callout_info          |",
        "| callout_len           |",
        "| pid                   |",
        "| op[8] (v5.0~)         |",
        "+-----------------------+",
        "",
        "[~v3.12]",
        "+-keyring_list-+",
        "| nkeys        |",
        "| keys[]       |---->struct key ...",
        "+--------------+",
        "",
        "[v3.13~]",
        "keys.root ---> assoc_array_ptr (tagged)",
        "                +-- leaf -----> struct key (bit 1 is set if it is a keyring)",
        "                +-- node -----> +-assoc_array_node-----+",
        "                |               | slots[16]            |---> assoc_array_ptr ...",
        "                |               +----------------------+",
        "                +-- shortcut -> +-assoc_array_shortcut-+",
        "                                | next_node            |---> assoc_array_ptr",
        "                                +----------------------+",
        "",
        "A keyring leaf may itself be another keyring, so the command walks child keys recursively.",
        "The request-key authorisation key held by an upcall helper is shown as the `request` root.",
    ])

    @staticmethod
    def permission_string(perm):
        names = "vrwsla"
        groups = []
        for label, shift in (("pos", 24), ("usr", 16), ("grp", 8), ("oth", 0)):
            bits = (perm >> shift) & 0x3f
            parts = []
            for i, name in enumerate(names):
                if bits & (1 << i):
                    parts.append(name)
                else:
                    parts.append("-")
            groups.append("{:s}={:s}".format(label, "".join(parts)))
        return "{:#010x} {:s}".format(perm, "/".join(groups))

    @staticmethod
    def record_description(record):
        if record.info is None:
            description = "[unreadable struct key]"
        else:
            description = repr(record.info.description)
        if record.status:
            description += " [{:s}]".format(record.status)
        return description

    @staticmethod
    def serial_string(serial):
        return "{:d} ({:#x})".format(serial, serial & 0xffff_ffff)

    def append_records(self, records):
        address_width = 2 + 2 * runtime.current_arch.ptrsize
        root_width = max([len("root")] + [len(record.root) for record in records])
        serial_width = max(
            [len("serial (dec/hex)")] + [len(self.serial_string(record.info.serial)) for record in records if record.info],
        )
        type_width = max([len("type")] + [len(record.info.type_name) for record in records if record.info])
        fmt = "{{:{:d}s}} {{:5s}} {{:{:d}s}} {{:{:d}s}} {{:{:d}s}} {{:6s}} {{:s}}".format(
            root_width, address_width, serial_width, type_width,
        )
        if not self.args.quiet:
            self.out.append(GefUtil.make_legend(fmt.format(
                "root", "depth", "key", "serial (dec/hex)", "type", "size", "description",
            )))

        for record in records:
            info = record.info
            if info:
                serial = self.serial_string(info.serial)
                type_name = info.type_name
                data_length = str(info.datalen)
            else:
                serial = type_name = data_length = "-"
            self.out.append(fmt.format(
                record.root,
                str(record.depth),
                "{:#x}".format(record.address),
                serial,
                type_name,
                data_length,
                self.record_description(record),
            ))
            if self.args.verbose and info:
                if not record.parent:
                    parent = "none"
                else:
                    parent = "{:#x}".format(record.parent)
                # Newer kernels use TIME64_MAX instead of 0 for keys that never expire.
                if info.expiry in (0, (1 << 63) - 1):
                    expiry = "never"
                else:
                    expiry = str(info.expiry)
                self.out.append("  link:  parent={:s} type={:#x}".format(parent, info.type_addr))
                self.out.append("  owner: uid={:d} gid={:d} refcount={:d}".format(info.uid, info.gid, info.usage))
                self.out.append("  perm:  {:s}".format(self.permission_string(info.perm)))
                if info.state is None:
                    state = "n/a"
                else:
                    state = str(info.state)
                self.out.append("  state: expiry={:s} state={:s} flags={:#x}".format(expiry, state, info.flags))
                if info.type_name != "keyring":
                    self.out.append("  data:  payload={:#x}".format(info.payload))
                if info.type_name == ".request_key_auth":
                    self.append_request_key_auth(info)
        return

    def append_request_key_auth(self, info):
        auth = self.kkeyring.read_request_key_auth(info)
        if auth is None:
            self.out.append("  auth:  [could not decode struct request_key_auth]")
            return

        def key_string(address, key_info):
            if not address:
                return "none"
            if key_info is None:
                return "{:#x} [unreadable struct key]".format(address)
            return "{:#x} ({:s} {:s} {!r})".format(
                address, self.serial_string(key_info.serial), key_info.type_name, key_info.description,
            )

        self.out.append("  auth:  target={:s}".format(key_string(auth.target, auth.target_info)))
        self.out.append("  auth:  dest_keyring={:s}".format(key_string(auth.dest, auth.dest_info)))
        if auth.op is None:
            op = "n/a"
        else:
            op = auth.op
        if auth.pid_struct is not None:
            pid = "(struct pid *){:#x}".format(auth.pid_struct)
        else:
            pid = "{:d}".format(auth.pid)
        self.out.append("  auth:  cred={:#x} pid={:s} op={:s}".format(auth.cred, pid, op))
        if auth.callout is None:
            callout = "none"
        else:
            callout = "{!r} ({:d} bytes)".format(auth.callout, auth.callout_len)
        self.out.append("  auth:  callout_info={:s}".format(callout))
        return

    def append_walk_warnings(self):
        if self.kkeyring.key_limit_reached:
            self.out.append("[!] key limit reached ({:d})".format(self.args.max_keys))
        if self.kkeyring.depth_limit_reached:
            self.out.append("[!] depth limit reached ({:d})".format(self.args.max_depth))
        self.out.extend("[!] " + message for message in self.kkeyring.walk_errors)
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
        if args.max_depth < 0 or args.max_keys <= 0:
            err("--max-depth must be non-negative and --max-keys must be positive")
            return

        self.args = args
        self.kkeyring = kkeyring = Kernel.keyring()
        if not kkeyring.initialize():
            for func, line in Kernel.export_meta(self, kkeyring.meta):
                func(line)
            return

        entries = []
        sample_key = args.key
        if args.key is None:
            if not kkeyring.initialize_tasks():
                for func, line in Kernel.export_meta(self, kkeyring.meta):
                    func(line)
                return
            entries = kkeyring.collect_tasks(args.pid, args.task_filter, args.filter)
            sample_key = next((address for entry in entries for _name, address in entry[4] if address), None)

        if sample_key is not None:
            key_layout = kkeyring.initialize_key_layout(sample_key)
        else:
            key_layout = None
        if args.meta:
            for func, line in Kernel.export_meta(self, kkeyring.meta):
                func(line)
            return
        if sample_key is not None and not key_layout:
            for func, line in Kernel.export_meta(self, kkeyring.meta):
                func(line)
            return

        self.out = []
        kkeyring.reset_walk(args.max_depth, args.max_keys)
        if args.key is not None:
            records = []
            kkeyring.collect_key(records, "direct", args.key, 0, 0, set(), set())
            self.append_records(records)
        else:
            selected = [entry for entry in entries if any(address for _name, address in entry[4])]
            if not selected:
                self.quiet_info("No task has an attached keyring")
                return
            for task, pid, comm, cred, roots in selected:
                title = 'task {:#x} pid={:d} comm="{:s}"'.format(task, pid, comm)
                if args.verbose:
                    title += " cred={:#x}".format(cred)
                self.out.append(titlify(title))
                self.append_records(kkeyring.collect_roots(roots))
                self.out.append("")
        self.append_walk_warnings()
        self.print_output(check_terminal_size=True)
        return


@register_command
class KernelSchedCommand(GenericCommand, BufferingOutput):
    """Dump the scheduler state of each task (cpu, state, class, priority, policy)."""

    _cmdline_ = "ksched"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("target", metavar="PID|TASK_ADDRESS", nargs="?",
                        help="dump a single task in detail, selected by its pid or task_struct address.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[], help="comm string REGEXP filter.")
    parser.add_argument("-t", "--print-thread", action="store_true", help="display by thread (LWP), not by process.")
    parser.add_argument("-u", "--user-process-only", action="store_true", help="display user-land process (+ thread) only.")
    parser.add_argument("--meta", action="store_true", help="display offset information.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="enable quiet mode.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s}            # per-cpu current tasks and a table of every task",
        "{0:s} 1337       # dump the scheduler state of the task whose pid is 1337",
        "{0:s} -f bash    # filter the table by comm",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
        "",
        "Without debug information, `state`, the prio cluster and the scheduler class are resolved on",
        "every supported version, `on_rq` up to v7.1, and `policy` on v5.3 or later. The scheduler class",
        "needs the `*_sched_class` symbols (CONFIG_KALLSYMS_ALL=y). The other fields (`on_cpu`, `cpu`)",
        "are shown only when debug information is loaded. The running cpu of each current task comes from",
        "`kcurrent`, which reads it from the cpu context rather than from `task_struct`.",
        "The exit state is included when its offset can be resolved; `--meta` reports a warning otherwise.",
    ])

    def initialize(self):
        self.meta = []
        task_command = Kernel.task()
        task_ready = task_command.initialize(threads=self.args.print_thread)
        self.meta.extend(Kernel.export_meta(self, task_command.meta))
        if not task_ready:
            task_command = None
        if task_command is None:
            return None
        self.task_command = task_command

        self.ksched = Kernel.sched()
        task_addrs = KernelTask.get_task_list(task_command.init_task, task_command.offset_tasks)
        ret = self.ksched.initialize(task_command, task_addrs)
        self.meta.extend(Kernel.export_meta(self, self.ksched.meta))
        if not ret:
            return None
        return True

    def get_current_map(self):
        """Return the "current" lines of each CPU and a {task: cpu_label} map."""
        lines = []
        current_map = {}
        for label, task, reason in KernelTask.get_current_tasks():
            if label is None and task is None:
                continue
            if label is None:
                label = "cpu0"
            if task is None and reason is None:
                lines.append("current ({:s}): unavailable".format(label))
            elif task is None:
                lines.append("current ({:s}): unavailable ({:s})".format(label, reason))
            else:
                comm = read_cstring_from_memory(task + self.task_command.offset_comm, allow_non_ascii=True)
                lines.append("current ({:s}): {:#x} {:s}".format(label, task, comm or "???"))
                current_map[task] = label
        return lines, current_map

    def cpu_str(self, task, info, current_map):
        if task in current_map:
            label = current_map[task]
            if label.startswith("cpu"):
                return label[3:]
            return label
        if info.cpu is not None:
            return "{:d}".format(info.cpu)
        if Kernel.per_cpu().is_up:
            return "0" # CONFIG_SMP=n runs every task on cpu0
        return "?"

    def dump_table(self, entries, current_map):
        ksched = self.ksched
        if not self.args.quiet:
            fmt = "{:1s} {:18s} {:>7s} {:16s} {:>5s} {:>5s} {:>4s} {:>8s} {:>5s} {:>3s}"
            legend = ["", "task", "pid", "comm", "state", "class", "prio", "policy", "on_rq", "cpu"]
            self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for task, pid, comm in entries:
            info = ksched.parse(task)
            if task in current_map:
                mark = "*"
            else:
                mark = " "
            class_name = info.class_name or "?"
            if info.prio is None:
                prio = "?"
            else:
                prio = "{:d}".format(info.prio)
            if info.policy_name is None:
                policy = "?"
            else:
                policy = info.policy_name.replace("SCHED_", "")
            if info.on_rq is None:
                on_rq = "?"
            else:
                on_rq = "{:d}".format(info.on_rq)
            self.out.append("{:1s} {:#018x} {:>7d} {:16s} {:>5s} {:>5s} {:>4s} {:>8s} {:>5s} {:>3s}".format(
                mark, task, pid, comm, ksched.state_to_letter(info.state), class_name,
                prio, policy, on_rq, self.cpu_str(task, info, current_map),
            ))
        return

    def dump_one(self, task, pid, comm, current_map):
        ksched = self.ksched
        info = ksched.parse(task)
        lines = [("task", "{:#018x}".format(task)), ("comm", comm), ("pid", "{:d}".format(pid))]
        if info.state is not None:
            lines.append(("state", "{:s} ({:#x})".format(info.state_name, info.state)))
        if info.class_name is not None:
            name = next((n for a, n in ksched.class_addrs.items() if a == info.sched_class), "")
            lines.append(("class", "{:s} ({:s})".format(info.class_name, name)))
        for name in ("prio", "static_prio", "normal_prio", "rt_priority"):
            value = getattr(info, name)
            if value is not None:
                lines.append((name, "{:d}".format(value)))
        if info.policy is not None:
            lines.append(("policy", "{:s} ({:d})".format(info.policy_name, info.policy & ~ksched.SCHED_RESET_ON_FORK)))
        if info.on_rq is not None:
            lines.append(("on_rq", "{:d}".format(info.on_rq)))
        if info.on_cpu is not None:
            lines.append(("on_cpu", "{:d}".format(info.on_cpu)))
        cpu = self.cpu_str(task, info, current_map)
        if cpu != "?":
            lines.append(("cpu", cpu))
        for name, value in lines:
            self.out.append("{:<12s} {:s}".format(name, value))
        return

    def resolve_target(self, entries, current_map):
        target = self.args.target
        try:
            addr = AddressUtil.parse_address(target)
        except Exception:
            addr = None
        for task, pid, comm in entries:
            if addr is not None and task == addr:
                return task, pid, comm
        try:
            if target.isdigit():
                pid_want = int(target, 10)
            else:
                pid_want = int(target, 0)
        except ValueError:
            pid_want = None
        if pid_want is not None:
            for task, pid, comm in entries:
                if pid == pid_want:
                    return task, pid, comm
        # the idle task of each secondary cpu is not linked from init_task, but kcurrent shows it
        if addr is not None and addr in current_map:
            pid, comm = self.task_command.get_pid_comm(addr, safe=True)
            if pid is not None:
                return addr, pid, comm
        return None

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

        entries = self.task_command.get_task_entries(threads=args.print_thread, user_only=args.user_process_only)
        if not entries:
            self.quiet_info("Nothing to dump")
            return

        self.out = []
        current_lines, current_map = self.get_current_map()

        if args.target is not None:
            found = self.resolve_target(entries, current_map)
            if found is None:
                err("No task matched `{:s}`".format(args.target))
                return
            self.dump_one(found[0], found[1], found[2], current_map)
            self.print_output(check_terminal_size=True)
            return

        if current_lines and not args.quiet:
            self.out.append("current:")
            for line in current_lines:
                self.out.append("  " + line)
            self.out.append("")

        selected = KernelTask.filter_task_entries(entries, comm_filter=args.filter)
        if not selected:
            err("No task matched")
            return
        self.dump_table(selected, current_map)
        self.print_output(check_terminal_size=True)
        return


@register_command
class KmemTaskCommand(GenericCommand, BufferingOutput):
    """Dump the user-land memory of a task through the page table of its mm."""

    _cmdline_ = "kmem-task"
    _category_ = "06-f. Qemu-system/KGDB Cooperation - Linux Task"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("pid", metavar="PID", type=int, help="the process or thread ID of the target task.")
    parser.add_argument("format", metavar="/FMT", help="specified output format.")
    parser.add_argument("location", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the user-land virtual address of the target task to dump.")
    parser.add_argument("-t", "--telescope-like", action="store_true",
                        help="dereference each pointer like telescope (the count of FMT is the number of lines).")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-q", "--quiet", action="store_true", help="show result only.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 1337 /16xg 0x7ffd12345000     # like `x/16xg`",
        "{0:s} 1337 /8i 0x5555555551a9       # disassemble",
        "{0:s} -t 1337 /16 0x7ffd12345000    # like `telescope`",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Reads the user-land memory of a task other than current through the page table of its mm->pgd.",
        "The page table is walked by `pagewalk` with its root specified (--cr3, --ttbr0, --satp, --pgd, --asce or --pgdl).",
        "Pages that are not present (not faulted in yet, or swapped out) cannot be read.",
        "Without debug information, mm->pgd is the field whose page table maps the task's own VMAs.",
        "This command requires CONFIG_RANDSTRUCT=n unless vmlinux with debug information is loaded.",
    ])

    def format_value(self, value):
        text = AddressUtil.format_address(value, long_fmt=True)
        entry = AddrMap.find_virtual(value, maps=self.maps)
        if entry is None:
            return text
        # the flags of ARM and RISC-V show the user-land permission separately
        match = re.search(r"(?:EL0|PL0|USER)/([R-][W-][X-])", entry.flags)
        if match:
            perm = Permission.from_process_maps(match.group(1).lower())
        else:
            perm = entry.permission
        if perm & Permission.EXECUTE:
            color = Config.get("theme.address_code")
        elif perm & Permission.WRITE:
            color = Config.get("theme.address_writable")
        else:
            color = Config.get("theme.address_readonly")
        return Color.colorify(text, color)

    def dereference_to_string(self, value):
        """Return the dereference chain from `value` in the memory of the task, like telescope."""
        string_color = Config.get("theme.dereference_string")
        ptrsize = runtime.current_arch.ptrsize
        unpack = GefUtil.get_unpack()

        chain = [value]
        error = None
        while len(chain) < Config.get("dereference.max_recursion") - 1:
            if AddrMap.find_virtual(chain[-1], maps=self.maps) is None:
                break
            data = KernelMM.read_task_memory(self.maps, chain[-1], ptrsize)
            if len(data) != ptrsize:
                break
            value = unpack(data)
            if value in chain:
                error = "[loop detected]"
                break
            chain.append(value)
        else:
            if AddrMap.find_virtual(chain[-1], maps=self.maps) is not None:
                error = "..."

        last = None
        if error is None:
            # the bytes in the order of the memory, which is reversed on big-endian
            pack = {4: p32, 8: p64}[ptrsize]
            text = pack(chain[-1]).split(b"\0")[0]
            if len(text) >= 2 and all(chr(x) in String.STRING_PRINTABLE for x in text):
                ustr = None
                if len(text) == ptrsize and len(chain) >= 2:
                    ustr = KernelMM.read_task_cstring(self.maps, chain[-2])
                fa = AddressUtil.format_address(chain[-1], long_fmt=True)
                if ustr:
                    last = "{:s} {:s}".format(fa, Color.colorify(repr(ustr), string_color))
                else:
                    last = "{:s} ({:s}?)".format(fa, Color.colorify(repr(String.bytes2str(text)), string_color))
                chain = chain[:-1]

        msg = [self.format_value(x) for x in chain]
        if error:
            msg.append(error)
        elif last:
            msg.append(last)
        return "  ->  ".join(msg)

    def make_telescope_out(self, address, data):
        base_address_color = Config.get("theme.dereference_base_address")
        unpack = GefUtil.get_unpack()
        ptrsize = runtime.current_arch.ptrsize
        for idx in range(len(data) // ptrsize):
            offset = idx * ptrsize
            value = unpack(data[offset:offset + ptrsize])
            addr_colored = Color.colorify(AddressUtil.format_address(address + offset), base_address_color)
            self.out.append("{:s}|{:+#07x}|{:+04d}: {:s}".format(
                addr_colored, offset, idx, self.dereference_to_string(value),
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
        from gef.commands.kernel.page import XphysAddrCommand

        # pagewalk supports KGDB only on x86 and ARM64, and x86_32 reads the physical memory through the given physmap
        # (or `mdp` of KDB)
        if is_kgdb():
            if is_x86_64() or is_arm64():
                pass
            elif is_x86_32():
                if not is_kdb() and not Config.get("gef.physmap_base_for_read_physmem_kgdb_work_around"):
                    err("Set gef.physmap_base_for_read_physmem_kgdb_work_around to read the physical memory")
                    return
            else:
                err("KGDB mode is supported only on x86 and ARM64")
                return

        ret = XphysAddrCommand.parse_type_unit_count(args.format)
        if ret is None:
            self.usage()
            return
        dump_type, dump_unit, dump_count = ret
        # nothing to dump, like `x/0xg`
        if dump_count == 0:
            return
        if args.telescope_like:
            dump_size = dump_count * runtime.current_arch.ptrsize
            target = args.location
        else:
            ret = XphysAddrCommand.fix_size_and_target(dump_type, dump_unit, dump_count, args.location)
            if ret is None:
                return
            dump_size, target = ret

        self.quiet_info("Wait for memory scan")
        task = None
        offset_pgd = GefUtil.offsetof("struct mm_struct", "pgd")
        if is_kgdb() and offset_pgd is not None:
            init_task = Symbol.resolve_address("init_task")
            offsets = [GefUtil.offsetof("struct task_struct", member) for member in ("tasks", "pid", "comm", "mm")]
            if init_task is not None and None not in offsets:
                offset_tasks, offset_pid, offset_comm, offset_mm = offsets
                tasks = KernelListHead(init_task + offset_tasks, offset_tasks)
                for entry in tasks.iter_entries(include_head=True):
                    if read_int32_from_memory(entry + offset_pid, safe=True) != args.pid:
                        continue
                    # a thread ID, or a task without mm (a kernel thread, or an exited leader) is left to KernelTask
                    if read_int_from_memory(entry + offset_mm, safe=True):
                        task = entry
                    break

        if task is None:
            self.task_command = Kernel.task()
            if not self.task_command.initialize(threads=True):
                for func, line in Kernel.export_meta(self, self.task_command.meta):
                    func(line)
                self.quiet_err("Failed to initialize")
                return
            task = self.task_command.get_task_by_pid(args.pid, safe=True)
            if task is None:
                err("No task matched pid {:d}".format(args.pid))
                return
            offset_comm = self.task_command.offset_comm
            offset_mm = self.task_command.offset_mm
        label = "{:s}[{:d}]".format(read_cstring_from_memory(task + offset_comm, allow_non_ascii=True) or "???", args.pid)
        mm = read_int_from_memory(task + offset_mm)
        if mm == 0 and self.task_command.lwp_available():
            # The leader that exits before the other threads stays as a zombie without mm (exit_mm()),
            # so another thread in the group is used (also for its VMAs below).
            for lwp in self.task_command.add_lwp_task([task]):
                mm = read_int_from_memory(lwp + offset_mm)
                if mm:
                    task = lwp
                    break
        if mm == 0:
            if self.task_command.offset_flags is None:
                err("{:s} is a kernel thread or has exited, which has no user-land memory".format(label))
            elif self.task_command.is_kernel_thread(task, mm, args.pid):
                err("{:s} is a kernel thread, which has no user-land memory".format(label))
            else:
                err("{:s} has exited, which has no user-land memory".format(label))
            return

        # pgd detection without DWARF validates a candidate by walking it to the task's own VMAs
        if offset_pgd is None:
            self.kmm = Kernel.mm()
            task_addrs = KernelTask.get_task_list(self.task_command.init_task, self.task_command.offset_tasks)
            if not self.kmm.initialize(task_addrs, self.task_command.offset_mm):
                for func, line in Kernel.export_meta(self, self.kmm.meta):
                    func(line)
                err("Could not resolve the VMA layout to locate mm->pgd")
                return
            vmas = tuple((area.start, area.end) for area in self.kmm.get_task_maps(task))
            for message in self.kmm.pop_warnings():
                self.quiet_warn(message)
            offset_pgd = Kernel.mm().get_offset_pgd((mm, vmas))
        if offset_pgd is None:
            err("Could not find mm_struct->pgd")
            return
        pgd = read_int_from_memory(mm + offset_pgd)
        pgd_phys = AddrMap.v2p(pgd)
        if pgd_phys is None:
            err("Could not translate mm->pgd {:#x}".format(pgd))
            return
        self.quiet_info("offsetof(mm_struct, pgd): {:#x}".format(offset_pgd))
        self.quiet_info("{:s} task: {:#x}, mm: {:#x}, pgd: {:#x} (phys: {:#x})".format(label, task, mm, pgd, pgd_phys))

        # KGDB walks only the pages of the dump, since it is slow. -t walks all, since it follows the pointers anywhere.
        addresses = ()
        if is_kgdb() and (is_x86_64() or is_arm64()) and not args.telescope_like:
            page_size = get_pagesize()
            start = target & ~(page_size - 1)
            if 0 < target + dump_size - start <= 64 * page_size:
                addresses = range(start, target + dump_size, page_size)
        try:
            self.maps = KernelMM.get_user_maps(pgd_phys, addresses)
        except (gdb.error, gdb.MemoryError, OverflowError):
            err("Could not walk the page table of {:s}".format(label))
            return
        if not self.maps and addresses:
            # none of the traced pages is present
            err("Memory read error at {:#x} (not mapped in the page table of {:s})".format(target, label))
            return
        if not self.maps:
            err("Could not walk the page table of {:s}".format(label))
            return

        data = KernelMM.read_task_memory(self.maps, target, dump_size)
        self.out = []
        if args.telescope_like:
            self.make_telescope_out(target, data)
        elif dump_type == "x" and data:
            self.out.append(hexdump(data, show_symbol=False, base=target, unit=dump_unit))
        elif dump_type == "i" and data:
            self.out.append(XphysAddrCommand.print_fmt_i(args.location, data, dump_count))
        # the size for `i` is an upper bound
        if not data or (dump_type == "x" and len(data) < dump_size):
            self.err_add_out("Memory read error at {:#x} (not mapped in the page table of {:s})".format(
                target + len(data), label,
            ))
        self.print_output(check_terminal_size=True)
        return
