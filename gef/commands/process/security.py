"""GEF process-info commands (category 02-f) extracted from the monolithic gef.py.

Security-related commands (canary, capabilities, pointer mangling, checksec, ASLR, MTE tags).

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import bisect
import functools
import os
import re
import struct

import gdb

from gef.arch.x86 import X86
from gef.commands.base import (
    ContextManager,
    BufferingOutput,
    GenericCommand,
    exclude_specific_arch,
    exclude_specific_gdb_mode,
    only_if_gdb_running,
    only_if_kvm_disabled,
    only_if_gdb_target_local,
    only_if_specific_arch,
    parse_args,
    register_command,
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import Address, AddressUtil, Endian, Permission
from gef.core.auxv import Auxv
from gef.core.bitinfo import BitInfo
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.config import Config
from gef.core.elf import Checksec, Elf
from gef.core.exec import ExecAsm, ExecSyscall
from gef.core.syscall import Syscall
from gef.core.instruction import get_insn
from gef.core.memory import is_valid_addr, read_int_from_memory, read_memory, u32, u64, write_memory
from gef.core.process import (
    LinuxSignal,
    Path,
    Pid,
    ProcessMap,
    get_pagesize,
    is_core_file,
    is_32bit,
    is_64bit,
    is_alive,
    is_arm32,
    is_arm32_cortex_m,
    is_arm64,
    is_alpha,
    is_attach,
    is_in_kernel,
    is_pin,
    is_mips,
    is_qemu_system,
    is_qemu_user,
    is_qiling,
    is_remote_debug,
    is_rr,
    is_s390x,
    is_sparc,
    is_vmware,
    is_x86,
    is_x86_32,
    is_x86_64,
)
from gef.core.symbols import Symbol
from gef.core.utils import GefUtil, slice_unpack, u2i, align_to_ptrsize, get_libc_version

@register_command
class CanaryCommand(GenericCommand):
    """Display the canary value of the current process."""

    _cmdline_ = "canary"
    _category_ = "02-f. Process Information - Security"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-m", "--max-scan-size", type=AddressUtil.parse_address, default=0,
                        help="maximum number of bytes to scan for canary copies (0: unlimited).")
    _syntax_ = parser.format_help()

    @staticmethod
    @Cache.cache_this_session(cache_None=False, per_inferior=True, until_new_objfile=True)
    def gef_read_canary():
        """Read the current stack canary and return its value and location."""
        if is_in_kernel():
            return None

        # the host libc tells nothing about a static binary, which has no interpreter
        auxval = Auxv.get_auxiliary_values()
        if auxval and auxval.get("AT_BASE") == 0:
            libc_version = get_libc_version(silent=True, use_system=False)
        else:
            libc_version = get_libc_version(silent=True)
        # 0 means that the guard is not set yet (e.g., ld.so before security_init) or not used (e.g., Go),
        # so fall back to the next source
        canary_offset = runtime.current_arch.get_canary_offset()
        if canary_offset is not None:
            try:
                tls = runtime.current_arch.get_tls()
                if tls is not None:
                    canary = read_int_from_memory(tls + canary_offset)
                    if canary != 0:
                        # The canary address in TLS differs between threads, so only cache its value.
                        return canary, None
            except Exception:
                pass

        try:
            canary_location = Symbol.resolve_address("__stack_chk_guard")
            if canary_location is not None:
                canary = read_int_from_memory(canary_location)
                if canary != 0:
                    return canary, canary_location
        except (gdb.error, OverflowError):
            pass

        if GefUtil.get_libc() != "musl" and (libc_version is None or libc_version < (2, 44)):
            try:
                auxval = Auxv.get_auxiliary_values()
                if not auxval:
                    return None
                canary_location = auxval["AT_RANDOM"]
                canary = read_int_from_memory(canary_location)
                if Endian.is_big_endian():
                    if is_64bit():
                        canary &= 0x00ff_ffff_ffff_ffff
                    elif is_32bit():
                        canary &= 0x00ff_ffff
                else:
                    canary &= ~0xff
                return canary, canary_location
            except (KeyError, gdb.MemoryError):
                pass
        return None

    def dump_canary(self, max_scan_size=0):
        res = CanaryCommand.gef_read_canary()
        if not res:
            err("Failed to get the canary")
            return

        canary, canary_location = res
        gef_print(titlify("Canary value"))
        if canary_location is not None:
            info("Found canary at {!s}, reading {:d} bytes".format(
                ProcessMap.lookup(canary_location), runtime.current_arch.ptrsize,
            ))
            if canary_location == Symbol.resolve_address("__stack_chk_guard"):
                info("Source: __stack_chk_guard (may differ from this thread's TLS guard)")
            else:
                info("Source: AT_RANDOM (initial guard estimate)")
        info("The canary is {:s}".format(Color.colorify_hex(canary, "bold")))

        gef_print(titlify("Found canaries"))
        if is_core_file():
            # the maps of a core file come from NT_FILE, which has no permissions or anonymous regions
            warn("Canary copies cannot be scanned in a core file")
            return
        vmmap = ProcessMap.get_process_maps_exclude_special_regions(allow_vdso=True)
        unpack = GefUtil.get_unpack()
        sp = runtime.current_arch.sp
        printed_flag_sp = False
        scanned = 0
        for m in vmmap:
            if not (m.permission & Permission.READ):
                continue
            if not (m.permission & Permission.WRITE):
                continue
            if max_scan_size and scanned >= max_scan_size:
                warn("Canary scan limit reached after {:#x} bytes".format(scanned))
                break
            end = m.page_end
            if max_scan_size:
                end = min(end, m.page_start + max_scan_size - scanned)
            scanned += end - m.page_start
            prev_addr = -1
            for chunk_addr in range(m.page_start, end, 0x100000):
                chunk_end = min(chunk_addr + 0x100000, end)
                data = read_memory(chunk_addr, chunk_end - chunk_addr, safe=True)
                if data is not None:
                    chunks = [(chunk_addr, data)]
                else:
                    chunks = []
                    for page in range(chunk_addr, chunk_end, get_pagesize()):
                        page_end = min(page + get_pagesize(), chunk_end)
                        data = read_memory(page, page_end - page, safe=True)
                        if data is None:
                            warn("Canary scan could not read {:#x}-{:#x}".format(page, page_end))
                        else:
                            chunks.append((page, data))
                for data_addr, data in chunks:
                    for pos in range(0, len(data) - runtime.current_arch.ptrsize + 1, runtime.current_arch.ptrsize):
                        addr = data_addr + pos
                        if canary != unpack(data[pos:pos + runtime.current_arch.ptrsize]):
                            continue
                        path = m.path or "unknown"
                        if prev_addr <= sp <= addr and not printed_flag_sp:
                            info("(Stack pointer is at {!s})".format(ProcessMap.lookup(sp)))
                            printed_flag_sp = True
                        # not "[stack]", which is the stack of the main thread
                        if m.page_start <= sp < m.page_end:
                            info("Found at {!s} in {!r} (sp{:+#x})".format(
                                ProcessMap.lookup(addr), path, addr - sp,
                            ))
                        else:
                            info("Found at {!s} in {!r}".format(ProcessMap.lookup(addr), path))
                        prev_addr = addr
            if end < m.page_end:
                warn("Canary scan limit reached after {:#x} bytes".format(scanned))
                break
        return
    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @exclude_specific_arch(arch=("x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # Refresh on explicit `canary`; keep implicit reads cached across stops for slow targets such as Pin.
        Cache.clear_cache_for(CanaryCommand.gef_read_canary)
        if args.max_scan_size < 0:
            err("Maximum scan size must not be negative")
            return
        self.dump_canary(args.max_scan_size)
        return




@register_command
class SignalHandlersCommand(GenericCommand, BufferingOutput):
    """Display the signal dispositions of the current process."""

    _cmdline_ = "sighands"
    _category_ = "02-f. Process Information - Security"
    _aliases_ = ["sigactions"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Reads dispositions by running rt_sigaction in the inferior; seccomp may block or terminate it.",
    ])

    # the architectures whose struct sigaction has sa_restorer (__ARCH_HAS_SA_RESTORER)
    RESTORER_ARCHS = ("X86", "ARM", "ARM64", "PPC", "SPARC", "S390X", "SH4", "M68K", "XTENSA", "NIOS2", "ARC")

    @staticmethod
    def get_rt_sigaction_number():
        syscall_table = Syscall.get_syscall_table()
        if syscall_table is None:
            return None
        for entry in syscall_table.nr_table.values():
            if is_x86_64() and entry.nr >= 0x4000_0000:
                continue
            if entry.name == "rt_sigaction":
                return entry.nr
        return None

    @staticmethod
    def get_layout():
        # the kernel struct sigaction, whose layout compat_sigaction of a 32-bit process shares
        ptrsize = runtime.current_arch.ptrsize
        if is_mips():
            # the 32-bit flags come first (__ARCH_HAS_IRIX_SIGACTION), and the mask has 128 signals
            return {"size": ptrsize * 2 + 16, "flags": 0, "flags_size": 4, "handler": ptrsize, "mask": ptrsize * 2, "nsig": 128}
        layout = {"handler": 0, "flags": ptrsize, "flags_size": ptrsize, "mask": ptrsize * 2, "nsig": 64}
        if runtime.current_arch.arch in SignalHandlersCommand.RESTORER_ARCHS:
            layout["mask"] += ptrsize # sa_restorer
        layout["size"] = layout["mask"] + 8
        return layout

    def query(self, syscall_number, signal_number, address, layout):
        # not zeros, which look like SIG_DFL when seccomp skips the syscall (SECCOMP_RET_TRAP or SECCOMP_RET_ERRNO|0)
        sentinel = b"\xff" * layout["size"]
        write_memory(address, sentinel)
        sigsetsize = layout["nsig"] // 8
        if is_alpha():
            args = [signal_number, 0, address, sigsetsize, 0] # the restorer follows sigsetsize
        elif is_sparc():
            args = [signal_number, 0, address, 0, sigsetsize] # the restorer precedes sigsetsize
        else:
            args = [signal_number, 0, address, sigsetsize]
        state = ExecSyscall(syscall_number, args).exec_code()
        errno = ExecSyscall.get_errno(state)
        if errno is not None:
            return errno, None

        data = read_memory(address, layout["size"])
        if data == sentinel:
            return None, None
        ptrsize = runtime.current_arch.ptrsize
        unpack = GefUtil.get_unpack(ptrsize)
        unpack_flags = GefUtil.get_unpack(layout["flags_size"])
        mask = 0
        # sigset_t is an array of unsigned long, the lowest signals first
        for i in range(layout["nsig"] // (ptrsize * 8)):
            offset = layout["mask"] + i * ptrsize
            mask |= unpack(data[offset:offset + ptrsize]) << (i * ptrsize * 8)
        # the libc sign-extends its int sa_flags (e.g., SA_RESETHAND), and old kernels and qemu-user return it as is
        flags = unpack_flags(data[layout["flags"]:layout["flags"] + layout["flags_size"]]) & 0xffff_ffff
        action = {
            "handler": unpack(data[layout["handler"]:layout["handler"] + ptrsize]),
            "flags": flags,
            "mask": mask,
        }
        return None, action

    @staticmethod
    def format_handler(handler):
        if handler == 0:
            return "SIG_DFL"
        if handler == 1:
            return "SIG_IGN"
        symbol = Symbol.format(handler)
        value = AddressUtil.format_address(handler, long_fmt=True)
        return "{:s} {:s}".format(value, symbol).rstrip()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "rr", "wine"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if is_core_file():
            err("sighands cannot query signal handlers from a core file")
            return
        syscall_number = self.get_rt_sigaction_number()
        if syscall_number is None:
            err("Could not find the rt_sigaction system call")
            return

        layout = self.get_layout()
        libc = GefUtil.get_libc()
        if runtime.current_arch.arch in LinuxSignal.ARCH_NAMES:
            names = dict(enumerate(LinuxSignal.ARCH_NAMES[runtime.current_arch.arch], 1))
        else:
            names = {number: name for number, name in LinuxSignal.NAMES.items() if number < 32}
        if layout["nsig"] == 128:
            names.update(LinuxSignal.get_libc_names(libc, rtmax=127)) # the libc leaves the 128th signal unused
        else:
            names.update(LinuxSignal.get_libc_names(libc))

        # ExecSyscall runs in the innermost frame even if another frame is selected
        frame = gdb.newest_frame()
        sp = int(frame.read_register("sp")) & AddressUtil.get_vmem_end_mask()
        # below the stack pointer, since ExecSyscall restores the stack argument slots above it on MIPS o32
        address = (sp - 0x100) & ~0xf
        # apart from the code that ExecSyscall writes at pc and restores (e.g., shellcode on the stack)
        pc = frame.pc()
        code_size = len(ExecSyscall(syscall_number, []).code)
        if address < pc + code_size and pc < address + layout["size"]:
            address = (pc - layout["size"]) & ~0xf
        with ContextManager.temporary_memory(address, length=layout["size"], safe=True) as backup:
            if backup is None:
                err("Could not reserve scratch space on the inferior stack")
                return

            actions = []
            with ContextManager.gdb_parameter("suppress-cli-notifications", "on", ignore_error=True):
                for signal_number in range(1, layout["nsig"] + 1):
                    errno, action = self.query(syscall_number, signal_number, address, layout)
                    if errno == 22 and names[signal_number] in ("SIGKILL", "SIGSTOP"): # they cannot be queried
                        action = {"handler": 0, "flags": 0, "mask": 0}
                    elif errno is not None:
                        err("rt_sigaction({:d}) failed with errno {:d}".format(signal_number, errno))
                        return
                    elif action is None:
                        err("rt_sigaction({:d}) did not write the result (blocked by seccomp?)".format(signal_number))
                        return
                    actions.append((signal_number, action))

        rows = []
        for signal_number, action in actions:
            rows.append((
                str(signal_number), names.get(signal_number, "SIG{:d}".format(signal_number)),
                self.format_handler(action["handler"]), LinuxSignal.format_flags(action["flags"]),
                LinuxSignal.format_mask(action["mask"], names, nsig=layout["nsig"]),
            ))

        handler_width = max(30, max(len(Color.remove_color(row[2])) for row in rows))
        flags_width = max(42, max(len(row[3]) for row in rows))
        fmt = "{:<3s} {:<14s} {:s}{:s} {:<{:d}s} {:s}"
        header = fmt.format("Num", "Signal", "Handler", " " * (handler_width - len("Handler")), "Flags", flags_width, "Mask")
        if libc:
            title = "Signal dispositions ({:s})".format(libc)
        else:
            title = "Signal dispositions"
        self.out = [titlify(title), GefUtil.make_legend(header)]
        for number, name, handler, flags, mask in rows:
            padding = " " * (handler_width - len(Color.remove_color(handler)))
            self.out.append(fmt.format(number, name, handler, padding, flags, flags_width, mask).rstrip())
        self.print_output(check_terminal_size=True)
        return



@register_command
class CapabilityCommand(GenericCommand, BufferingOutput):
    """Display the capabilities of the debugged process."""

    _cmdline_ = "capability"
    _category_ = "02-f. Process Information - Security"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="also display detailed bit information.")
    _syntax_ = parser.format_help()

    def get_thread_ids(self, pid):
        try:
            tids = os.listdir("/proc/{:d}/task".format(pid))
            return [int(x) for x in tids]
        except (FileNotFoundError, OSError):
            return []

    def print_cap_details(self, name, cap):
        bit_info = [
            [40, "CAP_CHECKPOINT_RESTORE", "Update /proc/sys/kernel/ns_last_pid; read /proc/[another_pid]/map_files; etc."],
            [39, "CAP_BPF", "Allow privileged BPF operations"],
            [38, "CAP_PERFMON", "Allow performance monitoring via perf_event_open(2) and some BPF operations"],
            [37, "CAP_AUDIT_READ", "Allow reading the audit log via a multicast netlink socket"],
            [36, "CAP_BLOCK_SUSPEND", "Allow features that can block system suspend"],
            [35, "CAP_WAKE_ALARM", "Trigger something that will wake up the system"],
            [34, "CAP_SYSLOG", "Allow privileged syslog(2); view kernel addresses in /proc despite kptr_restrict=1"],
            [33, "CAP_MAC_ADMIN", "Allow MAC configuration or state changes"],
            [32, "CAP_MAC_OVERRIDE", "Override MAC"],
            [31, "CAP_SETFCAP", "Set arbitrary capabilities on a file"],
            [30, "CAP_AUDIT_CONTROL", "Enable/disable kernel audit; manage audit rules and status"],
            [29, "CAP_AUDIT_WRITE", "Write records to kernel audit log"],
            [28, "CAP_LEASE", "Establish leases"],
            [27, "CAP_MKNOD", "Create special files using mknod(2)"],
            [26, "CAP_SYS_TTY_CONFIG", "Allow vhangup(2); allow various privileged ioctl(2) operations on virtual terminals"],
            [25, "CAP_SYS_TIME", "Set system clock; set real-time (hardware) clock"],
            [24, "CAP_SYS_RESOURCE", "Override disk quota limits; override RLIMIT_NPROC resource limit; etc."],
            [23, "CAP_SYS_NICE", "Lower the process nice value and change the nice value for arbitrary processes; etc."],
            [22, "CAP_SYS_BOOT", "Allow reboot(2) and kexec_load(2)"],
            [21, "CAP_SYS_ADMIN", "Allow various privileged operations"],
            [20, "CAP_SYS_PACCT", "Allow acct(2)"],
            [19, "CAP_SYS_PTRACE", "Trace arbitrary processes using ptrace(2); etc."],
            [18, "CAP_SYS_CHROOT", "Allow chroot(2); change mount namespaces using setns(2)"],
            [17, "CAP_SYS_RAWIO", "Perform I/O port operations; etc."],
            [16, "CAP_SYS_MODULE", "Load and unload kernel modules"],
            [15, "CAP_IPC_OWNER", "Bypass permission checks for operations on SystemV IPC objects"],
            [14, "CAP_IPC_LOCK", "Lock memory; allocate memory using huge pages"],
            [13, "CAP_NET_RAW", "Use RAW and PACKET sockets; bind to any address for transparent proxying"],
            [12, "CAP_NET_ADMIN", "Perform various network-related operations"],
            [11, "CAP_NET_BROADCAST", "(Unused) Make socket broadcasts, and listen to multicast"],
            [10, "CAP_NET_BIND_SERVICE", "Bind a socket to Internet domain privileged ports (less than 1024)"],
            [9, "CAP_LINUX_IMMUTABLE", "Set the FS_APPEND_FL and FS_IMMUTABLE_FL inode flags"],
            [8, "CAP_SETPCAP", "Add any capability from the calling thread's bounding set to its inheritable set; etc."],
            [7, "CAP_SETUID", "Make arbitrary manipulations of process UIDs; etc."],
            [6, "CAP_SETGID", "Make arbitrary manipulations of process GIDs and supplementary GID list; etc."],
            [5, "CAP_KILL", "Bypass permission checks for sending signals"],
            [4, "CAP_FSETID", "Don't clear SUID and SGID bits when a file is modified; etc."],
            [3, "CAP_FOWNER", "Bypass permission checks whether FSUID == file UID; set ACLs; etc."],
            [2, "CAP_DAC_READ_SEARCH", "Bypass permission checks of file read, dir read/exec; etc."],
            [1, "CAP_DAC_OVERRIDE", "Bypass permission checks of file read/write/exec"],
            [0, "CAP_CHOWN", "Make arbitrary changes to file UIDs and GIDs"],
        ]
        out = BitInfo(name, 64, bit_info).make_out(cap)
        self.out.append(titlify(""))
        self.out.extend(out)
        self.out.append(titlify(""))
        return

    def print_capability_from_pid(self):
        pid = Pid.get_pid()
        if pid is None:
            return

        tids = self.get_thread_ids(pid)
        for tid in tids:
            self.out.append(titlify("Thread capability set [PID={:d}, TID={:d}]".format(pid, tid)))
            try:
                status_path = "/proc/{:d}/task/{:d}/status".format(pid, tid)
                status = open(status_path, "r", errors="backslashreplace").read()
            except (FileNotFoundError, OSError):
                self.err_add_out("Failed to read capabilities from {:s}".format(status_path))
                continue

            caps = {}
            m = re.search(r"^CapInh:[ \t]+([0-9a-fA-F]+)$", status, re.MULTILINE)
            if m:
                caps["cap_inh"] = int(m.group(1), 16)
            m = re.search(r"^CapPrm:[ \t]+([0-9a-fA-F]+)$", status, re.MULTILINE)
            if m:
                caps["cap_prm"] = int(m.group(1), 16)
            m = re.search(r"^CapEff:[ \t]+([0-9a-fA-F]+)$", status, re.MULTILINE)
            if m:
                caps["cap_eff"] = int(m.group(1), 16)
            m = re.search(r"^CapBnd:[ \t]+([0-9a-fA-F]+)$", status, re.MULTILINE)
            if m:
                caps["cap_bnd"] = int(m.group(1), 16)
            m = re.search(r"^CapAmb:[ \t]+([0-9a-fA-F]+)$", status, re.MULTILINE)
            if m:
                caps["cap_amb"] = int(m.group(1), 16)

            if "cap_prm" in caps:
                msg = "Upper bound for Effective, and for the bits added to Inheritable without CAP_SETPCAP"
                self.out.append("Permitted  : {:#018x} - {:s}".format(caps["cap_prm"], msg))
                if self.args.verbose:
                    self.print_cap_details("cap_prm", caps["cap_prm"])
            if "cap_inh" in caps:
                msg = "Capability set that can be inherited across execve(2)"
                self.out.append("Inheritable: {:#018x} - {:s}".format(caps["cap_inh"], msg))
                if self.args.verbose:
                    self.print_cap_details("cap_inh", caps["cap_inh"])
            if "cap_amb" in caps:
                msg = "Capability set that is kept across execve(2) of a program without set-ID or file capabilities"
                self.out.append("Ambient    : {:#018x} - {:s}".format(caps["cap_amb"], msg))
                if self.args.verbose:
                    self.print_cap_details("cap_amb", caps["cap_amb"])
            if "cap_eff" in caps:
                msg = "Capability set that kernel actually uses to determine privileges"
                self.out.append("Effective  : {:#018x} - {:s}".format(caps["cap_eff"], msg))
                if self.args.verbose:
                    self.print_cap_details("cap_eff", caps["cap_eff"])
            if "cap_bnd" in caps:
                msg = "Capability set that limits the capabilities that can be acquired"
                self.out.append("Bounding   : {:#018x} - {:s}".format(caps["cap_bnd"], msg))
                if self.args.verbose:
                    self.print_cap_details("cap_bnd", caps["cap_bnd"])
        if tids:
            self.out.append("Namespace scope: Effective bits alone do not prove access to another namespace.")
            self.out.append("See `proc-info` for USER/NET namespace separation.")
        return

    def print_capability_from_file(self):
        filepath = Path.get_filepath()
        if filepath is None:
            return

        self.out.append(titlify("File capability set [{:s}]".format(filepath)))
        try:
            raw_caps = os.getxattr(filepath, "security.capability")
        except OSError as e:
            import errno
            if e.errno == errno.ENODATA:
                self.out.append("No file capabilities")
            else:
                self.err_add_out("Failed to read capabilities from {:s}: {:s}".format(filepath, e.strerror))
            return

        caps = {}
        magic = struct.unpack("<I", raw_caps[:4])[0]
        caps["magic"] = magic & ~1
        caps["cap_eff"] = magic & 1
        if caps["magic"] == 0x0100_0000:
            cap_prm, cap_inh = struct.unpack("<II", raw_caps[4:12])
        elif caps["magic"] == 0x0200_0000:
            cap_prm_low, cap_inh_low, cap_prm_high, cap_inh_high = struct.unpack("<IIII", raw_caps[4:20])
            cap_prm = (cap_prm_high << 32) | cap_prm_low
            cap_inh = (cap_inh_high << 32) | cap_inh_low
        elif caps["magic"] == 0x0300_0000:
            cap_prm_low, cap_inh_low, cap_prm_high, cap_inh_high, rootid = struct.unpack("<IIIII", raw_caps[4:24])
            cap_prm = (cap_prm_high << 32) | cap_prm_low
            cap_inh = (cap_inh_high << 32) | cap_inh_low
            caps["rootid"] = rootid
        else:
            self.err_add_out("Invalid magic value: {:#x}".format(magic))
            return
        caps["cap_prm"] = cap_prm
        caps["cap_inh"] = cap_inh

        if "magic" in caps:
            msg = "Magic number: ver1: 0x01000000, ver2: 0x02000000, ver3: 0x03000000"
            self.out.append("Magic      : {:#010x} - {:s}".format(caps["magic"], msg))
        if "cap_eff" in caps:
            msg = "If 1, new cap_prm are added to new cap_eff after execve(2)"
            self.out.append("Effective  : {:#03x} - {:s}".format(caps["cap_eff"], msg))
        if "cap_prm" in caps:
            msg = "Capability set that is permitted to the thread, regardless of the thread's cap_inh"
            self.out.append("Permitted  : {:#018x} - {:s}".format(caps["cap_prm"], msg))
            if self.args.verbose:
                self.print_cap_details("cap_prm", caps["cap_prm"])
        if "cap_inh" in caps:
            msg = "ANDed with thread Inheritable to contribute to Permitted after execve(2)"
            self.out.append("Inheritable: {:#018x} - {:s}".format(caps["cap_inh"], msg))
            if self.args.verbose:
                self.print_cap_details("cap_inh", caps["cap_inh"])
        if "rootid" in caps:
            msg = "UID of root in user namespace"
            self.out.append("Root ID    : {:#010x} - {:s}".format(caps["rootid"], msg))
        return

    @parse_args
    @only_if_gdb_target_local
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    @require_arch_set
    def do_invoke(self, args):
        self.out = []
        self.print_capability_from_pid()
        self.print_capability_from_file()
        self.print_output(check_terminal_size=True)
        return



@register_command
class PtrDemangleCommand(GenericCommand):
    """Demangle a mangled value by PTR_MANGLE."""

    _cmdline_ = "ptr-demangle"
    _category_ = "02-f. Process Information - Security"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("value", metavar="VALUE", nargs="?", type=AddressUtil.parse_address,
                       help="the value to demangle.")
    group.add_argument("--source", action="store_true",
                       help="shows the source instead of displaying demangled value.")
    parser.add_argument("-f", "--force-heuristic", action="store_true", help="do not use symbols to detect PTR_MANGLE")
    _syntax_ = parser.format_help()

    @staticmethod
    def get_relro_range(base):
        elf = Elf.get_elf(base)
        if elf is None:
            return None
        phdr = elf.get_phdr(Elf.Phdr.PT_GNU_RELRO)
        if phdr is None:
            return None

        if elf.e_type == Elf.ET_DYN:
            load_bias = base
        else:
            load_bias = 0
        start = align_to_ptrsize(load_bias + phdr.p_vaddr)
        end = align_to_ptrsize(load_bias + phdr.p_vaddr + phdr.p_memsz)
        if start + runtime.current_arch.ptrsize > end:
            return None
        return start, end

    @staticmethod
    def get_cookie_from_rtld_relro(libc_version):
        # Find _dl_argv and nearby guard variables in rtld RELRO when available.
        try:
            auxv = Auxv.get_auxiliary_values()
            if not auxv or not auxv.get("AT_BASE"):
                return None
            relro = PtrDemangleCommand.get_relro_range(auxv["AT_BASE"])
        except (gdb.error, gdb.MemoryError):
            return None
        if relro is None:
            return None

        def is_stack_address(addr):
            return ProcessMap.lookup(addr).is_in_stack_segment()

        start, end = relro
        ptrsize = runtime.current_arch.ptrsize
        # _dl_skip_args occupied one slot between _dl_argv and the guards until glibc 2.35.
        guard_distance = 1 + int(libc_version < (2, 36)) + int(runtime.current_arch.get_canary_offset() is None)

        """
        x86_64 glibc 2.44
        0x7ffff7ffcab0|+0x0000|+000: __pointer_chk_guard_local: 0xc1e710f8603f8d46
        0x7ffff7ffcab8|+0x0008|+001: _dl_argv                 : 0x00007fffffffe538  ->  0x00007fffffffe769  ->  ...
        0x7ffff7ffcac0|+0x0010|+002: _dl_argc                 : 0x0000000000000001

        x86_64 glibc 2.35
        0x7ffff7ffcab0|+0x0000|+000: __pointer_chk_guard_local: 0xf6bede021604f3c4
        0x7ffff7ffcab8|+0x0008|+001: _dl_skip_args            : 0x0000000000000000
        0x7ffff7ffcac0|+0x0010|+002: _dl_argv                 : 0x00007fffffffe738  ->  0x00007fffffffe93e  ->  ...
        0x7ffff7ffcac8|+0x0018|+003: _dl_argc                 : 0x0000000000000001
        """

        for argv_slot in range(start, end, ptrsize):
            try:
                argv = read_int_from_memory(argv_slot)
                if not is_stack_address(argv) or not is_stack_address(read_int_from_memory(argv)):
                    continue
            except (gdb.error, gdb.MemoryError, TypeError):
                continue

            for direction in (-1, 1):
                argc_slot = argv_slot + direction * ptrsize
                if argc_slot < start or argc_slot + 4 > end:
                    continue
                try:
                    # _dl_argc check
                    argc = u32(read_memory(argc_slot, 4))
                    if not 1 <= argc <= 0x1000:
                        continue
                    # _dl_argv_check
                    if any(not is_stack_address(read_int_from_memory(argv + i * ptrsize)) for i in range(min(argc, 4))):
                        continue
                    if read_int_from_memory(argv + argc * ptrsize) != 0:
                        continue

                    guard_slot = argv_slot - direction * ptrsize * guard_distance
                    if not start <= guard_slot or guard_slot + ptrsize > end:
                        continue
                    cookie = read_int_from_memory(guard_slot)
                    if cookie != 0:
                        return cookie
                except (gdb.error, gdb.MemoryError, TypeError):
                    pass
        return None

    @staticmethod
    def get_cookie_from_static_relro():
        # In a stripped static binary, keep only RELRO slots that are zero in the file and randomized at runtime.
        codebase = ProcessMap.get_codebase()
        if codebase is None:
            return None

        elf = Elf.get_elf(codebase)
        if elf is None or not elf.is_static():
            return None

        relro = PtrDemangleCommand.get_relro_range(codebase)
        if relro is None:
            return None

        canary = None
        try:
            res = CanaryCommand.gef_read_canary()
            if res is not None:
                canary = res[0]
        except Exception:
            pass

        start, end = relro
        ptrsize = runtime.current_arch.ptrsize
        unpack = GefUtil.get_unpack(ptrsize)
        bits = ptrsize * 8
        candidates = []
        files = {}
        for addr in range(start, end, ptrsize):
            cookie = read_int_from_memory(addr, safe=True)
            if cookie is None:
                continue
            if cookie == 0 or cookie == canary or is_valid_addr(cookie):
                continue
            ones = bin(cookie).count("1")
            if not bits // 4 <= ones <= bits * 3 // 4:
                continue

            section = ProcessMap.process_lookup_address(addr)
            if section is None or not section.path or section.path.startswith("["):
                continue
            if section.path not in files:
                files[section.path], _ = GefUtil.read_mapped_file(section)
            data = files[section.path]
            if data is None:
                continue
            pos = section.offset + addr - section.page_start
            original = data[pos:pos + ptrsize]
            if len(original) == ptrsize and unpack(original) == 0:
                candidates.append(cookie)

        candidates = list(dict.fromkeys(candidates))
        if len(candidates) == 1:
            return candidates[0]
        return None

    @staticmethod
    @Cache.cache_this_session(until_new_objfile=True)
    def get_cookie_symbols():
        """Return the pointer guard symbols that gdb is able to resolve.
        gdb keeps no cache for a symbol it failed to find, so it rescans every symtab on
        each attempt (2.5ms once the glibc debug symbols are loaded). get_cookie runs on
        every stop, so the symbols that do not exist are dropped here once."""
        symbols = []
        for symbol in ("&__pointer_chk_guard", "&__pointer_chk_guard_local"):
            try:
                AddressUtil.parse_address(symbol)
            except (gdb.error, OverflowError, ValueError):
                continue
            symbols.append(symbol)
        return symbols

    @staticmethod
    @Cache.cache_until_next
    def get_cookie(force_heuristic=False):
        if is_in_kernel():
            return None
        if GefUtil.get_libc() == "musl":
            return None
        if is_arm32_cortex_m():
            return None
        if is_qiling():
            return None

        libc_version = get_libc_version(silent=True)

        # Before glibc 2.44, s390x libc used the stack guard in the TCB as the pointer guard.
        # rtld also set __pointer_chk_guard_local, but used it only within rtld.
        if is_s390x() and libc_version is not None and libc_version < (2, 44):
            res = CanaryCommand.gef_read_canary()
            if res is None:
                return None
            cookie, _ = res
            return cookie

        if not force_heuristic:
            # glibc 2.44 stores the pointer guard in a RELRO variable on every architecture.
            # rtld and several architectures used these variables before 2.44.
            for symbol in PtrDemangleCommand.get_cookie_symbols():
                try:
                    cookie_ptr = AddressUtil.parse_address(symbol)
                    section = ProcessMap.lookup(cookie_ptr).section
                    binary_path = Path.get_binary_map_path()
                    if section is not None and section.path == binary_path:
                        binary_base = ProcessMap.get_section_base_address(binary_path)
                        if binary_base is None:
                            continue
                        elf = Elf.get_elf(binary_base)
                        if elf is None or not elf.is_static():
                            continue
                    return read_int_from_memory(cookie_ptr)
                except (gdb.error, OverflowError):
                    pass

        if libc_version is None:
            return None

        if libc_version >= (2, 44):
            # rtld keeps a RELRO copy of the pointer guard.
            # Before 2.44, AT_RANDOM[1] is used instead, since the slot next to _dl_argv is estimated from
            # the x86 layout (e.g., ppc64 has __libc_stack_end there).
            cookie = PtrDemangleCommand.get_cookie_from_rtld_relro(libc_version)
            if cookie is not None:
                return cookie
            return PtrDemangleCommand.get_cookie_from_static_relro()

        # fast path for x86/x64
        try:
            # x86 stored the pointer guard in the TCB.
            if is_x86_64():
                tls = runtime.current_arch.get_tls()
                if tls is not None:
                    return read_int_from_memory(tls + 0x30)
            if is_x86_32():
                tls = runtime.current_arch.get_tls()
                if tls is not None:
                    return read_int_from_memory(tls + 0x18)
        except (gdb.error, OverflowError):
            pass

        # generic slow path
        try:
            auxv = Auxv.get_auxiliary_values()
            if auxv is None:
                Cache.reset_gef_caches()
                auxv = Auxv.get_auxiliary_values()
            # The pointer guard is derived from the second uintptr_t at AT_RANDOM.
            if auxv and "AT_RANDOM" in auxv:
                cookie = read_int_from_memory(auxv["AT_RANDOM"] + runtime.current_arch.ptrsize)
                if cookie != 0:
                    return cookie
        except gdb.error:
            pass

        # Before glibc 2.44, try the static RELRO fallback on architectures where GEF does not have a TCB canary offset.
        if runtime.current_arch.get_canary_offset() is None:
            return PtrDemangleCommand.get_cookie_from_static_relro()
        return None

    @staticmethod
    def print_cookie_error():
        if GefUtil.get_libc() == "musl":
            err("musl does not mangle pointers")
        elif get_libc_version(silent=True) is None:
            err("Failed to get the cookie of PTR_MANGLE since the libc version could not be determined")
            err("Please specify it with the following command: `gef config libc.assume_version (2,39)`")
        else:
            err("Failed to get the cookie of PTR_MANGLE")
        return

    @parse_args
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "qiling"))
    @exclude_specific_arch(arch=("XTENSA", "CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if args.source:
            s = GefUtil.get_source(runtime.current_arch.decode_cookie)
            gef_print(s)
            gef_print()
            s = GefUtil.get_source(runtime.current_arch.decode_cookie_legacy)
            gef_print(s)
            return

        if not is_alive():
            warn("No debugging session active")
            return

        width = runtime.current_arch.ptrsize * 8
        if not AddressUtil.fits_width(args.value, width):
            err("Value out of range for {:d}-bit target".format(width))
            return
        value = args.value & ((1 << width) - 1)

        cookie = PtrDemangleCommand.get_cookie(force_heuristic=args.force_heuristic)
        if cookie is None:
            PtrDemangleCommand.print_cookie_error()
            return
        info("Cookie is {:s}".format(Color.colorify_hex(cookie, "bold")))

        decoded = runtime.current_arch.decode_cookie(value, cookie)
        if is_valid_addr(decoded):
            valid_msg = Color.colorify("valid", "bold green")
        else:
            valid_msg = Color.colorify("invalid", "bold red")
        info("Decoded value is {:s} [{:s}]".format(Symbol.format(decoded, show_address=True), valid_msg))
        return




@register_command
class PtrMangleCommand(GenericCommand):
    """Mangle a pointer value by PTR_MANGLE."""

    _cmdline_ = "ptr-mangle"
    _category_ = "02-f. Process Information - Security"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("value", metavar="VALUE", nargs="?", type=AddressUtil.parse_address,
                       help="the value to mangle.")
    group.add_argument("--source", action="store_true",
                       help="shows the source instead of displaying mangled value.")
    parser.add_argument("-f", "--force-heuristic", action="store_true", help="do not use symbols to detect PTR_MANGLE")
    _syntax_ = parser.format_help()

    @parse_args
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "qiling"))
    @exclude_specific_arch(arch=("XTENSA", "CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if args.source:
            s = GefUtil.get_source(runtime.current_arch.encode_cookie)
            gef_print(s)
            gef_print()
            s = GefUtil.get_source(runtime.current_arch.encode_cookie_legacy)
            gef_print(s)
            return

        if not is_alive():
            warn("No debugging session active")
            return

        width = runtime.current_arch.ptrsize * 8
        if not AddressUtil.fits_width(args.value, width):
            err("Value out of range for {:d}-bit target".format(width))
            return
        value = args.value & ((1 << width) - 1)

        cookie = PtrDemangleCommand.get_cookie(force_heuristic=args.force_heuristic)
        if cookie is None:
            PtrDemangleCommand.print_cookie_error()
            return
        info("Cookie is {:s}".format(Color.colorify_hex(cookie, "bold")))

        encoded = runtime.current_arch.encode_cookie(value, cookie)
        info("Encoded value is {:#x}".format(encoded))
        return




@register_command
class SearchMangledPtrCommand(GenericCommand):
    """Search for mangled values in RW memory."""

    _cmdline_ = "search-mangled-ptr"
    _category_ = "02-f. Process Information - Security"
    _aliases_ = ["cookie"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-f", "--force-heuristic", action="store_true", help="do not use symbols to detect PTR_MANGLE")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="shows the section currently being searched.")
    parser.add_argument("-s", "--start", type=AddressUtil.parse_address, help="start address of the search.")
    parser.add_argument("-l", "--length", type=AddressUtil.parse_address, help="length of the search.")
    parser.add_argument("-m", "--max-results", type=int, default=0, help="stop after this many matches (0: unlimited).")
    _syntax_ = parser.format_help()

    def print_section(self, section):
        if isinstance(section, Address):
            section = section.section

        if section is None:
            return

        title = "In "
        if section.path:
            title += "{} ".format(Color.blueify(repr(section.path)))

        title += "({:#x}-{:#x} [{}])".format(section.page_start, section.page_end, section.permission)
        ok(title)
        return

    def print_loc(self, addr, value, decoded):
        addr_sym = Symbol.format(addr)
        if addr_sym:
            addr_sym = " " + addr_sym
        else:
            addr_sym = ""

        if is_valid_addr(decoded):
            valid_msg = Color.colorify("valid", "bold green")
        else:
            valid_msg = Color.colorify("invalid", "bold red")

        base_address_color = Config.get("theme.dereference_base_address")
        width = AddressUtil.get_format_address_width()
        addr = Color.colorify("{:#0{:d}x}".format(addr, width), base_address_color)

        gef_print("  {:s}{:s}: {:#x} (={:s}) [{:s}]".format(
            addr, addr_sym, value, Symbol.format(decoded, show_address=True), valid_msg,
        ))
        return

    def search_mangled_ptr(self, start_address, end_address, cookie, max_results=0):
        """Search for a mangled pointer within a range defined by arguments."""
        if is_qemu_system():
            step = get_pagesize()
        else:
            step = 0x400 * get_pagesize()
        locations = []

        # check the decoded value with the maps, since reading it grows the stack if it is just below [stack]
        starts, maps = ProcessMap.get_process_map_index()

        # part of the range may have been unmapped after the maps were read, so retry per page
        reader = functools.partial(read_memory, safe=True)
        for mem_addr, mem in GefUtil.iter_readable_chunks(start_address, end_address, step, reader):
            if mem is None:
                continue
            for i, value in enumerate(slice_unpack(mem, runtime.current_arch.ptrsize)):
                decoded = runtime.current_arch.decode_cookie(value, cookie)
                if starts is None:
                    # regions overlap
                    if not any(section.page_start <= decoded < section.page_end for section in maps):
                        continue
                else:
                    index = bisect.bisect_right(starts, decoded) - 1
                    if index < 0 or maps[index].page_end <= decoded:
                        continue
                addr = mem_addr + i * runtime.current_arch.ptrsize
                locations.append((addr, value, decoded))
                if max_results and len(locations) >= max_results:
                    return locations
        return locations

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine", "qiling"))
    @exclude_specific_arch(arch=("XTENSA", "CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if args.length is not None and (args.start is None or args.length <= 0):
            err("A positive length requires a start address")
            return
        if args.max_results < 0:
            err("Maximum results must not be negative")
            return

        # check
        if runtime.current_arch.decode_cookie(0, 1) == 0:
            err("In this architecture, the value is not encrypted with cookies")
            return

        # init
        cookie = PtrDemangleCommand.get_cookie(force_heuristic=args.force_heuristic)
        if cookie is None:
            PtrDemangleCommand.print_cookie_error()
            return
        info("Cookie is {:s}".format(Color.colorify_hex(cookie, "bold")))

        # search
        maps_generator = ProcessMap.get_process_maps()
        found = 0
        for section in maps_generator:
            if not section.permission & Permission.READ:
                continue
            if not section.permission & Permission.WRITE:
                continue
            # mangled pointers are aligned to the pointer size
            start = section.page_start
            if args.start is not None:
                start = max(start, align_to_ptrsize(args.start))
            end = section.page_end
            if args.length is not None:
                end = min(end, args.start + args.length)
                end -= end % runtime.current_arch.ptrsize
            if start >= end:
                continue
            if args.verbose:
                self.print_section(section) # verbose: print each searched section
            if args.max_results:
                limit = args.max_results - found
            else:
                limit = 0
            ret = self.search_mangled_ptr(start, end, cookie, limit)

            if ret:
                if not args.verbose:
                    self.print_section(section) # default: print section if found

            for addr, value, decoded in ret:
                self.print_loc(addr, value, decoded)
            found += len(ret)
            if args.max_results and found >= args.max_results:
                break

            if not is_alive():
                err("The process is dead")
                break
        return




@register_command
class ChecksecCommand(GenericCommand):
    """Check the security properties of the current executable or the one passed as an argument."""

    _cmdline_ = "checksec"
    _category_ = "02-f. Process Information - Security"
    _aliases_ = ["cs"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-r", "--remote", action="store_true", help="parse remote binary if download feature is available.")
    parser.add_argument("-f", "--file", help="the file path to parse.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} -f /bin/ls",
        "{0:s} -r",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_FILENAME)
        return

    def check_CET_SHSTK(self, sec, runtime=True):
        # Intel CET SHSTK flags via Ehdr
        if "CET SHSTK flag" not in sec:
            # ELF is not x86_64
            return
        if sec["CET SHSTK flag"]:
            gef_print("{:<40s}: {:s}".format("CET SHSTK feature flag (via Ehdr)", Color.colorify("Found", "bold green")))
        else:
            gef_print("{:<40s}: {:s}".format("CET SHSTK feature flag (via Ehdr)", Color.colorify("Not found", "bold red")))

        # gdb mode check
        # X86_USER_SHADOW_STACK depends on X86_64, and ARCH_SHSTK_* is handled only by the 64-bit arch_prctl
        if not runtime or not is_x86_64():
            return
        if not is_alive():
            return
        if is_rr() or is_core_file():
            return
        if is_qemu_user():
            # qemu-user implements neither ARCH_SHSTK_STATUS nor the procfs of the guest
            msg = Color.colorify("Unsupported", "bold red") + " (qemu-user does not emulate the shadow stack)"
            gef_print("{:<40s}: {:s}".format("CET SHSTK status", msg))
            return

        # Intel CET SHSTK status via arch_prctl
        if is_pin():
            # Intel SDE implements userspace CET SHSTK but old interface
            r = Checksec.get_cet_status_old_interface()
            if r is None:
                msg = Color.colorify("Disabled", "bold red") + " (kernel does not support; Intel SDE has no `-cet` option)"
                gef_print("{:<40s}: {:s}".format("CET SHSTK status (via old arch_prctl IF)", msg))
            else:
                if r & 0b10:
                    msg = Color.colorify("Enabled", "bold green") + " (kernel supports; Intel SDE has `-cet` option)"
                    gef_print("{:<40s}: {:s}".format("CET SHSTK status (via old arch_prctl IF)", msg))
                else:
                    msg = (
                        Color.colorify("Disabled", "bold red") + " (kernel supports but disabled; Intel SDE has `-cet` option)"
                    )
                    gef_print("{:<40s}: {:s}".format("CET SHSTK status (via old arch_prctl IF)", msg))
        else:
            # kernel 6.6 or after supports userspace CET SHSTK
            r = Checksec.get_cet_status_new_interface()
            if r is None:
                msg = Color.colorify("Unimplemented", "bold red") + " (kernel does not support; kernel supports it from 6.6)"
                gef_print("{:<40s}: {:s}".format("CET SHSTK status (via new arch_prctl IF)", msg))
            else:
                if r & 0b01:
                    msg = Color.colorify("Enabled", "bold green") + " (kernel supports and enabled)"
                    gef_print("{:<40s}: {:s}".format("CET SHSTK status (via new arch_prctl IF)", msg))
                else:
                    msg = Color.colorify("Disabled", "bold red") + " (kernel supports but disabled)"
                    gef_print("{:<40s}: {:s}".format("CET SHSTK status (via new arch_prctl IF)", msg))

        # Intel CET SHSTK status via procfs
        r = Checksec.get_cet_status_via_procfs()
        if r is None:
            msg = Color.grayify("Unknown") + " (failed to open /proc/PID/status)"
            gef_print("{:<40s}: {:s}".format("CET SHSTK status (via procfs)", msg))
            gef_print("{:<40s}: {:s}".format("CET SHSTK Lock status (via procfs)", msg))
        elif r is False:
            msg = Color.colorify("Unimplemented", "bold red") + " (kernel does not support; kernel supports it from 6.6)"
            gef_print("{:<40s}: {:s}".format("CET SHSTK status (via procfs)", msg))
            gef_print("{:<40s}: {:s}".format("CET SHSTK Lock status (via procfs)", msg))
        else:
            if r["shstk"]:
                gef_print("{:<40s}: {:s}".format("CET SHSTK status (via procfs)", Color.colorify("Enabled", "bold green")))
            else:
                msg = Color.colorify("Disabled", "bold red") + " (kernel supports but disabled)"
                gef_print("{:<40s}: {:s}".format("CET SHSTK status (via procfs)", msg))
            if r["shstk lock"]:
                gef_print("{:<40s}: {:s}".format("CET SHSTK Lock status (via procfs)", Color.colorify("Enabled", "bold green")))
            else:
                msg = Color.colorify("Disabled", "bold red") + " (kernel supports but not locked)"
                gef_print("{:<40s}: {:s}".format("CET SHSTK Lock status (via procfs)", msg))
        return

    def check_CET_IBT(self, sec, runtime=True):
        # Intel CET IBT flags via Ehdr
        if "CET IBT flag" not in sec:
            # ELF is not x86_64
            return
        if sec["CET IBT flag"]:
            gef_print("{:<40s}: {:s}".format("CET IBT feature flag (via Ehdr)", Color.colorify("Found", "bold green")))
        else:
            gef_print("{:<40s}: {:s}".format("CET IBT feature flag (via Ehdr)", Color.colorify("Not found", "bold red")))

        # gdb mode check
        if not runtime or not is_x86():
            return
        if not is_alive():
            return
        if is_rr():
            return

        # Intel CET IBT status via arch_prctl
        if is_pin():
            # Intel SDE implements userspace CET IBT but old interface
            r = Checksec.get_cet_status_old_interface()
            if r is None:
                msg = Color.colorify("Disabled", "bold red") + " (kernel does not support; Intel SDE has no `-cet` option)"
                gef_print("{:<40s}: {:s}".format("CET IBT status (via old arch_prctl IF)", msg))
            else:
                if r & 0b01:
                    msg = Color.colorify("Enabled", "bold green") + " (kernel supports; Intel SDE has `-cet` option)"
                    gef_print("{:<40s}: {:s}".format("CET IBT status (via old arch_prctl IF)", msg))
                else:
                    msg = (
                        Color.colorify("Disabled", "bold red") + " (kernel supports but disabled; Intel SDE has `-cet` option)"
                    )
                    gef_print("{:<40s}: {:s}".format("CET IBT status (via old arch_prctl IF)", msg))
        else:
            # kernel does not support userspace CET IBT yet, only supports kernel space CET IBT.
            # https://lwn.net/Articles/889475/ (2022/3/31)
            msg = Color.colorify("Unimplemented", "bold red") + " (at least kernel 6.6 does not support userspace IBT)"
            gef_print("{:<40s}: {:s}".format("CET IBT status", msg))
        return

    def check_PAC(self, sec, runtime=True):
        # PAC opcode
        if "PAC" not in sec:
            # ELF is not ARM64
            return
        if sec["PAC"] is None:
            gef_print("{:<40s}: {:s}".format("PAC opcode", Color.grayify("Unknown")))
        elif sec["PAC"]:
            gef_print("{:<40s}: {:s}".format("PAC opcode", Color.colorify("Found", "bold green")))
        else:
            gef_print("{:<40s}: {:s}".format("PAC opcode", Color.colorify("Not found", "bold red")))

        # gdb mode check
        if not runtime or not is_arm64():
            return
        if not is_alive():
            return
        if is_rr():
            return

        # PAC status
        r = Checksec.get_pac_status()
        if r is None:
            msg = Color.colorify("Disabled", "bold red") + " (kernel does not support PAC)"
            gef_print("{:<40s}: {:s}".format("PAC", msg))
        elif r < 0:
            if is_qemu_user():
                reason = "qemu-user does not support"
            else:
                reason = "kernel supports PAC but does not support"
            msg = Color.grayify("Unknown") + " ({:s} PR_PAC_GET_ENABLED_KEYS prctl option)".format(reason)
            gef_print("{:<40s}: {:s}".format("PAC", msg))
        elif r == 0:
            msg = Color.colorify("Disabled", "bold red") + " (kernel supports PAC but no keys are enabled)"
            gef_print("{:<40s}: {:s}".format("PAC", msg))
        elif r > 0:
            keys = []
            if r & 0b00001:
                keys.append("APIAKEY")
            if r & 0b00010:
                keys.append("APIBKEY")
            if r & 0b00100:
                keys.append("APDAKEY")
            if r & 0b01000:
                keys.append("APDBKEY")
            if r & 0b10000:
                keys.append("APGAKEY")
            keys = ", ".join(keys)
            msg = Color.colorify("Enabled", "bold green") + " (enabled keys: {:s})".format(keys)
            gef_print("{:<40s}: {:s}".format("PAC", msg))
        return

    def check_MTE(self, sec, runtime=True):
        # gdb mode check
        if not runtime or not is_arm64():
            return
        if not is_alive():
            return
        if is_rr():
            return

        # MTE status
        r = Checksec.get_mte_status()
        if r is None:
            msg = Color.colorify("Disabled", "bold red") + " (kernel does not support MTE)"
            gef_print("{:<40s}: {:s}".format("MTE", msg))
        elif r < 0:
            msg = Color.grayify("Unknown") + " (kernel supports MTE but does not support PR_GET_TAGGED_ADDR_CTRL)"
            gef_print("{:<40s}: {:s}".format("MTE", msg))
        else:
            # PR_MTE_TCF_* decides the tag check, and PR_TAGGED_ADDR_ENABLE (bit 0) is only the tagged address ABI
            if r & 0b1:
                abi = "tagged address ABI: enabled"
            else:
                abi = "tagged address ABI: disabled"
            if (r & 0b110) == 0:
                msg = Color.colorify("Disabled", "bold red") + " (tag check faults are ignored, {:s})".format(abi)
                gef_print("{:<40s}: {:s}".format("MTE", msg))
            else:
                keys = []
                if r & 0b010:
                    keys.append("PR_MTE_TCF_SYNC")
                if r & 0b100:
                    keys.append("PR_MTE_TCF_ASYNC")
                keys = ", ".join(keys)
                msg = Color.colorify("Enabled", "bold green") + " (MTE is enabled as: {:s}, {:s})".format(keys, abi)
                gef_print("{:<40s}: {:s}".format("MTE", msg))
        return

    def check_AARCH64_ELF(self, sec):
        if "AArch64 BTI flag" not in sec:
            return

        properties = [
            ("AArch64 BTI feature flag", sec["AArch64 BTI flag"]),
            ("AArch64 PAC feature flag", sec["AArch64 PAC flag"]),
            ("AArch64 GCS feature flag", sec["AArch64 GCS flag"]),
            ("AArch64 BTI-PLT", sec["AArch64 BTI PLT"]),
            ("AArch64 PAC-PLT", sec["AArch64 PAC PLT"]),
        ]
        for name, enabled in properties:
            if enabled:
                state = Color.colorify("Found", "bold green")
            else:
                state = Color.colorify("Not found", "bold red")
            gef_print("{:<40s}: {:s}".format(name, state))

        mte_mode = sec["AArch64 MTE mode"]
        mte_regions = [
            name for name, enabled in [
                ("heap", sec["AArch64 MTE heap"]),
                ("stack", sec["AArch64 MTE stack"]),
                ("globals", sec["AArch64 MTE globals"]),
            ] if enabled
        ]
        if mte_mode is None and not mte_regions:
            gef_print("{:<40s}: {:s}".format("MTE ELF policy", Color.colorify("Not requested", "bold red")))
        else:
            modes = {0: "sync", 1: "async"}
            if mte_mode is None:
                mode = modes.get(mte_mode, "unspecified")
            else:
                mode = modes.get(mte_mode, "{:#x}".format(mte_mode))
            if mte_regions:
                regions = ", ".join(mte_regions)
            else:
                regions = "none"
            msg = Color.colorify("Requested", "bold green") + " (mode: {:s}, regions: {:s})".format(mode, regions)
            gef_print("{:<40s}: {:s}".format("MTE ELF policy", msg))
        return

    def check_GCS(self, sec, runtime=True):
        if "AArch64 GCS flag" not in sec:
            return
        if not runtime or not is_arm64():
            return
        if not is_alive():
            return
        if is_rr():
            return

        status = Checksec.get_gcs_status()
        if status is None:
            msg = Color.colorify("Unsupported", "bold red")
        elif status & 1: # PR_SHADOW_STACK_ENABLE
            features = []
            if status & 2:
                features.append("write")
            if status & 4:
                features.append("push")
            if features:
                additional = " ({:s})".format(", ".join(features))
            else:
                additional = ""
            msg = Color.colorify("Enabled", "bold green") + additional
        else:
            msg = Color.colorify("Disabled", "bold red")
        gef_print("{:<40s}: {:s}".format("GCS runtime status", msg))
        return

    def check_runtime_wx(self):
        if not is_alive():
            return
        if is_pin():
            # the maps also have the RWX regions of Pin itself (e.g., the code cache)
            return

        sections = [
            section for section in (ProcessMap.get_process_maps() or [])
            if section.is_writable() and section.is_executable()
        ]
        if not sections:
            return

        ranges = []
        for section in sections[:4]:
            if section.path:
                path = " {:s}".format(section.path)
            else:
                path = ""
            ranges.append("{:#x}-{:#x}{:s}".format(section.page_start, section.page_end, path))
        if len(sections) > 4:
            ranges.append("... +{:d} more".format(len(sections) - 4))
        msg = Color.colorify("RWX found", "bold red") + " ({:d}: {:s})".format(len(sections), ", ".join(ranges))
        gef_print("{:<40s}: {:s}".format("Runtime W^X (current process)", msg))
        return

    def check_system_ASLR(self):
        if is_remote_debug() or is_core_file():
            msg = Color.grayify("Unknown")
            gef_print("{:<40s}: {:s} (remote process or core file)".format("System ASLR", msg))
        else:
            try:
                system_aslr = int(open("/proc/sys/kernel/randomize_va_space").read())
                if system_aslr == 0:
                    msg = Color.colorify("Disabled", "bold red")
                    gef_print("{:<40s}: {:s} (randomize_va_space: 0)".format("System ASLR", msg))
                elif system_aslr == 1:
                    msg = Color.colorify("Partially Enabled", "bold yellow")
                    gef_print("{:<40s}: {:s} (randomize_va_space: 1)".format("System ASLR", msg))
                elif system_aslr == 2:
                    msg = Color.colorify("Enabled", "bold green")
                    gef_print("{:<40s}: {:s} (randomize_va_space: 2)".format("System ASLR", msg))
            except (FileNotFoundError, OSError):
                msg = Color.grayify("Unknown")
                gef_print("{:<40s}: {:s} (randomize_va_space: error)".format("System ASLR", msg))
        return

    def check_gdb_ASLR(self):
        if is_attach() or is_remote_debug() or is_core_file():
            msg = Color.grayify("Ignored")
            gef_print("{:<40s}: {:s} (attached, remote process or core file)".format("GDB ASLR setting", msg))
        else:
            ret = gdb.parameter("disable-randomization")
            if ret is True:
                msg = Color.colorify("Disabled", "bold red")
                gef_print("{:<40s}: {:s} (disable-randomization: on)".format("GDB ASLR setting", msg))
            elif ret is False:
                msg = Color.colorify("Enabled", "bold green")
                gef_print("{:<40s}: {:s} (disable-randomization: off)".format("GDB ASLR setting", msg))
            else:
                msg = Color.grayify("Unknown")
                gef_print("{:<40s}: {:s}".format("GDB ASLR setting", msg))
        return

    def get_colored_msg(self, val):
        if val is True:
            msg = Color.greenify(Color.boldify("Enabled"))
        elif val is False:
            msg = Color.redify(Color.boldify("Disabled"))
        elif val is None:
            msg = Color.grayify("Unknown")
        return msg

    def print_security_properties(self, filename, runtime=True):
        elf = Elf.get_elf(filename)
        if elf is None or not elf.is_valid() or elf.e_class not in (Elf.ELF_32_BITS, Elf.ELF_64_BITS):
            err("checksec is failed")
            return

        sec = elf.checksec()
        if sec is False:
            err("checksec is failed")
            return

        gef_print(titlify("Basic information"))

        # Canary
        msg = self.get_colored_msg(sec["Canary"])
        if sec["Canary"] is True and runtime and is_alive():
            res = CanaryCommand.gef_read_canary()
            if not res:
                msg += " (Could not get the canary value)"
            else:
                msg += " (value: {:#x})".format(res[0])
        gef_print("{:<40s}: {:s}".format("Canary", msg))

        # NX
        msg = self.get_colored_msg(sec["NX"])
        if sec["NX"] is None and runtime and is_alive():
            # PT_GNU_STACK is not found, so show what the kernel decided
            stack = [x for x in ProcessMap.get_process_maps() or [] if x.path == "[stack]"]
            if stack:
                msg += " ([stack]: {!s})".format(stack[0].permission)
        gef_print("{:<40s}: {:s}".format("NX", msg))

        # PIE
        if sec["Shared object"]:
            gef_print("{:<40s}: {:s} (shared object)".format("PIE", self.get_colored_msg(sec["PIE"])))
        elif sec["PIE"]:
            gef_print("{:<40s}: {:s}".format("PIE", self.get_colored_msg(sec["PIE"])))
        else:
            vaddr = min((p.p_vaddr for p in elf.phdrs if p.p_type == Elf.Phdr.PT_LOAD), default=None)
            if vaddr is not None:
                detail = "{:#x}".format(vaddr)
            else:
                detail = "N/A"
            gef_print("{:<40s}: {:s} ({:s})".format("PIE", self.get_colored_msg(sec["PIE"]), detail))

        # RELRO
        if sec["Full RELRO"]:
            # -Wl,-z,relro -Wl,-z,now
            gef_print("{:<40s}: {:s}".format("RELRO", Color.colorify("Full RELRO", "bold green")))
        elif sec["Partial RELRO"]:
            # -Wl,-z,relro -Wl,-z,lazy
            gef_print("{:<40s}: {:s}".format("RELRO", Color.colorify("Partial RELRO", "bold yellow")))
        else:
            # -Wl,-z,norelro
            gef_print("{:<40s}: {:s}".format("RELRO", Color.colorify("No RELRO", "bold red")))

        # Fortify
        if sec["Fortify"] is None:
            msg = Color.grayify("Unknown")
        elif sec["Fortify"]:
            msg = Color.colorify("Found", "bold green")
        else:
            msg = Color.colorify("Not found", "bold red")
        if sec["Fortified Imports"] is not None:
            msg += " ({:d} fortified imports, {:d} unfortified candidates; observable imports)".format(
                sec["Fortified Imports"], sec["Unfortified Candidates"],
            )
        gef_print("{:<40s}: {:s}".format("Fortify", msg))

        gef_print(titlify("Additional information"))

        # Static
        if sec["Static"]:
            if sec["PIE"]:
                gef_print("{:<40s}: {:s}".format("Static/Dynamic", "Static-PIE"))
            else:
                gef_print("{:<40s}: {:s}".format("Static/Dynamic", "Static"))
        else:
            gef_print("{:<40s}: {:s}".format("Static/Dynamic", "Dynamic"))

        # Symbol
        if sec["Symbol"]:
            gef_print("{:<40s}: {:s}".format("Symbol", Color.colorify("Found", "bold red")))
        else:
            gef_print("{:<40s}: {:s}".format("Symbol", Color.colorify("Stripped", "bold green")))

        # Debug information
        if sec["Debuginfo"]:
            gef_print("{:<40s}: {:s}".format("Debuginfo", Color.colorify("With debuginfo", "bold red")))
        else:
            gef_print("{:<40s}: {:s}".format("Debuginfo", Color.colorify("No debuginfo", "bold green")))

        # Intel CET
        self.check_CET_SHSTK(sec, runtime=runtime)
        self.check_CET_IBT(sec, runtime=runtime)

        # ARM64 PAC/MTE
        self.check_AARCH64_ELF(sec)
        self.check_PAC(sec, runtime=runtime)
        self.check_MTE(sec, runtime=runtime)
        self.check_GCS(sec, runtime=runtime)

        # RPATH
        if sec["RPATH"]:
            gef_print("{:<40s}: {:s} ({!r})".format("RPATH", Color.colorify("Found", "bold red"), sec["RPATH"]))

        # RUNPATH
        if sec["RUNPATH"]:
            gef_print("{:<40s}: {:s} ({!r})".format("RUNPATH", Color.colorify("Found", "bold red"), sec["RUNPATH"]))

        # Clang CFI
        if sec["Clang CFI"]:
            gef_print("{:<40s}: {:s}".format("Clang CFI", self.get_colored_msg(sec["Clang CFI"])))

        # Clang SafeStack
        if sec["Clang SafeStack"]:
            gef_print("{:<40s}: {:s}".format("Clang SafeStack", self.get_colored_msg(sec["Clang SafeStack"])))

        # File and runtime W^X
        direct = sec["W^X LOAD segments"]
        overlaps = sec["W^X page overlap"]
        if direct:
            ranges = ", ".join("{:#x}-{:#x}".format(start, end) for start, end in direct)
            msg = Color.colorify("RWX found", "bold red") + " ({:s})".format(ranges)
            gef_print("{:<40s}: {:s}".format("File W^X LOAD segments", msg))

        if overlaps:
            ranges = ", ".join("{:#x}-{:#x}".format(start, end) for start, end in overlaps)
            msg = Color.colorify("Found", "bold red") + " ({:s})".format(ranges)
            gef_print("{:<40s}: {:s}".format("File W/X page overlap", msg))

        if sec["Text Relocations"]:
            gef_print("{:<40s}: {:s}".format("Text relocations", Color.colorify("Found", "bold red")))
        if runtime:
            self.check_runtime_wx()

        # ASLR
        self.check_system_ASLR()
        if runtime:
            self.check_gdb_ASLR()
        return

    @parse_args
    @exclude_specific_gdb_mode(mode=("wine", "kgdb"))
    def do_invoke(self, args):
        if is_qemu_system() or is_vmware():
            info("Redirect to kchecksec")
            gdb.execute("kchecksec")
            return

        with ContextManager.local_elf(
            args.file, remote=args.remote, prefix=self._cmdline_
        ) as (local_filepath, remote_filepath):
            if local_filepath is None:
                return

            runtime = args.file is None and not is_core_file()
            if args.file:
                if args.remote:
                    runtime = remote_filepath == Path.get_remote_filepath()
                else:
                    current_filepath = Path.get_filepath()
                    if current_filepath and os.path.isfile(current_filepath) and os.path.isfile(local_filepath):
                        runtime = os.path.samefile(local_filepath, current_filepath) and not is_core_file()
            self.print_security_properties(local_filepath, runtime=runtime)
        return




@register_command
class ExploitableCommand(GenericCommand):
    """Heuristically classify the exploitability of the current crash."""

    _cmdline_ = "exploitable"
    _category_ = "02-f. Process Information - Security"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show every signal/heuristic detail that fed the risk rating.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{:s}",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Inspects the current stop (a fatal signal) and gives an MSEC !exploitable-style",
        "rating: EXPLOITABLE / PROBABLY_EXPLOITABLE / PROBABLY_NOT_EXPLOITABLE / UNKNOWN.",
        "It is a heuristic triage hint (signal, $_siginfo fault address, $pc mapping, and",
        "faulting instruction class), not a proof. Userland x86/x86-64 only.",
    ])

    RISK = {
        "exploitable": "EXPLOITABLE",
        "probably": "PROBABLY_EXPLOITABLE",
        "probably_not": "PROBABLY_NOT_EXPLOITABLE",
        "unknown": "UNKNOWN",
    }

    def risk_color(self, key):
        text = self.RISK[key]
        if key == "exploitable":
            return Color.redify(text)
        if key == "probably":
            return Color.yellowify(text)
        if key == "probably_not":
            return Color.greenify(text)
        return Color.grayify(text)

    def current_signal_name(self):
        """Return the stop signal name (e.g. 'SIGSEGV')"""
        stop = GefUtil.get_stop_reason()
        if stop is None or not stop["selected_thread"]:
            return None
        return stop["signal"]

    def fault_address(self, si_code):
        """Return the faulting address from siginfo, or None if unavailable."""

        # si_addr is valid only for a fault reported by the kernel (si_code > 0). kill and tgkill (SI_USER, SI_TKILL)
        # put si_pid and si_uid there, and SI_KERNEL (e.g., #GP of a non-canonical address) gives 0.
        if si_code is not None:
            if si_code <= 0 or si_code == 0x80: # SI_KERNEL
                return None

        # $_siginfo is a gdb convenience variable whose siginfo type is built into gdb,
        # so the member access works even on stripped binaries (it does not rely on the
        # target's debug symbols). It has no memory address, so there is no raw-memory
        # fallback; we just try the known member paths.
        siginfo = GefUtil.get_siginfo()
        for fields in (("_sifields", "_sigfault", "si_addr"), ("si_addr",)):
            try:
                value = siginfo
                for field in fields:
                    value = value[field]
                return AddressUtil.normalize_address(int(value))
            except Exception:
                continue
        return None

    def near_null(self, addr):
        """A fault very close to 0 usually means a NULL-pointer deref (rarely exploitable)."""
        if addr is None:
            return False
        return addr < 0x1000

    def insn_has_memory_operand(self, insn):
        """True if the $pc instruction has a memory operand (e.g., `mov rax, QWORD PTR [rax]`)."""
        if insn is None:
            return False
        _, operands = X86.get_mnemonic_operands(insn)
        return "[" in operands

    def insn_is_indirect_branch(self, insn):
        """True if the $pc instruction is a call/jmp that loads its target from memory."""
        if insn is None:
            return False
        # a direct call/jmp and the one by a register fault at the target, or in pushing the return address
        if not (runtime.current_arch.is_call(insn) or runtime.current_arch.is_jump(insn)):
            return False
        return self.insn_has_memory_operand(insn)

    def classify(self):
        """Return (risk_key, headline) and fill self.details."""
        signame = self.current_signal_name()
        pc = runtime.current_arch.pc
        sp = runtime.current_arch.sp
        try:
            si_code = int(GefUtil.get_siginfo()["si_code"])
        except (gdb.error, TypeError):
            si_code = None
        fault = self.fault_address(si_code)
        pc_addr = Address(pc)
        pc_mapped = pc_addr.section is not None
        pc_exec = bool(pc_addr.is_in_executable())
        if is_core_file():
            # the maps of a core file come from NT_FILE, which has no permissions (all r--) and no anonymous regions
            pc_mapped = is_valid_addr(pc)
            pc_exec = any(start <= pc < end for start, end in ProcessMap.get_core_code_ranges())
        elif not any(section.is_executable() for section in ProcessMap.get_process_maps()):
            # no permission is known: context.disable_vmmap (no maps), or `info proc mappings` without Perms (e.g., rr of
            # GDB 11 and earlier) gives r-- to all
            pc_mapped = is_valid_addr(pc)
            pc_exec = None
        elif pc_mapped and pc_addr.section.path == "<explored>":
            # the explored region of qemu-user and Qiling is rw- by default
            pc_exec = None
        try:
            insn = get_insn()
        except Exception:
            insn = None

        if signame:
            self.details.append("signal: {}".format(signame))
        else:
            self.details.append("signal: {}".format("none/unknown"))
        if si_code is not None:
            self.details.append("si_code = {:d}".format(si_code))
        self.details.append("$pc = {:#x} (mapped={}, executable={})".format(pc, pc_mapped, pc_exec))
        self.details.append("$sp = {:#x}".format(sp))
        if fault is not None:
            fault_addr = Address(fault)
            self.details.append("fault address (si_addr) = {:#x} (mapped={}, writable={})".format(
                fault, fault_addr.section is not None, bool(fault_addr.is_in_writable())))
        else:
            self.details.append("fault address (si_addr) = unavailable")

        if signame is None:
            return "unknown", "Not stopped by a signal; nothing to triage."

        if signame in ("SIGSEGV", "SIGILL", "SIGBUS") and pc_mapped is False:
            self.details.append("=> $pc points to unmapped memory: corrupted/controlled control flow.")
            return "exploitable", "Execution reached an unmapped address ($pc not in any mapping)."

        if signame in ("SIGSEGV", "SIGILL", "SIGBUS") and pc_mapped and pc_exec is False:
            self.details.append("=> $pc is in a non-executable mapping: control flow corrupted.")
            return "exploitable", "$pc is in a non-executable mapping (corrupted control flow)."

        if signame == "SIGILL":
            if insn is not None and insn.mnemonic.lower() in ("ud2", "ud2a", "ud1", "ud0"):
                self.details.append("=> explicit undefined-instruction trap (possibly compiler-generated).")
                return "probably_not", "Explicit instruction trap; check assertions or unreachable code."
            self.details.append("=> invalid instruction, unsupported CPU extension, or corrupted instruction stream.")
            return "unknown", "SIGILL alone cannot distinguish CPU/emulator incompatibility from corruption."

        if signame == "SIGSEGV" and fault is not None and fault == pc:
            self.details.append("=> fault address equals $pc: bad instruction fetch (controlled execution).")
            return "exploitable", "Faulted fetching an instruction at $pc (controlled jump target)."

        if signame == "SIGSEGV" and insn is not None and runtime.current_arch.is_ret(insn):
            self.details.append("=> faulting instruction is RET: possibly a corrupted return address.")
            return "exploitable", "RET to a faulting address (possible return-address corruption)."

        # e.g., `call` pushing the return address, or a write to the new frame after unbounded recursion
        if signame == "SIGSEGV" and fault is not None and abs(fault - sp) < get_pagesize():
            self.details.append("=> fault address is within a page of $sp: stack exhaustion.")
            return "probably_not", "Stack exhaustion (e.g., unbounded recursion)."

        if signame == "SIGSEGV" and self.insn_is_indirect_branch(insn):
            self.details.append("=> faulting instruction is a call/jmp that loads its target from a faulting address.")
            return "probably", "Indirect call/jump through a faulting pointer (possible pointer corruption)."

        # #GP has no fault address, e.g., a non-canonical address of x86-64 or a privileged instruction
        if signame == "SIGSEGV" and si_code == 0x80: # SI_KERNEL
            if self.insn_has_memory_operand(insn):
                self.details.append("=> general protection fault on a memory operand: possibly a non-canonical address.")
                return "probably", "General protection fault on a memory access (possible controlled pointer)."
            self.details.append("=> general protection fault without a memory operand.")
            return "unknown", "General protection fault (e.g., a privileged instruction)."

        if signame == "SIGABRT":
            self.details.append("=> SIGABRT: libc aborted (stack canary / heap check / assert).")
            return "probably", "Process aborted by libc (corruption check or failed assertion)."

        if signame == "SIGSEGV" and self.near_null(fault):
            self.details.append("=> near-NULL fault address: typically a NULL-pointer dereference.")
            return "probably_not", "Near-NULL dereference (commonly not exploitable)."

        if signame == "SIGSEGV" and fault is not None and not self.near_null(fault):
            self.details.append("=> SIGSEGV at a non-trivial address: possible controlled read/write.")
            return "probably", "Access violation at a non-NULL address (possible controlled access)."

        if signame in ("SIGFPE", "SIGBUS"):
            self.details.append("=> arithmetic or bus error: typically not directly exploitable.")
            return "probably_not", "{} is usually not directly exploitable.".format(signame)

        self.details.append("=> no specific heuristic matched.")
        return "unknown", "Could not classify this stop with the available heuristics."

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware"))
    @only_if_specific_arch(arch=("x86_32", "x86_64"))
    def do_invoke(self, args):
        self.details = []
        # judge by the newest frame also after `up`, since $pc, $sp and the stop thread check of GDB 13 and earlier
        # (`Program stopped at` of `info program`) are of the selected frame
        orig_frame = gdb.selected_frame()
        gdb.newest_frame().select()
        try:
            key, headline = self.classify()
        finally:
            orig_frame.select()

        gef_print(titlify("exploitability triage"))
        gef_print("Risk: {} (HEURISTIC)".format(self.risk_color(key)))
        gef_print("Reason: {}".format(headline))

        if args.verbose:
            gef_print(titlify("details"))
            for line in self.details:
                gef_print("  {}".format(line))
        return



@register_command
class ASLRCommand(GenericCommand):
    """View / modify the ASLR setting of GDB."""

    _cmdline_ = "aslr"
    _category_ = "02-f. Process Information - Security"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    modes = ["on", "off"]
    parser.add_argument("command", nargs="?", default=None, choices=modes, metavar="{on,off}",
                        help="set gdb aslr settings.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(complete="use_user_complete")
        return

    def complete(self, text, word):
        return GefUtil.complete_candidates(self.modes, text, word)

    @parse_args
    @only_if_gdb_target_local
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "wine"))
    def do_invoke(self, args):
        if is_attach() or is_remote_debug() or is_core_file():
            warn("ASLR setting is ignored because it is remote, attached process or core file")
        elif "unsupported" in gdb.execute("show disable-randomization", to_string=True):
            # gdb without the native target (e.g., a cross gdb) cannot set it, but keeps the value
            err("Disabling randomization is unsupported on this platform")
            return

        if args.command is None:
            aslr = gdb.parameter("disable-randomization")
            if aslr:
                msg = "ASLR setting of GDB is currently " + Color.redify("disabled")
            else:
                msg = "ASLR setting of GDB is currently " + Color.greenify("enabled")
            gef_print(msg)

            # the setting takes effect from the next run, so show the state of the running process too
            pid = Pid.get_pid()
            if pid is not None:
                personality = int(open("/proc/{:d}/personality".format(pid)).read(), 16)
                system_aslr = int(open("/proc/sys/kernel/randomize_va_space").read())
                if personality & 0x0040000 or system_aslr == 0: # ADDR_NO_RANDOMIZE
                    msg = "ASLR of the current process is " + Color.redify("disabled")
                else:
                    msg = "ASLR of the current process is " + Color.greenify("enabled")
                gef_print("{:s} (personality: {:#x}, randomize_va_space: {:d})".format(msg, personality, system_aslr))
        elif args.command == "on":
            info("Enabling ASLR")
            gdb.execute("set disable-randomization off")
        elif args.command == "off":
            info("Disabling ASLR")
            gdb.execute("set disable-randomization on")

        if args.command is not None and is_alive():
            info("It takes effect from the next run")
        return



@register_command
class MteTagsCommand(GenericCommand):
    """Display the MTE tag for the specified address (ARM64 only)."""

    _cmdline_ = "mte-tags"
    _category_ = "02-f. Process Information - Security"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("address", metavar="ADDRESS", type=AddressUtil.parse_address,
                        help="the start address to display the MTE tag.")
    parser.add_argument("count", metavar="COUNT", nargs="?", type=AddressUtil.parse_address, default=1,
                        help="repeat count for MTE tag displaying (every 16 bytes).")
    _syntax_ = parser.format_help()

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("core", "rr", "kgdb"))
    @only_if_specific_arch(arch=("ARM64",))
    @only_if_kvm_disabled
    def do_invoke(self, args):
        auxv = Auxv.get_auxiliary_values()
        HWCAP2_MTE = 1 << 18
        if auxv and "AT_HWCAP2" in auxv and (auxv["AT_HWCAP2"] & HWCAP2_MTE) == 0:
            err("MTE is unsupported")
            return

        if args.count < 1:
            err("COUNT must be positive")
            return

        codes = [b"\x00\x00\x60\xD9"] # ldg x0, [x0]
        granule = args.address & ~0xf # LDG reads the tag of the 16-byte granule
        for i in range(args.count):
            address = granule + 16 * i
            if not is_valid_addr(address):
                err("Invalid address: {:#x}".format(address))
                return
            ret = ExecAsm(codes, regs={"$x0": address}).exec_code(check_complete=True)
            if ret is None:
                err("Failed to read MTE tag at {:#x}".format(address))
                return
            tag = (ret["reg"]["$x0"] >> 56) & 0xf
            gef_print("{!s}: {:#04x} ({:#018x})".format(ProcessMap.lookup(address), tag, tag << 56))
        return
