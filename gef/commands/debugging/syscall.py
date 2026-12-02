"""GEF debugging commands (category 01-g) extracted from the monolithic gef.py.

Syscall commands (depends on gef.core.syscall from Phase 2.0).

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import contextlib
import ctypes
import os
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
    require_arch_set,
)
from gef.core import runtime
from gef.core.address import AddressUtil, Endian, Permission
from gef.core.auxv import Auxv
from gef.core.cache import Cache
from gef.core.color import Color, err, gef_print, info, ok, titlify, warn
from gef.core.events import EventHandler, EventHooking
from gef.core.exec import ExecSyscall
from gef.core.memory import hexdump, p16, p32, p64, read_int_from_memory, read_memory, u32, write_memory
from gef.core.process import (
    ProcessMap,
    get_pagesize,
    is_32bit,
    is_alive,
    is_alpha,
    is_arm,
    is_arm32,
    is_arm64,
    is_core_file,
    is_hppa32,
    is_m68k,
    is_mips,
    is_mips32,
    is_mips64,
    is_mipsn32,
    is_ppc32,
    is_qemu_user,
    is_remote_debug,
    is_sparc,
    is_sparc32,
    is_sparc32plus,
    is_sparc64,
    is_s390x,
    is_x86_32,
    is_x86_64,
    is_xtensa,
)
from gef.core.registers import get_register
from gef.core.strings import String
from gef.core.syscall import Syscall
from gef.core.utils import GefUtil, u2i


def _get_errno_dict():
    from gef.commands.process.info import ErrnoCommand
    return ErrnoCommand.get_errno_dict()


@register_command
class HijackFdCommand(GenericCommand):
    """Redirect the file descriptor during execution."""

    _cmdline_ = "hijack-fd"
    _category_ = "01-g. Debugging Support - Syscall"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("old_fd", metavar="OLD_FD", type=int, help="file descriptor number to redirect.")
    parser.add_argument("new_output", metavar="NEW_OUTPUT", type=str, help="the location where redirected data is stored.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--file", action="store_true", help="treat NEW_OUTPUT as a file path.")
    group.add_argument("--socket", action="store_true", help="treat NEW_OUTPUT as a host:port socket.")
    parser.add_argument("-q", "--quiet", action="store_true", help="quiet execution.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 2 /tmp/gef/stderr.txt",
        "{0:s} 2 localhost:8000  # determined as the socket by the presence of `:`.",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "`socketcall` is not supported; on i386, s390x and m68k with Linux < 4.3, SPARC32 with Linux < 4.4,",
        "or old qemu-user, the socket redirection fails with ENOSYS.",
        "IPv6 socket destinations accept `::1:PORT` and `[::1]:PORT`.",
    ])

    def call_syscall(self, syscall_name, args):
        """Return the result and the errno description (None on success) of the syscall."""
        entry = Syscall.get_syscall_table().name_table[syscall_name]
        formatted_args = []
        for arg in args:
            if arg >= 0:
                formatted_args.append(hex(arg))
            else:
                formatted_args.append(str(arg))
        self.quiet_info("{:s}({:s})".format(syscall_name, ", ".join(formatted_args)))
        # not via call-syscall, whose highlighted output is hard to parse and whose stop lines leak to a non-terminal
        ret = ExecSyscall(entry.nr, args).exec_code()
        value = ret["reg"][entry.ret_regs[0]]
        errno = ExecSyscall.get_errno(ret)
        if errno is None:
            self.quiet_info("{:s} = {:#x}".format(entry.ret_regs[0], value))
            return value, None
        einfo = _get_errno_dict().get(errno)
        if einfo:
            error = "-{:d} {:s}: {:s}".format(errno, einfo[0], einfo[1])
        else:
            error = "-{:d}".format(errno)
        self.quiet_info("{:s} = {:#x} ({:s})".format(entry.ret_regs[0], value, error))
        return value, error

    @contextlib.contextmanager
    def write_stack(self, data):
        if isinstance(data, str):
            data = os.fsencode(data)

        # get stack address
        vmmap = ProcessMap.get_process_maps()
        stack_addrs = [entry.page_start for entry in vmmap if entry.path == "[stack]"]
        if len(stack_addrs) == 0:
            err("Could not find the stack")
            yield None
            return
        stack_addr = stack_addrs[0]

        with ContextManager.temporary_memory(stack_addr, length=len(data), safe=True) as original_contents:
            if original_contents is None:
                err("Failed to read stack")
                yield None
                return

            self.quiet_info("Original contents: {!s} @ {:#x}".format(original_contents, stack_addr))
            self.quiet_info("Overwrite data: {!s}".format(data))

            # overwrite it
            try:
                write_memory(stack_addr, data)
            except Exception:
                err("Failed to write stack")
                yield None
                return

            # read again and check
            if read_memory(stack_addr, len(data)) != data:
                err("Failed to write stack")
                yield None
                return
            yield stack_addr
        return

    def close_fd(self, fd):
        _, error = self.call_syscall("close", [fd])
        if error:
            err("Failed to close fd #{:d}: {:s}".format(fd, error))
            return False
        self.quiet_info("Closed extra fd #{:d}".format(fd))
        return True

    def get_fd_from_file_open(self):
        open_fd = None
        success = False
        try:
            # call open
            with self.write_stack(self.args.new_output + "\0") as stack_addr:
                if stack_addr is None:
                    return None
                self.quiet_info("Trying to open {:s}".format(Color.boldify(self.args.new_output)))

                AT_FDCWD = -100
                flags = self.O_APPEND | self.O_CREAT | self.O_RDWR
                if is_32bit():
                    flags |= self.O_LARGEFILE
                mode = 0o666
                # open does not exist in aarch64. So use openat instead of open.
                fd, error = self.call_syscall("openat", [AT_FDCWD, stack_addr, flags, mode])
                if error is None:
                    open_fd = fd

            if error:
                err("Failed to open {:s}: {:s}".format(self.args.new_output, error))
                return None

            self.quiet_info("Opened {:s} as fd #{:d}".format(Color.boldify(self.args.new_output), open_fd))
            success = True
            return open_fd
        finally:
            if not success and open_fd is not None:
                self.close_fd(open_fd)

    def get_fd_from_connect_server(self):
        import socket
        if ":" not in self.args.new_output:
            err("Invalid socket address: {:s}".format(self.args.new_output))
            return None
        host, port_text = self.args.new_output.rsplit(":", 1)
        try:
            port = int(port_text)
        except ValueError:
            err("Invalid port: {:s}".format(port_text))
            return None
        if not 1 <= port <= 65535:
            err("Invalid port: {:s}".format(port_text))
            return None
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        try:
            addresses = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except (OSError, UnicodeError) as e:
            err("Could not resolve {:s}: {!s}".format(host, e))
            return None
        address_info = next((entry for entry in addresses if entry[0] == socket.AF_INET), addresses[0])
        family = address_info[0]
        endpoint = address_info[4]
        address = endpoint[0]

        # call socket
        sock_fd, error = self.call_syscall("socket", [family, self.SOCK_STREAM, 0])
        if error:
            err("Failed to create socket: {:s}".format(error))
            return None
        success = False
        try:
            self.quiet_info("Created socket fd #{:d}".format(sock_fd))

            # call connect (Also supports big endian)
            sockaddr = p16(family) + struct.pack("!H", port)
            if family == socket.AF_INET6:
                sockaddr += struct.pack("!I", endpoint[2]) + socket.inet_pton(family, address) + p32(endpoint[3])
            else:
                sockaddr += socket.inet_pton(family, address) + bytes(8)
            with self.write_stack(sockaddr) as stack_addr:
                if stack_addr is None:
                    return None
                self.quiet_info("Trying to connect to {:s}".format(Color.boldify(self.args.new_output)))
                _, error = self.call_syscall("connect", [sock_fd, stack_addr, len(sockaddr)])

            if error:
                err("Failed to connect to {:s}:{:d}: {:s}".format(address, port, error))
                return None

            self.quiet_info("Connected to {:s} as fd #{:d}".format(Color.boldify(self.args.new_output), sock_fd))
            success = True
            return sock_fd
        finally:
            if not success:
                self.close_fd(sock_fd)

    def hijack_fd(self):
        if self.args.socket or (not self.args.file and ":" in self.args.new_output):
            new_fd = self.get_fd_from_connect_server()
        else:
            new_fd = self.get_fd_from_file_open()
        if new_fd is None:
            return

        # OLD_FD was closed and got reused; dup3 rejects the same fds with EINVAL
        if new_fd == self.args.old_fd:
            self.quiet_info("Already opened as fd #{:d}".format(self.args.old_fd))
            ok("Success")
            return

        try:
            # call dup3
            # dup2 does not exist in aarch64. So use dup3 instead of dup2.
            dup3_result, error = self.call_syscall("dup3", [new_fd, self.args.old_fd, 0])
            if error:
                err("Failed to dup3 fd #{:d} -> #{:d}: {:s}".format(new_fd, self.args.old_fd, error))
                return
            if dup3_result != self.args.old_fd:
                err("Failed to dup3 (result {:d} != fd #{:d})".format(dup3_result, self.args.old_fd))
                return
            self.quiet_info("Duplicated fd #{:d} -> #{:d}".format(new_fd, self.args.old_fd))
        finally:
            closed = self.close_fd(new_fd)

        if not closed:
            return

        ok("Success")
        return

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("core", "qemu-system", "kgdb", "vmware", "rr", "wine"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if not 0 <= args.old_fd <= 0x7fff_ffff:
            err("Invalid FD")
            return
        self.AF_INET = 2
        self.SOCK_STREAM = 1
        self.O_APPEND = 0o2000
        self.O_CREAT = 0o100
        self.O_RDWR = 0o2
        # a 32-bit target needs it for a file over 2GiB, since only 64-bit native openat adds it (force_o_largefile)
        self.O_LARGEFILE = 0o100000
        # some architectures use different constants.
        if is_mips():
            # /usr/mipsel-linux-gnu/include/bits/socket_type.h
            # /usr/mips64el-linux-gnuabi64/include/bits/socket_type.h
            self.SOCK_STREAM = 2
            # /usr/mipsel-linux-gnu/include/bits/fcntl.h
            # /usr/mips64el-linux-gnuabi64/include/bits/fcntl.h
            self.O_APPEND = 0x0008
            self.O_CREAT = 0x0100
            self.O_LARGEFILE = 0x2000
        elif is_sparc():
            # sparcv8--uclibc--stable-2022.08-1/sparc-buildroot-linux-uclibc/sysroot/usr/include/bits/fcntl.h
            # sparc64--glibc--stable-2022.08-1/sparc64-buildroot-linux-gnu/sysroot/usr/include/bits/fcntl.h
            self.O_APPEND = 0x0008
            self.O_CREAT = 0x0200
            self.O_LARGEFILE = 0x40000
        elif is_alpha():
            # /usr/alpha-linux-gnu/include/bits/fcntl.h
            self.O_APPEND = 0o0010
            self.O_CREAT = 0o1000
        elif is_hppa32():
            # /usr/hppa-linux-gnu/include/bits/fcntl.h
            self.O_APPEND = 0o0010
            self.O_CREAT = 0o0400
            self.O_LARGEFILE = 0o4000
        elif is_arm32() or is_m68k():
            # /usr/arm-linux-gnueabihf/include/bits/fcntl.h
            # /usr/m68k-linux-gnu/include/bits/fcntl.h
            self.O_LARGEFILE = 0o400000
        elif is_ppc32():
            # /usr/powerpc-linux-gnu/include/bits/fcntl.h
            self.O_LARGEFILE = 0o200000

        self.hijack_fd()
        return


@register_command
class XtapCommand(GenericCommand):
    """Tap read/write syscalls on specific file descriptors and hexdump the transferred data."""

    _cmdline_ = "xtap"
    _category_ = "01-g. Debugging Support - Syscall"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("fd", metavar="FD", nargs="+", type=AddressUtil.parse_address,
                        help="the file descriptor(s) to tap.")
    parser.add_argument("--max", dest="maxlen", type=AddressUtil.parse_address,
                        help="limit the number of bytes to hexdump per transfer.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0               # tap stdin",
        "{0:s} 4               # tap fd 4 (e.g. a socket)",
        "{0:s} 0 1 2           # tap stdin/stdout/stderr",
        "{0:s} 4 --max 0x40    # tap fd 4, dump at most 0x40 bytes per transfer",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "Hooked syscalls:",
        "  read-like: read, recv, recvfrom, recvmsg, recvmmsg, recvmmsg_time64, pread64, preadv, preadv2, readv",
        "  write-like: write, send, sendto, sendmsg, sendmmsg, pwrite64, pwritev, pwritev2, writev",
        "  i386: socketcall suboperations for socket transfers",
        "",
        "- Relies on `catch syscall`.",
        "- Auto-continues; stops on a user breakpoint, signal, or Ctrl+C.",
        "- qemu-user is unsupported: its gdbstub does not update the return-value register",
        "  at syscall-return, so read-like sizes are wrong. Use a native target.",
    ])

    syscall_spec = {
        "read":             ("in",  "buf"),
        "recv":             ("in",  "buf"),
        "recvfrom":         ("in",  "buf"),
        "pread64":          ("in",  "buf"),
        "readv":            ("in",  "iovec"),
        "preadv":           ("in",  "iovec"),
        "preadv2":          ("in",  "iovec"),
        "recvmsg":          ("in",  "msghdr"),
        "recvmmsg":         ("in",  "mmsghdr"),
        "recvmmsg_time64":  ("in",  "mmsghdr"),
        "write":            ("out", "buf"),
        "send":             ("out", "buf"),
        "sendto":           ("out", "buf"),
        "pwrite64":         ("out", "buf"),
        "writev":           ("out", "iovec"),
        "pwritev":          ("out", "iovec"),
        "pwritev2":         ("out", "iovec"),
        "sendmsg":          ("out", "msghdr"),
        "sendmmsg":         ("out", "mmsghdr"),
    }

    socketcall_ops = {
        9:  ("send", "sendto"),
        10: ("recv", "recvfrom"),
        11: ("sendto", "sendto"),
        12: ("recvfrom", "recvfrom"),
        16: ("sendmsg", "sendmsg"),
        17: ("recvmsg", "recvmsg"),
        19: ("recvmmsg", "recvmmsg"),
        20: ("sendmmsg", "sendmmsg"),
    }

    def read_iovec_array(self, vec_addr, vlen):
        """Return a list of (base, length) tuples from a struct iovec array."""
        entries = []
        cur = vec_addr
        for _ in range(vlen):
            iov_base = read_int_from_memory(cur)
            iov_len = read_int_from_memory(cur + runtime.current_arch.ptrsize)
            entries.append((iov_base, iov_len))
            cur += runtime.current_arch.ptrsize * 2
        return entries

    def gather_iovec_bytes(self, entries, limit):
        """Concatenate bytes described by iovec entries, capped at `limit` bytes total."""
        data = bytearray()
        for base, length in entries:
            if limit is not None and len(data) >= limit:
                break
            want = length
            if limit is not None:
                want = min(want, limit - len(data))
            if want <= 0:
                continue
            try:
                data += read_memory(base, want)
            except gdb.error:
                break
        return bytes(data)

    def read_msghdr(self, msg_addr):
        """Return iovec entries from a struct msghdr.

        struct msghdr layout:
          void*         msg_name        off 0
          socklen_t     msg_namelen     off ptrsize       (padded to ptrsize)
          struct iovec* msg_iov         off ptrsize*2
          size_t        msg_iovlen      off ptrsize*3
          ...
        """
        msg_iov = read_int_from_memory(msg_addr + runtime.current_arch.ptrsize * 2)
        msg_iovlen = read_int_from_memory(msg_addr + runtime.current_arch.ptrsize * 3)
        return self.read_iovec_array(msg_iov, msg_iovlen)

    def read_mmsghdr(self, mmsg_addr, vlen):
        """Return a list of (iovec entries, msg_len) tuples from a struct mmsghdr array.

        struct mmsghdr layout:
          struct msghdr msg_hdr     off 0
          unsigned int  msg_len     off sizeof(struct msghdr)

        sizeof(struct msghdr) is 7 pointers:
          msg_name, msg_namelen(+pad), msg_iov, msg_iovlen, msg_control, msg_controllen,
          msg_flags(+pad). We step by that stride.
        """
        msghdr_size = runtime.current_arch.ptrsize * 7
        mmsghdr_stride = msghdr_size + runtime.current_arch.ptrsize  # msg_len is unsigned int but padded to ptrsize
        messages = []
        cur = mmsg_addr
        for _ in range(vlen):
            msg_len = u32(read_memory(cur + msghdr_size, 4))
            messages.append((self.read_msghdr(cur), msg_len))
            cur += mmsghdr_stride
        return messages

    def extract_exit_data(self, name, entry_args, retval):
        """Read the transferred data at exit. Returns a list of (label, bytes).
        `retval` is the number of bytes (messages for mmsghdr) actually transferred.
        `entry_args` carries the argument register values captured at entry.
        """
        kind = self.syscall_spec[name][1]

        if retval is None:
            return [("returned ?", b"")]
        if retval <= 0:
            return [("returned {}".format(retval), b"")]

        if kind == "mmsghdr":
            msgvec = entry_args[1]
            results = []
            for i, (entries, msg_len) in enumerate(self.read_mmsghdr(msgvec, retval)):
                limit = msg_len
                if self.maxlen is not None:
                    limit = min(limit, self.maxlen)
                data = self.gather_iovec_bytes(entries, limit)
                results.append(("mmsghdr={:#x} msg[{:d}/{:d}] len={:#x}".format(msgvec, i, retval, msg_len), data))
            return results

        limit = retval
        if self.maxlen is not None:
            limit = min(limit, self.maxlen)

        if kind == "buf":
            buf = entry_args[1]
            # recv with MSG_TRUNC returns the real length of a datagram, which may exceed the buffer
            limit = min(limit, entry_args[2])
            try:
                data = read_memory(buf, limit)
            except gdb.error:
                data = b""
            return [("buf={:#x} ret={:#x}".format(buf, retval), data)]

        if kind == "iovec":
            iov = entry_args[1]
            iovcnt = entry_args[2]
            entries = self.read_iovec_array(iov, iovcnt)
            data = self.gather_iovec_bytes(entries, limit)
            return [("iov={:#x} ret={:#x}".format(iov, retval), data)]

        if kind == "msghdr":
            msg = entry_args[1]
            entries = self.read_msghdr(msg)
            data = self.gather_iovec_bytes(entries, limit)
            return [("msghdr={:#x} ret={:#x}".format(msg, retval), data)]

        return []

    def entry_fd(self, arg_regs):
        """All hooked syscalls take fd as their first argument."""
        return get_register(arg_regs[0])

    def setup_catchpoints(self):
        """Set a catch syscall for every supported+available syscall. Returns count set."""
        names = list(self.syscall_spec)
        if is_x86_32():
            names.append("socketcall")
        for name in names:
            # only attempt syscalls the running target actually knows
            if self.syscall_table and name not in self.syscall_table.name_table:
                warn("syscall '{:s}' is unknown on this target, skipped".format(name))
                continue
            try:
                # by number, since the syscall XML of an old gdb lacks some (e.g., recvfrom on i386)
                res = gdb.execute("catch syscall {:d}".format(self.syscall_table.name_table[name].nr), to_string=True)
            except gdb.error as e:
                warn("could not set catch syscall '{:s}': {}".format(name, e))
                continue
            # gdb prints e.g. "Catchpoint 3 (syscall 'read' [0])"
            num = None
            for tok in res.split():
                if tok.isdigit():
                    num = int(tok)
                    break
            if num is None:
                warn("catch syscall '{:s}' did not return a catchpoint number, skipped".format(name))
                # best-effort: it may still have been created; cleaning up later by name is unreliable,
                # so leave it, but do not track an unknown number.
                continue
            self.catch_numbers.append(num)
            self.hooked_names.append(name)
            self.hooked_set.add(name)
        return len(self.catch_numbers)

    def teardown_catchpoints(self):
        for num in self.catch_numbers:
            try:
                gdb.execute("delete {:d}".format(num), to_string=True)
            except gdb.error:
                pass
        self.catch_numbers = []
        return

    def syscall_nr_register(self):
        if is_x86_64():
            return "$orig_rax"
        if is_x86_32():
            return "$orig_eax"
        if is_arm():
            return runtime.current_arch.syscall_register # r7 and x8 survive the syscall
        return None

    def current_syscall_number(self):
        """Return the syscall number at the current catch-syscall stop, or None."""
        regname = self.syscall_nr_register()
        if regname is None:
            return None
        try:
            nr = get_register(regname)
        except Exception:
            nr = None
        return nr

    def current_syscall_name(self):
        """Return the name of the syscall at the current catch-syscall stop, or None."""
        if self.syscall_table is None:
            return None
        nr = self.current_syscall_number()
        if nr is None:
            return None
        entry = self.syscall_table.nr_table.get(nr, None)
        if entry is None:
            return None
        return entry.name

    def remember_stop(self, event):
        self.stop_event = event
        return

    def identify_stop(self):
        """Determine if the current stop is one of our tapped syscalls."""
        event = self.stop_event
        if event is None or isinstance(event, gdb.SignalEvent):
            return None
        if isinstance(event, gdb.BreakpointEvent):
            numbers = [bp.number for bp in event.breakpoints]
        else:
            stop = GefUtil.get_stop_reason()
            if stop is None:
                return None
            numbers = [num for num in stop["breakpoints"] if num is not None]
        if not numbers or any(num not in self.catch_numbers for num in numbers):
            return None

        try:
            tid = gdb.selected_thread().num
        except Exception:
            tid = 0

        # gdbserver can send syscall_return for read entry (rax=-ENOSYS) and syscall_entry for its exit.
        # Match the syscall name and return register instead of trusting those labels.
        name = self.current_syscall_name()
        pending_name = self.in_syscall_by_thread.get(tid, None)
        reason = getattr(event, "details", {}).get("reason")
        entry_marker = False
        if name in self.hooked_set:
            # the kernel leaves a mark of the entry stop in the registers
            if is_x86():
                ret_reg = self.syscall_table.name_table[name].ret_regs[0]
                retval = get_register(ret_reg)
                if retval is not None:
                    entry_marker = u2i(retval, runtime.current_arch.ptrsize * 8) == -38 # Linux ENOSYS at syscall entry
            elif is_arm32():
                entry_marker = get_register("$r12") == 0 # ip is 0 at the entry stop and 1 at the exit stop
            elif is_arm64():
                entry_marker = get_register("$x7") == 0 # x7 is 0 at the entry stop and 1 at the exit stop
        is_return = not entry_marker
        if not is_remote_debug() and reason == "syscall-return":
            is_return = True
        if name == pending_name and name in self.hooked_set and is_return:
            self.in_syscall_by_thread[tid] = None
            return name, False

        self.in_syscall_by_thread[tid] = name
        if name is None or name not in self.hooked_set:
            return None
        return name, True

    def handle_entry(self, name):
        try:
            tid = gdb.selected_thread().num
        except Exception:
            tid = 0
        if name == "socketcall":
            operation = self.socketcall_ops.get(get_register("$ebx"))
            if operation is None:
                self.pending_by_thread.pop(tid, None)
                return
            arg_addr = get_register("$ecx")
            arg_values = [read_int_from_memory(arg_addr + i * 4, safe=True) for i in range(3)]
            fd = arg_values[0]
            display_name, data_name = operation
        else:
            entry = self.syscall_table.name_table[name]
            arg_regs = entry.arg_regs
            fd = self.entry_fd(arg_regs)
            arg_values = [get_register(reg) for reg in arg_regs]
            display_name = data_name = name
        if fd not in self.target_fds:
            self.pending_by_thread.pop(tid, None)
            return
        # snapshot args now (they may be clobbered by exit) and wait for the return,
        # since even write-like syscalls may transfer less than requested
        self.pending_by_thread[tid] = {
            "name": name, "fd": fd, "arg_values": arg_values, "display_name": display_name, "data_name": data_name,
        }
        return

    def handle_return(self, name, write_stdout):
        try:
            tid = gdb.selected_thread().num
        except Exception:
            tid = 0
        pending = self.pending_by_thread.pop(tid, None)
        if pending is None or pending["name"] != name:
            return
        entry = self.syscall_table.name_table[name]
        retval = get_register(entry.ret_regs[0])
        retval = u2i(retval, runtime.current_arch.ptrsize * 8)
        display_name = pending["display_name"]
        data_name = pending["data_name"]
        direction = self.syscall_spec[data_name][0]
        fd = pending["fd"]
        if direction == "in":
            arrow = "<-"
        else:
            arrow = "->"
        for label, data in self.extract_exit_data(data_name, pending["arg_values"], retval):
            head = "[fd {:d}] {:s} {:s} {:s}".format(fd, display_name, arrow, label)
            lines = [titlify(head, cols=self.cols)]
            if data:
                lines.append(hexdump(data, base=0))
            else:
                lines.append("(no data)")
            write_stdout(String.str2bytes("\n".join(lines) + "\n"))
        return

    def trace(self):
        bp_was_hit = False
        inferior_exited = False
        libc = ctypes.CDLL(None)
        gdb.flush()
        libc.fflush(None)
        self.cols = GefUtil.get_terminal_size()[1] # unknown while fd 1 is redirected
        with ContextManager.redirect_output() as write_stdout, ContextManager.suspend_stop_handler():
            try:
                with EventHooking.temporary("stop", self.remember_stop):
                    while True:
                        self.stop_event = None
                        gdb.execute("continue", to_string=True)
                        Cache.reset_gef_caches() # hook_stop_handler that does this is unhooked
                        if not is_alive():
                            inferior_exited = True
                            break
                        hit = self.identify_stop()
                        if hit is None:
                            # stopped for some other reason (user breakpoint, signal, etc.)
                            bp_was_hit = True
                            break
                        name, is_entry = hit
                        if is_entry:
                            self.handle_entry(name)
                        else:
                            self.handle_return(name, write_stdout)
            except KeyboardInterrupt:
                bp_was_hit = True
            except gdb.error as e:
                self.err = e
            finally:
                gdb.flush()
                libc.fflush(None)
        if inferior_exited:
            info("Inferior exited")
        return bp_was_hit

    @parse_args
    @only_if_gdb_running
    # the Qiling stub advertises QCatchSyscalls+, but ignores it and never stops at a syscall
    @exclude_specific_gdb_mode(mode=("core", "qemu-system", "qemu-user", "pin", "kgdb", "vmware", "wine", "qiling"))
    # gdbserver catches syscalls only on x86 and ARM. GDB itself lacks `catch syscall` on SH4, M68K, ALPHA, HPPA, OR1K,
    # MICROBLAZE, XTENSA and CSKY, and on MIPS it takes the number from v0, which holds the result at the return.
    @only_if_specific_arch(arch=("x86_32", "x86_64", "ARM32", "ARM64"))
    def do_invoke(self, args):
        if args.maxlen is not None and args.maxlen < 0:
            err("Maximum length must not be negative")
            return
        self.target_fds = list(args.fd)
        self.maxlen = args.maxlen
        self.catch_numbers = []
        self.hooked_names = []
        self.hooked_set = set()
        self.in_syscall_by_thread = {}
        self.pending_by_thread = {}
        self.err = None

        if self.current_syscall_number() is None:
            err("Failed to get {:s}".format(self.syscall_nr_register()))
            return

        self.syscall_table = Syscall.get_syscall_table()
        if self.syscall_table is None:
            err("Could not obtain the syscall table for this target")
            return

        count = self.setup_catchpoints()
        if count == 0:
            err("Could not set any catch syscall; this target/gdb does not support syscall catchpoints")
            return

        info("Tapping fd {:s} on {:d} syscalls: {:s}".format(
            ", ".join(str(x) for x in self.target_fds),
            count,
            ", ".join(self.hooked_names),
        ))
        info("Running with auto-continue. Stop with a breakpoint or Ctrl+C.")

        try:
            bp_was_hit = self.trace()
        finally:
            self.teardown_catchpoints()
            Cache.reset_gef_caches()
            warn("xtap stopped, catchpoints removed")

        if self.err:
            err("{}".format(self.err))
        elif bp_was_hit and is_alive():
            gdb.execute("context")
        return
@register_command
class KillThreadsCommand(GenericCommand):
    """Invoke pthread_exit(0) for a specific THREAD_ID."""

    _cmdline_ = "kill-threads"
    _category_ = "01-g. Debugging Support - Syscall"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("thread_id", metavar="THREAD_ID", nargs="*", type=int, help="the thread id (not TID) to kill.")
    parser.add_argument("-a", "--all", action="store_true", help="kill all threads except current thread.")
    parser.add_argument("-e", "--exclude", action="append", type=int, default=[], help="the thread id not to kill.")
    parser.add_argument("-c", "--commit", action="store_true", help="actually perform the kill.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} 2 3            # show threads that `Thread Id` is 2 or 3 without killing them',
        '{0:s} 2 3 --commit   # kill threads that `Thread Id` is 2 or 3',
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "-e alone selects all non-current threads except excluded IDs.",
        "-a takes precedence over explicit THREAD_IDs; -e still excludes IDs.",
    ])

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "qemu-user", "kgdb", "vmware", "wine", "core"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # print tid list and exit
        if not args.all and not args.thread_id and not args.exclude:
            info("Non-current `Thread Id`(s) from the list are available")
            gdb.execute("context-threads -i -1")
            return

        # list target thread id
        orig_thread = gdb.selected_thread()
        target_threads = []
        for th in gdb.selected_inferior().threads():
            if th.num == orig_thread.num:
                continue
            if args.all:
                if th.num not in args.exclude:
                    target_threads.append(th)
                continue
            elif args.thread_id:
                if th.num in args.thread_id:
                    if th.num not in args.exclude:
                        target_threads.append(th)
                continue
            else:
                if th.num not in args.exclude:
                    target_threads.append(th)
                continue
        target_threads = sorted(target_threads, key=lambda x: x.num)
        gef_print("target Thread Id(s) to kill: {}".format([th.num for th in target_threads]))

        # kill
        if args.commit:
            failures = {}
            with ContextManager.gdb_parameter("scheduler-locking", "on"), ContextManager.threads(target_threads) as threads:
                # kill
                for thread in threads:
                    # the killed thread exits during the call, so gdb aborts it and thread.num is no longer readable
                    num = thread.num
                    try:
                        gdb.execute("call (void)pthread_exit(0)")
                    except (gdb.error, RuntimeError) as error:
                        failures[num] = str(error)
            for thread in target_threads:
                if thread.is_valid():
                    reason = failures.get(thread.num)
                    if reason:
                        warn("Thread Id {:d} is still alive: {:s}".format(thread.num, reason))
                    else:
                        warn("Thread Id {:d} is still alive".format(thread.num))
        else:
            warn('This dry run mode skips killing; add "--commit" to proceed')
        return


@register_command
class CallSyscallCommand(GenericCommand):
    """A wrapper for calling syscall easily."""

    _cmdline_ = "call-syscall"
    _category_ = "01-g. Debugging Support - Syscall"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("syscall_name", metavar="SYSCALL_NAME", help="system call name to invoke.")
    parser.add_argument("syscall_args", metavar="SYSCALL_ARG", nargs="*", type=AddressUtil.parse_address,
                        help="arguments of system call.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} write 1 "*(void**)($rsp+0x18)" 15',
    ]).format(_cmdline_)

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "rr", "wine", "core"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if runtime.current_arch is None:
            err("current_arch is not set")
            return

        syscall_table = Syscall.get_syscall_table()
        if syscall_table is None:
            err("The syscall table does not exist")
            return

        # get syscall entry
        for nr, entry in syscall_table.nr_table.items():
            if is_x86_64() and nr >= 0x4000_0000:
                continue
            if args.syscall_name == entry.name:
                break
        else:
            err("Could not find the system call `{:s}`".format(args.syscall_name))
            return

        # length check
        if len(args.syscall_args) != len(entry.args_full):
            err("Argument count mismatch")
            params = "(" + ", ".join(entry.args_full) + ");"
            gef_print("Prototype: {:s}{:s}".format(Color.boldify(args.syscall_name), params))
            return

        values = []
        for index, (value, arg_full) in enumerate(zip(args.syscall_args, entry.args_full), 1):
            if Syscall.is_64bit_arg(arg_full):
                width = 64
            else:
                width = runtime.current_arch.ptrsize * 8
            if not AddressUtil.fits_width(value, width):
                err("Argument {:d} out of range for {:d} bits".format(index, width))
                return
            value &= (1 << width) - 1
            # n32 passes a 64-bit argument in one 64-bit register
            if width == runtime.current_arch.ptrsize * 8 or is_mipsn32():
                values.append(value)
                continue
            # The 32-bit ABIs pass a 64-bit argument in two registers (the upper one first on big-endian),
            # and ARM32 EABI, MIPS o32, PPC32 and Xtensa align them to an even/odd pair
            if is_arm32() or is_mips32() or is_ppc32() or is_xtensa():
                values += [0] * (len(values) % 2)
            if Endian.is_big_endian():
                values += [value >> 32, value & 0xffff_ffff]
            else:
                values += [value & 0xffff_ffff, value >> 32]
        if len(values) > len(runtime.current_arch.syscall_parameters):
            err("Too many arguments for the syscall registers")
            return

        thread = gdb.selected_thread()
        if thread is None or not thread.is_stopped():
            err("Stop the selected thread before calling a syscall")
            return

        # title
        title = "{:s}({:s})".format(args.syscall_name, ", ".join(["{:#x}".format(x) for x in args.syscall_args]))
        gef_print(titlify(title))

        ret = ExecSyscall(nr, values).exec_code(check_complete=True)
        if ret is None:
            err("Failed to execute the syscall (e.g., the page of $pc is not executable)")
            return

        if isinstance(runtime.current_arch.return_register, list):
            for ret_regs in runtime.current_arch.return_register:
                gef_print("{:s} = {:#x}".format(ret_regs, ret["reg"][ret_regs]))
        else:
            regvalue = ret["reg"][runtime.current_arch.return_register]
            line = "{:s} = {:#x}".format(runtime.current_arch.return_register, regvalue)
            errno = ExecSyscall.get_errno(ret)
            if errno is not None:
                einfo = _get_errno_dict().get(errno)
                if einfo:
                    line += " (-{:d} {:s}: {:s})".format(errno, einfo[0], einfo[1])
                else:
                    line += " (-{:d})".format(errno)
            gef_print(line)

            # these syscalls return the second value in another register (e.g., the write end of pipe)
            if runtime.current_arch.arch == "MIPS" and args.syscall_name == "pipe":
                second_register = "$v1"
            elif runtime.current_arch.arch == "SPARC" and args.syscall_name == "pipe":
                second_register = "$o1"
            elif runtime.current_arch.arch == "SH4" and args.syscall_name == "pipe":
                second_register = "$r1"
            elif runtime.current_arch.arch == "ALPHA" and args.syscall_name in ("pipe", "getxpid", "getxuid", "getxgid"):
                second_register = "$a4"
            else:
                second_register = None
            if second_register is not None and errno is None:
                gef_print("{:s} = {:#x}".format(second_register, ret["reg"][second_register]))
        return


@register_command
class MmapMemoryCommand(GenericCommand):
    """Allocate a new memory."""

    _cmdline_ = "mmap"
    _category_ = "01-g. Debugging Support - Syscall"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", nargs="?", type=AddressUtil.parse_address, default=None,
                        help="the address to allocate. (default: %(default)s)")
    parser.add_argument("size", metavar="SIZE", nargs="?", type=AddressUtil.parse_address, default=None,
                        help="the size to allocate. (default: one target page)")
    parser.add_argument("permission", metavar="PERMISSION", nargs="?", default="rwx",
                        help="the permission to allocate. `_` is interpreted as `-`. (default: %(default)s)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x10000 0x1000 r-x",
        "{0:s} 0 0x1000 _wx        # '_' means '-'",
    ]).format(_cmdline_)

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    # On the CRIS architecture, setting a value to a register using the gdb `set` command will cause strange behavior.
    # So even if the assembly code is correct, it should not use this command.

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "rr", "wine", "core"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # syscall name (mmap or mmap2 or arch-specific)
        syscall_table = Syscall.get_syscall_table()
        if syscall_table is None:
            err("The syscall table does not exist")
            return

        mmap_syscall_name = None
        for entry in syscall_table.nr_table.values():
            if "mmap" not in entry.name:
                continue
            if len(entry.arg_regs) != 6:
                continue
            mmap_syscall_name = entry.name
            # prefer mmap2, since qemu-user takes the mmap of MicroBlaze as the old one with a pointer to the arguments
            if mmap_syscall_name == "mmap2":
                break
        if mmap_syscall_name is None and is_s390x():
            mmap_syscall_name = "mmap" # takes a pointer to the six arguments
        if mmap_syscall_name is None:
            err("Could not find the mmap syscall")
            return

        # location
        page_size = get_pagesize()
        if args.location:
            if args.location < 0 or AddressUtil.get_vmem_end() <= args.location:
                err("Invalid address")
                return
            auxval = Auxv.get_auxiliary_values()
            if not auxval or "AT_PAGESZ" not in auxval:
                err("Could not get the page size from auxv; omit LOCATION to let the kernel choose the address")
                return
            page_size = auxval["AT_PAGESZ"]
        if args.location and args.location % page_size:
            err("Address is not a multiple of {:#x}".format(page_size))
            return

        # size
        if args.size is None:
            args.size = page_size
        if args.size <= 0 or AddressUtil.get_vmem_end() <= args.size:
            err("Invalid size")
            return
        if args.size % page_size:
            err("Size is not a multiple of {:#x}".format(page_size))
            return

        # MAP_FIXED silently replaces the existing mappings
        if args.location:
            for sect in ProcessMap.get_process_maps():
                if sect.page_start < args.location + args.size and args.location < sect.page_end:
                    err("It overlaps the existing mapping {:#x}-{:#x}".format(sect.page_start, sect.page_end))
                    return

        # permission
        if len(args.permission) != 3:
            err("Invalid permission")
            return
        if re.match(r"[-_r][-_w][-_x]", args.permission):
            perm = Permission.NONE
            if args.permission[0] == "r":
                perm |= Permission.READ
            if args.permission[1] == "w":
                perm |= Permission.WRITE
            if args.permission[2] == "x":
                perm |= Permission.EXECUTE
        else:
            err("Invalid permission")
            return

        # flags
        flags = 0x22 # MAP_ANONYMOUS | MAP_PRIVATE
        map_fixed = 0x10
        if is_alpha():
            flags = 0x12
            map_fixed = 0x100
        elif is_hppa32():
            flags = 0x12
            map_fixed = 0x04
        elif is_mips() or is_xtensa():
            flags = 0x802 # MAP_ANONYMOUS is 0x800 (0x20 is MAP_RENAME)
        if args.location:
            flags |= map_fixed

        # doit
        if is_s390x():
            mmap_args = b"".join(p64(x) for x in [args.location or 0, args.size, perm, flags, 0xffff_ffff_ffff_ffff, 0])
            address = runtime.current_arch.sp
            with ContextManager.temporary_memory(address, mmap_args, safe=True) as backup:
                if backup is None:
                    err("Could not reserve scratch space on the inferior stack")
                    return
                gdb.execute("call-syscall {:s} {:#x}".format(mmap_syscall_name, address))
        else:
            cmd = "call-syscall {:s} {:#x} {:#x} {:#x} {:#x} -1 0".format(
                mmap_syscall_name, args.location or 0, args.size, perm, flags,
            )
            gdb.execute(cmd)
        if is_qemu_user():
            # the memory map is changed, so retry memory exploring in get_process_maps()
            Cache.reset_gef_caches(all=True)
        else:
            Cache.reset_gef_caches()
        return


@register_command
class MunmapMemoryCommand(GenericCommand):
    """Unmap a memory mapping."""

    _cmdline_ = "munmap"
    _category_ = "01-g. Debugging Support - Syscall"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the address to unmap.")
    parser.add_argument("size", metavar="SIZE", nargs="?", type=AddressUtil.parse_address,
                        help="the size to unmap (must be a multiple of the page size). (default: the entire map)")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0x7ffff7ff8000         # unmap the entire map containing the address",
        "{0:s} 0x7ffffffde000 0x1000  # unmap specified area",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "By default, the entire map containing the specified address is unmapped.",
        "If a size is specified, the area of that size starting at the specified address will be unmapped.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    # On the CRIS architecture, setting a value to a register using the gdb `set` command will cause strange behavior.
    # So even if the assembly code is correct, it should not use this command.

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "rr", "wine"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        if is_core_file():
            err("Cannot unmap memory in a core file")
            return

        # size
        if args.size is not None:
            auxval = Auxv.get_auxiliary_values()
            if not auxval or "AT_PAGESZ" not in auxval:
                err("Could not get the page size from auxv; omit SIZE to unmap the entire map")
                return
            page_size = auxval["AT_PAGESZ"]
            if args.location < 0:
                err("Invalid address")
                return
            if args.location % page_size:
                err("Address is not a multiple of {:#x}".format(page_size))
                return
            if args.size % page_size:
                err("Size is not a multiple of {:#x}".format(page_size))
                return
            if args.size <= 0 or AddressUtil.get_vmem_end() <= args.size:
                err("Invalid size")
                return
            # not estimation
            location = args.location
            size = args.size
        else:
            # use estimation
            if not ProcessMap.get_process_maps():
                err("Failed to get maps; specify SIZE")
                return
            sect = ProcessMap.process_lookup_address(args.location)
            if sect is None:
                err("Unmapped address")
                return
            location = sect.page_start
            size = sect.page_end - sect.page_start

        # ExecSyscall runs in the innermost frame even if another frame is selected
        frame = gdb.newest_frame()
        # the code that ExecSyscall writes at pc and restores
        pc = frame.pc()
        code_size = len(ExecSyscall(0, []).code)
        if location < pc + code_size and pc < location + size:
            err("Cannot unmap $pc, where the syscall is executed")
            return
        # the stack argument slots that ExecSyscall restores on MIPS o32
        if is_mips32():
            sp = int(frame.read_register("sp")) & AddressUtil.get_vmem_end_mask()
            if location < sp + 0x20 and sp + 0x10 < location + size:
                err("Cannot unmap $sp+0x10-0x20, where the syscall takes the stack arguments")
                return

        # doit
        cmd = "call-syscall munmap {:#x} {:#x}".format(location, size)
        gdb.execute(cmd)
        if is_qemu_user():
            # the memory map is changed, so retry memory exploring in get_process_maps()
            Cache.reset_gef_caches(all=True)
        else:
            Cache.reset_gef_caches()
        return


@register_command
class MprotectCommand(GenericCommand):
    """Change the permission of a memory mapping (default: rwx)."""

    _cmdline_ = "mprotect"
    _category_ = "01-g. Debugging Support - Syscall"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="the address to change the permission.")
    parser.add_argument("permission", metavar="PERMISSION", nargs="?", default="rwx",
                        help="the permission you set to the LOCATION. (default: %(default)s)")
    parser.add_argument("-s", "--size", type=AddressUtil.parse_address,
                        help="the size to change the permission (must be a multiple of the page size).")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} $sp rwx",
        "{0:s} 0x7ffff7e1b000 ___           # '_' means '-'",
        "{0:s} 0x7ffff7e1b000 ___ -s 0x1000 # change only first 0x1000 bytes",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "By default, the permissions will be changed for the entire mapping containing the specified address.",
        "If a size is specified, the permissions will only be changed for SIZE bytes starting at the specified address.",
    ])

    def __init__(self):
        super().__init__(complete=gdb.COMPLETE_LOCATION)
        return

    # On the CRIS architecture, setting a value to a register using the gdb `set` command will cause strange behavior.
    # So even if the assembly code is correct, it should not use this command.

    @parse_args
    @only_if_gdb_running
    @exclude_specific_gdb_mode(mode=("qemu-system", "kgdb", "vmware", "rr", "wine", "core"))
    @exclude_specific_arch(arch=("CRIS", "x86_16", "ARM32M"))
    @require_arch_set
    def do_invoke(self, args):
        # size
        if args.size is not None:
            auxval = Auxv.get_auxiliary_values()
            if not auxval or "AT_PAGESZ" not in auxval:
                err("Could not get the page size from auxv; omit `-s` to change the entire map")
                return
            page_size = auxval["AT_PAGESZ"]
            if args.location < 0:
                err("Invalid address")
                return
            if args.location % page_size:
                err("Address is not a multiple of {:#x}".format(page_size))
                return
            if args.size % page_size:
                err("Size is not a multiple of {:#x}".format(page_size))
                return
            if args.size <= 0 or AddressUtil.get_vmem_end() <= args.size:
                err("Invalid size")
                return
            # not estimation
            location = args.location
            size = args.size
        else:
            # use estimation
            if not ProcessMap.get_process_maps():
                err("Failed to get maps; specify `-s`")
                return
            sect = ProcessMap.process_lookup_address(args.location)
            if sect is None:
                err("Unmapped address")
                return
            location = sect.page_start
            size = sect.page_end - sect.page_start

        # permission
        if re.fullmatch(r"[-_r][-_w][-_x]", args.permission):
            perm = Permission.NONE
            if args.permission[0] == "r":
                perm |= Permission.READ
            if args.permission[1] == "w":
                perm |= Permission.WRITE
            if args.permission[2] == "x":
                perm |= Permission.EXECUTE
        else:
            err("Invalid permission")
            return

        # doit
        cmd = "call-syscall mprotect {:#x} {:#x} {:#x}".format(location, size, perm)
        gdb.execute(cmd)
        if is_qemu_user():
            # the memory map is changed, so retry memory exploring in get_process_maps()
            Cache.reset_gef_caches(all=True)
        else:
            Cache.reset_gef_caches()
        return
@register_command
class SyscallSearchCommand(GenericCommand, BufferingOutput):
    """Search for the syscall number for a specified architecture."""

    _cmdline_ = "syscall-search"
    _category_ = "01-g. Debugging Support - Syscall"
    _aliases_ = ["ss"]

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-a", dest="arch", help="specify the architecture. (default: current_arch.arch)")
    parser.add_argument("-m", dest="mode", help="specify the mode. (default: the mode of the current process)")
    parser.add_argument("search_pattern", metavar="SYSCALL_NAME|SYSCALL_NUM", nargs="?", default=".",
                        help="syscall name or number to search. Regex is available.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="display prototype of syscall.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} -a X86 -m 64       "^writev?"  # amd64',
        '{0:s} -a X86 -m 32       "^writev?"  # i386 on amd64',
        '{0:s} -a X86 -m N32      "^writev?"  # i386 native',
        '{0:s} -a X86 -m x32      "^writev?"  # x32 mode',
        '{0:s} -a ARM64 -m ARM    "^writev?"  # arm64',
        '{0:s} -a ARM -m 32       "^writev?"  # arm32 on arm64',
        '{0:s} -a ARM -m N32      "^writev?"  # arm32 native',
        '{0:s} -a MIPS -m 32      "^writev?"  # mips32',
        '{0:s} -a MIPS -m n32     "^writev?"  # mipsn32',
        '{0:s} -a MIPS -m 64      "^writev?"  # mips64',
        '{0:s} -a PPC -m 32       "^writev?"  # ppc32',
        '{0:s} -a PPC -m 64       "^writev?"  # ppc64',
        '{0:s} -a SPARC -m 32     "^writev?"  # sparc32',
        '{0:s} -a SPARC -m 32PLUS "^writev?"  # sparc32plus',
        '{0:s} -a SPARC -m 64     "^writev?"  # sparc64',
        '{0:s} -a RISCV -m 32     "^writev?"  # riscv32',
        '{0:s} -a RISCV -m 64     "^writev?"  # riscv64',
        '{0:s} -a S390X           "^writev?"  # s390x',
        '{0:s} -a SH4             "^writev?"  # sh4',
        '{0:s} -a M68K -m 32      "^writev?"  # m68k',
        '{0:s} -a ALPHA           "^writev?"  # alpha',
        '{0:s} -a HPPA -m 32      "^writev?"  # hppa32',
        '{0:s} -a OR1K            "^writev?"  # or1k',
        '{0:s} -a NIOS2           "^writev?"  # nios2',
        '{0:s} -a MICROBLAZE      "^writev?"  # microblaze',
        '{0:s} -a XTENSA          "^writev?"  # xtensa',
        '{0:s} -a CRIS            "^writev?"  # cris',
        '{0:s} -a LOONGARCH -m 64 "^writev?"  # loongarch64',
        '{0:s} -a ARC -m 32       "^writev?"  # arc32',
        '{0:s} -a ARC -m 64       "^writev?"  # arc64',
        '{0:s} -a CSKY            "^writev?"  # csky',
    ]).format(_cmdline_)

    def make_output(self, syscall_table, syscall_num, syscall_name_pattern, skip_x32):
        if syscall_table.arch == "X86" and syscall_table.mode == "64" and syscall_num is not None:
            # the numbers of x32 have __X32_SYSCALL_BIT
            if syscall_num & 0x4000_0000:
                skip_x32 = False
            elif not skip_x32:
                syscall_num |= 0x4000_0000

        if skip_x32:
            mode = syscall_table.mode
        else:
            mode = "x32"
        self.out.append(titlify("arch={:s}, mode={:s}".format(syscall_table.arch, mode)))

        fmt = "{:<17}{:s}"
        legend = ["Syscall Num", "Syscall Name"]
        self.out.append(GefUtil.make_legend(fmt.format(*legend)))

        for entry in syscall_table.nr_table.values():
            if not syscall_name_pattern.search(entry.name):
                continue
            if syscall_num is not None and entry.nr != syscall_num:
                continue
            if syscall_table.arch == "X86" and syscall_table.mode == "64":
                if skip_x32:
                    if entry.nr >= 0x4000_0000:
                        continue
                else:
                    if entry.nr < 0x4000_0000:
                        continue
            if self.args.verbose:
                params = "(" + ", ".join(entry.args_full) + ");"
            else:
                params = ""
            self.out.append("NR={:<#14x}{:s}{:s}".format(entry.nr, Color.boldify(entry.name), params))
        return

    @parse_args
    def do_invoke(self, args):
        syscall_num = None
        syscall_name_pattern = ".*"
        skip_x32 = True

        target_arch = args.arch
        target_mode = args.mode
        if target_arch is None and target_mode is not None and runtime.current_arch is not None:
            target_arch = runtime.current_arch.arch
        if target_arch and target_mode is not None:
            target_arch = target_arch.upper()
        # the current architecture without the mode is determined as no arguments (e.g., Emulated-32, x86_16, Secure-World)
        if target_arch and target_mode is None and runtime.current_arch is not None:
            if target_arch.upper() == runtime.current_arch.arch:
                target_arch = None
        # force fixing
        if target_arch and target_mode is None:
            arch_need_not_mode = ["SH4", "ALPHA", "OR1K", "NIOS2", "MICROBLAZE", "XTENSA", "CRIS", "CSKY"]
            if target_arch.upper() in arch_need_not_mode:
                target_arch = target_arch.upper()
                target_mode = target_arch.upper()
            if target_arch.upper() in ["S390X"]:
                target_arch = "S390X"
                target_mode = "64"
            if target_arch.upper() in ["ARM64", "AARCH64"]:
                target_arch = "ARM64"
                target_mode = "ARM"
            if target_arch.upper() in ["ARM", "ARM32"]:
                target_arch = "ARM"
                target_mode = "32"
            if target_arch.upper() in ["X86_64", "X86-64", "X64"]:
                target_arch = "X86"
                target_mode = "64"
            elif target_arch.upper() in ["X86_32", "X86-32", "X86"]:
                target_arch = "X86"
                target_mode = "32"
            if target_arch.upper() in ["MIPS32"]:
                target_arch = "MIPS"
                target_mode = "32"
            if target_arch.upper() in ["MIPS64"]:
                target_arch = "MIPS"
                target_mode = "64"
            if target_arch.upper() in ["PPC32"]:
                target_arch = "PPC"
                target_mode = "32"
            if target_arch.upper() in ["PPC64"]:
                target_arch = "PPC"
                target_mode = "64"
            if target_arch.upper() in ["SPARC32"]:
                target_arch = "SPARC"
                target_mode = "32"
            if target_arch.upper() in ["SPARC64"]:
                target_arch = "SPARC"
                target_mode = "64"
            if target_arch.upper() in ["RISCV32"]:
                target_arch = "RISCV"
                target_mode = "32"
            if target_arch.upper() in ["RISCV64"]:
                target_arch = "RISCV"
                target_mode = "64"
            if target_arch.upper() in ["ARC32"]:
                target_arch = "ARC"
                target_mode = "32"
            if target_arch.upper() in ["ARC64"]:
                target_arch = "ARC"
                target_mode = "64"
            if target_arch.upper() in ["LOONGARCH"]:
                target_arch = "LOONGARCH"
                target_mode = "64"
            if target_arch.upper() in ["M68K"]:
                target_arch = "M68K"
                target_mode = "32"

        if target_arch == "X86" and target_mode == "x32":
            target_mode = "64"
            skip_x32 = False

        try:
            syscall_num = int(args.search_pattern, 0)
        except ValueError:
            syscall_name_pattern = args.search_pattern
        try:
            syscall_name_pattern = re.compile(syscall_name_pattern)
        except re.error as e:
            err("Invalid regex: {!s}".format(e))
            return

        syscall_table = Syscall.get_syscall_table(target_arch, target_mode)
        if syscall_table is None:
            err("Please specify the valid architecture.")
            self.usage()
            return

        self.out = []
        self.make_output(syscall_table, syscall_num, syscall_name_pattern, skip_x32)
        self.print_output(check_terminal_size=True)
        return
