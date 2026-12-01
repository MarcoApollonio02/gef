"""GEF miscellaneous output diff commands."""
import argparse
import datetime
import os
import shlex
import stat
import subprocess
import sys

import gdb

from gef.commands.base import ContextManager, GenericCommand, parse_args, register_command
from gef.core.color import Color, err, gef_print, info, warn
from gef.core.config import Config
from gef.core.strings import String
from gef.core.utils import GEF_TEMP_DIR, GefUtil


@register_command
class SaveOutputCommand(GenericCommand):
    """Save the command outputs."""

    _cmdline_ = "saveo"
    _category_ = "07-f. Misc - Diff"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("cmd", metavar="GDB_CMD", help="gdb command.")
    parser.add_argument("arg", metavar="ARG", nargs="*", help="arguments of gdb command.")
    _syntax_ = parser.format_help()

    _note_ = "\n".join([
        "Saving the output of external commands is unsupported (e.g., pipe, !ls).",
    ])

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_COMMAND)
        return

    @staticmethod
    def get_save_directory():
        directory = os.path.join(GEF_TEMP_DIR, "diff-{:d}".format(os.geteuid()))
        if not os.path.lexists(directory):
            os.mkdir(directory, 0o700)
        # GEF_TEMP_DIR has no sticky bit, so a directory or a link put by another user must not be used.
        st = os.lstat(directory)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            err("{:s} is not your directory. Please delete it first.".format(directory))
            return None
        return directory

    # Need not @parse_args because argparse can't stop interpreting options for user specified command.
    def do_invoke(self, argv):
        if not argv or argv in (["-h"], ["--help"]):
            self.usage()
            return

        # get settings
        always_no_pager = Config.get("gef.always_no_pager")

        # parse command
        if len(argv) == 1:
            cmd = argv[0].strip()
        else:
            cmd = self.command_args.strip()
        if not cmd:
            self.usage()
            return

        # do the command
        try:
            with ContextManager.config("gef.always_no_pager", True):
                current_output = Color.remove_color(gdb.execute(cmd, to_string=True))
        except gdb.error:
            exc_type, exc_value, exc_traceback = sys.exc_info()
            gef_print(exc_value)
            return

        # remove clear_screen code
        if current_output.startswith("\x1b[H\x1b[2J"):
            current_output = current_output[7:]

        # print before saving so that a failure of saving does not lose the output.
        # print() adds a newline, but the output already ends with one.
        gef_print(current_output.rstrip("\n"), less=not always_no_pager)

        # save
        dloc = self.get_save_directory()
        if dloc is None:
            return
        try:
            tmp_fd, tmp_path = GefUtil.mkstemp(dir=dloc, suffix=".txt")
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
                f.write(current_output)
            with open(tmp_path[:-4] + ".cmd", "w", encoding="utf-8") as f:
                f.write(cmd)
        except OSError as e:
            err("Failed to save the output: {!s}".format(e))
            return
        info("The output is saved to {:s}.(txt|cmd)".format(tmp_path[:-4]))
        return


@register_command
class DiffOutputCommand(GenericCommand):
    """The base command to diff the command outputs."""

    _cmdline_ = "diffo"
    _category_ = "07-f. Misc - Diff"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("colordiff")
    subparsers.add_parser("git-diff")
    subparsers.add_parser("list")
    subparsers.add_parser("clear")
    _syntax_ = parser.format_help()

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        super().__init__(prefix=prefix)
        self.add_setting("colordiff_option", "--left-column -y -W 200", "The option used by colordiff.")
        return

    def get_saved_files(self):
        dloc = SaveOutputCommand.get_save_directory()
        if dloc is None:
            return []

        saved_files = []
        for name in os.listdir(dloc):
            if not name.endswith(".txt"):
                continue
            path = os.path.join(dloc, name)
            if not stat.S_ISREG(os.lstat(path).st_mode):
                continue
            if not os.path.isfile(path[:-4] + ".cmd"):
                warn("Missing command file for {:s}; use `diffo clear --all` to remove it".format(path))
                continue
            saved_files.append(path)

        return sorted(saved_files, key=lambda x:os.path.getmtime(x[:-4] + ".cmd"))

    @parse_args
    def do_invoke(self, args):
        self.usage()
        return


@register_command
class DiffOutputColordiffCommand(DiffOutputCommand):
    """Diff the two outputs by colordiff."""

    _cmdline_ = "diffo colordiff"
    _category_ = "07-f. Misc - Diff"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("n1", metavar="N", type=int, help="first diff target got from `diffo list`.")
    parser.add_argument("n2", metavar="M", type=int, help="second diff target got from `diffo list`.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0 1  # diff between 0 and 1",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "You can check the available indexes with `diffo list`.",
    ])

    def __init__(self):
        super().__init__(prefix=False)
        return

    def make_diff(self, path1, path2):
        option = Config.get("diffo.colordiff_option")
        try:
            option = shlex.split(option)
        except ValueError as e:
            err("Invalid diffo.colordiff_option: {!s}".format(e))
            return None
        cmd = [self.colordiff] + option + ["--", path1, path2]
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        # diff -y of diffutils 3.10 or older cuts a line by bytes, so a multibyte character may be split
        output = result.stdout.decode("utf-8", errors="replace").rstrip("\n")
        # the exit status is 0 if same (the output of -y is not empty), 1 if different, and 2 if trouble
        if result.returncode == 0:
            return ""
        if result.returncode != 1:
            err("Failed to diff: {:s}".format(output))
            return None
        return output

    @parse_args
    def do_invoke(self, args):
        try:
            self.colordiff = GefUtil.which("colordiff")
        except FileNotFoundError as e:
            err("{}".format(e))
            return

        saved_files = self.get_saved_files()
        if not (0 <= args.n1 < len(saved_files) and 0 <= args.n2 < len(saved_files)):
            err("Out of index error")
            return
        f1 = saved_files[args.n1]
        f2 = saved_files[args.n2]

        if not os.path.exists(f1):
            err("Could not find {:s}".format(f1))
            return
        if not os.path.exists(f2):
            err("Could not find {:s}".format(f2))
            return

        output = self.make_diff(f1, f2)
        if output is None:
            return

        if output:
            gef_print(output, less=not args.no_pager)
        else:
            gef_print("No difference")
        return


@register_command
class DiffOutputGitDiffCommand(DiffOutputCommand):
    """Diff the two outputs by git."""

    _cmdline_ = "diffo git-diff"
    _category_ = "07-f. Misc - Diff"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("n1", metavar="N", type=int, help="first diff target got from `diffo list`.")
    parser.add_argument("n2", metavar="M", type=int, help="second diff target got from `diffo list`.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        "{0:s} 0 1  # diff between 0 and 1",
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "You can check the available indexes with `diffo list`.",
    ])

    def __init__(self):
        super().__init__(prefix=False)
        return

    def make_diff(self, path1, path2):
        cmd = [self.git, "diff", "--no-index", "--color=always", "--", path1, path2]
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        # the outputs saved on gdb with a UTF-8 locale may be compared on gdb with the C locale
        output = result.stdout.decode("utf-8", errors="replace").rstrip("\n")
        # the exit status is 0 if same, 1 if different, and others if trouble
        if result.returncode == 0:
            return ""
        if result.returncode != 1:
            err("Failed to diff: {:s}".format(output))
            return None
        return output

    @parse_args
    def do_invoke(self, args):
        try:
            self.git = GefUtil.which("git")
        except FileNotFoundError as e:
            err("{}".format(e))
            return

        saved_files = self.get_saved_files()
        if not (0 <= args.n1 < len(saved_files) and 0 <= args.n2 < len(saved_files)):
            err("Out of index error")
            return
        f1 = saved_files[args.n1]
        f2 = saved_files[args.n2]

        if not os.path.exists(f1):
            err("Could not find {:s}".format(f1))
            return
        if not os.path.exists(f2):
            err("Could not find {:s}".format(f2))
            return

        output = self.make_diff(f1, f2)
        if output is None:
            return

        if output:
            gef_print(output, less=not args.no_pager)
        else:
            gef_print("No difference")
        return


@register_command
class DiffOutputListCommand(DiffOutputCommand):
    """List saved outputs."""

    _cmdline_ = "diffo list"
    _category_ = "07-f. Misc - Diff"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    def do_invoke(self, args):
        file_list = self.get_saved_files()
        max_path = max([len(fname) for fname in file_list] + [40])

        fmt = "{:<3s}  {:26s}  {:{:d}s}  {:<7s}  {:s}"
        legend = ["#", "mtime", "path", max_path, "size", "command"]
        gef_print(GefUtil.make_legend(fmt.format(*legend)))

        for idx, path in enumerate(file_list):
            size = os.path.getsize(path)
            mtime = datetime.datetime.fromtimestamp(os.path.getmtime(path))
            # saveo writes the command in UTF-8
            cmd = open(path[:-4] + ".cmd", encoding="utf-8", errors="replace").read()
            # str(mtime) has no microseconds part if it is 0
            gef_print("{:<3d}  {!s:26s}  {:{:d}s}  {:<7d}  {:s}".format(idx, mtime, path, max_path, size, cmd))
        return


@register_command
class DiffOutputClearCommand(DiffOutputCommand):
    """Clear saved outputs."""

    _cmdline_ = "diffo clear"
    _category_ = "07-f. Misc - Diff"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("n", metavar="N", type=int, nargs="*", help="index to be deleted.")
    parser.add_argument("--all", action="store_true", help="delete everything.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False)
        return

    @parse_args
    def do_invoke(self, args):
        if args.all and args.n:
            err("Do not combine --all with indexes")
            return

        paths = []
        if args.all:
            dloc = SaveOutputCommand.get_save_directory()
            if dloc is None:
                return
            # including a file without the pair, which `diffo list` does not show
            for name in os.listdir(dloc):
                path = os.path.join(dloc, name)
                if name.endswith((".txt", ".cmd")) and stat.S_ISREG(os.lstat(path).st_mode):
                    paths.append(path)
        elif args.n:
            saved_files = self.get_saved_files()
            if any(i < 0 or i >= len(saved_files) for i in args.n):
                err("Out of index error")
                return
            for i, path in enumerate(saved_files):
                if i in args.n:
                    paths.append(path)
                    paths.append(path[:-4] + ".cmd")
        else:
            self.usage()
            return

        for path in paths:
            os.unlink(path)
        info("Removed {:d} files".format(len(paths)))
        return
