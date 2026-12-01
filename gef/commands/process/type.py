"""GEF process-info commands (category 02-h) extracted from the monolithic gef.py.

Type-related commands (display-type, types).

Auto-discovered by gef.bootstrap via pkgutil.walk_packages.
"""
import argparse
import contextlib
import re

import gdb

from gef.commands.base import (
    BufferingOutput,
    ContextManager,
    GenericCommand,
    only_if_gdb_running,
    parse_args,
    register_command,
)
from gef.core.address import AddressUtil
from gef.core.color import Color, err, warn
from gef.core.config import Config
from gef.core.instruction import Instruction
from gef.core.memory import is_valid_addr
from gef.core.process import is_alive
from gef.core.display import ProgressBar
from gef.core.utils import GefUtil

@register_command
class DisplayTypeCommand(GenericCommand, BufferingOutput):
    """Make it easier to use `ptype /ox TYPE` and `p ((TYPE*) ADDRESS)[0]`."""

    _cmdline_ = "dt"
    _category_ = "02-h. Process Information - Type"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("type", metavar="TYPE", help="the type name.")
    parser.add_argument("address", metavar="ADDRESS", nargs="?", type=AddressUtil.parse_address,
                        help="the address to apply the type.")
    parser.add_argument("-s", "--smart", action="store_true",
                        help="override `context.smart_cpp_function_name = True` temporarily.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    _syntax_ = parser.format_help()

    _example_ = "\n".join([
        '{0:s} "struct malloc_state"       # shortcut for `ptype /ox struct malloc_state`',
        '{0:s} "struct malloc_state" $rsp  # shortcut for `p ((struct malloc_state*) $rsp)[0]`',
    ]).format(_cmdline_)

    _note_ = "\n".join([
        "This command is designed for several purposes.",
        "1. When displaying a very large struct, you may want to use a pager because the results will not fit on one screen.",
        "   However, using a pager, the color information disappears. This command calls the pager while preserving colors.",
        "2. When `ptype /ox TYPE`, expanding member types recursively often makes the result too long and difficult to read.",
        "   This command keeps the result compact by displaying only top-level members.",
        "3. When `p ((TYPE*) ADDRESS)[0]` for a large struct, the gdb setting of `max-value-size` is too small to display.",
        "   This command adjusts it automatically.",
        "4. When debugging a binary written in Go, the offset information of the type is not displayed.",
        "   This command also displays the offset.",
        "5. When debugging a binary written in Go, the `p ((TYPE*) ADDRESS)[0]` command fails with a syntax error.",
        "   This is because the expression parser of gdb for Go does not accept the C-style cast.",
        "   This command creates the display results on the python side, so we can display it without any problems.",
    ])

    def dump_type(self, tp, args_type):
        if tp.code == gdb.TYPE_CODE_STRUCT:
            type_prefix = "struct"
        elif tp.code == gdb.TYPE_CODE_UNION:
            type_prefix = "union"
        elif tp.code == gdb.TYPE_CODE_ENUM:
            type_prefix = "enum"
        else:
            err("{:s} is not a struct, union, or enum".format(tp.name or args_type))
            return False

        self.out = [
            "{:s} {:s} {{".format(type_prefix, Instruction.smartify_text(tp.name or args_type)),
            "    /* offset | size   */",
        ]
        if tp.sizeof == 0 and not tp.items():
            try:
                description = gdb.execute("ptype /ox {:s}".format(args_type), to_string=True)
                if "<incomplete type>" in description:
                    self.out.append("    <incomplete type>")
            except gdb.error:
                pass
        for name, field in tp.items():
            if tp.code in [gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION]:
                bitpos = getattr(field, "bitpos", None)
                if bitpos is not None and bitpos < 0:
                    # gdb 9.x folds the dynamic location (e.g. a virtual base class) into a negative value instead of None
                    bitpos = None
                if field.bitsize and bitpos is not None and hasattr(field.type, "sizeof"):
                    offsz_str = "/* {:#06x}:{:#x} | {:#06x} */".format(
                        bitpos // 8, bitpos % 8, field.type.sizeof,
                    )
                elif bitpos is not None and hasattr(field.type, "sizeof"):
                    offsz_str = "/* {:#06x} | {:#06x} */".format(bitpos // 8, field.type.sizeof)
                elif hasattr(field.type, "sizeof"):
                    offsz_str = "/*        | {:#06x} */".format(field.type.sizeof)
                elif bitpos is not None:
                    offsz_str = "/* {:#06x} |        */".format(bitpos // 8)
                else:
                    offsz_str = "/*        |        */"
                type_str = Instruction.smartify_text(str(field.type))
                name_str = Color.cyanify(Instruction.smartify_text(name))
                if field.is_base_class: # the same notation as `p`
                    msg = "    {:s}    <{}>;".format(offsz_str, type_str)
                elif not hasattr(field, "bitpos"): # static member (bitpos is None at a dynamic location instead)
                    msg = "    {:s}    static {} {:s};".format(offsz_str, type_str, name_str)
                elif field.bitsize == 0:
                    msg = "    {:s}    {} {:s};".format(offsz_str, type_str, name_str)
                else:
                    msg = "    {:s}    {} {:s} : {:d};".format(offsz_str, type_str, name_str, field.bitsize)
            else: # gdb.TYPE_CODE_ENUM
                offsz_str = "/* {:#06x} | {:#06x} */".format(0, tp.sizeof)
                try:
                    type_str = Instruction.smartify_text(str(tp.target()))
                except (gdb.error, RuntimeError):
                    type_str = Instruction.smartify_text(str(tp))
                name_str = Color.cyanify(Instruction.smartify_text(name))
                value = int(gdb.Value(field.enumval).cast(tp))
                msg = "    {:s}    {} {:s} = {:#x};".format(offsz_str, type_str, name_str, value)
            self.out.append(msg)
        self.out.append("}} // total: {:#x} bytes".format(tp.sizeof))
        return True

    def apply_type(self, tp, args_address):
        if not is_valid_addr(args_address):
            err("Memory read error")
            return False

        limit = gdb.parameter("max-value-size")
        raise_limit = 0 <= limit < tp.sizeof
        with contextlib.ExitStack() as stack:
            if raise_limit:
                stack.enter_context(ContextManager.gdb_parameter("max-value-size", str(tp.sizeof)))
            v = gdb.Value(args_address)
            s = v.cast(tp.pointer()).dereference()
            try:
                try:
                    self.out = s.format_string(styling=not Color.disable_color()).splitlines()
                except TypeError:
                    # before gdb 12.x: TypeError: 'styling' is an invalid keyword argument for this function
                    self.out = s.format_string().splitlines()
            except gdb.error as e:
                # `is_valid_addr` checks only the first byte
                err(e)
                return False
        return True

    @parse_args
    def do_invoke(self, args):
        if args.address is not None and not is_alive():
            warn("No debugging session active")
            return

        # lookup type
        tp = GefUtil.cached_lookup_type(args.type)
        if not args.type.startswith(("struct ", "union ", "enum ")):
            if tp is None:
                tp = GefUtil.cached_lookup_type("struct {:s}".format(args.type))
            if tp is None:
                tp = GefUtil.cached_lookup_type("union {:s}".format(args.type))
            if tp is None:
                tp = GefUtil.cached_lookup_type("enum {:s}".format(args.type))

        if tp is None:
            err("Could not find {:s}".format(args.type))
            return

        # remove pointer
        tp = tp.strip_typedefs()
        while tp.code == gdb.TYPE_CODE_PTR:
            tp = tp.target().strip_typedefs()

        # check if valid type
        if tp.code not in [gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION, gdb.TYPE_CODE_ENUM]:
            err("{:s} is not a struct, union, or enum".format(tp.name or args.type))
            return

        with ContextManager.config("context.smart_cpp_function_name", True, enabled=args.smart):
            # doit
            if args.address is None:
                ret = self.dump_type(tp, args.type)
            else:
                ret = self.apply_type(tp, args.address)

            if ret:
                self.print_output(check_terminal_size=True)
        return


@register_command
class TypesCommand(GenericCommand, BufferingOutput):
    """List all types (shortcut for `info types`) with compaction."""

    _cmdline_ = "types"
    _category_ = "02-h. Process Information - Type"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("-s", "--smart", action="store_true",
                        help="temporarily override by `context.smart_cpp_function_name = True`.")
    parser.add_argument("-f", "--filter", action="append", type=re.compile, default=[],
                        help="REGEXP include filter.")
    parser.add_argument("-e", "--exclude", action="append", type=re.compile, default=[],
                        help="REGEXP exclude filter.")
    parser.add_argument("-E", "--no-enum", action="store_true", help="without enum.")
    parser.add_argument("-S", "--no-struct", action="store_true", help="without struct.")
    parser.add_argument("-T", "--no-typedef", action="store_true", help="without typedef.")
    parser.add_argument("-U", "--no-union", action="store_true", help="without union.")
    parser.add_argument("-c", "--use-cache", action="store_true", help="use previous result.")
    parser.add_argument("-n", "--no-pager", action="store_true", help="do not use the pager.")
    parser.add_argument("-v", "--verbose", action="store_true", help="with the output of `dt` command.")
    _syntax_ = parser.format_help()

    def get_type_names(self):
        """Parse and filter type names from GDB's 'info types', skipping basic types and applying
        user-specified filters."""
        basic_types = [
            "char", "unsigned char", "signed char",
            "int", "unsigned int", "signed int",
            "short", "unsigned short", "signed short",
            "long", "unsigned long", "signed long",
            "long long", "unsigned long long", "signed long long",
            "float",
            "double", "long double",
            "void",
            "bool",
        ]

        ret = gdb.execute("info types", to_string=True).strip()

        type_names = []
        for line in ret.splitlines():
            if line == "All defined types:":
                continue
            if line == "":
                continue
            if line.startswith("File "):
                continue

            line = re.sub(r"^\d+:|;$", "", line).strip()
            if line in basic_types:
                continue
            if not GefUtil.matches_regex(line, self.args.filter, self.args.exclude):
                continue
            if self.args.no_enum and line.startswith("enum "):
                continue
            if self.args.no_struct and line.startswith("struct "):
                continue
            if self.args.no_typedef and line.startswith("typedef "):
                continue
            if self.args.no_union and line.startswith("union "):
                continue
            type_names.append(line)

        type_names = sorted(set(type_names))
        return type_names

    def get_types(self):
        """Display type information for each type name, optionally using verbose output and smart formatting."""
        type_names = self.get_type_names()

        with ContextManager.config("context.smart_cpp_function_name", True, enabled=self.args.smart):
            # formatting typenames
            for type_name in ProgressBar(type_names):
                if self.args.verbose:
                    ret = gdb.execute("dt -n -- {:s}".format(GefUtil.quote_gdb_argument(type_name)), to_string=True)
                    if not ret or (" is not a struct, union, or enum" in ret) or ("Could not find " in ret):
                        self.out.append(Instruction.smartify_text(type_name))
                        self.out.append("")
                        continue
                    self.out.append(ret)
                else:
                    self.out.append(Instruction.smartify_text(type_name))
        return

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        cache_source = (gdb.selected_inferior().num, tuple(gdb.objfiles()))
        if args.use_cache and getattr(self, "cache_source", None) == cache_source and self.cache:
            self.out = self.cache[::]
            self.print_output()
            return

        self.out = []
        self.get_types()
        self.print_output()
        self.cache = self.out[::]
        self.cache_source = cache_source
        return
