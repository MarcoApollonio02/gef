"""Display image files or target memory in sixel-capable terminals."""
import argparse
import os
import shlex
import struct
import sys

import gdb

from gef.commands.base import ContextManager, GenericCommand, only_if_gdb_running, parse_args, register_command
from gef.core.address import AddressUtil
from gef.core.color import err, gef_print
from gef.core.memory import is_valid_addr, read_memory
from gef.core.process import get_pagesize
from gef.core.utils import GefUtil


@register_command
class LsixCommand(GenericCommand):
    """Show images from memory or files in the terminal using imagemagick."""

    _cmdline_ = "lsix"
    _category_ = "03-g. Memory - Investigation"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    if (sys.version_info.major, sys.version_info.minor) >= (3, 7):
        subparsers = parser.add_subparsers(title="command", dest="command", required=True)
    else:
        subparsers = parser.add_subparsers(title="command")
    subparsers.add_parser("memory")
    subparsers.add_parser("file")
    _syntax_ = parser.format_help()

    def __init__(self, *args, **kwargs):
        prefix = kwargs.get("prefix", True)
        complete = kwargs.get("complete", gdb.COMPLETE_NONE)
        super().__init__(prefix=prefix, complete=complete)
        return

    def show_image(self, path):
        try:
            convert_command = GefUtil.which("convert") # imagemagick
        except FileNotFoundError as e:
            err("{}".format(e))
            return

        GefUtil.os_system("{:s} {:s} sixel:-".format(shlex.quote(convert_command), shlex.quote(path)))
        if self.args.decode_barcode:
            self.decode_barcode(path)
        return

    def decode_barcode(self, path):
        try:
            import PIL.Image
            import pyzbar.pyzbar
        except ImportError as e:
            err("Import error {}".format(e))
            return

        with PIL.Image.open(path) as image:
            decoded = pyzbar.pyzbar.decode(image)
        if decoded == []:
            err("Not found")
            return

        for i, data in enumerate(decoded):
            gef_print("[{}] type:{} data:{}".format(i, data.type, data.data))
        return

    @parse_args
    def do_invoke(self, args):
        self.usage()
        return


@register_command
class LsixMemoryCommand(LsixCommand):
    """Show an image from memory in the terminal using imagemagick."""

    _cmdline_ = "lsix memory"
    _category_ = "03-g. Memory - Investigation"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("location", metavar="LOCATION", type=AddressUtil.parse_address,
                        help="start address of the image.")
    parser.add_argument("size", metavar="SIZE", nargs="?", type=AddressUtil.parse_address,
                        help="the size of the image.")
    parser.add_argument("-b", "--decode-barcode", action="store_true", help="decode barcode if found.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_LOCATION)
        return

    def get_jpg_size(self, start_address):
        # parse header
        pos = start_address + 2
        while True:
            if read_memory(pos, 1, safe=True) != b"\xff":
                return None
            marker = b"\xff"
            while marker == b"\xff":
                pos += 1
                marker = read_memory(pos, 1, safe=True)
                if marker is None:
                    return None
            pos += 1
            length_data = read_memory(pos, 2, safe=True)
            if length_data is None:
                return None
            length = struct.unpack(">H", length_data)[0]
            if length < 2:
                return None
            pos += length
            if marker == b"\xda":
                break
        header_size = pos - start_address

        # saerch EOI
        if pos % get_pagesize():
            read_size = get_pagesize() - (pos % get_pagesize())
        else:
            read_size = get_pagesize()

        MAX_FILE_SIZE = get_pagesize() * 4096 # 16MB
        jpg_data = bytearray() # except header
        while len(jpg_data) < MAX_FILE_SIZE:
            start = max(0, len(jpg_data) - 1)
            chunk_data = read_memory(pos, read_size, safe=True)
            if chunk_data is None:
                return None
            jpg_data += chunk_data
            marker_pos = jpg_data.find(b"\xff\xd9", start)
            if marker_pos != -1:
                image_data_size = marker_pos + 2
                return header_size + image_data_size
            pos += read_size
            read_size = get_pagesize()
        return None

    def get_png_size(self, start_address):
        pos = start_address

        if start_address % get_pagesize():
            read_size = get_pagesize() - (start_address % get_pagesize())
        else:
            read_size = get_pagesize()

        MAX_FILE_SIZE = get_pagesize() * 4096 # 16MB
        png_data = bytearray()
        chunk_pos = 8
        while len(png_data) < MAX_FILE_SIZE:
            chunk_data = read_memory(pos, read_size, safe=True)
            if chunk_data is None:
                return None
            png_data += chunk_data
            if len(png_data) >= 8 and png_data[:8] != b"\x89PNG\r\n\x1a\n":
                return None
            while chunk_pos + 8 <= len(png_data):
                length = struct.unpack(">I", png_data[chunk_pos:chunk_pos + 4])[0]
                chunk_end = chunk_pos + length + 12 # length, type, data, crc
                if chunk_end > MAX_FILE_SIZE:
                    return None
                if chunk_end > len(png_data):
                    break
                if png_data[chunk_pos + 4:chunk_pos + 8] == b"IEND":
                    if length == 0:
                        return chunk_end
                    return None
                chunk_pos = chunk_end
            pos += read_size
            read_size = min(get_pagesize(), MAX_FILE_SIZE - len(png_data))
        return None

    @parse_args
    @only_if_gdb_running
    def do_invoke(self, args):
        if not is_valid_addr(args.location):
            err("Memory read error")
            return

        try:
            if args.size is not None:
                size = args.size
            elif read_memory(args.location, 2) == b"BM": # BMP
                size = struct.unpack("<I", read_memory(args.location + 2, 4))[0]
            elif read_memory(args.location, 2) == b"\xff\xd8": # JPG
                size = self.get_jpg_size(args.location)
            elif read_memory(args.location, 4) == b"\x89PNG": # PNG
                size = self.get_png_size(args.location)
            else:
                err("Specify the SIZE parameter")
                return
            data = read_memory(args.location, size)
        except (gdb.MemoryError, MemoryError, TypeError):
            err("Memory read error")
            return

        with ContextManager.temporary_file(data, prefix="lsix-memory", suffix=".img") as tmp_path:
            self.show_image(tmp_path)
        return


@register_command
class LsixFileCommand(LsixCommand):
    """Show an image file in the terminal using imagemagick."""

    _cmdline_ = "lsix file"
    _category_ = "03-g. Memory - Investigation"

    parser = argparse.ArgumentParser(prog=_cmdline_)
    parser.add_argument("filename", metavar="FILE", help="the image file path.")
    parser.add_argument("-b", "--decode-barcode", action="store_true", help="decode barcode if found.")
    _syntax_ = parser.format_help()

    def __init__(self):
        super().__init__(prefix=False, complete=gdb.COMPLETE_FILENAME)
        return

    @parse_args
    def do_invoke(self, args):
        path = os.path.abspath(os.path.expanduser(args.filename))
        if not os.path.exists(path):
            err("File not found")
            return
        if not os.path.isfile(path):
            err("Not a regular file")
            return

        self.show_image(path)
        return
