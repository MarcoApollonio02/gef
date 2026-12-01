#!/usr/bin/env python3
"""Lock the live registry to bata24/gef 27d7ba8 plus fork-only smm-info."""

import hashlib
import json
import os
import re
import sys
import traceback

sys.path.insert(0, os.getcwd())
os.environ["GEF_RC"] = "/tmp/gef-upstream-surface-no-rc"

import gdb  # noqa: E402

from gef import Gef  # noqa: E402
from gef.core import runtime  # noqa: E402
from gef.core.config import Config  # noqa: E402


PINNED_NEW_COMMANDS = {
    "bmalloc-heap-dump", "continue-after", "dlmalloc-heap-dump", "heap timeline",
    "interrupt-after", "kbinder", "kbt", "kcfi-hash", "kcgroup", "kepitem", "kkvm",
    "klocks", "kmem-task", "kpacket", "kpagecache", "kprocfs", "krcu", "kuffd",
    "libpas-heap-dump", "lsix", "lsix file", "lsix memory", "mesh-heap-dump",
    "mozjemalloc-heap-dump", "newlib-heap-dump", "obmalloc-heap-dump",
    "pagewalk loongarch", "pagewalk mips", "pagewalk ppc", "pagewalk s390x",
    "pagewalk sparc", "rpmalloc-heap-dump", "scudo-heap-dump", "sfmalloc-heap-dump",
    "streamflow-heap-dump", "supermalloc-heap-dump", "tbbmalloc-heap-dump", "timeout",
    "uclibc-ng-arena", "uclibc-ng-bins-simple", "uclibc-ng-chunk", "uclibc-ng-chunks",
    "uclibc-ng-dump-image", "uclibc-ng-parse", "uclibc-ng-snapshot",
    "uclibc-ng-snapshot-compare", "uclibc-ng-top", "value-scan", "value-scan list",
    "value-scan new", "value-scan next", "value-scan reset", "value-scan undo", "xor",
    "xor file", "xor memory", "zend-heap-dump", "zig-heap-dump",
}
SUPERSEDED_COMMANDS = {
    "sixel-memory", "xor-memory", "xor-memory display", "xor-memory patch",
}


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def normalize_help(value):
    """Remove terminal styling and GDB wrapping while preserving help content."""
    value = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", value)
    return " ".join(value.split())


def main():
    Gef.main()
    classes = runtime.CommandRegistry.registered
    cmdlines = [cls._cmdline_ for cls in classes]
    instances = runtime.CommandRegistry.instances

    assert len(classes) == 508
    assert len(cmdlines) == len(set(cmdlines)), "duplicate command registration"
    assert set(cmdlines) == set(instances)
    assert not runtime.missing_modules, runtime.missing_modules
    assert not runtime.missing_commands, runtime.missing_commands
    assert PINNED_NEW_COMMANDS <= set(cmdlines)
    assert not SUPERSEDED_COMMANDS & set(cmdlines)
    assert "smm-info" in cmdlines

    surface = []
    aliases = []
    for cls in classes:
        instance = instances[cls._cmdline_]
        metadata = []
        for name in ("_cmdline_", "_category_", "_aliases_", "_syntax_", "_example_", "_note_"):
            value = getattr(instance, name)
            metadata.append(normalize_help(value) if isinstance(value, str) else repr(value))
        surface.append(metadata)
        cls_aliases = cls._aliases_
        if isinstance(cls_aliases, str):
            aliases.append(cls_aliases)
        elif isinstance(cls_aliases, list):
            aliases.extend(cls_aliases)
    surface_digest = digest(sorted(surface))
    assert surface_digest == "b849d809d526a65e99aeb3d94aa51375e37cb005932341abf2bff25dbc04cb3d"
    assert len(aliases) == len(set(aliases)) == 130
    assert set(aliases) == set(runtime.alias_instances)

    for cmdline, instance in sorted(instances.items()):
        help_text = gdb.execute("help {:s}".format(cmdline), to_string=True)
        normalized_help = normalize_help(help_text)
        assert normalized_help, "empty live help for {:s}".format(cmdline)
        for label, value in (
            ("syntax", instance._syntax_),
            ("example", instance._example_),
            ("note", instance._note_),
        ):
            if value:
                assert normalize_help(value) in normalized_help, (
                    "live help lacks effective {:s} metadata for {:s}".format(label, cmdline)
                )
        if instance._aliases_:
            assert normalize_help(str(instance._aliases_)) in normalized_help, (
                "live help lacks effective alias metadata for {:s}".format(cmdline)
            )

    settings = []
    for key in sorted(Config.names()):
        info = Config.info(key)
        assert info["description"], "setting lacks help text: {:s}".format(key)
        settings.append([key, repr(info["value"]), info["type"].__name__, info["description"]])
    assert len(settings) == 127
    assert digest(settings) == "62846366af37da7df06cd15b2bf60baeb318a514fffbe72bb9e6cf045123b7df"

    arches = sorted([cls.__name__, list(cls.load_condition)] for cls in runtime.ArchRegistry.all())
    assert len(arches) == 30
    assert len({name for name, _conditions in arches}) == len(arches)
    assert digest(arches) == "e5ec3a537eaa4c3bbb485d340332798c6ceada8d74bdcb59a06e3dc4ae6ae483"
    assert runtime.ArchRegistry.find("HPPA64") is None
    assert runtime.ArchRegistry.find("HPPA32").__name__ == "HPPA"


try:
    main()
except Exception:
    traceback.print_exc()
    gdb.execute("quit 1")

print("UPSTREAM SURFACE PASS: 507 pinned + smm-info, 130 aliases, 127 settings, 30 architectures")
gdb.execute("quit 0")
