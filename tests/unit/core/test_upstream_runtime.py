import sys
import types

from gef.core.cache import Cache
from gef.core.color import Color, titlify
from gef.core.config import Config
from gef.core.display import ProgressBar


def test_flush_gdb_dcache_toggles_code_cache_on_legacy_gdb(monkeypatch):
    calls = []
    fake_gdb = types.SimpleNamespace(
        VERSION="10.2",
        parameter=lambda name: True,
        execute=lambda command, to_string=False: calls.append((command, to_string)),
    )
    monkeypatch.setitem(sys.modules, "gdb", fake_gdb)

    Cache.flush_gdb_dcache()

    assert calls == [("set code-cache off", True), ("set code-cache on", True)]


def test_colorify_force_and_combines_sgr_attributes(monkeypatch):
    monkeypatch.setattr(Color, "cached_disabled", True)
    Color.cached_escapes.clear()

    assert Color.colorify("value", "bold red", force=True) == "\x1b[1;31mvalue\x1b[0m"


def test_config_load_restores_typed_values_and_invalidates_cached_reads(tmp_path):
    name = "upstream-runtime.enabled"
    Config.add(name, False, "test setting")
    assert Config.get(name) is False
    path = tmp_path / "gef.rc"
    path.write_text("[upstream-runtime]\nenabled = True\n")

    Config.load(str(path))

    assert Config.get(name) is True


def test_titlify_accepts_explicit_width(monkeypatch):
    monkeypatch.setattr(Color, "cached_disabled", True)

    assert titlify("title", color="", msg_color="", cols=11) == "-- title --"


def test_progress_bar_block_table_is_source_tool_safe():
    assert ProgressBar.BLOCKS.encode() == (
        b" \xe2\x96\x8f\xe2\x96\x8e\xe2\x96\x8d\xe2\x96\x8c"
        b"\xe2\x96\x8b\xe2\x96\x8a\xe2\x96\x89\xe2\x96\x88"
    )
