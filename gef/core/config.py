"""GEF configuration (Layer 0). Holds __gef_config__ / __gef_config_orig__.

These are class attributes mutated in place (dict assignment), so importing
the class by name is safe across modules.
"""
import configparser

from gef.core.cache import Cache


class Config:
    """Manage gef configurations. Most configs are tied to specific commands.
    They are defined in the form `command_name.config_name`.
    Internally it is stored as a triple (value, type, description)."""

    __gef_config__ = {} # keep gef configs
    __gef_config_orig__ = {} # for debugging

    @staticmethod
    @Cache.cache_until_next
    def get_gef_setting(name):
        """Read global gef settings. Return None if not found."""
        setting = Config.__gef_config__.get(name, None)
        if setting is None:
            return None # A valid config can never return None, but False, 0 or ""
        return setting[0]

    @staticmethod
    def add(name, value, description=""):
        Config.__gef_config__[name] = [value, type(value), description]
        Cache.reset_gef_caches()
        return

    @staticmethod
    def info(name):
        setting = Config.__gef_config__.get(name)
        if setting is None:
            return None
        original = Config.__gef_config_orig__.get(name, setting)
        return {"value": setting[0], "type": setting[1], "description": setting[2], "original": original[0]}

    @staticmethod
    def names(prefix=""):
        return [name for name in Config.__gef_config__ if name.startswith(prefix)]

    @staticmethod
    def set(name, value, _type=None, _desc=None, *, reset_all=False):
        Config.set_gef_setting(name, value, _type, _desc)
        return

    @staticmethod
    @Cache.cache_until_next
    def get(name):
        """Read global gef settings. Return None if not found."""
        return Config.get_gef_setting(name)

    @staticmethod
    def set_gef_setting(name, value, _type=None, _desc=None):
        """Set global gef settings.
        Raise ValueError if `name` doesn't exist and `type` and `desc` are not provided."""
        Cache.reset_gef_caches()

        if name not in Config.__gef_config__:
            # create new setting
            if _type is None or _desc is None:
                raise ValueError("Setting '{}' is undefined, need to provide type and description".format(name))
            Config.__gef_config__[name] = [_type(value), _type, _desc]
            return

        # set existing setting
        func = Config.__gef_config__[name][1]
        Config.__gef_config__[name][0] = func(value)
        return

    @staticmethod
    def save(filepath):
        cfg = configparser.RawConfigParser()
        cfg.optionxform = str # noqa: V101
        old_sect = None

        for key in sorted(Config.__gef_config__):
            sect, optname = key.split(".", 1)
            value = Config.__gef_config__[key][0]
            if old_sect != sect:
                cfg.add_section(sect)
                old_sect = sect
            cfg.set(sect, optname, value)

        cfg.add_section("user-defined-aliases")
        cfg.add_section("user-defined-aliases.repeat")
        from gef.core import runtime
        for alias in runtime.alias_instances.values():
            if alias._pre_defined_:
                continue
            cfg.set("user-defined-aliases", alias._alias_, alias._command_)
            cfg.set("user-defined-aliases.repeat", alias._alias_, str(alias._repeat_))

        with open(filepath, "w") as fd:
            cfg.write(fd)
        return

    @staticmethod
    def load(filepath):
        cfg = configparser.RawConfigParser()
        cfg.optionxform = str # noqa: V101
        cfg.read(filepath)

        if cfg.has_section("user-defined-aliases"):
            for key in cfg.options("user-defined-aliases"):
                cfg.getboolean("user-defined-aliases.repeat", key, fallback=False)

        for section in cfg.sections():
            if section == "user-defined-aliases.repeat":
                continue

            if section == "user-defined-aliases":
                # Commands are a higher layer, so keep this runtime-only dependency local.
                from gef.commands.base import GefAlias
                for key in cfg.options(section):
                    repeat = cfg.getboolean("user-defined-aliases.repeat", key, fallback=False)
                    GefAlias(key, cfg.get("user-defined-aliases", key), force_repeat=repeat)
                continue

            for optname in cfg.options(section):
                key = "{:s}.{:s}".format(section, optname.lower())
                if key not in Config.__gef_config__:
                    from gef.core.color import Color, err
                    err("Config '{:s}' is no longer in use, skipping...".format(Color.boldify(key)))
                    continue

                Type = Config.__gef_config__[key][1]
                new_value = cfg.get(section, optname)
                try:
                    if Type is bool:
                        if new_value == "True":
                            new_value = True
                        elif new_value == "False":
                            new_value = False
                        else:
                            raise ValueError
                    else:
                        new_value = Type(new_value)
                    if key == "context_stack.nb_lines" and new_value < 0:
                        raise ValueError
                except ValueError:
                    from gef.core.color import Color, err
                    err("Config '{:s}' has bad value, skipping...".format(Color.boldify(key)))
                    continue

                Config.__gef_config__[key][0] = new_value

        Cache.reset_gef_caches(all=True)
        return
