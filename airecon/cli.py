"""AIRecon command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys

from . import __version__
from .config import load_config
from .engine import Engine
from .plugins import PortScan, ServiceScan, parse_tag_groups
from .targets import parse_targets

BANNER_LINES = (
    r"    _    ____   ______ ____  __  ___",
    r"   / \  |  _ \ / _/ /_|___ \|  \/  |",
    r"  / _ \ | |_) | |_| |  __/ | |\/| |",
    r" / ___ \|  _ <|  _| |_| __/| |  | |",
    r"/_/   \_\_| \_\_|  \_\_|___|_|  |_|",
)

# 256-color purple ramp: deep indigo -> violet -> electric magenta.
_PURPLE_RAMP = (52, 53, 90, 91, 129, 135, 165, 170, 201, 207)


def _ansi_enabled():
    """True only for an interactive terminal that can render ANSI colors."""
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":  # enable VT processing on legacy Windows consoles
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                return False
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            return False
    return True


def _gradient_line(text, row, rows):
    """Render one banner line as a diagonal purple gradient."""
    width = max(len(text), 1)
    out = []
    for col, ch in enumerate(text):
        if ch == " ":
            out.append(ch)
            continue
        t = ((col / width) + (row / rows)) / 2
        idx = min(int(t * (len(_PURPLE_RAMP) - 1)), len(_PURPLE_RAMP) - 1)
        out.append(f"\x1b[1;38;5;{_PURPLE_RAMP[idx]}m{ch}")
    return "".join(out) + "\x1b[0m"


def banner():
    if not _ansi_enabled():
        return "\n".join(BANNER_LINES)
    rows = len(BANNER_LINES)
    return "\n".join(
        _gradient_line(line, row, rows) for row, line in enumerate(BANNER_LINES)
    )

EPILOG = """examples:
  airecon 10.10.10.10
  airecon 192.168.50.0/24 --exclude-tags active
  airecon 10.10.10.10 --tags "default+portscan"
  airecon chat01.megacorpai.com --only-plugins "AI Health Endpoints,MCP Enumerate"
"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="airecon",
        description="Multi-threaded network reconnaissance with automated AI/LLM "
                    "attack-surface enumeration. Built for the OSAI exam.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("targets", nargs="*", help="Target(s): IP, CIDR, IP range (a-b), or hostname")
    parser.add_argument("-o", "--output", default="results", help="Output directory (default: %(default)s)")
    parser.add_argument("-c", "--config", default=None, help="Path to a config TOML overriding defaults")
    parser.add_argument("--plugins-dir", action="append", default=[], metavar="DIR",
                        help="Additional directory to load plugins from (repeatable)")
    parser.add_argument("--tags", default=None, metavar="TAGS",
                        help="Tag groups selecting plugins to include: '+'-joined tags in a group "
                             "must all be present, comma-separated groups are alternatives "
                             "(default: default)")
    parser.add_argument("--exclude-tags", default=None, metavar="TAGS",
                        help="Tag groups selecting plugins to exclude (same grouping syntax)")
    parser.add_argument("-l", "--list-plugins", action="store_true",
                        help="List all available plugins with their tags and exit")
    parser.add_argument("--only-plugins", default=None, metavar="NAMES",
                        help="Run only these plugins (comma-separated names)")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="Verbosity (-v: info, -vv: debug)")
    parser.add_argument("--version", action="version", version=f"airecon {__version__}")
    return parser


def _split(value):
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def _list_plugins(extra_dirs=()):
    """Print every loadable plugin with its type, tags, and description."""
    engine = Engine([], config={})
    count = engine.load_plugins(extra_dirs)
    print(f"{count} plugins available:")
    print()
    rows = sorted(
        (("port scan" if isinstance(p, PortScan) else "service scan", p)
         for p in engine.plugins),
        key=lambda row: (row[0], row[1].name.lower()),
    )
    for kind, plugin in rows:
        tags = ",".join(plugin.tags) if plugin.tags else "-"
        print(f"[{kind}] {plugin.name}  (tags: {tags})")
        if plugin.description:
            print(f"    {plugin.description}")
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_plugins:
        return _list_plugins(args.plugins_dir)
    if not args.targets:
        parser.error("the following arguments are required: targets")

    level = logging.INFO if args.verbose == 1 else logging.DEBUG if args.verbose >= 2 else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s %(message)s",
    )

    config = load_config(args.config)
    targets = parse_targets(args.targets, results_dir=args.output)

    print(banner())
    print(f"  airecon {__version__} — AI attack-surface reconnaissance for red teamers")
    print(f"  {len(targets)} target(s) | output: {args.output}/")
    print()

    engine = Engine(
        targets,
        config=config,
        verbosity=args.verbose,
        include_groups=(parse_tag_groups(args.tags)
                        if args.tags is not None else None),
        exclude_groups=(parse_tag_groups(args.exclude_tags)
                        if args.exclude_tags is not None else None),
        only_plugins=_split(args.only_plugins),
        results_dir=args.output,
    )
    count = engine.load_plugins(args.plugins_dir)
    print(f"  Loaded {count} plugins.")
    selected = len(engine.selected_plugins())
    print(f"  {selected} plugins selected for this run.")
    print()
    print("  NOTE: AIRecon performs reconnaissance only. Findings map to the OWASP")
    print("  LLM Top 10, MITRE ATLAS, and the NVIDIA AI Kill Chain; suggested manual")
    print("  follow-up commands are included in each report.")
    print()

    try:
        asyncio.run(engine.run())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
