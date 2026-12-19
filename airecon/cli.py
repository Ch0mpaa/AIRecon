"""AIRecon command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from . import __version__
from .config import load_config
from .engine import Engine
from .targets import parse_targets

BANNER = r"""
    _    ____   ______ ____  __  ___
   / \  |  _ \ / _/ /_|___ \|  \/  |
  / _ \ | |_) | |_| |  __) | |\/| |
 / ___ \|  _ <|  _| |_| __/| |  | |
/_/   \_\_| \_\_|  \_\_|___|_|  |_|
"""

EPILOG = """examples:
  airecon 10.10.10.10
  airecon 192.168.50.0/24 --exclude-tags active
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
    parser.add_argument("targets", nargs="+", help="Target(s): IP, CIDR, IP range (a-b), or hostname")
    parser.add_argument("-o", "--output", default="results", help="Output directory (default: %(default)s)")
    parser.add_argument("-c", "--config", default=None, help="Path to a config TOML overriding defaults")
    parser.add_argument("--plugins-dir", action="append", default=[], metavar="DIR",
                        help="Additional directory to load plugins from (repeatable)")
    parser.add_argument("--tags", default=None, metavar="TAGS",
                        help="Comma-separated tags of plugins to include (default: default)")
    parser.add_argument("--exclude-tags", default=None, metavar="TAGS",
                        help="Comma-separated tags of plugins to exclude (e.g. active)")
    parser.add_argument("--only-plugins", default=None, metavar="NAMES",
                        help="Run only these plugins (comma-separated names)")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="Verbosity (-v: info, -vv: debug)")
    parser.add_argument("--version", action="version", version=f"airecon {__version__}")
    return parser


def _split(value):
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    level = logging.INFO if args.verbose == 1 else logging.DEBUG if args.verbose >= 2 else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s %(message)s",
    )

    config = load_config(args.config)
    targets = parse_targets(args.targets, results_dir=args.output)

    print(BANNER)
    print(f"  airecon {__version__} — AI attack-surface reconnaissance for red teamers")
    print(f"  {len(targets)} target(s) | output: {args.output}/")
    print()

    engine = Engine(
        targets,
        config=config,
        verbosity=args.verbose,
        include_tags=_split(args.tags),
        exclude_tags=_split(args.exclude_tags),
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
