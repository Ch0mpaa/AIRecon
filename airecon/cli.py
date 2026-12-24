"""AIRecon command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__, observations, workflow
from .config import load_config
from .engine import Engine, OwnershipError
from .plugins import PortScan, Report, parse_tag_groups
from .scope import ScopeError, load_scope_file
from .targets import parse_targets

# Built-in profiles; config [profiles.<name>] may define more (tags and
# optional exclude_tags, same group syntax as --tags/--exclude-tags).
BUILTIN_PROFILES = {
    "default": {"tags": "default"},
    "aggressive": {"tags": "default,aggressive"},
}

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
    parser.add_argument("--profile", default=None, metavar="NAME",
                        help="Plugin selection profile (built-ins: default, aggressive; "
                             "more may be defined in the config file). Replaces --tags/--exclude-tags")
    parser.add_argument("--force-services", default=None, metavar="SPEC",
                        help='Skip port scanning and scan these services instead, e.g. '
                             '"80:http,443:https,udp/53:domain" (protocol prefix defaults to tcp)')
    parser.add_argument("--scope-file", default=None, metavar="FILE",
                        help="Authorized engagement scope file: one target spec "
                             "(IP, CIDR, IP range, or hostname) per line; every "
                             "target must be inside it")
    parser.add_argument("--target-file", default=None, metavar="FILE",
                        help="File containing additional targets, one per line (# comments)")
    parser.add_argument("--timeout", type=float, default=None, metavar="SECONDS",
                        help="Per-plugin-scan timeout (default: 600; config-overridable)")
    parser.add_argument("--request-budget", type=int, default=None, metavar="N",
                        help="Per-target cap on core-issued HTTP requests "
                             "(0 disables; default from config)")
    parser.add_argument("--target-timeout", type=float, default=None, metavar="SECONDS",
                        help="Overall per-target timeout; 0 disables (default: disabled)")
    parser.add_argument("--socks", default=None, metavar="HOST:PORT",
                        help="Route all recon (TCP connect scan + HTTP plugins) through a "
                             "SOCKS5 proxy for internal pivots, e.g. 127.0.0.1:1080 "
                             "(ligolo-ng/chisel/ssh -D). No root needed; UDP and nmap "
                             "self-disable (cannot traverse SOCKS)")
    parser.add_argument("--proxy", default=None, metavar="URL",
                        help="Explicit proxy URL (socks5h://, socks5://, socks4://, http://); "
                             "overrides --socks")
    parser.add_argument("--resume", action="store_true",
                        help="Incremental mode: reuse plugin runs that completed OK in a prior run against the same output directory, and rebuild engagement context from existing artifacts")
    parser.add_argument("--observe-file", default=None, metavar="FILE",
                        help="Record one external observation from a JSON file "
                             "into <output>/_engagement/observations.jsonl "
                             "(merged into the engagement graph at the next "
                             "run's persist)")
    parser.add_argument("--review-followup", default=None, metavar="ID",
                        help="Record an operator decision against one follow-up queue entry in the output directory's engagement index, then exit (requires --decision)")
    parser.add_argument("--decision", default=None, metavar="TEXT",
                        help="Operator decision recorded with --review-followup")
    parser.add_argument("--note", default="", metavar="TEXT",
                        help="Optional note recorded with --review-followup")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="Verbosity (-v: info, -vv: debug)")
    parser.add_argument("--version", action="version", version=f"airecon {__version__}")
    return parser


def _split(value):
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def _resolve_profile(name, config):
    """Return the profile spec dict for name, or None if unknown."""
    profiles = dict(BUILTIN_PROFILES)
    profiles.update(config.get("profiles", {}) or {})
    return profiles.get(name)


def _parse_force_services(spec):
    """Parse "[PROTO/]PORT:SERVICE,..." into {(protocol, port): name}.

    The protocol prefix defaults to tcp, matching upstream AutoRecon's
    force-services syntax.
    """
    services = {}
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        proto = "tcp"
        if "/" in part.split(":", 1)[0]:
            proto, _, rest = part.partition("/")
            part = rest
        port, sep, name = part.partition(":")
        if (not sep or not name.strip() or not port.isdigit()
                or proto not in ("tcp", "udp")):
            raise ValueError(f"invalid force-services entry {part!r} "
                             "(expected [tcp|udp/]PORT:SERVICE)")
        services[(proto, int(port))] = name.strip()
    return services


def _read_target_file(path):
    """Read targets from file: one per line, # comments and blanks skipped."""
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    return [l.strip() for l in lines if l.strip() and not l.lstrip().startswith("#")]


def _list_plugins(extra_dirs=()):
    """Print every loadable plugin with its type, tags, and description."""
    engine = Engine([], config={})
    count = engine.load_plugins(extra_dirs)
    print(f"{count} plugins available:")
    print()
    def _kind(p):
        if isinstance(p, PortScan):
            return "port scan"
        if isinstance(p, Report):
            return "report"
        return "service scan"

    rows = sorted(
        ((_kind(p), p) for p in engine.plugins),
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
    if args.observe_file is not None:
        engagement_dir = os.path.join(args.output, "_engagement")
        try:
            payload = json.loads(
                Path(args.observe_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"cannot read observation file: {e}")
            return 1
        if not isinstance(payload, dict):
            print("invalid observation: file must contain one JSON object")
            return 1
        try:
            record = observations.record_observation(
                engagement_dir,
                payload.get("source"),
                payload.get("entity"),
                relations=payload.get("relations"),
                note=payload.get("note"),
            )
        except ValueError as e:
            print(f"invalid observation: {e}")
            return 1
        print(f"observation {record['id']} recorded: "
              f"merges into the engagement graph at the next persist")
        return 0
    if args.review_followup is not None:
        if args.decision is None:
            parser.error("--review-followup requires --decision")
        engagement_dir = os.path.join(args.output, "_engagement")
        record = workflow.review_followup(
            engagement_dir, args.review_followup,
            args.decision, args.note)
        if record is None:
            print(f"no follow-up {args.review_followup!r} in "
                  f"{engagement_dir}/")
            return 1
        print(f"follow-up {record['id']} reviewed: {record['decision']}")
        return 0
    if not args.targets and not args.target_file:
        parser.error("the following arguments are required: targets "
                     "(or use --target-file)")
    if args.profile and (args.tags is not None or args.exclude_tags is not None):
        parser.error("--profile cannot be combined with --tags/--exclude-tags")

    level = logging.INFO if args.verbose == 1 else logging.DEBUG if args.verbose >= 2 else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s %(message)s",
    )

    config = load_config(args.config)

    # ---- pivot proxy: route all recon through a SOCKS/HTTP proxy ------
    proxy_url = args.proxy
    if proxy_url is None and args.socks:
        proxy_url = (args.socks if "://" in args.socks
                     else f"socks5h://{args.socks}")
    if proxy_url:
        config.setdefault("net", {})["proxy"] = proxy_url

    # ---- resolve plugin selection ------------------------------------
    if args.profile is not None:
        profile = _resolve_profile(args.profile, config)
        if profile is None:
            parser.error(f"unknown profile {args.profile!r}")
        tags_spec = profile.get("tags")
        exclude_spec = profile.get("exclude_tags")
    else:
        tags_spec = args.tags
        exclude_spec = args.exclude_tags
    target_spec = list(args.targets)
    if args.target_file:
        try:
            target_spec.extend(_read_target_file(args.target_file))
        except OSError as e:
            parser.error(f"cannot read target file: {e}")
    targets = parse_targets(target_spec, results_dir=args.output)

    scope = None
    if args.scope_file:
        try:
            scope = load_scope_file(args.scope_file)
        except ScopeError as e:
            print(f"\n{e}", file=sys.stderr)
            return 1

    try:
        force_services = _parse_force_services(args.force_services)
    except ValueError as e:
        parser.error(str(e))

    print(banner())
    print(f"  airecon {__version__} — AI attack-surface reconnaissance for red teamers")
    print(f"  {len(targets)} target(s) | output: {args.output}/")
    if proxy_url:
        print(f"  pivot: all recon via {proxy_url} "
              "(unprivileged; UDP/nmap disabled)")
    print()

    engine = Engine(
        targets,
        config=config,
        verbosity=args.verbose,
        include_groups=(parse_tag_groups(tags_spec)
                        if tags_spec is not None else None),
        exclude_groups=(parse_tag_groups(exclude_spec)
                        if exclude_spec is not None else None),
        timeout=args.timeout,
        target_timeout=args.target_timeout,
        request_budget=args.request_budget,
        force_services=force_services,
        only_plugins=_split(args.only_plugins),
        results_dir=args.output,
        resume=args.resume,
        scope=scope,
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
    except (OwnershipError, ScopeError) as e:
        print(f"\n{e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
