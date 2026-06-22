import argparse
import sys
import yaml

from .analyser import StraceAnalyser


def load_config(path: str | None) -> dict:
    if path:
        with open(path) as f:
            return yaml.safe_load(f) or {}
    return {}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="strace-analyser",
        description="Parse strace logs, detect anomalies, trigger alerts.",
    )
    p.add_argument("input", nargs="?", default="-",
                    help="Path to strace log (default: stdin)")
    p.add_argument("-c", "--config", default=None,
                    help="Path to YAML config file")
    p.add_argument("-o", "--output", choices=["console", "json", "quiet"], default="console",
                    help="Output format (default: console)")
    p.add_argument("--rules", action="append", default=None,
                    help="Enable a specific rule (may be repeated)")
    p.add_argument("--rules-dir", default=None,
                    help="Directory with custom .rules DSL files")
    p.add_argument("--threshold", type=float, default=None,
                    help="Slow-call threshold in milliseconds")
    p.add_argument("--watch", "-w", action="store_true",
                    help="Tail mode — follow file like tail -f")
    p.add_argument("--summary", action="store_true",
                    help="Print summary after processing")
    return p


def main(argv: list[str] | None = None):
    parser = build_parser()
    args = parser.parse_args(argv)

    config = load_config(args.config)

    if args.rules:
        config.setdefault("rules", {})
        for r in list(config["rules"].keys()):
            if r not in args.rules:
                config["rules"][r] = {"enabled": False}
        for r in args.rules:
            config["rules"].setdefault(r, {})["enabled"] = True
        builtin_names = [
            "failed_syscalls", "permission_errors", "slow_syscalls",
            "network_anomalies", "resource_leaks", "suspicious_file_access",
            "unusual_sequences", "rapid_failures",
        ]
        for name in builtin_names:
            if name not in args.rules:
                config["rules"].setdefault(name, {})["enabled"] = False

    if args.threshold is not None:
        config.setdefault("rules", {}).setdefault("slow_syscalls", {})["threshold_ms"] = args.threshold

    if args.output == "quiet":
        config.setdefault("alerts", {}).setdefault("console", {})["enabled"] = False

    if args.output == "json":
        config.setdefault("alerts", {}).setdefault("jsonl", {})["enabled"] = True
        config.setdefault("alerts", {}).setdefault("console", {})["enabled"] = False

    analyser = StraceAnalyser(config, custom_rules_dir=args.rules_dir)

    if args.input == "-":
        analyser.analyse_lines(sys.stdin)
    else:
        analyser.analyse_file(args.input, watch=args.watch)

    if args.summary:
        print(analyser.summary(), file=sys.stderr)

    if analyser.alerts.total_alerts > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
