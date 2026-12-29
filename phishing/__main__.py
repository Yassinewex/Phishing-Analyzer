"""Command line: python -m phishing <command>."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import export
from .analysis import Analysis, analyse


def show(a: Analysis) -> None:
    print(f"{a.label.upper()}  {a.score}/100   “{a.mail.subject}”  from {a.mail.sender}")
    for f in a.findings:
        print(f"  +{f.points:<3} {f.title}")
        for e in f.evidence[:3]:
            print(f"       {e}")
    print(f"\n{a.advice}")


def check(args) -> int:
    worst = 0
    for n, name in enumerate(args.files):
        a = analyse(Path(name).read_bytes())
        if args.dkim:
            from .dkim_check import verify
            verify(a)
        worst = max(worst, {"clear": 0, "suspicious": 1, "phishing": 2}[a.verdict])
        if args.json:
            print(export.to_json(a), end="")
        else:
            print("" if n == 0 else "\n" + "-" * 70)
            show(a)
        if args.report:
            from .web import report
            _save(Path(args.report) / f"{a.case}.html", report(a), args.json)
        if args.sigma:
            rules = export.to_sigma(a)
            if rules:
                _save(Path(args.sigma) / f"phishing_{a.case}.yml", rules, args.json)
        if args.soc:
            token = os.environ.get("SOC_TOKEN") or sys.exit("Put your SOC token in the SOC_TOKEN environment variable.")
            print(f"Alert {export.send_to_soc(a, args.soc, token)} created in {args.soc}", file=sys.stderr)
    return worst if args.exit_code else 0


def _save(path: Path, text: str, quiet: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(f"Saved: {path}", file=sys.stderr if quiet else sys.stdout)


def web(args) -> int:
    from .web import create_app
    print(f"Open http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    create_app().run("127.0.0.1", args.port)
    return 0


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="phishing", description="Explain why an email is, or is not, phishing.")
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("check", help="Analyse one or more .eml files")
    c.add_argument("files", nargs="+")
    c.add_argument("--json", action="store_true", help="print the full result in JSON")
    c.add_argument("--report", metavar="FOLDER", help="save an HTML report for each email")
    c.add_argument("--sigma", metavar="FOLDER", help="save Sigma rules for Detection-Lab or your SIEM")
    c.add_argument("--soc", metavar="URL", help="create an alert in the SOC platform")
    c.add_argument("--dkim", action="store_true", help="check the DKIM signature again now (asks the DNS)")
    c.add_argument("--exit-code", action="store_true", help="return 1 if suspicious, 2 if phishing (for scripts)")
    c.set_defaults(run_command=check)
    w = commands.add_parser("web", help="Open the web page on this computer")
    w.add_argument("--port", type=int, default=8025)
    w.set_defaults(run_command=web)
    args = parser.parse_args(argv)
    try:
        return args.run_command(args)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
