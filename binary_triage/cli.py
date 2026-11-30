"""Command line interface."""
import argparse
import sys

from . import __version__
from .analyzer import analyze
from .errors import ParseError
from .loader import DEFAULT_MAX_SIZE, load_sample
from .report import to_console, to_json, to_markdown
from .verdict import SEVERITY_ORDER


def build_parser():
    p = argparse.ArgumentParser(
        prog="binary-triage",
        description="Static triage of ELF and PE files. Reads the file, never executes it.",
    )
    p.add_argument("file", help="path to the binary to analyse")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you have the right to analyse this file (required)")
    p.add_argument("--json", metavar="FILE", help="write the full result as JSON")
    p.add_argument("--markdown", metavar="FILE", help="write a client-ready Markdown report")
    p.add_argument("--min-string-length", type=int, default=6, metavar="N", help="minimum string length (default 6)")
    p.add_argument("--max-strings", type=int, default=200, metavar="N",
                   help="strings kept in JSON/Markdown output (default 200; indicators use all strings)")
    p.add_argument("--all-strings", action="store_true", help="print every kept string on the console")
    p.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE, metavar="BYTES",
                   help="refuse files larger than this (default 256 MiB)")
    p.add_argument("--fail-on", choices=["stripped", "packed", "suspicious"],
                   help="exit with status 1 if the verdict is this or worse (for CI)")
    p.add_argument("--quiet", action="store_true", help="no console report")
    p.add_argument("--version", action="version", version="binary-triage " + __version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not args.authorized:
        sys.stderr.write("binary-triage: refusing to run without --authorized.\n"
                         "Only analyse files you own or have the right to analyse.\n")
        return 2
    try:
        data = load_sample(args.file, args.max_size)
        result = analyze(data, args.file, args.min_string_length, args.max_strings)
    except ParseError as exc:
        sys.stderr.write("binary-triage: %s\n" % exc)
        return 2
    if not args.quiet:
        sys.stdout.write(to_console(result, all_strings=args.all_strings))
    try:
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(to_json(result) + "\n")
        if args.markdown:
            with open(args.markdown, "w", encoding="utf-8") as fh:
                fh.write(to_markdown(result))
    except OSError as exc:
        sys.stderr.write("binary-triage: cannot write %s: %s\n" % (exc.filename, exc.strerror or exc))
        return 2
    if args.fail_on and SEVERITY_ORDER[result["verdict"]["label"]] >= SEVERITY_ORDER[args.fail_on]:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
