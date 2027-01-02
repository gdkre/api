"""Batch-decompile functions and write a JSON report."""

import argparse
import json
from pathlib import Path

import gdk


def main() -> None:
    """Decompile functions and write the JSON report."""
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?")
    parser.add_argument("--session")
    parser.add_argument("--tier", default="c")
    parser.add_argument(
        "--output", type=Path, default=Path("decompilation.json")
    )
    args = parser.parse_args()
    session = (
        gdk.connect(args.session)
        if args.binary is None
        else gdk.open(args.binary)
    )
    with session:
        functions = list(session.functions)
        results = session.decompile_many(functions, args.tier)
    args.output.write_text(
        json.dumps([result.to_dict() for result in results], indent=2)
    )


if __name__ == "__main__":
    main()
