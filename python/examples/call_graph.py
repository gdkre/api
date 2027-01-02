"""Export a call graph as JSON, usable with a binary or a live session."""

import argparse
import json

import gdk


def main() -> None:
    """Emit and print the call graph as JSON."""
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?")
    parser.add_argument("--session", help="Live session ID or alias")
    args = parser.parse_args()
    session = (
        gdk.connect(args.session)
        if args.binary is None
        else gdk.open(args.binary)
    )
    with session:
        graph = {
            function.name: [str(edge["target"]) for edge in function.callees()]
            for function in session.functions
        }
    gdk.emit_result(graph)
    print(json.dumps(graph, indent=2))


if __name__ == "__main__":
    main()
