"""Small, repeatable SDK micro-benchmarks (not correctness tests)."""

from __future__ import annotations

import argparse
import gc
import os
import time
from pathlib import Path


def elapsed_ms(start: float) -> float:
    """Convert a ``perf_counter`` start time to elapsed milliseconds."""
    return (time.perf_counter() - start) * 1000


def main() -> None:
    """Run the cold-import, function-filter, and live-transaction benchmarks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Binary to analyze directly")
    parser.add_argument(
        "--addr", help="Loopback IPC address for a live session"
    )
    parser.add_argument("--token", help="Loopback IPC token for a live session")
    args = parser.parse_args()
    if (args.addr is None) != (args.token is None):
        parser.error("--addr and --token must be supplied together")
    gc.disable()
    try:
        start = time.perf_counter()
        import gdk

        print(f"import gdk: {elapsed_ms(start):.2f} ms (budget: 20 ms)")
        with gdk.open(args.binary, mode="fast") as session:
            start = time.perf_counter()
            view = session.functions.search("")
            print(
                f"filter {len(view):,} functions: "
                f"{elapsed_ms(start):.2f} ms (budget: 15 ms)"
            )
        env_addr = os.environ.get("GDK_IPC_ADDR")
        env_token = os.environ.get("GDK_IPC_TOKEN")
        if args.addr is None and not (env_addr and env_token):
            print("500-edit transaction commit: skipped (no live session)")
            return
        if args.addr is not None and args.token is not None:
            session_manager = gdk.connect(addr=args.addr, token=args.token)
        else:
            session_manager = gdk.connect()
        with session_manager as session:
            functions = session.functions
            target = functions[0] if len(functions) else 0
            start = time.perf_counter()
            with session.transaction("Benchmark") as transaction:
                for index in range(500):
                    transaction.comment(target, f"example-{index}")
            print(
                f"500-edit transaction commit: {elapsed_ms(start):.2f} ms "
                "(budget: 100 ms)"
            )
    finally:
        gc.enable()


if __name__ == "__main__":
    main()
