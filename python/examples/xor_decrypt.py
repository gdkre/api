"""Decode XOR-obfuscated bytes in a binary or live session."""

import argparse

import gdk


def main() -> None:
    """Read bytes, XOR them with the key, and emit the result."""
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?")
    parser.add_argument("--session")
    parser.add_argument("--address", required=True)
    parser.add_argument("--length", type=int, required=True)
    parser.add_argument(
        "--key", type=lambda value: int(value, 0), required=True
    )
    args = parser.parse_args()
    session = (
        gdk.connect(args.session)
        if args.binary is None
        else gdk.open(args.binary)
    )
    with session:
        encoded = session.read(args.address, args.length)
    decoded = bytes(byte ^ args.key for byte in encoded)
    gdk.emit_result({"decoded_hex": decoded.hex()})


if __name__ == "__main__":
    main()
