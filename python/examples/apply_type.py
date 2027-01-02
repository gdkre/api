"""Apply a type and annotate its uses in one atomic live-session transaction."""

import sys

import gdk


def main() -> None:
    """Apply a C type and comment in one live-session transaction."""
    if len(sys.argv) != 3:
        raise SystemExit(
            "Usage: python apply_type.py <address-or-name> <C-type>"
        )
    target, c_type = sys.argv[1:]
    with (
        gdk.connect() as session,
        session.transaction("Apply a structure") as transaction,
    ):
        transaction.apply_type(target, c_type)
        transaction.comment(target, f"Applied {c_type}")


if __name__ == "__main__":
    main()
