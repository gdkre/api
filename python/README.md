# GDK Python SDK

Install `gdkre` and import `gdk`:

```bash
pip install gdkre
```

The package has no runtime Python dependencies. Its PyO3 extension uses the
stable `abi3-py39` ABI, so one wheel per platform and architecture supports
Python 3.9 and later.

## Open a binary

```python
import gdk

with gdk.open("example.exe", mode="balanced", pdb=None, analyze=True) as session:
    print(session.info().to_dict())
    for function in session.functions.search("main"):
        print(function.name, hex(function.address))
        print(function.decompile(tier="c").to_dict())
    print(session.read(session.functions[0], 16))
    print(session.find_bytes("48 8b ?? ??"))
```

`gdk.from_bytes(data)` opens an in-memory binary. Direct sessions use the
installed GDK engine; an engine and valid license are required.

## Attach to a live session

```python
with gdk.connect() as session:  # Uses GDK_IPC_ADDR/GDK_IPC_TOKEN when present.
    session.ui.goto("main")
    session.log.info("Script started")

# Otherwise discover Desktop and headless daemon sessions.
for descriptor in gdk.sessions():
    print(descriptor.to_dict())
with gdk.connect("desktop") as session:
    print(len(session.functions))
```

Discovery accepts a session ID, alias, or `"desktop"`. An unambiguous live
session is selected when no target is given. Explicit `addr` and `token` must
be supplied together and must identify a loopback endpoint.

## Views and analysis

Function, section, string, symbol, type, and bookmark views support indexing,
slicing, iteration, membership, `.at(va)`, and `.search(query)`. Direct-mode
function, section, string, symbol, import, and export views retain the native
flat slabs and allocate Python objects only when accessed. IPC views retain a
Rust-owned snapshot.

Targets accept an integer VA, `"0x..."`, a name, or a model with an address.
Models provide `to_dict()` and `to_json()`. Memory readers use little-endian
integers; `ptr()` follows the image bitness. `find_bytes()` scans mapped file
contents with `??` wildcards. `patch()` and `assemble()` require native support
for the operation.

## Atomic live-session edits

```python
with gdk.connect() as session:
    with session.transaction("Annotate entry") as transaction:
        transaction.rename("main", "entry")
        transaction.comment("entry", "Program entry")
        transaction.bookmark("entry", "entry")
```

A transaction is single-use. It sends one atomic Desktop request; an exception
in the `with` block discards the batch. The headless daemon and direct backend
do not currently expose an equivalent atomic operation, so they raise
`GdkError` with code `unsupported` instead of issuing partial edits.

## Tools and structured output

`session.tools()` and `session.call_tool(name, **json_arguments)` dispatch
through the session's engine and return the tool result directly. Direct and
live Desktop sessions expose the same snake_case tool metadata. `gdk.emit_event()`
and `gdk.emit_result()` write framed JSON events separately from normal script
output. `@gdk.script()` marks a session entry point with metadata without
changing its call signature.

## Current capability boundaries

- Standalone `.gdkp` project loading is not implemented; `open_project()` raises
  `unsupported`.
- Direct mode does not expose Desktop UI, session logging, bookmarks, or a
  standalone type registry.
- CFG blocks and edges are available in direct mode; the current IPC disassembly
  protocol does not return them.
- IPC reads are limited to 16 MiB per call. String reads are UTF-8 and UTF-16LE.
- Native operations release the GIL. Native loops and IPC polling check Python
  signals; a native engine operation that never returns cannot be interrupted
  by the client alone.

## Development

```bash
maturin develop --release
pytest tests -q
ruff check python tests examples benchmarks
ruff format --check python tests examples benchmarks
mypy python/gdk tests examples benchmarks
pyright python/gdk tests examples benchmarks
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
```

The cross-platform workflow builds `abi3` wheels and runs tests on Python 3.9,
3.14, and 3.15. The analysis examples accept either a binary path or a live
session; the transaction example targets a writable live Desktop session.

`benchmarks/micro.py <binary>` measures a cold `import gdk` and function
filtering. Pass `--addr` and `--token`, or set `GDK_IPC_ADDR` and
`GDK_IPC_TOKEN`, to also measure a 500-edit live transaction commit.
