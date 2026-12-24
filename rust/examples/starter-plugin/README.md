# Example Starter Plugin (`example.starter`)

Minimal standalone GDK native plugin built using only the public `gdk-plugin-api` crate — no private GPUI imports, no desktop source patches, no reserved plugin IDs, and no internal registry edits.

## Build & Test

```sh
cargo test
cargo build --release
```

Copy `plugin.json`, `keybinds.json`, and `target/release/example_starter_plugin.dll` (or `.so` / `.dylib`) into `<GDK_DATA_DIR>/plugins/example.starter/` and restart or reload plugins in GDK.
