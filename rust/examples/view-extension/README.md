# Example View Extension (`example.view-extension`)

Demonstrates extending GDK's workspace non-destructively:
- Dissector inspector section (`dissectorInspector`)
- Unified Command Palette command (`commandPalette` + `keybinds.json`)
- Contextual Agents reference (`agentsContextSource`)
- Opt-in replacement navigator (`sideTool`, `PlacementOp::Replace { target: "navigator.symbols" }`) with missing-data handling and clean built-in recovery on disable/dispose
- Workspace layout preset (`layout.json`) using the default theme

## Build & Test

```sh
cargo test
cargo build --release
```
