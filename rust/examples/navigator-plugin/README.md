# Example Navigator (`example.navigator`)

Complete standalone navigator plugin demonstrating:
- Large virtualized table (100,000 logical rows served in bounded slices via `on_data_range`)
- Resizable, pinnable, sortable columns (`VirtualColumnSpec`)
- Custom cell tones, row tones, and depth indentation
- Search filtering and instant reset
- Synchronized Inspector and CodeView detail panel
- Row context menu actions (navigate, copy address, bookmark, clear bookmarks)
- Keyboard shortcuts (`keybinds.json` + manifest `commands`)
- Typed plugin settings (`pageSize`, `showThunks`)
- Theme integration (`ctx.theme`)
- Two independent windows (`navigator-main` + `navigator-detail` with `region: "window"`) sharing only bookmark session state

## Build & Test

```sh
cargo test
cargo build --release
```
