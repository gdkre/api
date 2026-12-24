# gdk-api

Dual-licensed (`MIT OR Apache-2.0`) Rust bindings for GDK's binary analysis backend (`gdk_backend.dll` / `.so` / `.dylib`) and debugger engine ABI.

Full docs: **[docs.gdk.re](https://docs.gdk.re/api/overview)**

## Dependency

```toml
[dependencies]
# Standalone tool or native host (dynamically loads gdk_backend at runtime)
gdk-api = "0.1"

# Types, contracts, and debugger engine traits only (no backend loader)
gdk-api = { version = "0.1", default-features = false }
```

For native plugins, depend on `gdk-plugin-api` (in `crates/gdk-plugin-api/`), which re-exports core types from `gdk-api`.

## Standalone Analysis (Zero Disk Writes)

```rust,no_run
use gdk_api::{AnalysisOptions, DecompileOptions, Engine, ILTier};

fn main() -> gdk_api::Result<()> {
    let engine = Engine::load_ephemeral()?;
    let license = std::fs::read("license.gdk-license").map_err(|_| gdk_api::Error::Io)?;
    engine.load_license_from_memory(&license)?;

    let mut image = engine.open("example.exe")?;
    image.analyze_with_options(AnalysisOptions::default(), |_, _, _, _| {})?;

    if let Some(entry) = image.summary()?.entry_point {
        let disasm = image.disassemble_function(entry)?;
        let decomp = image.decompile_function(entry, ILTier::PseudoC, &DecompileOptions::default())?;
        println!("entry={:#x} insns={} lines={}", entry, disasm.instruction_count(), decomp.lines().count());
    }
    Ok(())
}
```

## Examples

- `examples/starter-plugin/` — minimal native plugin using `gdk-plugin-api`
- `examples/component-gallery/` — searchable preview of all 52 `Node` widgets
- `examples/navigator-plugin/` — 100k-row `VirtualTable` and dual windows
- `examples/custom-lang-plugin/` — custom pseudocode language and secondary IL tier
- `examples/view-extension/` — inspector section, command palette, opt-in replacement, layout preset
- `examples/agent-plugin/` — declarative AI agent skills, rules, and MCP config
- `examples/debugger_plugin.rs` — custom debugger engine C ABI example

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
