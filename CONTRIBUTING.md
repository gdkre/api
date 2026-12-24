# Contributing to GDK API

Thanks for contributing to `gdk-api` and `gdk-plugin-api`.

## Prerequisites

- **Rust** (Edition 2024 / stable toolchain via [rustup](https://rustup.rs))

## Guidelines

- Follow [Google's Rust Style Guide](https://google.github.io/styleguide/rustguide.html) for Rust formatting and style.
- Keep `gdk_backend.h` and ABI v2 additive and backwards-compatible.
- Use `example.*` and `example.com` for placeholder plugin IDs, organizations, and emails in tests and examples.
- Keep commits and pull requests focused on a single change with clear, concise descriptions.
- Format commit subjects as `<module>: <verb> <summary>` in lowercase imperative form (for example, `ci: fix license-check manifest path` or `ffi: add symbol lookup binding`), using a module prefix such as `api`, `plugin-api`, `ffi`, `contracts`, `examples`, `ci`, `docs`, or `deps`.
- Do not commit temporary files, build artifacts, or credentials (use `tmp/` locally if needed, only `tmp/.gitkeep` stays tracked).

## Building & Testing

Run checks from the repository root:

```sh
# Core crate + contract schemas
cargo test --manifest-path rust/Cargo.toml --no-default-features --features cloud

# Plugin UI SDK + reference contracts
cargo test --manifest-path rust/Cargo.toml -p gdk-plugin-api

# Validate a plugin manifest locally
cargo run --manifest-path rust/Cargo.toml -p gdk-plugin-api --example plugin_check -- validate rust/examples/starter-plugin/plugin.json
```

For standalone example verification and contract schema regeneration commands, see [Example Plugins](https://docs.gdk.re/plugins/examples) and [Contracts & Runtime Support](https://docs.gdk.re/plugins/runtime-support-and-contracts).

## FFI & C Headers

All FFI declarations and C headers are **hand-maintained** (there is no `bindgen`/`cbindgen` code generation step, `rust/build.rs` only emits the optional `link-time` library search path):

- Backend ABI v2: `rust/src/ffi.rs`, `rust/src/loader.rs` (`BackendVTable` dynamic + `link-time`), and `rust/include/gdk_backend.h`
- Debugger Engine ABI v1: `rust/src/debugger/ffi.rs` and `rust/include/gdk_debugger_engine.h`

Keep ABI changes additive and backwards-compatible, and update the Rust FFI declarations, `loader.rs`, and matching C header together.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed under the [Apache License, Version 2.0](LICENSE-APACHE) and the
[MIT License](LICENSE-MIT), without any additional terms or conditions.
