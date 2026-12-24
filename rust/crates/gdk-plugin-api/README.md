# gdk-plugin-api

Dual-licensed (`MIT OR Apache-2.0`) native plugin SDK for [GDK](https://gdk.re).

Build declarative UI plugins, custom languages and IL lifters, debugger engines, and analysis extensions with zero GPUI or internal host dependencies.

Full docs: **[docs.gdk.re/plugins/build-your-first-plugin](https://docs.gdk.re/plugins/build-your-first-plugin)**

## Usage

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
gdk-plugin-api = "0.1"
```

`gdk-plugin-api` re-exports core types from `gdk-api`, provides declarative widget builders (`ui::*`), manifest validation (`tooling`), and capability-checked `HostServices`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
