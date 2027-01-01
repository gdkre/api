//! Local plugin manifest validator, capability checker, view/event inspector, and
//! contract/catalog reference generator.
//!
//! Usage:
//!   cargo run -p gdk-plugin-api --example plugin_check -- validate <plugin.json>
//!   cargo run -p gdk-plugin-api --example plugin_check -- keybinds <keybinds.json> <plugin.json>
//!   cargo run -p gdk-plugin-api --example plugin_check -- inspect <output.json>
//!   cargo run -p gdk-plugin-api --example plugin_check -- catalog [--json|--markdown]
//!   cargo run -p gdk-plugin-api --example plugin_check -- contracts [--json]

use std::env;
use std::fs;
use std::process::ExitCode;

use gdk_plugin_api::catalog::component_catalog;
use gdk_plugin_api::manifest::Manifest;
use gdk_plugin_api::tooling::{
    extension_point_map, has_errors, inspect_output, runtime_support_matrix,
    validate_keybinds_json, validate_manifest_detailed,
};
use gdk_plugin_api::widgets::Output;
use serde_json::Value;

fn usage() {
    eprintln!(
        "Usage:
  plugin_check validate <plugin.json>
  plugin_check keybinds <keybinds.json> <plugin.json>
  plugin_check inspect <output.json>
  plugin_check catalog [--json|--markdown]
  plugin_check contracts [--json]"
    );
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON in '{path}': {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::FAILURE;
    }

    match args[0].as_str() {
        "validate" if args.len() == 2 => match read_json::<Manifest>(&args[1]) {
            Ok(manifest) => {
                let diags = validate_manifest_detailed(&manifest);
                if diags.is_empty() {
                    println!(
                        "OK: '{}' ({}) passed all schema & capability checks.",
                        manifest.id, manifest.version
                    );
                    return ExitCode::SUCCESS;
                }
                for d in &diags {
                    println!("{d}");
                }
                if has_errors(&diags) {
                    ExitCode::FAILURE
                } else {
                    println!("OK with {} warning(s).", diags.len());
                    ExitCode::SUCCESS
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "keybinds" if args.len() == 3 => {
            let kb: Value = match read_json(&args[1]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let manifest: Manifest = match read_json(&args[2]) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let diags = validate_keybinds_json(&kb, &manifest);
            if diags.is_empty() {
                println!("OK: keybinds valid for '{}'.", manifest.id);
                return ExitCode::SUCCESS;
            }
            for d in &diags {
                println!("{d}");
            }
            if has_errors(&diags) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        "inspect" if args.len() == 2 => match read_json::<Output>(&args[1]) {
            Ok(output) => {
                let summary = inspect_output(&output);
                println!("{}", serde_json::to_string_pretty(&summary).unwrap());
                if has_errors(&summary.diagnostics) {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "catalog" => {
            let entries = component_catalog();
            if args.get(1).map(String::as_str) == Some("--markdown") {
                println!("| Component ID | Node Kind | Builder | A11y Role | Events |");
                println!("| --- | --- | --- | --- | --- |");
                for e in &entries {
                    println!(
                        "| `{}` | `{}` | `{}` | `{}` | {} |",
                        e.id,
                        e.node_kind,
                        e.builder,
                        e.a11y_role,
                        if e.events.is_empty() {
                            "—".into()
                        } else {
                            e.events.join(", ")
                        }
                    );
                }
            } else {
                println!("{}", serde_json::to_string_pretty(&entries).unwrap());
            }
            ExitCode::SUCCESS
        }
        "contracts" => {
            let payload = serde_json::json!({
                "extensionPoints": extension_point_map(),
                "runtimeSupport": runtime_support_matrix(),
            });
            println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            ExitCode::SUCCESS
        }
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}
