//! Contract regression checks verifying checked-in JSON schemas and compatibility fixtures.

use crate::debugger::{
    DebugCommand, DebugEvent, DebugInspectionTypes, EngineMetadata, SessionSnapshot, TargetConfig,
};
use crate::{Error, Request};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fs;
use std::path::Path;

fn contract_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("Rust crate has an SDK parent")
}

#[test]
fn schemas_match_rust_types() {
    let schemas = [
        ("product/v1/request", schemars::schema_for!(Request)),
        (
            "product/v1/response",
            schemars::schema_for!(crate::Result<Value>),
        ),
        (
            "product/v1/ready",
            schemars::schema_for!(crate::headless::Ready),
        ),
        (
            "debugger/v1/engine-metadata",
            schemars::schema_for!(EngineMetadata),
        ),
        (
            "debugger/v1/target-config",
            schemars::schema_for!(TargetConfig),
        ),
        (
            "debugger/v1/session-snapshot",
            schemars::schema_for!(SessionSnapshot),
        ),
        ("debugger/v1/debug-event", schemars::schema_for!(DebugEvent)),
        (
            "debugger/v1/debug-command",
            schemars::schema_for!(DebugCommand),
        ),
        (
            "debugger/v1/inspection",
            schemars::schema_for!(DebugInspectionTypes),
        ),
    ];
    for (name, schema) in schemas {
        let path = contract_root().join(format!("contracts/{name}.schema.json"));
        let expected = serde_json::to_value(schema).expect("Schema is JSON");
        if std::env::var_os("GDK_UPDATE_CONTRACTS").is_some() {
            fs::create_dir_all(path.parent().expect("Schema has a directory"))
                .expect("Create schema directory");
            let text = serde_json::to_string_pretty(&expected).expect("Serialize schema");
            fs::write(&path, text + "\n").expect("Write schema");
        }
        let actual: Value = serde_json::from_slice(&fs::read(&path).expect("Read schema"))
            .expect("Parse checked-in schema");
        assert_eq!(actual, expected, "Schema drift: {name}");
    }
}

fn decode<T: DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).expect("Fixture decodes into contract")
}

fn roundtrip<T: DeserializeOwned + Serialize>(value: &Value) {
    assert_eq!(
        serde_json::to_value(decode::<T>(value)).expect("Serialize fixture"),
        *value,
        "Wire representation changed"
    );
}

#[test]
fn compatibility_fixtures() {
    let path = contract_root().join("contracts/fixtures/compatibility.json");
    let fixtures: Value =
        serde_json::from_slice(&fs::read(path).expect("Read fixtures")).expect("Parse fixtures");
    for fixture in fixtures.as_array().expect("Fixture array") {
        let value = &fixture["value"];
        let valid = fixture["valid"].as_bool().expect("Fixture validity");
        let result = match fixture["contract"].as_str().expect("Contract name") {
            "product/v1/request" => serde_json::from_value::<Request>(value.clone())
                .map_err(|_| Error::InvalidRequest)
                .and_then(|request| request.validate()),
            "product/v1/response" => {
                roundtrip::<crate::Result<Value>>(value);
                Ok(())
            }
            "product/v1/ready" => {
                roundtrip::<crate::headless::Ready>(value);
                Ok(())
            }
            "plugin/v1/manifest" | "plugin/v1/invocation" | "plugin/v1/output" => Ok(()),
            "debugger/v1/engine-metadata" => {
                roundtrip::<EngineMetadata>(value);
                Ok(())
            }
            "debugger/v1/target-config" => {
                roundtrip::<TargetConfig>(value);
                Ok(())
            }
            "debugger/v1/session-snapshot" => {
                roundtrip::<SessionSnapshot>(value);
                Ok(())
            }
            "debugger/v1/debug-event" => {
                roundtrip::<DebugEvent>(value);
                Ok(())
            }
            "debugger/v1/debug-command" => {
                roundtrip::<DebugCommand>(value);
                Ok(())
            }
            "debugger/v1/inspection" => {
                roundtrip::<DebugInspectionTypes>(value);
                Ok(())
            }
            other => panic!("Unknown fixture contract: {other}"),
        };
        assert_eq!(result.is_ok(), valid, "Fixture: {}", fixture["name"]);
        if valid && fixture["contract"].as_str() == Some("product/v1/request") {
            roundtrip::<Request>(value);
        }
    }
}

#[test]
fn addresses_preserve_all_bits() {
    let request: Request = serde_json::from_value(serde_json::json!({
        "apiVersion": 1, "binaryId": "binary-1",
        "operation": {"command": "instructions", "address": u64::MAX.to_string(),
            "page": {"offset": 0, "limit": 1}}
    }))
    .expect("Full-width address");
    request.validate().expect("Valid request");
    let encoded = serde_json::to_value(request).expect("Serialize request");
    assert_eq!(encoded["operation"]["address"], u64::MAX.to_string());
}
