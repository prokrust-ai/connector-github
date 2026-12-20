//! The installation registry checks a subset of JSON Schema before compiling
//! the schema. Keep this test aligned with prokrust-ai/web-api's
//! crates/connector-control/src/registry.rs (supported_schema).
use prokrust_connector_github::{CONNECTION_SCHEMA, SELECTOR_SCHEMA};
use serde_json::Value;

fn check_schema(schema: &Value) {
    if schema.is_boolean() {
        return;
    }
    for (key, value) in schema.as_object().expect("expected a schema object") {
        match key.as_str() {
            "$schema" => assert_eq!(value, "https://json-schema.org/draft/2020-12/schema"),
            "$ref" => assert!(value.as_str().unwrap().starts_with("#/$defs/")),
            "title" | "description" | "type" | "required" | "enum" | "const" | "default"
            | "minItems" | "maxItems" | "minLength" | "maxLength" | "pattern" | "minimum"
            | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" | "minProperties"
            | "maxProperties" | "uniqueItems" | "dependentRequired" => {}
            "properties" | "$defs" => value.as_object().unwrap().values().for_each(check_schema),
            "additionalProperties" | "items" | "not" | "if" | "then" | "else" => {
                check_schema(value)
            }
            "oneOf" => {
                let variants = value.as_array().unwrap();
                assert!(variants.len() <= 16);
                variants.iter().for_each(check_schema);
            }
            _ => panic!("unsupported provider schema keyword {key}"),
        }
    }
}

#[test]
fn packaged_schemas_use_the_installation_registry_subset() {
    for (source, packaged) in [
        (
            CONNECTION_SCHEMA,
            include_str!("../charts/connector-github/files/registry/connection-v1.json"),
        ),
        (
            SELECTOR_SCHEMA,
            include_str!("../charts/connector-github/files/registry/selector-v1.json"),
        ),
    ] {
        assert_eq!(source, packaged);
        assert!(packaged.len() <= 64 * 1024);
        let schema: Value = serde_json::from_str(packaged).unwrap();
        assert_eq!(schema["type"], "object");
        check_schema(&schema);
        jsonschema::draft202012::new(&schema).unwrap();
    }
}

#[test]
fn registry_accepts_omitted_host_and_requires_credentials_outside_github_com() {
    // Check the unmodified spec before the connector defaults a missing host.
    let schema: Value = serde_json::from_str(CONNECTION_SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let example: Value = serde_json::from_str(include_str!("../examples/uci-retail.json")).unwrap();
    for host in [
        None,
        Some("github.com"),
        Some("tenant.ghe.com"),
        Some("git.example.org"),
    ] {
        let mut spec = example["spec"].clone();
        if let Some(host) = host {
            spec["host"] = host.into();
        }
        assert_eq!(
            validator.is_valid(&spec),
            host.is_none() || host == Some("github.com")
        );
        spec["credentialsSecretRef"] = serde_json::json!({"name":"reader"});
        assert!(validator.is_valid(&spec));
    }
}
