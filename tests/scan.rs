use prokrust_connector_github::{Config, GitHub};
use prokrust_connector_sdk::make_selector;
use serde_json::{Value, json};

fn retail() -> Value {
    let mut example: Value =
        serde_json::from_str(include_str!("../examples/uci-retail.json")).unwrap();
    example["spec"].take()
}

fn valid(config: Value) -> bool {
    serde_json::from_value::<Config>(config).is_ok_and(|config| GitHub::new(config).is_ok())
}

#[test]
fn retail_manifest_and_its_four_selectors_are_valid() {
    let config = retail();
    let schemas = GitHub::schemas().unwrap();
    let files = config["files"].as_array().unwrap();
    assert_eq!(files.len(), 4);
    for file in files {
        schemas
            .validate(&make_selector("v1", &json!({"path": file["path"]})).unwrap())
            .unwrap();
    }
    assert!(valid(config));
}

#[test]
fn unsafe_or_ambiguous_paths_fail_for_both_connection_and_selector() {
    let schemas = GitHub::schemas().unwrap();
    for path in [
        "../escape.csv",
        "a/../b.csv",
        "a/./b.csv",
        "a//b.csv",
        "a\\b.csv",
        "/b.csv",
        "two%2fsegments.csv",
        "f.csv?x.csv",
        "f.csv#x.csv",
        "foo.csv\n",
        "x.zip",
        "f.csv.gz",
        "https://example.com/b.csv",
        "path/to/.git/config.csv",
    ] {
        let mut config = retail();
        config["files"][0]["path"] = json!(path);
        assert!(!valid(config), "accepted manifest path {path:?}");
        let selector = make_selector("v1", &json!({"path": path})).unwrap();
        assert!(
            schemas.validate(&selector).is_err(),
            "accepted selector {path:?}"
        );
    }
}

#[test]
fn only_bounded_immutable_manifests_are_accepted() {
    for (field, value) in [
        ("repository", json!("https://github.com/org/repo")),
        ("repository", json!("a/b/c")),
        ("repository", json!("org/..")),
        ("repository", json!("org/repo?token")),
        ("repository", json!("org/repo\n")),
        ("commit", json!("main")),
        ("commit", json!("A".repeat(40))),
        ("commit", json!("a".repeat(39))),
        ("credentialsSecretRef", Value::Null),
        ("credentialsSecretRef", json!({})),
        ("credentialsSecretRef", json!({"name":""})),
        (
            "credentialsSecretRef",
            json!({"name":"reader","namespace":"other"}),
        ),
        ("credentialsSecretRef", json!({"name":"x".repeat(254)})),
        ("credentialsSecretRef", json!({"name":"other/reader"})),
        ("token", json!("inline")),
        ("host", json!("enterprise.example.org")),
        ("endpoint", json!("https://example.com")),
        ("files", json!([])),
        ("files", json!(vec![retail()["files"][0].clone(); 65])),
    ] {
        let mut config = retail();
        config[field] = value;
        assert!(!valid(config), "accepted invalid {field}");
    }
    for (field, value) in [
        ("sha256", json!("a".repeat(63))),
        ("sha256", json!("X".repeat(64))),
        ("bytes", json!(0)),
        ("bytes", json!(104_857_601)),
        ("bytes", json!(-1)),
    ] {
        let mut config = retail();
        config["files"][0][field] = value;
        assert!(!valid(config), "accepted invalid file {field}");
    }
    let mut duplicate = retail();
    duplicate["files"][1]["path"] = duplicate["files"][0]["path"].clone();
    assert!(!valid(duplicate));
}

#[test]
fn authenticated_example_only_adds_a_hostname_and_workspace_secret_reference() {
    let doc: Value =
        serde_json::from_str(include_str!("../examples/uci-retail-authenticated.json")).unwrap();
    let mut expected = retail();
    expected["host"] = json!("github.com");
    expected["credentialsSecretRef"] = json!({"name":"github-retail-reader"});
    assert_eq!(doc["spec"], expected);
    assert!(valid(expected));
}

#[test]
fn anonymous_access_is_limited_to_github_com() {
    let mut config = retail();
    config["host"] = json!("github.com");
    assert!(valid(config.clone()));
    for host in ["retail.ghe.com", "git-hub.example.org"] {
        config["host"] = json!(host);
        assert!(!valid(config.clone()));
    }
    let mut config = retail();
    config["credentialsSecretRef"] = json!({"name":"github.reader"});
    assert!(valid(config.clone()));
    for host in ["github.com", "retail.ghe.com", "git-hub.example.org"] {
        config["host"] = json!(host);
        assert!(valid(config.clone()));
    }
}

#[test]
fn credentials_cannot_select_an_arbitrary_url_or_ip() {
    let mut config = retail();
    config["credentialsSecretRef"] = json!({"name":"github-reader"});
    for host in [
        "",
        "GITHUB.com",
        "localhost",
        "127.0.0.1",
        "127.1",
        "127.0x1",
        "[::1]",
        "example.123",
        "https://github.com",
        "user@github.com",
        "github.com:443",
        "github.com/api/v3",
        "github.com?query",
        "github.com#fragment",
        "github.com.",
        "github.com\n",
        "git..example.org",
        ".github.com",
        "git-.example.org",
        "-git.example.org",
        "git_hub.example.org",
        "é.example.org",
    ] {
        config["host"] = json!(host);
        assert!(!valid(config.clone()), "accepted host {host:?}");
    }
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    config["host"] = json!(longest);
    assert!(valid(config.clone()));
    config["host"] = json!(format!("{longest}a"));
    assert!(!valid(config.clone()));
    config["host"] = json!(format!("{label}a.example.org"));
    assert!(!valid(config));
}
