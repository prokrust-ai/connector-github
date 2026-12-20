use super::*;
use futures_util::TryStreamExt;
use prokrust_connector_sdk::conformance::scan_single_file;

#[tokio::test]
#[ignore = "downloads the four public files pinned in examples/uci-retail.json"]
async fn verify_public_files() {
    let mut resource: serde_json::Value =
        serde_json::from_str(include_str!("../examples/uci-retail.json")).unwrap();
    let source = GitHub::new(serde_json::from_value(resource["spec"].take()).unwrap()).unwrap();
    assert_eq!(source.config.files.len(), 4);
    let Access::Public(client) = &source.access else {
        panic!("expected public access")
    };
    for file in &source.config.files {
        let request = |method| {
            client
                .request(method, source.locator(file))
                .header(header::ACCEPT_ENCODING, "identity")
        };
        file.check_response(request(Method::HEAD).send().await.unwrap())
            .unwrap();
        let response = file
            .check_response(request(Method::GET).send().await.unwrap())
            .unwrap();
        let mut stream = file.verified(response, |_| Ok(()));
        while stream.try_next().await.unwrap().is_some() {}
        println!("verified {} ({} bytes)", file.path, file.bytes);
    }
}

const CSV: &[u8] = b"id,value\n1,42\n";

fn fixture(body: &'static [u8]) -> GitHub {
    let mut source = GitHub::new(Config {
        host: github_host(),
        credentials_secret_ref: None,
        repository: "acme/sales".into(),
        commit: "a".repeat(40),
        files: vec![File {
            path: "v1/data.csv".into(),
            sha256: sha256_hex(CSV),
            bytes: CSV.len() as u64,
        }],
    })
    .unwrap();
    source.fixture = Some(Bytes::from_static(body));
    source
}

async fn scan(source: GitHub, path: &str) -> Result<Bytes> {
    scan_single_file(
        source,
        GitHub::schemas().unwrap(),
        make_selector("v1", &json!({"path":path})).unwrap(),
    )
    .await
}

#[tokio::test]
async fn sdk_stages_an_exact_original_and_rejects_invalid_bytes() {
    assert_eq!(scan(fixture(CSV), "v1/data.csv").await.unwrap(), CSV);
    for body in [
        b"short".as_slice(),
        b"id,value\n1,43\n",
        b"id,value\n1,42\nextra",
    ] {
        let err = scan(fixture(body), "v1/data.csv").await.unwrap_err();
        assert_eq!(err.reason(), "SOURCE_CHANGED");
    }
    let err = scan(fixture(CSV), "v1/other.csv").await.unwrap_err();
    assert_eq!(err.reason(), "SOURCE_SELECTION_INVALID");
}

#[tokio::test]
async fn capacity_is_checked_before_download() {
    let mut source = fixture(CSV);
    source.config.files[0].bytes = 1025; // SDK fixture budget is 1 KiB.
    let err = scan(source, "v1/data.csv").await.unwrap_err();
    assert_eq!(err.reason(), "BUDGET_EXCEEDED");
}

#[test]
fn pins_are_stable_for_one_file_and_fail_closed_on_changes() {
    let source = fixture(CSV);
    let file = &source.config.files[0];
    assert_eq!(
        source.locator(file),
        format!(
            "https://raw.githubusercontent.com/acme/sales/{}/v1/data.csv",
            "a".repeat(40)
        )
    );
    let view = source.view(file, None).unwrap();
    let mut second = fixture(CSV);
    assert_eq!(
        second.view(&second.config.files[0], Some(&view)).unwrap(),
        view
    );
    second.config.commit = "b".repeat(40);
    assert!(second.view(&second.config.files[0], Some(&view)).is_err());
    second.config.commit = "a".repeat(40);
    second.config.files[0].sha256 = "0".repeat(64);
    assert!(second.view(&second.config.files[0], Some(&view)).is_err());
    second.config.files[0].sha256 = file.sha256.clone();
    second.config.files[0].path = "other.csv".into();
    assert!(second.view(&second.config.files[0], Some(&view)).is_err());
}

#[test]
fn only_direct_identity_responses_with_consistent_size_are_accepted() {
    let source = fixture(CSV);
    let file = &source.config.files[0];
    for (status, reason) in [
        (206, "SOURCE_REQUEST_REJECTED"),
        (302, "SOURCE_REQUEST_REJECTED"),
        (403, "SOURCE_ACCESS_DENIED"),
        (404, "SOURCE_NOT_FOUND"),
        (429, "SOURCE_UNAVAILABLE"),
        (503, "SOURCE_UNAVAILABLE"),
    ] {
        let response = http::Response::builder()
            .status(status)
            .body(Bytes::new())
            .unwrap()
            .into();
        assert_eq!(file.check_response(response).unwrap_err().reason(), reason);
    }
    for (header, value) in [("content-length", "1"), ("content-encoding", "gzip")] {
        let response = http::Response::builder()
            .header(header, value)
            .body(Bytes::new())
            .unwrap()
            .into();
        assert_eq!(
            file.check_response(response).unwrap_err().reason(),
            "SOURCE_CHANGED"
        );
    }
}

mod https;
pub(super) use https::test_client;

#[test]
fn host_partitions_snapshot_identity_without_changing_public_pins() {
    let public = fixture(CSV);
    let view = public.view(&public.config.files[0], None).unwrap();
    assert_eq!(view.source_identity, "github://acme/sales/v1/data.csv");
    for (host, api) in [
        ("github.com", "https://api.github.com"),
        ("retail.ghe.com", "https://api.retail.ghe.com"),
        ("git.example.org", "https://git.example.org/api/v3"),
        ("notghe.com", "https://notghe.com/api/v3"),
    ] {
        let mut cfg = json!(public.config);
        cfg["host"] = json!(host);
        cfg["credentialsSecretRef"] = json!({"name":"reader"});
        let source = GitHub::new(serde_json::from_value(cfg).unwrap()).unwrap();
        let file = &source.config.files[0];
        assert_eq!(
            source.locator(file),
            format!(
                "{api}/repos/acme/sales/contents/v1/data.csv?ref={}",
                "a".repeat(40)
            )
        );
        assert_eq!(source.view(file, Some(&view)).is_ok(), host == "github.com");
    }
}

#[test]
fn invalid_custom_ca_never_falls_back_to_platform_trust() {
    for bundle in [
        b"not a certificate".as_slice(),
        b"",
        b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
    ] {
        assert!(client(Some(bundle)).is_err());
    }
}
