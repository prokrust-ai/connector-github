use super::*;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use reqwest::header;
use ring::signature;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

const HOST: &str = "github.com";
const REPO: &str = "acme/retail";

/// Generate an ephemeral test-only key without putting a PEM in the repository.
pub(crate) fn test_app_key() -> String {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| {
        let output = Command::new("openssl")
            .args(["genrsa", "-traditional", "2048"])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout)
            .unwrap()
            .trim_end()
            .to_owned()
    })
    .clone()
}

fn pkcs8(key: &str) -> String {
    let mut child = Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(key.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

#[test]
fn signed_exchange_is_read_only_and_scoped_to_the_named_repository() {
    let key = super::test_app_key();
    let signer = signature::RsaKeyPair::from_der(pem::parse(&key).unwrap().contents()).unwrap();
    let verifier = signature::UnparsedPublicKey::new(
        &signature::RSA_PKCS1_2048_8192_SHA256,
        signer.public().as_ref(),
    );
    let client = crate::client(None).unwrap();
    for pem in [&key, &pkcs8(&key)] {
        let before = OffsetDateTime::now_utc().unix_timestamp();
        let request = app::request(&client, HOST, REPO, "41", "68", pem)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(
            request.url().as_str(),
            "https://api.github.com/app/installations/68/access_tokens"
        );
        let body: Value =
            serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(
            body,
            json!({"repositories":["retail"],"permissions":{"contents":"read"}})
        );
        let header = &request.headers()[header::AUTHORIZATION];
        assert!(header.is_sensitive());
        let jwt = header.to_str().unwrap().strip_prefix("Bearer ").unwrap();
        assert!(!format!("{request:?}").contains(jwt));
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        verifier
            .verify(input.as_bytes(), &URL_SAFE_NO_PAD.decode(sig).unwrap())
            .unwrap();
        let (algorithm, claims) = input.split_once('.').unwrap();
        let parse =
            |text| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(text).unwrap()).unwrap();
        assert_eq!(parse(algorithm), json!({"alg":"RS256","typ":"JWT"}));
        let claims = parse(claims);
        assert_eq!(claims["iss"], 41);
        let issued = claims["iat"].as_i64().unwrap();
        let expires = claims["exp"].as_i64().unwrap();
        assert!(issued >= before - 60 && issued <= OffsetDateTime::now_utc().unix_timestamp() - 60);
        assert_eq!(expires - issued, 600);
    }
    for bad in ["0", "-1", "4/../../", "1\n", "2?admin"] {
        assert!(app::request(&client, HOST, REPO, "41", bad, &key).is_err());
    }
    for bad in ["secret".to_owned(), format!("{key}\n{key}")] {
        assert!(app::request(&client, HOST, REPO, "41", "68", &bad).is_err());
    }
}

fn response(body: impl Into<Bytes>) -> Response {
    http::Response::builder()
        .status(201)
        .body(body.into())
        .unwrap()
        .into()
}

fn token(value: &str, lifetime: i64) -> Value {
    json!({
        "token": value,
        "expires_at": (OffsetDateTime::now_utc()+Duration::seconds(lifetime)).format(&Rfc3339).unwrap(),
        "repositories": [{"full_name": REPO}],
        "repository_selection": "selected",
        "permissions": {"contents":"read","metadata":"read"}
    })
}

#[tokio::test]
async fn rejects_oversized_malformed_expired_and_out_of_scope_tokens() {
    let mut write = token("token-marker", 3600);
    write["permissions"]["contents"] = json!("write");
    let mut broad = token("token-marker", 3600);
    broad["repositories"] = json!([{"full_name":"acme/other"}]);
    let mut all = token("token-marker", 3600);
    all["repository_selection"] = json!("all");
    for value in [
        write,
        broad,
        all,
        token("token-marker", 55),
        token("token-marker\r\nHost: test", 3600),
    ] {
        let failure = app::decode(response(value.to_string()), REPO)
            .await
            .unwrap_err();
        assert!(!format!("{failure:?}").contains("token-marker"));
    }
    let mut big = token("token-marker", 3600);
    big["extra"] = json!("x".repeat(65536));
    assert!(app::decode(response(big.to_string()), REPO).await.is_err());
}

#[cfg(unix)]
mod projected {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn rotate(root: &Path, name: &str, host: &str, entries: &[(&str, &str)]) {
        let path = root.join(name);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("host"), host).unwrap();
        fs::write(path.join("repository"), REPO).unwrap();
        for (key, value) in entries {
            fs::write(path.join(key), value).unwrap();
        }
        symlink(name, root.join("..next")).unwrap();
        fs::rename(root.join("..next"), root.join("..data")).unwrap();
    }

    async fn unexpected(_: RequestBuilder) -> Result<Response> {
        panic!("unexpected token request");
    }

    #[tokio::test]
    async fn projected_pat_must_match_both_bindings_and_reloads_after_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let auth = Credentials::from_root(dir.path().into());
        rotate(dir.path(), "..one", HOST, &[("token", "pat-marker\n")]);
        let (_, first) = auth.get(HOST, REPO, unexpected).await.unwrap();
        assert!(first.is_sensitive());
        assert!(!format!("{first:?}").contains("pat-marker"));
        assert_eq!(first, "Bearer pat-marker");
        auth.invalidate(&first).await;
        assert!(auth.cache.lock().await.is_some());
        assert!(auth.get("git.acme.com", REPO, unexpected).await.is_err());
        assert!(auth.get(HOST, "acme/other", unexpected).await.is_err());
        rotate(dir.path(), "..two", HOST, &[("token", "current")]);
        assert_eq!(
            auth.get(HOST, REPO, unexpected).await.unwrap().1,
            "Bearer current"
        );
        for (i, entries) in [
            vec![],
            vec![("token", "")],
            vec![("token", "pat-marker\r\nHost: test")],
            vec![("token", "pat-marker"), ("app-id", "5")],
            vec![("app-id", "5"), ("installation-id", "4")],
            vec![("token", "pat-marker"), ("ca.crt", "x")],
            vec![("token", &"x".repeat(MAX_TOKEN + 1))],
        ]
        .iter()
        .enumerate()
        {
            rotate(dir.path(), &format!("..bad{i}"), HOST, entries);
            let err = auth.get(HOST, REPO, unexpected).await.unwrap_err();
            assert!(!format!("{err:?}").contains("pat-marker"));
        }
    }

    #[tokio::test]
    async fn private_roots_are_only_allowed_for_enterprise_server() {
        let dir = tempfile::tempdir().unwrap();
        let auth = Credentials::from_root(dir.path().into());
        let cert = rcgen::generate_simple_self_signed(vec!["enterprise.example.com".to_owned()])
            .unwrap()
            .cert
            .pem();
        let entries = [("token", "fixture"), ("ca.crt", cert.as_str())];
        for host in [HOST, "tenant.ghe.com", "nested.tenant.ghe.com"] {
            rotate(dir.path(), host, host, &entries);
            let failure = auth.get(host, REPO, unexpected).await.unwrap_err();
            assert_eq!(failure.reason(), "SOURCE_CREDENTIALS_UNAVAILABLE");
        }
        rotate(dir.path(), "..ghes", "enterprise.example.com", &entries);
        assert!(
            auth.get("enterprise.example.com", REPO, unexpected)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn rejects_paths_outside_a_single_kubernetes_generation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let auth = Credentials::from_root(root.into());
        for invalid in ["/etc", "..", "a/b", "./a", "a/"] {
            symlink(invalid, root.join("..data")).unwrap();
            assert!(auth.generation().await.is_err());
            fs::remove_file(root.join("..data")).unwrap();
        }
        rotate(root, "..one", HOST, &[]);
        fs::write(root.join("other"), "value").unwrap();
        symlink("../other", root.join("..one/token")).unwrap();
        assert!(auth.get(HOST, REPO, unexpected).await.is_err());
    }

    #[tokio::test]
    async fn installation_refreshes_on_expiry_rotation_and_matching_unauthorized_only() {
        let dir = tempfile::tempdir().unwrap();
        let auth = Credentials::from_root(dir.path().into());
        let key = super::test_app_key();
        let app = [
            ("app-id", "41"),
            ("installation-id", "68"),
            ("private-key.pem", key.as_str()),
        ];
        rotate(dir.path(), "..one", HOST, &app);
        let exchange = |value: &'static str| {
            move |_: RequestBuilder| async move { Ok(response(token(value, 3600).to_string())) }
        };
        let (_, first) = auth.get(HOST, REPO, exchange("first")).await.unwrap();
        assert_eq!(auth.get(HOST, REPO, unexpected).await.unwrap().1, first);
        auth.invalidate(&first).await;
        let (_, second) = auth.get(HOST, REPO, exchange("second")).await.unwrap();
        assert_eq!(second, "Bearer second");
        auth.invalidate(&first).await;
        assert_eq!(auth.get(HOST, REPO, unexpected).await.unwrap().1, second);
        auth.cache.lock().await.as_mut().unwrap().expires =
            Some(OffsetDateTime::now_utc() + Duration::seconds(30));
        assert_eq!(
            auth.get(HOST, REPO, exchange("third")).await.unwrap().1,
            "Bearer third"
        );
        rotate(dir.path(), "..two", HOST, &app);
        let stale = auth
            .get(HOST, REPO, |_| async {
                rotate(dir.path(), "..three", HOST, &[("token", "rotated")]);
                Ok(response(token("stale", 3600).to_string()))
            })
            .await;
        assert!(stale.is_err());
        assert_eq!(
            auth.get(HOST, REPO, unexpected).await.unwrap().1,
            "Bearer rotated"
        );
    }
}
