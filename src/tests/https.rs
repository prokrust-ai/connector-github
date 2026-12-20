//! Real TLS and HTTP through the SDK partition writer. No external DNS,
//! developer credentials, fixed private keys or insecure TLS overrides.
use super::*;
use std::{fs, net::SocketAddr, os::unix::fs::symlink, sync::Arc};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

const HOST: &str = "git.enterprise.test";
tokio::task_local! {static ADDRESS: SocketAddr;}

pub(crate) fn test_client(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    match ADDRESS.try_with(|a| *a) {
        Ok(addr) => builder.resolve(HOST, addr),
        Err(_) => builder,
    }
}

#[derive(Clone, Copy)]
enum Reply {
    File,
    Token,
    Error(u16, &'static str),
    Truncated,
    Disconnect,
}

// Check each request *before* returning the scripted response. With the SDK's
// fixture budget of three, a fourth wire attempt will also fail this test.
async fn exercise(app: bool, replies: &[Reply]) -> Result<Bytes> {
    let cert = rcgen::generate_simple_self_signed(vec![HOST.to_string()]).unwrap();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("generation");
    fs::create_dir(&dir).unwrap();
    symlink("generation", root.path().join("..data")).unwrap();
    fs::write(dir.join("host"), HOST).unwrap();
    fs::write(dir.join("repository"), "acme/sales").unwrap();
    fs::write(dir.join("ca.crt"), cert.cert.pem()).unwrap();
    if app {
        fs::write(dir.join("app-id"), "1234").unwrap();
        fs::write(dir.join("installation-id"), "5678").unwrap();
        fs::write(dir.join("private-key.pem"), auth::test_app_key()).unwrap();
    } else {
        fs::write(dir.join("token"), "local-pat").unwrap();
    }
    let mut config = fixture(CSV).config;
    config.host = HOST.into();
    config.credentials_secret_ref = Some(SecretReference {
        name: "reader".into(),
    });
    let mut source = GitHub::new(config).unwrap();
    source.access = Access::Authenticated(auth::Credentials::from_root(root.path().to_owned()));

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let serve = async {
        let mut needs_token = app;
        for reply in replies {
            let (stream, _) = socket.accept().await.unwrap();
            let mut stream = BufReader::new(acceptor.accept(stream).await.unwrap());
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let mut headers = header::HeaderMap::new();
            loop {
                let mut field = String::new();
                assert!(stream.read_line(&mut field).await.unwrap() > 0);
                if field == "\r\n" {
                    break;
                }
                let (name, value) = field.split_once(':').unwrap();
                headers.insert(
                    header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    header::HeaderValue::from_str(value.trim()).unwrap(),
                );
            }
            assert_eq!(headers[header::HOST], HOST);
            assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
            let auth = headers[header::AUTHORIZATION].to_str().unwrap();
            if needs_token {
                assert_eq!(
                    line,
                    "POST /api/v3/app/installations/5678/access_tokens HTTP/1.1\r\n"
                );
                assert!(auth.starts_with("Bearer ey") && auth.split('.').count() == 3);
                let len: usize = headers[header::CONTENT_LENGTH]
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut data = vec![0; len];
                stream.read_exact(&mut data).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&data).unwrap(),
                    json!({"permissions":{"contents":"read"},"repositories":["sales"]})
                );
            } else {
                assert_eq!(
                    line,
                    format!(
                        "GET /api/v3/repos/acme/sales/contents/v1/data.csv?ref={} HTTP/1.1\r\n",
                        "a".repeat(40)
                    )
                );
                assert_eq!(headers[header::ACCEPT], "application/vnd.github.raw+json");
                assert!(
                    auth == if app {
                        "Bearer local-installation"
                    } else {
                        "Bearer local-pat"
                    }
                );
            }
            let (code, extra, body) = match reply {
                Reply::Token => {
                    assert!(needs_token);
                    needs_token = false;
                    let expires = (time::OffsetDateTime::now_utc() + time::Duration::hours(1))
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap();
                    (
                        201,
                        "",
                        json!({"token":"local-installation","expires_at":expires})
                            .to_string()
                            .into_bytes(),
                    )
                }
                Reply::File => (200, "", CSV.to_vec()),
                Reply::Error(code, extra) => (*code, *extra, b"untrusted-error-body".to_vec()),
                Reply::Truncated => (200, "", CSV[..5].to_vec()),
                Reply::Disconnect => continue,
            };
            let len = if matches!(reply, Reply::Truncated) {
                CSV.len()
            } else {
                body.len()
            };
            let response = format!(
                "HTTP/1.1 {code} Response\r\nConnection: close\r\nContent-Length: {len}\r\n{extra}\r\n"
            );
            let mut stream = stream.into_inner();
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            let _ = stream.shutdown().await;
        }
        drop(socket);
    };
    let scan = ADDRESS.scope(addr, scan(source, "v1/data.csv"));
    tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(serve, scan).1
    })
    .await
    .expect("mock GitHub request sequence did not complete")
}

#[tokio::test]
async fn pat_retries_transient_errors_and_respects_rate_limit() {
    use Reply::*;
    let start = std::time::Instant::now();
    assert_eq!(
        exercise(
            false,
            &[Error(503, ""), Error(403, "Retry-After: 1\r\n"), File]
        )
        .await
        .unwrap(),
        CSV
    );
    assert!(start.elapsed() >= Duration::from_secs(1));
    assert_eq!(exercise(false, &[Disconnect, File]).await.unwrap(), CSV);
    let exhausted = exercise(false, &[Error(503, ""); 3]).await.unwrap_err();
    assert_eq!(exhausted.reason(), "SOURCE_UNAVAILABLE");
}

#[tokio::test]
async fn exchanges_scoped_app_jwt_and_meters_every_wire_attempt() {
    use Reply::*;
    assert_eq!(
        exercise(true, &[Error(502, ""), Token, File])
            .await
            .unwrap(),
        CSV
    );
    let failure = exercise(true, &[Token, Error(503, ""), Error(503, "")])
        .await
        .unwrap_err();
    assert_eq!(failure.reason(), "BUDGET_EXCEEDED");
}

#[tokio::test]
async fn permanent_errors_redirects_and_incomplete_bodies_never_replay_locally() {
    use Reply::*;
    for (reply, reason) in [
        (Error(401, ""), "SOURCE_ACCESS_DENIED"),
        (Error(403, ""), "SOURCE_ACCESS_DENIED"),
        (Error(404, ""), "SOURCE_NOT_FOUND"),
        (
            Error(302, "Location: https://other.example.com/file\r\n"),
            "SOURCE_REQUEST_REJECTED",
        ),
        (Error(429, "Retry-After: 120\r\n"), "SOURCE_UNAVAILABLE"),
        (Truncated, "SOURCE_UNAVAILABLE"),
    ] {
        let error = exercise(false, &[reply]).await.unwrap_err();
        assert_eq!(error.reason(), reason);
        assert!(!format!("{error:?}").contains("local-pat"));
        assert!(!error.to_string().contains("untrusted-error-body"));
    }
}
