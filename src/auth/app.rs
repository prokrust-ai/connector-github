use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, RequestBuilder, Response, header};
use ring::{rand::SystemRandom, signature};
use serde::Deserialize;
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{HeaderValue, REFRESH_MARGIN, Result, bearer, invalid};

const MAX_RESPONSE: usize = 64 * 1024;

fn id(text: &str) -> Result<u64> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(invalid)
}

fn jwt(app: u64, private_key: &str, now: i64) -> Result<HeaderValue> {
    let key = pem::parse(private_key).map_err(|_| invalid())?;
    if !private_key.starts_with(&format!("-----BEGIN {}-----", key.tag()))
        || !private_key.ends_with(&format!("-----END {}-----", key.tag()))
        || private_key.matches("-----BEGIN").count() != 1
        || private_key.matches("-----END").count() != 1
    {
        return Err(invalid());
    }
    let signer = match key.tag() {
        "RSA PRIVATE KEY" => signature::RsaKeyPair::from_der(key.contents()),
        "PRIVATE KEY" => signature::RsaKeyPair::from_pkcs8(key.contents()),
        _ => return Err(invalid()),
    }
    .map_err(|_| invalid())?;
    // Allow one minute of clock skew and keep the lifetime within ten minutes.
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = json!({"iat":now - 60, "exp":now + 540, "iss":app});
    let input = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let mut signature = vec![0; signer.public().modulus_len()];
    signer
        .sign(
            &signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .map_err(|_| invalid())?;
    bearer(&format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

pub(super) fn request(
    client: &Client,
    host: &str,
    repository: &str,
    app: &str,
    installation: &str,
    key: &str,
) -> Result<RequestBuilder> {
    let installation = id(installation)?;
    let jwt = jwt(id(app)?, key, OffsetDateTime::now_utc().unix_timestamp())?;
    let base = crate::api_base(host);
    let (_, name) = repository.split_once('/').ok_or_else(invalid)?;
    Ok(client
        .post(format!(
            "{base}/app/installations/{installation}/access_tokens"
        ))
        .header(header::AUTHORIZATION, jwt)
        .header(header::ACCEPT, "application/vnd.github+json")
        .header(header::ACCEPT_ENCODING, "identity")
        .json(&json!({"repositories":[name],"permissions":{"contents":"read"}})))
}

#[derive(Deserialize)]
struct InstallationToken {
    token: String,
    expires_at: String,
    permissions: Option<BTreeMap<String, String>>,
    repository_selection: Option<String>,
    repositories: Option<Vec<Repository>>,
}

#[derive(Deserialize)]
struct Repository {
    full_name: String,
}

pub(super) async fn decode(
    mut response: Response,
    repository: &str,
) -> Result<(HeaderValue, OffsetDateTime)> {
    crate::transport::status(&response)?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| crate::unavailable())? {
        if chunk.len() > MAX_RESPONSE - bytes.len() {
            return Err(invalid());
        }
        bytes.extend_from_slice(&chunk);
    }
    let token: InstallationToken = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let expiry = OffsetDateTime::parse(&token.expires_at, &Rfc3339).map_err(|_| invalid())?;
    // Reject any returned scope that contradicts the requested grant.
    if expiry <= OffsetDateTime::now_utc() + REFRESH_MARGIN
        || token
            .repository_selection
            .is_some_and(|scope| scope != "selected")
        || token.repositories.is_some_and(|repos| {
            repos.len() != 1 || !repos[0].full_name.eq_ignore_ascii_case(repository)
        })
        || token.permissions.is_some_and(|grants| {
            !grants.contains_key("contents")
                || grants.iter().any(|(permission, grant)| {
                    !matches!(permission.as_str(), "contents" | "metadata") || grant != "read"
                })
        })
    {
        return Err(invalid());
    }
    Ok((bearer(&token.token)?, expiry))
}
