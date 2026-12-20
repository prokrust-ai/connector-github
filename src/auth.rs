//! GitHub credentials belong to one projected Secret, host and repository.
//! Keep only the client and bearer header between requests, never the App key.
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use connectrpc::ErrorCode;
use prokrust_connector_sdk::{AttemptContext, Failure, Result};
use reqwest::{Client, RequestBuilder, Response, header::HeaderValue};
use time::{Duration, OffsetDateTime};
use tokio::fs;
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;

mod app;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::test_app_key;

const ROOT: &str = "/etc/prokrust/connector/source";
const MAX_TOKEN: usize = 16 * 1024;
const REFRESH_MARGIN: Duration = Duration::seconds(60);

pub(crate) struct Credentials {
    root: PathBuf,
    cache: Mutex<Option<Cached>>,
}

struct Cached {
    generation: PathBuf,
    host: String,
    repository: String,
    client: Client,
    authorization: HeaderValue,
    // Only installation tokens have a known expiry.
    expires: Option<OffsetDateTime>,
}

impl Credentials {
    pub(crate) fn new() -> Self {
        Self {
            root: ROOT.into(),
            cache: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_root(root: PathBuf) -> Self {
        Self {
            root,
            ..Self::new()
        }
    }

    pub(crate) async fn authorize(
        &self,
        host: &str,
        repository: &str,
        context: &AttemptContext,
    ) -> Result<(Client, HeaderValue)> {
        context.check()?;
        let result = self
            .get(host, repository, |request| {
                crate::transport::send(request, context)
            })
            .await?;
        context.check()?;
        Ok(result)
    }

    pub(crate) async fn invalidate(&self, rejected: &HeaderValue) {
        let mut cache = self.cache.lock().await;
        if let Some(entry) = cache.as_ref()
            && entry.expires.is_some()
            && entry.authorization == *rejected
        {
            *cache = None;
        }
    }

    async fn generation(&self) -> Result<PathBuf> {
        let path = fs::read_link(self.root.join("..data"))
            .await
            .map_err(|_| invalid())?;
        let mut components = path.components();
        let Some(Component::Normal(name)) = components.next() else {
            return Err(invalid());
        };
        if components.next().is_some() || name != path.as_os_str() {
            return Err(invalid());
        }
        Ok(self.root.join(path))
    }

    async fn get<F>(
        &self,
        host: &str,
        repository: &str,
        send: impl FnOnce(RequestBuilder) -> F,
    ) -> Result<(Client, HeaderValue)>
    where
        F: Future<Output = Result<Response>>,
    {
        // One refresh at a time, even when several scans miss the cache.
        let mut cache = self.cache.lock().await;
        let path = self.generation().await?;
        if let Some(entry) = cache.as_ref()
            && entry.generation == path
            && entry.host == host
            && entry.repository == repository
            && entry
                .expires
                .is_none_or(|end| end > OffsetDateTime::now_utc() + REFRESH_MARGIN)
        {
            return Ok((entry.client.clone(), entry.authorization.clone()));
        }
        *cache = None;
        if !fs::symlink_metadata(&path)
            .await
            .map_err(|_| invalid())?
            .is_dir()
            || field(&path, "host", 512).await?.as_deref() != Some(host)
            || field(&path, "repository", 512).await?.as_deref() != Some(repository)
        {
            return Err(invalid());
        }
        let ca = field(&path, "ca.crt", 64 * 1024).await?;
        if ca.is_some() && (matches!(host, "github.com" | "ghe.com") || host.ends_with(".ghe.com"))
        {
            return Err(invalid());
        }
        let client = crate::client(ca.as_deref().map(str::as_bytes))?;
        let token = field(&path, "token", MAX_TOKEN).await?;
        let app = field(&path, "app-id", 20).await?;
        let installation = field(&path, "installation-id", 20).await?;
        let key = field(&path, "private-key.pem", 16 * 1024).await?;
        let (authorization, expires) = match (token, app, installation, key) {
            (Some(pat), None, None, None) => (bearer(&pat)?, None),
            (None, Some(app), Some(installation), Some(key)) => {
                let request = app::request(&client, host, repository, &app, &installation, &key)?;
                drop(key);
                let (header, expiry) = app::decode(send(request).await?, repository).await?;
                (header, Some(expiry))
            }
            _ => return Err(invalid()),
        };
        // Kubernetes replaces ..data atomically. Never return credentials read
        // across a generation change, including during an App token exchange.
        if self.generation().await? != path {
            return Err(invalid());
        }
        *cache = Some(Cached {
            generation: path,
            host: host.to_owned(),
            repository: repository.to_owned(),
            client: client.clone(),
            authorization: authorization.clone(),
            expires,
        });
        Ok((client, authorization))
    }
}

async fn field(directory: &Path, name: &str, limit: usize) -> Result<Option<String>> {
    let path = directory.join(name);
    match fs::symlink_metadata(&path).await {
        Ok(meta) if meta.is_file() && meta.len() <= (limit + 2) as u64 => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        _ => return Err(invalid()),
    }
    let mut raw = String::new();
    fs::File::open(path)
        .await
        .map_err(|_| invalid())?
        .take((limit + 3) as u64)
        .read_to_string(&mut raw)
        .await
        .map_err(|_| invalid())?;
    if raw.ends_with('\n') {
        raw.pop();
        if raw.ends_with('\r') {
            raw.pop();
        }
    }
    if raw.is_empty() || raw.len() > limit {
        return Err(invalid());
    }
    Ok(Some(raw))
}

fn bearer(token: &str) -> Result<HeaderValue> {
    if token.is_empty()
        || token.len() > MAX_TOKEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
    {
        return Err(invalid());
    }
    let mut header = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| invalid())?;
    header.set_sensitive(true);
    Ok(header)
}

fn invalid() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_CREDENTIALS_UNAVAILABLE",
        "GitHub credentials are missing, invalid or outside the connection scope",
    )
}
