//! Read original public files pinned by repository, commit, path, size and digest.
use std::collections::HashSet;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use connectrpc::ErrorCode;
use prokrust_connector_sdk::protocol::sha256_hex;
use prokrust_connector_sdk::wire::*;
use prokrust_connector_sdk::{
    AttemptContext, ByteStream, Failure, OriginalInput, OutputWriter, PartitionWriter,
    PartitionedSource, PlanDefinition, Result, SelectorSchemas, SourceDiscovery, make_selector,
    now,
};
use reqwest::{Client, Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

pub const CAPABILITIES: &[&str] = &[
    "probe",
    "browse",
    "inspect",
    "original-files",
    "atomic-source-snapshot",
    "source-byte-budget",
    "staged-byte-budget",
    "source-request-budget",
];
pub const SELECTOR_SCHEMA: &str = include_str!("../descriptor/selector-v1.json");
pub const CONNECTION_SCHEMA: &str = include_str!("../descriptor/connection-v1.json");

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    repository: String,
    commit: String,
    files: Vec<File>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    sha256: String,
    bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    path: String,
}

pub struct GitHub {
    config: Config,
    client: Client,
    #[cfg(test)]
    fixture: Option<Bytes>,
}

impl GitHub {
    pub fn new(config: Config) -> Result<Self> {
        // Validate even when invoked without the Kubernetes admission path.
        let schema = serde_json::from_str(CONNECTION_SCHEMA)
            .map_err(|_| Failure::corrupted("invalid packaged connection schema"))?;
        let validator = jsonschema::validator_for(&schema)
            .map_err(|_| Failure::corrupted("invalid packaged connection schema"))?;
        let mut paths = HashSet::new();
        if !validator.is_valid(&json!(config))
            || !config.files.iter().all(|file| paths.insert(&file.path))
        {
            return Err(Failure::invalid(
                "SOURCE_CONFIG_INVALID",
                "expected a public repository, full commit and unique file paths with size and digest",
            ));
        }
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .user_agent("prokrust-connector-github")
            .build()
            .map_err(|_| unavailable())?;
        Ok(Self {
            config,
            client,
            #[cfg(test)]
            fixture: None,
        })
    }

    pub fn schemas() -> Result<SelectorSchemas> {
        SelectorSchemas::new([("v1", SELECTOR_SCHEMA)])
    }

    fn file(&self, path: &str) -> Result<&File> {
        self.config
            .files
            .iter()
            .find(|file| file.path == path)
            .ok_or_else(|| {
                Failure::invalid(
                    "SOURCE_SELECTION_INVALID",
                    "file is absent from the connection",
                )
            })
    }

    fn select(&self, selector: &Selector) -> Result<&File> {
        let selection: Selection = serde_json::from_slice(&selector.canonical_json)
            .map_err(|_| Failure::invalid("SOURCE_SELECTION_INVALID", "expected a file path"))?;
        self.file(&selection.path)
    }

    fn locator(&self, file: &File) -> String {
        // Only admitted, URL-safe manifest entries contribute to the fixed origin.
        format!(
            "https://raw.githubusercontent.com/{}/{}/{}",
            self.config.repository, self.config.commit, file.path
        )
    }

    fn view(&self, file: &File, required: Option<&SourceView>) -> Result<SourceView> {
        let consistency = Consistency::AtomicSourceSnapshot.into();
        let source_identity = format!("github://{}/{}", self.config.repository, file.path);
        let snapshot_descriptor =
            format!("v1:{}:{}:{}", self.config.commit, file.bytes, file.sha256).into_bytes();
        match required {
            Some(view)
                if view.consistency == consistency
                    && view.source_identity == source_identity
                    && view.snapshot_descriptor == snapshot_descriptor =>
            {
                Ok(view.clone())
            }
            Some(_) => Err(changed()),
            None => Ok(SourceView {
                consistency,
                source_identity,
                snapshot_descriptor,
                resolved_at: now().into(),
                ..Default::default()
            }),
        }
    }

    async fn request(&self, method: Method, file: &File) -> Result<Response> {
        #[cfg(test)]
        if let Some(body) = &self.fixture {
            return Ok(http::Response::new(body.clone()).into());
        }
        let response = self
            .client
            .request(method, self.locator(file))
            .header(header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| unavailable())?;
        file.check_response(response)
    }
}

impl File {
    fn format(&self) -> &'static str {
        if self.path.ends_with(".parquet") {
            "parquet"
        } else {
            "csv"
        }
    }

    fn check_response(&self, response: Response) -> Result<Response> {
        match response.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => {
                return Err(Failure::new(
                    ErrorCode::NotFound,
                    "SOURCE_NOT_FOUND",
                    "public file not found at the configured commit",
                ));
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(Failure::new(
                    ErrorCode::PermissionDenied,
                    "SOURCE_ACCESS_DENIED",
                    "GitHub refused anonymous access",
                ));
            }
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT => {
                return Err(unavailable());
            }
            status if status.is_server_error() => return Err(unavailable()),
            _ => {
                return Err(Failure::new(
                    ErrorCode::FailedPrecondition,
                    "SOURCE_REQUEST_REJECTED",
                    "expected a direct GitHub file response",
                ));
            }
        }
        // A HEAD response has an empty body. Use the advertised resource length
        // if available, then verify the bytes independently during staging.
        if response
            .headers()
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v.to_str().ok().and_then(|s| s.parse().ok()) != Some(self.bytes))
            || response
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_some_and(|v| v != "identity")
        {
            return Err(changed());
        }
        Ok(response)
    }

    fn verified<'a>(
        &'a self,
        mut response: Response,
        meter: impl Fn(u64) -> Result<()> + Send + 'a,
    ) -> ByteStream<'a> {
        Box::pin(async_stream::try_stream! {
            let mut digest = Sha256::new();
            let mut remaining = self.bytes;
            while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
                let n = chunk.len() as u64;
                meter(n)?;
                remaining = remaining.checked_sub(n).ok_or_else(changed)?;
                digest.update(&chunk);
                yield chunk;
            }
            if remaining != 0 || hex::encode(digest.finalize()) != self.sha256 {
                Err(changed())?;
            }
        })
    }
}

fn unavailable() -> Failure {
    Failure::unavailable(
        "SOURCE_UNAVAILABLE",
        "GitHub file request failed or was rate limited",
    )
}

fn changed() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_CHANGED",
        "GitHub file differs from its pinned identity, size or digest",
    )
}

#[async_trait]
impl SourceDiscovery for GitHub {
    async fn probe(&self, context: &AttemptContext) -> Result<ProbeConnectionResponse> {
        context.source_request()?;
        self.request(Method::HEAD, &self.config.files[0]).await?;
        Ok(ProbeConnectionResponse {
            usable: true,
            ..Default::default()
        })
    }

    async fn browse(
        &self,
        parent: Option<&Selector>,
        page_size: u32,
        cursor: Bytes,
        context: &AttemptContext,
    ) -> Result<BrowseSourcesResponse> {
        context.check()?;
        if let Some(parent) = parent {
            self.select(parent)?;
            return Ok(BrowseSourcesResponse::default());
        }
        let files = &self.config.files;
        // The SDK authenticates these cursors against the connection and page size.
        let offset = match cursor.as_ref() {
            [] => 0,
            [n] if (*n as usize) < files.len() => *n as usize,
            _ => {
                return Err(Failure::invalid(
                    "PAGE_TOKEN_INVALID",
                    "invalid GitHub file index",
                ));
            }
        };
        let end = (offset + page_size as usize).min(files.len());
        let mut entries = Vec::new();
        for file in &files[offset..end] {
            entries.push(SourceEntry {
                display_name: file.path.clone(),
                category: "file".into(),
                selector: make_selector("v1", &json!({"path": file.path}))?.into(),
                selectable: true,
                ..Default::default()
            });
        }
        Ok(BrowseSourcesResponse {
            entries,
            next_page_token: if end < files.len() {
                vec![end as u8]
            } else {
                vec![]
            },
            ..Default::default()
        })
    }

    async fn inspect(
        &self,
        selector: &Selector,
        context: &AttemptContext,
    ) -> Result<InspectSourceResponse> {
        let file = self.select(selector)?;
        context.source_request()?;
        self.request(Method::HEAD, file).await?;
        Ok(InspectSourceResponse {
            detected_formats: vec![file.format().into()],
            metadata: SourceMetadata {
                estimated_bytes: Some(file.bytes),
                estimated_objects: Some(1),
                observed_at: now().into(),
                basis: "github-pinned-file".into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        })
    }
}

#[async_trait]
impl PartitionedSource for GitHub {
    async fn plan(
        &self,
        input: &ExecutionInput,
        partitions: &mut PartitionWriter,
        context: &AttemptContext,
    ) -> Result<PlanDefinition> {
        context.check()?;
        let options = &input.planning_options;
        if !options
            .accepted_consistency
            .contains(&Consistency::AtomicSourceSnapshot.into())
        {
            return Err(Failure::new(
                ErrorCode::FailedPrecondition,
                "SOURCE_VIEW_UNSUPPORTED",
                "GitHub requires atomic snapshot consistency",
            ));
        }
        if !options.projected_source_fields.is_empty() {
            return Err(Failure::invalid(
                "PROJECTION_UNSUPPORTED",
                "GitHub original-file scans require complete files",
            ));
        }
        let file = self.select(&input.selector)?;
        let source_view = self.view(file, options.required_source_view.as_option())?;
        partitions
            .append(file.path.clone(), Some(file.bytes), None)
            .await?;
        Ok(PlanDefinition {
            source_view,
            output_kind: OutputKind::OriginalFiles,
            schema: None,
            max_parallelism: 1,
            release_descriptor: Bytes::new(),
            projected_source_fields: Vec::new(),
        })
    }

    async fn stage(
        &self,
        plan: &ScanPlan,
        partition: &Partition,
        output: &mut OutputWriter,
        context: &AttemptContext,
    ) -> Result<()> {
        let path = std::str::from_utf8(&partition.read_descriptor).map_err(|_| changed())?;
        let file = self.file(path).map_err(|_| changed())?;
        if partition.ordinal != 0 || plan.partition_count != 1 {
            return Err(changed());
        }
        self.view(file, Some(&plan.source_view))?;
        context.require_source_capacity(file.bytes)?;
        context.source_request()?;
        let response = self.request(Method::GET, file).await?;
        let locator = self.locator(file);
        let input = OriginalInput {
            source: SourceObject {
                source_id: sha256_hex(format!("{locator}\0{}", file.sha256).as_bytes()),
                original_locator: locator,
                version: self.config.commit.clone(),
                original_size_bytes: Some(file.bytes),
                content_sha256: Some(file.sha256.clone()),
                ..Default::default()
            },
            format: file.format().into(),
            compression: "none".into(),
        };
        output
            .original(input, file.verified(response, |n| context.source_bytes(n)))
            .await
    }

    async fn release(&self, _input: &ExecutionInput, _plan: Option<&ScanPlan>) -> Result<()> {
        // Public commit pins allocate no upstream resources.
        Ok(())
    }
}

#[cfg(test)]
mod tests;
