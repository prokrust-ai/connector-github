//! Retry only before handing a response body to the staging writer.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use connectrpc::ErrorCode;
use prokrust_connector_sdk::{AttemptContext, Failure, Result};
use reqwest::{RequestBuilder, Response, StatusCode, header};

use super::unavailable;

const ATTEMPTS: u32 = 3;
const MAX_LOCAL_WAIT: Duration = Duration::from_secs(5);

fn rate_limited(response: &Response) -> bool {
    response.status() == StatusCode::TOO_MANY_REQUESTS
        || (response.status() == StatusCode::FORBIDDEN
            && (response.headers().contains_key(header::RETRY_AFTER)
                || response
                    .headers()
                    .get("x-ratelimit-remaining")
                    .is_some_and(|v| v == "0")))
}

fn retryable(response: &Response) -> bool {
    response.status().is_server_error()
        || response.status() == StatusCode::REQUEST_TIMEOUT
        || rate_limited(response)
}

fn wait_hint(response: &Response, now: SystemTime) -> Option<Duration> {
    let headers = response.headers();
    let retry_after = headers.get(header::RETRY_AFTER).and_then(|h| {
        let value = h.to_str().ok()?;
        value
            .parse::<u64>()
            .map(Duration::from_secs)
            .ok()
            .or_else(|| {
                Some(
                    httpdate::parse_http_date(value)
                        .ok()?
                        .duration_since(now)
                        .unwrap_or_default(),
                )
            })
    });
    let reset = if headers
        .get("x-ratelimit-remaining")
        .is_some_and(|v| v == "0")
    {
        headers.get("x-ratelimit-reset").and_then(|h| {
            let seconds = h.to_str().ok()?.parse::<u64>().ok()?;
            Some(Duration::from_secs(seconds).saturating_sub(now.duration_since(UNIX_EPOCH).ok()?))
        })
    } else {
        None
    };
    // GitHub asks clients to wait at least a minute for an unspecified rate limit.
    retry_after
        .max(reset)
        .or_else(|| rate_limited(response).then_some(Duration::from_secs(60)))
}

pub(super) fn status(response: &Response) -> Result<()> {
    let failure = match response.status() {
        StatusCode::OK | StatusCode::CREATED => return Ok(()),
        _ if retryable(response) => {
            let delay = wait_hint(response, SystemTime::now()).unwrap_or_default();
            let millis = delay.as_millis().clamp(1000, u32::MAX as u128) as u32;
            unavailable().retryable(millis)
        }
        StatusCode::NOT_FOUND => Failure::new(
            ErrorCode::NotFound,
            "SOURCE_NOT_FOUND",
            "GitHub resource not found or inaccessible with these credentials",
        ),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Failure::new(
            ErrorCode::PermissionDenied,
            "SOURCE_ACCESS_DENIED",
            "GitHub refused access",
        ),
        _ => rejected(),
    };
    Err(failure)
}

pub(super) fn rejected() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_REQUEST_REJECTED",
        "GitHub rejected the request or returned an unexpected response",
    )
}

pub(super) async fn send(request: RequestBuilder, context: &AttemptContext) -> Result<Response> {
    // Only fixed, replayable requests (HEAD, GET, or a scoped App token request).
    // The SDK wraps this call in the operation deadline. Recheck the request
    // budget and deadline after every sleep, before sending another request.
    for attempt in 1..=ATTEMPTS {
        let current = request.try_clone().ok_or_else(rejected)?;
        context.source_request()?;
        let minimum = match current.send().await {
            Ok(response) => {
                if attempt == ATTEMPTS || !retryable(&response) {
                    return Ok(response);
                }
                let wait = wait_hint(&response, SystemTime::now()).unwrap_or_default();
                if wait > MAX_LOCAL_WAIT {
                    return Ok(response);
                }
                wait
            }
            Err(e) if e.is_builder() => return Err(rejected()),
            Err(_) if attempt == ATTEMPTS => return Err(unavailable()),
            Err(_) => Duration::ZERO,
        };
        let backoff = 250 << (attempt - 1);
        let jitter = rand::random_range(0..=backoff / 2);
        tokio::time::sleep(minimum.max(Duration::from_millis(backoff + jitter))).await;
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn response(code: u16, headers: &[(&str, &str)]) -> Response {
        let mut response = http::Response::builder().status(code);
        for &(k, v) in headers {
            response = response.header(k, v);
        }
        response.body(Bytes::new()).unwrap().into()
    }

    #[test]
    fn distinguishes_rate_limits_from_permission_errors() {
        let now = UNIX_EPOCH + Duration::from_secs(100);
        for code in [200, 301, 401, 403, 404, 422] {
            assert!(!retryable(&response(code, &[])));
        }
        for code in [408, 429, 500, 502, 503, 504] {
            assert!(retryable(&response(code, &[])));
        }
        let limited = response(
            403,
            &[
                ("X-RateLimit-Remaining", "0"),
                ("X-RateLimit-Reset", "110"),
                ("Retry-After", "2"),
            ],
        );
        assert!(retryable(&limited));
        assert_eq!(wait_hint(&limited, now), Some(Duration::from_secs(10)));
        assert_eq!(
            wait_hint(&response(429, &[]), now),
            Some(Duration::from_secs(60))
        );
        let date = httpdate::fmt_http_date(now + Duration::from_secs(3));
        assert_eq!(
            wait_hint(&response(503, &[("Retry-After", &date)]), now),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            wait_hint(&response(503, &[("Retry-After", "invalid")]), now),
            None
        );
        assert_eq!(
            status(&response(403, &[("Retry-After", "10")]))
                .unwrap_err()
                .reason(),
            "SOURCE_UNAVAILABLE"
        );
    }
}
