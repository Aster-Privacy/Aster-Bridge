//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

pub const MAX_XML_DEPTH: usize = 32;
pub const MAX_XML_ELEMENTS: usize = 4096;
pub const MAX_XML_ATTRIBUTES: usize = 16;
pub const MAX_XML_TEXT: usize = 8192;
pub const MAX_PROPS: usize = 256;
pub const MAX_HREFS: usize = 1000;

const MAX_SEGMENT_BYTES: usize = 1024;

const CORS_HEADERS: [&str; 6] = [
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "access-control-max-age",
];

pub fn decode_segment(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_SEGMENT_BYTES || !raw.is_ascii() {
        return None;
    }
    let decoded: Vec<u8> = percent_encoding::percent_decode_str(raw).collect();
    let decoded = String::from_utf8(decoded).ok()?;
    if decoded.is_empty() || decoded.starts_with('.') {
        return None;
    }
    let forbidden = |c: char| {
        !c.is_ascii() || c.is_ascii_control() || matches!(c, '/' | '\\' | '%' | ' ')
    };
    if decoded.chars().any(forbidden) {
        return None;
    }
    Some(decoded)
}

fn etag_list(header: &HeaderValue) -> Option<Vec<&str>> {
    let raw = header.to_str().ok()?;
    Some(
        raw.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect(),
    )
}

pub fn strong_etag_matches(header: &HeaderValue, current: Option<&str>) -> bool {
    let Some(current) = current else {
        return false;
    };
    if current.starts_with("W/") {
        return false;
    }
    let Some(tags) = etag_list(header) else {
        return false;
    };
    tags.iter().any(|tag| *tag == "*" || *tag == current)
}

pub fn none_match_star(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(etag_list)
        .flatten()
        .any(|tag| tag == "*")
}

pub fn apply_response_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    for name in CORS_HEADERS {
        headers.remove(name);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn visible_authority(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

pub fn request_authority(req: &Request) -> Result<Option<String>, StatusCode> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => return Err(StatusCode::BAD_REQUEST),
        (Some(value), None) => {
            let text = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if !visible_authority(text) {
                return Err(StatusCode::BAD_REQUEST);
            }
            Some(text.to_string())
        }
    };
    let authority = req.uri().authority().map(|a| a.as_str().to_string());
    match (host, authority) {
        (Some(host), Some(authority)) => {
            if host.eq_ignore_ascii_case(&authority) {
                Ok(Some(host))
            } else {
                Err(StatusCode::BAD_REQUEST)
            }
        }
        (Some(host), None) => Ok(Some(host)),
        (None, Some(authority)) => {
            if visible_authority(&authority) {
                Ok(Some(authority))
            } else {
                Err(StatusCode::BAD_REQUEST)
            }
        }
        (None, None) => Ok(None),
    }
}

pub fn dav_error(status: StatusCode, ns_decl: &str, element: &str) -> Response {
    let decl = if ns_decl.is_empty() {
        String::new()
    } else {
        format!(" {}", ns_decl)
    };
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:error xmlns:D=\"DAV:\"{}><{}/></D:error>",
        decl, element
    );
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

pub fn empty_status(status: StatusCode) -> Response {
    (status, axum::body::Body::empty()).into_response()
}

pub fn has_cors_header(headers: &HeaderMap) -> bool {
    CORS_HEADERS
        .iter()
        .any(|name| headers.contains_key(HeaderName::from_static(name)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn request(host: Option<&str>, uri: &str) -> Request {
        let mut builder = axum::http::Request::builder().uri(uri);
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[test]
    fn decode_segment_decodes_exactly_once() {
        assert_eq!(decode_segment("a%40b.vcf").as_deref(), Some("a@b.vcf"));
        assert_eq!(decode_segment("plain-uid_1~x+y.ics").as_deref(), Some("plain-uid_1~x+y.ics"));
        assert_eq!(decode_segment("a%2540b"), None);
    }

    #[test]
    fn decode_segment_rejects_separators_and_traversal() {
        for raw in [
            "a%2Fb", "a%2fb", "%2e%2e", "%2E%2E", "..", ".", ".hidden", "%2ehidden", "a%00b",
            "a%5Cb", "a\\b", "a%25b", "a%0Ab", "a%7Fb", "a%20b", "", "%",
        ] {
            assert_eq!(decode_segment(raw), None, "{}", raw);
        }
    }

    #[test]
    fn decode_segment_rejects_non_ascii() {
        assert_eq!(decode_segment("caf\u{e9}"), None);
        assert_eq!(decode_segment("caf%C3%A9"), None);
        assert_eq!(decode_segment("%FF"), None);
        assert_eq!(decode_segment(&"a".repeat(MAX_SEGMENT_BYTES + 1)), None);
    }

    #[test]
    fn strong_comparison_never_matches_a_weak_tag() {
        let current = Some("\"abc\"");
        assert!(strong_etag_matches(&HeaderValue::from_static("\"abc\""), current));
        assert!(!strong_etag_matches(&HeaderValue::from_static("W/\"abc\""), current));
        assert!(!strong_etag_matches(&HeaderValue::from_static("\"abc\""), Some("W/\"abc\"")));
        assert!(strong_etag_matches(&HeaderValue::from_static("\"x\", \"abc\""), current));
        assert!(!strong_etag_matches(&HeaderValue::from_static("\"x\""), current));
    }

    #[test]
    fn a_star_matches_only_an_existing_resource() {
        assert!(strong_etag_matches(&HeaderValue::from_static("*"), Some("\"abc\"")));
        assert!(!strong_etag_matches(&HeaderValue::from_static("*"), None));
        assert!(!strong_etag_matches(&HeaderValue::from_static("\"abc\""), None));
    }

    #[test]
    fn none_match_star_reads_every_header_value() {
        let mut headers = HeaderMap::new();
        assert!(!none_match_star(&headers));
        headers.append(header::IF_NONE_MATCH, HeaderValue::from_static("\"a\""));
        assert!(!none_match_star(&headers));
        headers.append(header::IF_NONE_MATCH, HeaderValue::from_static(" * "));
        assert!(none_match_star(&headers));
    }

    #[test]
    fn response_headers_are_set_and_cors_is_removed() {
        let mut resp = (StatusCode::UNAUTHORIZED, "").into_response();
        resp.headers_mut().insert(
            "access-control-allow-origin",
            HeaderValue::from_static("*"),
        );
        apply_response_headers(&mut resp);
        let headers = resp.headers();
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert_eq!(
            headers.get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'none'; sandbox"
        );
        assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
        assert!(!has_cors_header(headers));
    }

    #[test]
    fn authority_comes_from_host_or_uri() {
        assert_eq!(
            request_authority(&request(Some("127.0.0.1:8080"), "/")).unwrap().as_deref(),
            Some("127.0.0.1:8080")
        );
        assert_eq!(
            request_authority(&request(None, "http://localhost:8080/")).unwrap().as_deref(),
            Some("localhost:8080")
        );
        assert_eq!(
            request_authority(&request(Some("LOCALHOST:8080"), "http://localhost:8080/"))
                .unwrap()
                .as_deref(),
            Some("LOCALHOST:8080")
        );
        assert_eq!(request_authority(&request(None, "/")).unwrap(), None);
    }

    #[test]
    fn a_host_that_differs_from_the_authority_is_rejected() {
        assert_eq!(
            request_authority(&request(Some("evil.com"), "http://localhost:8080/")),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            request_authority(&request(Some("localhost:8081"), "http://localhost:8080/")),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn duplicate_or_unreadable_hosts_are_rejected() {
        let mut req = request(Some("localhost:8080"), "/");
        req.headers_mut()
            .append(header::HOST, HeaderValue::from_static("localhost:8080"));
        assert_eq!(request_authority(&req), Err(StatusCode::BAD_REQUEST));

        let mut req = request(None, "/");
        req.headers_mut().insert(
            header::HOST,
            HeaderValue::from_bytes(b"local\xffhost:8080").unwrap(),
        );
        assert_eq!(request_authority(&req), Err(StatusCode::BAD_REQUEST));

        let mut req = request(None, "/");
        req.headers_mut()
            .insert(header::HOST, HeaderValue::from_static("local host:8080"));
        assert_eq!(request_authority(&req), Err(StatusCode::BAD_REQUEST));

        let mut req = request(None, "/");
        req.headers_mut().insert(header::HOST, HeaderValue::from_static(""));
        assert_eq!(request_authority(&req), Err(StatusCode::BAD_REQUEST));
    }

    #[tokio::test]
    async fn dav_error_has_a_fixed_body() {
        let resp = dav_error(
            StatusCode::FORBIDDEN,
            r#"xmlns:C="urn:ietf:params:xml:ns:carddav""#,
            "C:supported-filter",
        );
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("application/xml"));
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><C:supported-filter/></D:error>"
        );

        let resp = dav_error(StatusCode::FORBIDDEN, "", "D:propfind-finite-depth");
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>"
        );
    }
}
