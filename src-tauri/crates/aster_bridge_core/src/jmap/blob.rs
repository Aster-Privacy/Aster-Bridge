//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use super::auth::AuthedAccount;
use super::dispatcher::{limit_problem, problem_details, problem_response};
use super::mime;
use super::server::AppState;

pub const MAX_SIZE_UPLOAD: usize = 50_000_000;

fn problem(status: StatusCode, detail: &str) -> Response {
    let body = problem_details(status, "about:blank", detail);
    problem_response(status, &body)
}

pub async fn upload(
    _auth: AuthedAccount,
    Path(account_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let expected = state.ctx.account_id().await;
    if account_id != expected {
        return problem(StatusCode::NOT_FOUND, "unknown account");
    }
    let body = match body {
        Ok(body) => body,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            let status = StatusCode::PAYLOAD_TOO_LARGE;
            let detail = "the upload is larger than the server is willing to accept";
            return problem_response(status, &limit_problem(status, "maxSizeUpload", detail));
        }
        Err(_) => return problem(StatusCode::BAD_REQUEST, "the upload could not be read"),
    };
    let requested_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let size = body.len() as i64;
    let blob_id = format!("blob-{}", sha256_hex(&body));

    let effective_type = match state.ctx.db.jmap_blob_get(&blob_id) {
        Ok(Some((_, Some(existing)))) => existing,
        _ => {
            if let Err(e) = state
                .ctx
                .db
                .jmap_blob_put(&blob_id, &body, Some(requested_type.as_str()))
            {
                return problem(StatusCode::INTERNAL_SERVER_ERROR, &e);
            }
            requested_type
        }
    };

    Json(json!({
        "accountId": account_id,
        "blobId": blob_id,
        "type": effective_type,
        "size": size,
    }))
    .into_response()
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct DownloadQuery {
    accept: Option<String>,
}

fn requested_type(query: &DownloadQuery) -> Option<&str> {
    let accept = query.accept.as_deref()?.trim();
    let usable = !accept.is_empty()
        && accept.len() <= 255
        && accept.contains('/')
        && accept.bytes().all(|b| b.is_ascii_graphic() || b == b' ');
    usable.then_some(accept)
}

pub async fn download(
    _auth: AuthedAccount,
    Path((account_id, blob_id, name)): Path<(String, String, String)>,
    query: Option<Query<DownloadQuery>>,
    State(state): State<AppState>,
) -> Response {
    let expected = state.ctx.account_id().await;
    if account_id != expected {
        return problem(StatusCode::NOT_FOUND, "unknown account");
    }
    let query = query.map(|Query(q)| q).unwrap_or_default();
    let accept = requested_type(&query);
    let respond = |data: Vec<u8>, stored_type: &str, name: &str| {
        build_blob_response(data, accept.unwrap_or(stored_type), name)
    };
    if let Ok(Some((data, ctype))) = state.ctx.db.jmap_blob_get(&blob_id) {
        let ct = ctype.as_deref().unwrap_or("application/octet-stream");
        return respond(data, ct, &name);
    }

    if let Some((aster_id, seq)) = parse_attachment_blob_id(&blob_id) {
        if !attachments_ready(&state, aster_id).await {
            return attachments_unavailable();
        }
        if let Ok(list) = state.ctx.db.get_message_attachments(aster_id) {
            if let Some(att) = list.into_iter().find(|a| a.seq == seq) {
                let ct = if att.content_type.contains('/') {
                    att.content_type.clone()
                } else {
                    "application/octet-stream".to_string()
                };
                return respond(att.data, &ct, &name);
            }
        }
        return problem(StatusCode::NOT_FOUND, "blob not found");
    }

    if let Ok(Some(m)) = state.ctx.db.get_cached_message(&blob_id) {
        if !attachments_ready(&state, &m.aster_id).await {
            return attachments_unavailable();
        }
        let Ok(Some(m)) = state.ctx.db.get_cached_message(&blob_id) else {
            return problem(StatusCode::NOT_FOUND, "blob not found");
        };
        let attachments = if m.attachments_state == crate::db::ATTACHMENTS_STORED {
            state.ctx.db.get_message_attachments(&m.aster_id).unwrap_or_default()
        } else {
            Vec::new()
        };
        let body = mime::build_rfc5322(&m, &attachments);
        return respond(body, "message/rfc822", &name);
    }

    if let Some(aster_id) = parse_body_blob_id(&blob_id) {
        if let Ok(Some(m)) = state.ctx.db.get_cached_message(aster_id) {
            let (text, is_html) = mime::text_part(&m);
            let content_type = if is_html { "text/html; charset=utf-8" } else { "text/plain; charset=utf-8" };
            return respond(text.into_bytes(), content_type, &name);
        }
    }

    problem(StatusCode::NOT_FOUND, "blob not found")
}

async fn attachments_ready(state: &AppState, aster_id: &str) -> bool {
    use crate::sync::poller::on_demand::{ensure_attachments, is_on_demand, AttachmentFill};
    let ctx = &state.ctx;
    ensure_attachments(&ctx.db, &ctx.client, &ctx.session, aster_id, Some(&ctx.broadcaster)).await
        != AttachmentFill::Unavailable
        && !is_on_demand(&ctx.db, aster_id)
}

fn attachments_unavailable() -> Response {
    let mut h = HeaderMap::new();
    h.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    let status = StatusCode::SERVICE_UNAVAILABLE;
    let body = problem_details(
        status,
        "about:blank",
        "the attachments of this message could not be downloaded; try again later",
    );
    let mut response = problem_response(status, &body);
    response.headers_mut().extend(h);
    response
}

pub fn attachment_blob_id(aster_id: &str, seq: i64) -> String {
    format!("{}_att_{}", aster_id, seq)
}

pub fn parse_attachment_blob_id(blob_id: &str) -> Option<(&str, i64)> {
    let (aster_id, seq) = blob_id.rsplit_once("_att_")?;
    if aster_id.is_empty() {
        return None;
    }
    Some((aster_id, seq.parse().ok()?))
}

/// The blob id of the text body of a message, which is what the body part
/// that `Email/get` lists refers to. The blob id of the message itself is the
/// whole message.
pub fn body_blob_id(aster_id: &str) -> String {
    format!("{}_body", aster_id)
}

pub fn parse_body_blob_id(blob_id: &str) -> Option<&str> {
    blob_id.strip_suffix("_body").filter(|id| !id.is_empty())
}

fn build_blob_response(data: Vec<u8>, content_type: &str, name: &str) -> Response {
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type).unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    if let Ok(v) = HeaderValue::from_str(&content_disposition(name)) {
        h.insert(header::CONTENT_DISPOSITION, v);
    } else {
        h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment"));
    }
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    (StatusCode::OK, h, data).into_response()
}

fn content_disposition(name: &str) -> String {
    let fallback = sanitize(name);
    let unicode = sanitize_unicode(name);
    if unicode.is_empty() || unicode == fallback {
        return format!("attachment; filename=\"{}\"", fallback);
    }
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        fallback,
        percent_encoding::utf8_percent_encode(&unicode, RFC8187_ATTR_CHAR)
    )
}

const RFC8187_ATTR_CHAR: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

fn sanitize_unicode(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | '"' | ':' | '*' | '?' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "download".to_string()
    } else {
        cleaned.chars().take(128).collect()
    }
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b);
    let out = h.finalize();
    let mut s = String::with_capacity(out.len() * 2);
    for byte in out.iter() {
        s.push_str(&format!("{:02x}", byte));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_body_of_a_message_has_a_blob_id_of_its_own() {
        assert_eq!(body_blob_id("msg-1"), "msg-1_body");
        assert_eq!(parse_body_blob_id("msg-1_body"), Some("msg-1"));
        assert_eq!(parse_body_blob_id("msg-1"), None);
        assert_eq!(parse_body_blob_id("_body"), None);
        assert_eq!(parse_attachment_blob_id("msg-1_body"), None);
    }

    #[test]
    fn a_blob_response_cannot_run_as_a_page_on_the_local_origin() {
        let response = build_blob_response(
            b"<script>alert(1)</script>".to_vec(),
            "text/html",
            "page.html",
        );
        let headers = response.headers();
        assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert_eq!(
            headers.get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "sandbox; default-src 'none'"
        );
        let disposition = headers.get(header::CONTENT_DISPOSITION).unwrap().to_str().unwrap();
        assert!(disposition.starts_with("attachment"), "got {}", disposition);
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/html");
    }

    #[test]
    fn a_blob_with_an_unusable_content_type_is_still_a_download() {
        let response = build_blob_response(vec![1, 2, 3], "text/html\r\nX-Injected: 1", "a\"b\r\n.html");
        let headers = response.headers();
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "application/octet-stream");
        assert!(headers.get("x-injected").is_none());
        let disposition = headers.get(header::CONTENT_DISPOSITION).unwrap().to_str().unwrap();
        assert_eq!(disposition, "attachment; filename=\"a_b__.html\"");
        assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    }

    #[test]
    fn sha256_hex_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_hex_is_64_hex_chars() {
        let h = sha256_hex(b"some payload");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn blob_id_format_matches_upload() {
        let blob_id = format!("blob-{}", sha256_hex(b"data"));
        assert!(blob_id.starts_with("blob-"));
        assert_eq!(blob_id.len(), 5 + 64);
    }

    #[test]
    fn sanitize_keeps_safe_chars() {
        assert_eq!(sanitize("file-name_1.txt"), "file-name_1.txt");
    }

    #[test]
    fn sanitize_replaces_unsafe_with_underscore() {
        assert_eq!(sanitize("a/b\\c d"), "a_b_c_d");
        assert_eq!(sanitize("../../etc/passwd"), ".._.._etc_passwd");
    }

    #[test]
    fn requested_type_accepts_media_types_only() {
        let q = |s: &str| DownloadQuery { accept: Some(s.to_string()) };
        assert_eq!(requested_type(&q("text/plain")), Some("text/plain"));
        assert_eq!(requested_type(&q("text/plain; charset=utf-8")), Some("text/plain; charset=utf-8"));
        assert_eq!(requested_type(&q("")), None);
        assert_eq!(requested_type(&q("plain")), None);
        assert_eq!(requested_type(&q("text/plain\r\nX: y")), None);
        assert_eq!(requested_type(&DownloadQuery::default()), None);
    }

    #[test]
    fn non_ascii_names_keep_an_encoded_utf8_filename() {
        let disp = content_disposition("Résumé 2026.pdf");
        assert_eq!(
            disp,
            "attachment; filename=\"R_sum__2026.pdf\"; filename*=UTF-8''R%C3%A9sum%C3%A9%202026.pdf"
        );
        assert!(HeaderValue::from_str(&disp).is_ok());
        let disp = content_disposition("報告.txt");
        assert!(disp.ends_with("filename*=UTF-8''%E5%A0%B1%E5%91%8A.txt"), "{}", disp);
    }

    #[test]
    fn ascii_names_keep_the_plain_filename_only() {
        assert_eq!(content_disposition("report-1.pdf"), "attachment; filename=\"report-1.pdf\"");
        let disp = content_disposition("../x\"\r\n.txt");
        assert!(!disp.contains('/') && !disp.contains('\r') && !disp.contains('\n'), "{}", disp);
    }

    #[test]
    fn sanitize_empty_yields_download() {
        assert_eq!(sanitize(""), "download");
    }

    #[test]
    fn sanitize_truncates_to_128() {
        let long = "a".repeat(500);
        assert_eq!(sanitize(&long).chars().count(), 128);
    }

    #[test]
    fn sanitize_strips_quotes_preventing_header_injection() {
        let out = sanitize("evil\"; rm -rf /");
        assert!(!out.contains('"'));
        assert!(!out.contains(' '));
    }

    #[test]
    fn build_blob_response_sets_headers() {
        let resp = build_blob_response(b"hello".to_vec(), "text/plain", "note.txt");
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp.headers().get(header::CONTENT_TYPE).unwrap();
        assert_eq!(ct.to_str().unwrap(), "text/plain");
        let disp = resp.headers().get(header::CONTENT_DISPOSITION).unwrap();
        assert_eq!(disp.to_str().unwrap(), "attachment; filename=\"note.txt\"");
    }

    #[test]
    fn build_blob_response_invalid_content_type_falls_back() {
        let resp = build_blob_response(vec![1, 2, 3], "bad\nvalue", "f");
        let ct = resp.headers().get(header::CONTENT_TYPE).unwrap();
        assert_eq!(ct.to_str().unwrap(), "application/octet-stream");
    }
}
