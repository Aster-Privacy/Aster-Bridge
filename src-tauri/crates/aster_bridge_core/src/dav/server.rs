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
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRef, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use tokio::sync::RwLock;

use crate::api_client::ApiClient;
use crate::auth::app_passwords::AppPasswords;
use crate::calendar::codec_ics::IcsCodec;
use crate::calendar::store::CalendarStore;
use crate::auth::session::Session;
use crate::jmap::auth::{AuthedAccount, JmapAuth};

use super::caldav::xml::CALDAV_NS;
use super::caldav::{ALLOW_HEADER, DAV_HEADER, WELL_KNOWN_CALDAV_PATH};
use super::store::{
    collection_ctag, is_safe_uid, ContactEntry, ContactsStore, DeleteOutcome, Preconditions,
    PutOutcome,
};
use super::http_util::{
    apply_response_headers, decode_segment, dav_error, empty_status, request_authority,
};
use super::xml::{
    escape_xml, parse_propfind, parse_report, PropRequest, QName, ReportRequest,
    CALENDARSERVER_NS, CARDDAV_NS, DAV_NS,
};

const ROOT_PATH: &str = "/";
const PRINCIPAL_PATH: &str = "/principals/user/";
const HOME_PATH: &str = "/addressbooks/user/";
const BOOK_PATH: &str = "/addressbooks/user/contacts/";
const WELL_KNOWN_PATH: &str = "/.well-known/carddav";
pub(crate) const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESOURCE_SIZE: usize = 512 * 1024;
const MAX_HEADER_COUNT: usize = 100;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
const CALENDARS_PREFIX: &str = "/calendars";
const ADDRESSBOOKS_PREFIX: &str = "/addressbooks";
const NAMESPACES: &str =
    r#"xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav" xmlns:CS="http://calendarserver.org/ns/" xmlns:CAL="urn:ietf:params:xml:ns:caldav""#;

#[derive(Clone)]
pub struct DavState {
    pub store: Arc<ContactsStore>,
    pub auth: Arc<JmapAuth>,
    pub bind_port: u16,
    pub use_https: bool,
    pub calendar: Option<Arc<CalendarStore>>,
}

impl FromRef<DavState> for Arc<JmapAuth> {
    fn from_ref(state: &DavState) -> Self {
        state.auth.clone()
    }
}

pub async fn run(
    addr: &str,
    session: Arc<RwLock<Session>>,
    client: Arc<ApiClient>,
    passwords: Arc<AppPasswords>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
) -> Result<(), String> {
    let sock_addr: SocketAddr = addr
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;

    if let Some(cfg) = tls_config {
        let app = build_app(session, client, passwords, sock_addr.port(), true);
        let listener = crate::port_picker::bind_loopback_listener(addr)
            .await
            .map_err(|e| format!("bind {} failed: {}", sock_addr, e))?;
        tracing::info!("CardDAV and CalDAV server listening on https://{}", sock_addr);
        return crate::http_listener::serve(listener, crate::conn_limit::Protocol::Dav, app, Some(cfg)).await;
    }

    let listener = crate::port_picker::bind_loopback_listener(addr)
        .await
        .map_err(|e| format!("bind {} failed: {}", sock_addr, e))?;

    serve(listener, session, client, passwords).await
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    session: Arc<RwLock<Session>>,
    client: Arc<ApiClient>,
    passwords: Arc<AppPasswords>,
) -> Result<(), String> {
    let sock_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let app = build_app(session, client, passwords, sock_addr.port(), false);

    tracing::info!("CardDAV and CalDAV server listening on http://{}", sock_addr);

    crate::http_listener::serve(listener, crate::conn_limit::Protocol::Dav, app, None).await
}

pub fn build_app(
    session: Arc<RwLock<Session>>,
    client: Arc<ApiClient>,
    passwords: Arc<AppPasswords>,
    bind_port: u16,
    use_https: bool,
) -> Router {
    let calendar = Arc::new(CalendarStore::new(client.clone(), session.clone(), Arc::new(IcsCodec)));
    build_app_with_calendar(session, client, passwords, bind_port, use_https, Some(calendar))
}

pub(crate) fn build_app_with_calendar(
    session: Arc<RwLock<Session>>,
    client: Arc<ApiClient>,
    passwords: Arc<AppPasswords>,
    bind_port: u16,
    use_https: bool,
    calendar: Option<Arc<CalendarStore>>,
) -> Router {
    let auth = Arc::new(JmapAuth {
        passwords,
        session: session.clone(),
    });
    let store = Arc::new(ContactsStore::new(client, session));

    let state = DavState {
        store,
        auth,
        bind_port,
        use_https,
        calendar,
    };

    let router = Router::new()
        .route(WELL_KNOWN_PATH, any(well_known))
        .route(WELL_KNOWN_CALDAV_PATH, any(well_known))
        .route(ROOT_PATH, any(collection_handler))
        .route("/principals", any(collection_handler))
        .route("/principals/", any(collection_handler))
        .route("/principals/user", any(collection_handler))
        .route(PRINCIPAL_PATH, any(collection_handler))
        .route("/addressbooks", any(collection_handler))
        .route("/addressbooks/", any(collection_handler))
        .route("/addressbooks/user", any(collection_handler))
        .route(HOME_PATH, any(collection_handler))
        .route("/addressbooks/user/contacts", any(collection_handler))
        .route(BOOK_PATH, any(collection_handler))
        .route("/addressbooks/user/contacts/:name", any(card_handler));

    super::caldav::routes(router)
        .layer(middleware::from_fn(request_deadline))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(move |req, next| {
            request_guard(req, next, bind_port, use_https)
        }))
        .layer(middleware::from_fn(loopback_only))
        .layer(middleware::from_fn_with_state(
            crate::shutdown::current(),
            crate::shutdown::hold_request,
        ))
        .layer(middleware::map_response(with_response_headers))
        .with_state(state)
}

async fn with_response_headers(mut resp: Response) -> Response {
    apply_response_headers(&mut resp);
    resp
}

async fn request_deadline(req: Request, next: Next) -> Response {
    match tokio::time::timeout(REQUEST_DEADLINE, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => {
            tracing::info!("dav request deadline reached");
            empty_status(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}

fn headers_too_large(headers: &HeaderMap) -> bool {
    if headers.len() > MAX_HEADER_COUNT {
        return true;
    }
    let total: usize = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
        .sum();
    total > MAX_HEADER_BYTES
}

fn under_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn content_type_allowed(method: &str, path: &str, content_type: &str) -> bool {
    match method {
        "PUT" if under_prefix(path, CALENDARS_PREFIX) => content_type == "text/calendar",
        "PUT" if under_prefix(path, ADDRESSBOOKS_PREFIX) => {
            matches!(content_type, "text/vcard" | "text/x-vcard" | "")
        }
        "PUT" => content_type.is_empty(),
        "PROPFIND" | "REPORT" | "PROPPATCH" => {
            matches!(content_type, "application/xml" | "text/xml" | "")
        }
        _ => true,
    }
}

async fn loopback_only(req: Request, next: Next) -> Response {
    match req.extensions().get::<ConnectInfo<SocketAddr>>().cloned() {
        Some(ConnectInfo(addr)) if crate::network::current().peer_allowed(addr.ip()) => next.run(req).await,
        _ => (StatusCode::FORBIDDEN, "loopback only").into_response(),
    }
}

async fn request_guard(req: Request, next: Next, port: u16, use_https: bool) -> Response {
    if headers_too_large(req.headers()) {
        return (
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers too large",
        )
            .into_response();
    }

    let host = match request_authority(&req) {
        Ok(Some(host)) => host,
        Ok(None) => return (StatusCode::FORBIDDEN, "bad host").into_response(),
        Err(status) => return (status, "bad host").into_response(),
    };
    let policy = crate::network::current();
    if !policy.host_allowed(&host, port) {
        return (StatusCode::FORBIDDEN, "bad host").into_response();
    }

    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    if let Some(first) = origins.next() {
        let scheme = if use_https { "https" } else { "http" };
        let allowed = origins.next().is_none()
            && first
                .to_str()
                .is_ok_and(|origin| policy.origin_allowed(origin, scheme, port));
        if !allowed {
            return (StatusCode::FORBIDDEN, "bad origin").into_response();
        }
    }

    for site in req.headers().get_all("sec-fetch-site") {
        let allowed = site.to_str().is_ok_and(|site| {
            site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none")
        });
        if !allowed {
            return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
        }
    }

    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();

    let method = req.method().as_str().to_uppercase();
    if !content_type_allowed(&method, req.uri().path(), &content_type) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported content type",
        )
            .into_response();
    }

    next.run(req).await
}

fn dav_headers() -> [(header::HeaderName, HeaderValue); 2] {
    [
        (
            header::HeaderName::from_static("dav"),
            HeaderValue::from_static(DAV_HEADER),
        ),
        (
            header::HeaderName::from_static("allow"),
            HeaderValue::from_static(ALLOW_HEADER),
        ),
    ]
}

fn options_response() -> Response {
    (StatusCode::OK, dav_headers(), "").into_response()
}

fn multistatus(body: String) -> Response {
    (
        StatusCode::MULTI_STATUS,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        )],
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus {}>{}</D:multistatus>",
            NAMESPACES, body
        ),
    )
        .into_response()
}

fn depth_of(headers: &HeaderMap) -> String {
    headers
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("0")
        .trim()
        .to_lowercase()
}

fn infinite_depth_refused() -> Response {
    dav_error(StatusCode::FORBIDDEN, "", "D:propfind-finite-depth")
}

fn prop_namespace(local: &str) -> &'static str {
    match local {
        "getctag" | "email-address-set" => CALENDARSERVER_NS,
        "addressbook-home-set"
        | "addressbook-description"
        | "supported-address-data"
        | "max-resource-size"
        | "address-data" => CARDDAV_NS,
        "calendar-home-set" | "calendar-user-address-set" => CALDAV_NS,
        _ => DAV_NS,
    }
}

fn namespace_prefix(ns: &str) -> Option<&'static str> {
    match ns {
        DAV_NS => Some("D"),
        CARDDAV_NS => Some("C"),
        CALENDARSERVER_NS => Some("CS"),
        CALDAV_NS => Some("CAL"),
        _ => None,
    }
}

fn empty_prop_element(name: &QName) -> String {
    let local = escape_xml(&name.local);
    match namespace_prefix(&name.ns) {
        Some(prefix) => format!("<{}:{}/>", prefix, local),
        None if name.ns.is_empty() => format!("<{} xmlns=\"\"/>", local),
        None => format!("<X:{} xmlns:X=\"{}\"/>", local, escape_xml(&name.ns)),
    }
}

fn render_propstats(request: &PropRequest, available: &[(&str, String)]) -> String {
    let mut found = String::new();
    let mut missing = String::new();

    if request.propname {
        for (key, _) in available {
            found.push_str(&empty_prop_element(&QName::new(prop_namespace(key), key)));
        }
    } else if request.allprop {
        for (_, xml) in available {
            found.push_str(xml);
        }
    } else {
        for name in &request.names {
            match available
                .iter()
                .find(|(key, _)| name.is(prop_namespace(key), key))
            {
                Some((_, xml)) => found.push_str(xml),
                None => missing.push_str(&empty_prop_element(name)),
            }
        }
    }

    let mut out = String::new();
    if !found.is_empty() {
        out.push_str(&format!(
            "<D:propstat><D:prop>{}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>",
            found
        ));
    }
    if !missing.is_empty() {
        out.push_str(&format!(
            "<D:propstat><D:prop>{}</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>",
            missing
        ));
    }
    if out.is_empty() {
        out.push_str("<D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat>");
    }
    out
}

fn response_block(href: &str, propstats: String) -> String {
    format!(
        "<D:response><D:href>{}</D:href>{}</D:response>",
        escape_xml(href),
        propstats
    )
}

fn privilege_set() -> String {
    "<D:current-user-privilege-set><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege><D:privilege><D:write-content/></D:privilege><D:privilege><D:write-properties/></D:privilege><D:privilege><D:bind/></D:privilege><D:privilege><D:unbind/></D:privilege></D:current-user-privilege-set>".to_string()
}

fn current_user_principal() -> String {
    format!(
        "<D:current-user-principal><D:href>{}</D:href></D:current-user-principal>",
        PRINCIPAL_PATH
    )
}

fn plain_collection_props(display_name: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "resourcetype",
            "<D:resourcetype><D:collection/></D:resourcetype>".to_string(),
        ),
        (
            "displayname",
            format!("<D:displayname>{}</D:displayname>", escape_xml(display_name)),
        ),
        ("current-user-principal", current_user_principal()),
        (
            "principal-URL",
            format!(
                "<D:principal-URL><D:href>{}</D:href></D:principal-URL>",
                PRINCIPAL_PATH
            ),
        ),
        (
            "principal-collection-set",
            format!(
                "<D:principal-collection-set><D:href>{}</D:href></D:principal-collection-set>",
                PRINCIPAL_PATH
            ),
        ),
        (
            "addressbook-home-set",
            format!(
                "<C:addressbook-home-set><D:href>{}</D:href></C:addressbook-home-set>",
                HOME_PATH
            ),
        ),
        (
            "calendar-home-set",
            format!(
                "<CAL:calendar-home-set><D:href>{}</D:href></CAL:calendar-home-set>",
                super::caldav::paths::CALENDAR_HOME
            ),
        ),
        ("current-user-privilege-set", privilege_set()),
        (
            "supported-report-set",
            "<D:supported-report-set/>".to_string(),
        ),
    ]
}

fn principal_addresses(session: &Session) -> Vec<String> {
    let mut out = vec![session.email.clone()];
    for identity in session.send_identities.iter().filter(|i| i.enabled) {
        if !out.iter().any(|a| a.eq_ignore_ascii_case(&identity.address)) {
            out.push(identity.address.clone());
        }
    }
    out
}

fn principal_props(email: &str, addresses: &[String]) -> Vec<(&'static str, String)> {
    let mut props = plain_collection_props(email);
    let hrefs: String = addresses
        .iter()
        .map(|a| format!("<D:href>mailto:{}</D:href>", escape_xml(a)))
        .collect();
    props.push((
        "calendar-user-address-set",
        format!("<CAL:calendar-user-address-set>{}</CAL:calendar-user-address-set>", hrefs),
    ));
    props[0] = (
        "resourcetype",
        "<D:resourcetype><D:principal/></D:resourcetype>".to_string(),
    );
    props.push((
        "email-address-set",
        format!(
            "<CS:email-address-set><CS:email-address>{}</CS:email-address></CS:email-address-set>",
            escape_xml(email)
        ),
    ));
    props
}

fn addressbook_props(ctag: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "resourcetype",
            "<D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>".to_string(),
        ),
        (
            "displayname",
            "<D:displayname>Contacts</D:displayname>".to_string(),
        ),
        (
            "addressbook-description",
            "<C:addressbook-description>Aster contacts</C:addressbook-description>".to_string(),
        ),
        (
            "supported-address-data",
            "<C:supported-address-data><C:address-data-type content-type=\"text/vcard\" version=\"3.0\"/></C:supported-address-data>".to_string(),
        ),
        (
            "max-resource-size",
            format!("<C:max-resource-size>{}</C:max-resource-size>", MAX_RESOURCE_SIZE),
        ),
        ("getctag", format!("<CS:getctag>{}</CS:getctag>", escape_xml(ctag))),
        ("current-user-principal", current_user_principal()),
        ("current-user-privilege-set", privilege_set()),
        (
            "supported-report-set",
            "<D:supported-report-set><D:supported-report><D:report><C:addressbook-multiget/></D:report></D:supported-report><D:supported-report><D:report><C:addressbook-query/></D:report></D:supported-report></D:supported-report-set>".to_string(),
        ),
    ]
}

fn card_props(entry: &ContactEntry, include_data: bool) -> Vec<(&'static str, String)> {
    let mut props = vec![
        ("resourcetype", "<D:resourcetype/>".to_string()),
        (
            "getetag",
            format!("<D:getetag>{}</D:getetag>", escape_xml(&entry.etag)),
        ),
        (
            "getcontenttype",
            "<D:getcontenttype>text/vcard; charset=utf-8</D:getcontenttype>".to_string(),
        ),
        (
            "getcontentlength",
            format!(
                "<D:getcontentlength>{}</D:getcontentlength>",
                entry.vcard.len()
            ),
        ),
    ];
    if include_data {
        props.push((
            "address-data",
            format!(
                "<C:address-data>{}</C:address-data>",
                escape_xml(&entry.vcard)
            ),
        ));
    }
    props
}

fn card_href(uid: &str) -> String {
    format!("{}{}.vcf", BOOK_PATH, uid)
}

fn uid_from_href(href: &str) -> Option<String> {
    let path = href.split(['?', '#']).next().unwrap_or(href);
    let path = match path.find("://") {
        Some(index) => {
            let rest = &path[index + 3..];
            let start = rest.find('/')?;
            &rest[start..]
        }
        None => path,
    };
    uid_from_segment(path.strip_prefix(BOOK_PATH)?)
}

fn uid_from_segment(raw: &str) -> Option<String> {
    let name = decode_segment(raw)?;
    let uid = name.strip_suffix(".vcf").unwrap_or(&name);
    is_safe_uid(uid).then(|| uid.to_string())
}

async fn well_known(req: Request) -> Response {
    if req.method().as_str().eq_ignore_ascii_case("OPTIONS") {
        return options_response();
    }
    (
        StatusCode::MOVED_PERMANENTLY,
        [(header::LOCATION, HeaderValue::from_static(ROOT_PATH))],
        "",
    )
        .into_response()
}

fn normalize_path(path: &str) -> String {
    if path.ends_with('/') {
        path.to_string()
    } else {
        format!("{}/", path)
    }
}

async fn collection_handler(
    _account: AuthedAccount,
    State(state): State<DavState>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let path = normalize_path(req.uri().path());

    if method == Method::OPTIONS {
        return options_response();
    }

    if method.as_str().eq_ignore_ascii_case("PROPFIND") {
        return propfind_collection(state, path, req).await;
    }

    if method.as_str().eq_ignore_ascii_case("REPORT") {
        if path != BOOK_PATH {
            return (StatusCode::FORBIDDEN, "reports are addressbook only").into_response();
        }
        return report_addressbook(state, req).await;
    }

    if method == Method::GET || method == Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, dav_headers(), "").into_response();
    }

    (StatusCode::METHOD_NOT_ALLOWED, dav_headers(), "").into_response()
}

async fn read_body(req: Request) -> Result<String, Response> {
    let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES)
        .await
        .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "body too large").into_response())?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| (StatusCode::BAD_REQUEST, "body must be utf-8").into_response())
}

async fn propfind_collection(state: DavState, path: String, req: Request) -> Response {
    let depth = depth_of(req.headers());
    if depth == "infinity" {
        return infinite_depth_refused();
    }
    let body = match read_body(req).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let props = match parse_propfind(&body) {
        Ok(props) => props,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    let (email, addresses) = {
        let session = state.auth.session.read().await;
        (session.email.clone(), principal_addresses(&session))
    };

    let mut out = String::new();

    match path.as_str() {
        PRINCIPAL_PATH => {
            out.push_str(&response_block(
                PRINCIPAL_PATH,
                render_propstats(&props, &principal_props(&email, &addresses)),
            ));
        }
        BOOK_PATH => {
            let entries = match state.store.list().await {
                Ok(entries) => entries,
                Err(e) => return store_error(e),
            };
            out.push_str(&response_block(
                BOOK_PATH,
                render_propstats(&props, &addressbook_props(&collection_ctag(&entries))),
            ));
            if depth != "0" {
                for entry in &entries {
                    out.push_str(&response_block(
                        &card_href(&entry.uid),
                        render_propstats(&props, &card_props(entry, props.wants(CARDDAV_NS, "address-data"))),
                    ));
                }
            }
        }
        HOME_PATH => {
            out.push_str(&response_block(
                HOME_PATH,
                render_propstats(&props, &plain_collection_props("Aster")),
            ));
            if depth != "0" {
                let entries = match state.store.list().await {
                    Ok(entries) => entries,
                    Err(e) => return store_error(e),
                };
                out.push_str(&response_block(
                    BOOK_PATH,
                    render_propstats(&props, &addressbook_props(&collection_ctag(&entries))),
                ));
            }
        }
        other => {
            out.push_str(&response_block(
                other,
                render_propstats(&props, &plain_collection_props("Aster")),
            ));
            if depth != "0" && other == ROOT_PATH {
                out.push_str(&response_block(
                    PRINCIPAL_PATH,
                    render_propstats(&props, &principal_props(&email, &addresses)),
                ));
            }
        }
    }

    multistatus(out)
}

async fn report_addressbook(state: DavState, req: Request) -> Response {
    let body = match read_body(req).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let report = match parse_report(&body) {
        Ok(report) => report,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    let entries = match state.store.list().await {
        Ok(entries) => entries,
        Err(e) => return store_error(e),
    };

    match report {
        ReportRequest::Query { filtered: true, .. } => dav_error(
            StatusCode::FORBIDDEN,
            r#"xmlns:C="urn:ietf:params:xml:ns:carddav""#,
            "C:supported-filter",
        ),
        ReportRequest::Query { props, .. } => {
            let mut out = String::new();
            for entry in &entries {
                out.push_str(&response_block(
                    &card_href(&entry.uid),
                    render_propstats(&props, &card_props(entry, props.wants(CARDDAV_NS, "address-data"))),
                ));
            }
            multistatus(out)
        }
        ReportRequest::Multiget { props, hrefs } => {
            let by_uid: HashMap<&str, &ContactEntry> =
                entries.iter().map(|e| (e.uid.as_str(), e)).collect();
            let mut out = String::new();
            for href in hrefs {
                let entry = uid_from_href(&href).and_then(|uid| by_uid.get(uid.as_str()).copied());
                match entry {
                    Some(entry) => out.push_str(&response_block(
                        &card_href(&entry.uid),
                        render_propstats(&props, &card_props(entry, props.wants(CARDDAV_NS, "address-data"))),
                    )),
                    None => out.push_str(&format!(
                        "<D:response><D:href>{}</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>",
                        escape_xml(&href)
                    )),
                }
            }
            multistatus(out)
        }
        ReportRequest::Unsupported => {
            dav_error(StatusCode::FORBIDDEN, "", "D:supported-report")
        }
    }
}

fn store_error_kind(error: &crate::error::BridgeError) -> &'static str {
    use crate::error::BridgeError;
    match error {
        BridgeError::Auth(_) => "auth",
        BridgeError::Api(_) => "api",
        BridgeError::Crypto(_) | BridgeError::DraftUnconfirmed => "crypto",
        BridgeError::Database(_) => "database",
        BridgeError::Network(_) => "network",
        BridgeError::Io(_) => "io",
        BridgeError::PlanLimit(_) | BridgeError::PlanUpgradeRequired(_) => "plan",
        BridgeError::ClientUpgradeRequired(_) => "client_upgrade",
        _ => "other",
    }
}

fn store_error(error: crate::error::BridgeError) -> Response {
    tracing::warn!(kind = store_error_kind(&error), "carddav store request failed");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "contacts are temporarily unavailable",
    )
        .into_response()
}

fn etag_values(headers: &HeaderMap, name: &str, weak: bool) -> Option<Vec<String>> {
    let mut values = headers.get_all(name).iter().peekable();
    values.peek()?;
    let mut tags = Vec::new();
    for value in values {
        let Ok(raw) = value.to_str() else {
            tags.push(String::new());
            continue;
        };
        for tag in raw.split(',').map(str::trim).filter(|v| !v.is_empty()) {
            let tag = if weak {
                tag.strip_prefix("W/").unwrap_or(tag).trim()
            } else {
                tag
            };
            tags.push(tag.to_string());
        }
    }
    Some(tags)
}

pub(crate) fn preconditions(headers: &HeaderMap) -> Preconditions {
    Preconditions {
        if_match: etag_values(headers, "if-match", false),
        if_none_match: etag_values(headers, "if-none-match", true),
    }
}

fn looks_like_vcard(body: &str) -> bool {
    let trimmed = body.trim();
    let starts = trimmed
        .get(..11)
        .is_some_and(|head| head.eq_ignore_ascii_case("BEGIN:VCARD"));
    let ends = trimmed
        .len()
        .checked_sub(9)
        .and_then(|start| trimmed.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case("END:VCARD"));
    starts && ends
}

async fn card_handler(
    _account: AuthedAccount,
    State(state): State<DavState>,
    req: Request,
) -> Response {
    let method = req.method().clone();

    if method == Method::OPTIONS {
        return options_response();
    }

    let raw_name = req
        .uri()
        .path()
        .strip_prefix(BOOK_PATH)
        .unwrap_or_default();
    let Some(uid) = uid_from_segment(raw_name) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };

    if method.as_str().eq_ignore_ascii_case("PROPFIND") {
        let body = match read_body(req).await {
            Ok(body) => body,
            Err(response) => return response,
        };
        let props = match parse_propfind(&body) {
            Ok(props) => props,
            Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
        };
        return match state.store.get(&uid).await {
            Ok(Some(entry)) => multistatus(response_block(
                &card_href(&entry.uid),
                render_propstats(&props, &card_props(&entry, props.wants(CARDDAV_NS, "address-data"))),
            )),
            Ok(None) => (StatusCode::NOT_FOUND, "not found").into_response(),
            Err(e) => store_error(e),
        };
    }

    if method == Method::GET || method == Method::HEAD {
        return match state.store.get(&uid).await {
            Ok(Some(entry)) => {
                let headers = [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/vcard; charset=utf-8"),
                    ),
                    (
                        header::ETAG,
                        HeaderValue::from_str(&entry.etag)
                            .unwrap_or(HeaderValue::from_static("\"0\"")),
                    ),
                ];
                if method == Method::HEAD {
                    (StatusCode::OK, headers, Body::empty()).into_response()
                } else {
                    (StatusCode::OK, headers, entry.vcard).into_response()
                }
            }
            Ok(None) => (StatusCode::NOT_FOUND, "not found").into_response(),
            Err(e) => store_error(e),
        };
    }

    if method == Method::PUT {
        let headers = req.headers().clone();
        let body = match read_body(req).await {
            Ok(body) => body,
            Err(response) => return response,
        };

        if !looks_like_vcard(&body) {
            return (StatusCode::BAD_REQUEST, "not a vcard").into_response();
        }

        return match state.store.put(&uid, &body, &preconditions(&headers)).await {
            Ok(PutOutcome::PreconditionFailed) => {
                (StatusCode::PRECONDITION_FAILED, "precondition failed").into_response()
            }
            Ok(PutOutcome::Stored(entry, created)) => {
                let status = if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::NO_CONTENT
                };
                if entry.vcard != body {
                    return status.into_response();
                }
                (
                    status,
                    [(
                        header::ETAG,
                        HeaderValue::from_str(&entry.etag)
                            .unwrap_or(HeaderValue::from_static("\"0\"")),
                    )],
                    "",
                )
                    .into_response()
            }
            Err(e) => store_error(e),
        };
    }

    if method == Method::DELETE {
        return match state.store.delete(&uid, &preconditions(req.headers())).await {
            Ok(DeleteOutcome::Deleted) => (StatusCode::NO_CONTENT, "").into_response(),
            Ok(DeleteOutcome::NotFound) => (StatusCode::NOT_FOUND, "not found").into_response(),
            Ok(DeleteOutcome::PreconditionFailed) => {
                (StatusCode::PRECONDITION_FAILED, "etag mismatch").into_response()
            }
            Err(e) => store_error(e),
        };
    }

    (StatusCode::METHOD_NOT_ALLOWED, dav_headers(), "").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn props(names: &[&str]) -> PropRequest {
        PropRequest {
            names: names
                .iter()
                .map(|n| QName::new(prop_namespace(n), n))
                .collect(),
            allprop: false,
            propname: false,
        }
    }

    fn sample_entry() -> ContactEntry {
        ContactEntry {
            revision: None,
            binding: Vec::new(),
            uid: "abc-123".to_string(),
            contact_id: "server-id".to_string(),
            etag: "\"deadbeef\"".to_string(),
            vcard: "BEGIN:VCARD\r\nFN:A & B\r\nEND:VCARD\r\n".to_string(),
            payload: serde_json::Value::Null,
        }
    }

    #[test]
    fn requested_props_that_exist_come_back_as_200() {
        let rendered = render_propstats(&props(&["getetag"]), &card_props(&sample_entry(), false));

        assert!(rendered.contains("<D:getetag>&quot;deadbeef&quot;</D:getetag>"));
        assert!(rendered.contains("HTTP/1.1 200 OK"));
        assert!(!rendered.contains("404"));
    }

    #[test]
    fn requested_props_that_do_not_exist_come_back_as_404() {
        let rendered = render_propstats(
            &props(&["getetag", "made-up-prop"]),
            &card_props(&sample_entry(), false),
        );

        assert!(rendered.contains("<D:made-up-prop/>"));
        assert!(rendered.contains("HTTP/1.1 404 Not Found"));
        assert!(rendered.contains("HTTP/1.1 200 OK"));
    }

    #[test]
    fn address_data_is_escaped_in_the_multistatus_body() {
        let rendered = render_propstats(&props(&["address-data"]), &card_props(&sample_entry(), true));

        assert!(rendered.contains("FN:A &amp; B"));
        assert!(!rendered.contains("FN:A & B"));
    }

    #[test]
    fn allprop_returns_every_available_property() {
        let request = PropRequest {
            names: Vec::new(),
            allprop: true,
            propname: false,
        };
        let rendered = render_propstats(&request, &addressbook_props("\"ctag\""));

        assert!(rendered.contains("<C:addressbook/>"));
        assert!(rendered.contains("<CS:getctag>&quot;ctag&quot;</CS:getctag>"));
        assert!(!rendered.contains("404"));
    }

    #[test]
    fn propname_returns_names_without_values() {
        let request = PropRequest {
            names: Vec::new(),
            allprop: false,
            propname: true,
        };
        let rendered = render_propstats(&request, &card_props(&sample_entry(), false));

        assert!(rendered.contains("<D:getetag/>"));
        assert!(!rendered.contains("deadbeef"));
    }

    #[test]
    fn a_missing_prop_name_cannot_inject_markup() {
        let request = PropRequest {
            names: vec![QName::new(DAV_NS, "<script>")],
            allprop: false,
            propname: false,
        };
        let rendered = render_propstats(&request, &card_props(&sample_entry(), false));

        assert!(rendered.contains("&lt;script&gt;"));
        assert!(!rendered.contains("<script>"));
    }

    #[test]
    fn hrefs_resolve_to_uids_and_reject_traversal() {
        assert_eq!(
            uid_from_href("/addressbooks/user/contacts/abc-123.vcf").as_deref(),
            Some("abc-123")
        );
        assert_eq!(
            uid_from_href("/addressbooks/user/contacts/abc-123").as_deref(),
            Some("abc-123")
        );
        assert!(uid_from_href("/addressbooks/user/contacts/../../secret").is_none());
        assert!(uid_from_href("/addressbooks/user/contacts/").is_none());
    }

    #[test]
    fn card_hrefs_live_under_the_addressbook() {
        assert_eq!(card_href("abc-123"), "/addressbooks/user/contacts/abc-123.vcf");
    }

    #[test]
    fn paths_are_normalized_with_a_trailing_slash() {
        assert_eq!(normalize_path("/principals/user"), PRINCIPAL_PATH);
        assert_eq!(normalize_path(PRINCIPAL_PATH), PRINCIPAL_PATH);
    }

    #[test]
    fn principal_props_expose_the_addressbook_home_set() {
        let rendered = render_propstats(
            &props(&["addressbook-home-set", "resourcetype"]),
            &principal_props("user@aster.test", &[]),
        );

        assert!(rendered.contains("<C:addressbook-home-set><D:href>/addressbooks/user/</D:href>"));
        assert!(rendered.contains("<D:principal/>"));
    }

    #[test]
    fn depth_defaults_to_zero_when_absent() {
        let mut headers = HeaderMap::new();
        assert_eq!(depth_of(&headers), "0");
        headers.insert("depth", HeaderValue::from_static("1"));
        assert_eq!(depth_of(&headers), "1");
        headers.insert("depth", HeaderValue::from_static("Infinity"));
        assert_eq!(depth_of(&headers), "infinity");
    }

    #[test]
    fn if_match_keeps_weak_tags_so_they_never_match() {
        let mut headers = HeaderMap::new();
        headers.insert("if-match", HeaderValue::from_static("W/\"a\", \"b\""));

        assert_eq!(
            etag_values(&headers, "if-match", false).unwrap(),
            vec!["W/\"a\"".to_string(), "\"b\"".to_string()]
        );
        assert!(etag_values(&headers, "if-none-match", true).is_none());
    }

    #[test]
    fn if_none_match_compares_weakly_across_header_lines() {
        let mut headers = HeaderMap::new();
        headers.insert("if-none-match", HeaderValue::from_static("W/\"a\""));
        headers.append("if-none-match", HeaderValue::from_static("\"b\""));

        assert_eq!(
            etag_values(&headers, "if-none-match", true).unwrap(),
            vec!["\"a\"".to_string(), "\"b\"".to_string()]
        );
    }

    #[test]
    fn dav_header_does_not_advertise_locking() {
        let headers = dav_headers();
        let dav = headers[0].1.to_str().unwrap();
        assert_eq!(dav, "1, 3, access-control, addressbook, calendar-access");
        assert!(!dav.split(',').any(|class| class.trim() == "2"));
    }

    #[test]
    fn a_missing_prop_keeps_its_own_namespace() {
        let request = PropRequest {
            names: vec![
                QName::new("urn:other", "getetag"),
                QName::new("", "bare"),
                QName::new("urn:x\"y", "quoted"),
            ],
            allprop: false,
            propname: false,
        };
        let rendered = render_propstats(&request, &card_props(&sample_entry(), false));

        assert!(rendered.contains("<X:getetag xmlns:X=\"urn:other\"/>"));
        assert!(rendered.contains("<bare xmlns=\"\"/>"));
        assert!(rendered.contains("xmlns:X=\"urn:x&quot;y\""));
        assert!(!rendered.contains("deadbeef"));
    }

    #[test]
    fn a_dav_namespace_ctag_is_not_the_calendarserver_ctag() {
        let request = PropRequest {
            names: vec![
                QName::new(DAV_NS, "getctag"),
                QName::new(CALENDARSERVER_NS, "getctag"),
            ],
            allprop: false,
            propname: false,
        };
        let rendered = render_propstats(&request, &addressbook_props("\"ctag\""));

        assert!(rendered.contains("<CS:getctag>&quot;ctag&quot;</CS:getctag>"));
        assert!(rendered.contains("<D:getctag/>"));
        assert!(rendered.contains("HTTP/1.1 404 Not Found"));
    }

    #[test]
    fn propname_uses_each_property_namespace() {
        let request = PropRequest {
            names: Vec::new(),
            allprop: false,
            propname: true,
        };
        let rendered = render_propstats(&request, &addressbook_props("\"ctag\""));

        assert!(rendered.contains("<CS:getctag/>"));
        assert!(rendered.contains("<C:addressbook-description/>"));
        assert!(rendered.contains("<D:displayname/>"));
        assert!(!rendered.contains("<D:getctag/>"));
    }

    #[test]
    fn principal_url_matches_its_exact_name() {
        let rendered = render_propstats(&props(&["principal-URL"]), &principal_props("u@aster.test", &[]));
        assert!(rendered.contains("<D:principal-URL><D:href>/principals/user/</D:href>"));

        let rendered = render_propstats(&props(&["principal-url"]), &principal_props("u@aster.test", &[]));
        assert!(rendered.contains("HTTP/1.1 404 Not Found"));
    }

    #[test]
    fn hrefs_are_percent_decoded_once() {
        assert_eq!(
            uid_from_href("/addressbooks/user/contacts/a%40b.vcf").as_deref(),
            Some("a@b")
        );
        assert_eq!(
            uid_from_href("http://127.0.0.1:1080/addressbooks/user/contacts/a%40b.vcf?x=1").as_deref(),
            Some("a@b")
        );
        assert!(uid_from_href("/addressbooks/user/contacts/a%2540b.vcf").is_none());
        assert!(uid_from_href("/addressbooks/user/contacts/a%2Fb.vcf").is_none());
        assert!(uid_from_href("/addressbooks/user/contacts/%2e%2e.vcf").is_none());
        assert!(uid_from_href("/addressbooks/user/contacts/a%00b.vcf").is_none());
        assert!(uid_from_href("/addressbooks/user/contacts/a%5Cb.vcf").is_none());
        assert!(uid_from_href("/addressbooks/user/contacts/%C3%A9.vcf").is_none());
        assert!(uid_from_href("/addressbooks/user/contacts/a/b.vcf").is_none());
    }

    #[test]
    fn a_vcard_body_must_start_and_end_as_a_vcard() {
        assert!(looks_like_vcard("BEGIN:VCARD\r\nFN:A\r\nEND:VCARD\r\n"));
        assert!(looks_like_vcard("\r\n  begin:vcard\nFN:A\nend:vcard\n\n"));
        assert!(!looks_like_vcard("junk BEGIN:VCARD\r\nEND:VCARD\r\n"));
        assert!(!looks_like_vcard("BEGIN:VCARD\r\nFN:A\r\nEND:VCARD\r\ntrailing"));
        assert!(!looks_like_vcard("BEGIN:VCARD\r\nFN:A\r\n"));
        assert!(!looks_like_vcard(""));
        assert!(!looks_like_vcard("BEGIN:VCARD"));
        assert!(!looks_like_vcard("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"));
    }

    #[test]
    fn content_types_are_checked_by_method_and_path() {
        let cases: &[(&str, &str, &str, bool)] = &[
            ("PUT", "/calendars/user/default/a.ics", "text/calendar", true),
            ("PUT", "/calendars/user/default/a.ics", "text/vcard", false),
            ("PUT", "/calendars/user/default/a.ics", "", false),
            ("PUT", "/calendars/user/default/a.ics", "application/xml", false),
            ("PUT", "/calendars", "text/calendar", true),
            ("PUT", "/addressbooks/user/contacts/a.vcf", "text/vcard", true),
            ("PUT", "/addressbooks/user/contacts/a.vcf", "text/x-vcard", true),
            ("PUT", "/addressbooks/user/contacts/a.vcf", "", true),
            ("PUT", "/addressbooks/user/contacts/a.vcf", "text/calendar", false),
            ("PUT", "/addressbooks/user/contacts/a.vcf", "text/plain", false),
            ("PUT", "/calendarsx/a.ics", "text/calendar", false),
            ("PUT", "/", "text/vcard", false),
            ("PUT", "/", "", true),
        ];
        for (method, path, kind, expected) in cases {
            assert_eq!(
                content_type_allowed(method, path, kind),
                *expected,
                "{} {} {:?}",
                method,
                path,
                kind
            );
        }
        for method in ["PROPFIND", "REPORT", "PROPPATCH"] {
            for path in ["/", "/addressbooks/user/contacts/", "/calendars/user/default/"] {
                for kind in ["application/xml", "text/xml", ""] {
                    assert!(content_type_allowed(method, path, kind), "{} {} {}", method, path, kind);
                }
                for kind in ["text/plain", "application/json", "text/calendar", "text/vcard"] {
                    assert!(!content_type_allowed(method, path, kind), "{} {} {}", method, path, kind);
                }
            }
        }
        for method in ["GET", "HEAD", "DELETE", "OPTIONS"] {
            assert!(content_type_allowed(method, "/calendars/user/default/a.ics", "text/plain"));
            assert!(content_type_allowed(method, "/addressbooks/user/contacts/a.vcf", "text/plain"));
        }
    }

    #[test]
    fn header_size_limits_count_entries_and_bytes() {
        let mut headers = HeaderMap::new();
        for i in 0..MAX_HEADER_COUNT {
            headers.insert(
                header::HeaderName::from_bytes(format!("x-h{}", i).as_bytes()).unwrap(),
                HeaderValue::from_static("v"),
            );
        }
        assert!(!headers_too_large(&headers));
        headers.insert("x-extra", HeaderValue::from_static("v"));
        assert!(headers_too_large(&headers));

        let mut headers = HeaderMap::new();
        headers.insert("x-big", HeaderValue::from_str(&"a".repeat(MAX_HEADER_BYTES - 5)).unwrap());
        assert!(!headers_too_large(&headers));
        headers.insert("x-big", HeaderValue::from_str(&"a".repeat(MAX_HEADER_BYTES)).unwrap());
        assert!(headers_too_large(&headers));
    }

    #[test]
    fn store_errors_log_a_kind_without_server_text() {
        let error = crate::error::BridgeError::Api("detail".to_string());
        assert_eq!(store_error_kind(&error), "api");
        let response = store_error(error);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use crate::dav::http_util::has_cors_header;
    use axum::extract::Path;
    use crate::auth::session::Session;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;
    use uuid::Uuid;

    type Rows = Arc<StdMutex<HashMap<String, Value>>>;

    async fn stub_backend() -> (String, Rows, Arc<AtomicUsize>) {
        let rows: Rows = Arc::new(StdMutex::new(HashMap::new()));
        let list_calls = Arc::new(AtomicUsize::new(0));

        let list_rows = rows.clone();
        let list_counter = list_calls.clone();
        let get_rows = rows.clone();
        let create_rows = rows.clone();
        let update_rows = rows.clone();
        let delete_rows = rows.clone();

        let app = Router::new()
            .route(
                "/contacts/v1",
                axum::routing::get(move || {
                    let rows = list_rows.clone();
                    list_counter.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let items: Vec<Value> =
                            rows.lock().unwrap().values().cloned().collect();
                        axum::Json(json!({
                            "items": items,
                            "next_cursor": Value::Null,
                            "has_more": false,
                        }))
                    }
                })
                .post(move |axum::Json(body): axum::Json<Value>| {
                    let rows = create_rows.clone();
                    async move {
                        let id = Uuid::new_v4().to_string();
                        let mut record = body.clone();
                        let object = record.as_object_mut().unwrap();
                        object.insert("id".to_string(), Value::from(id.clone()));
                        object.insert("created_at".to_string(), Value::from("2026-08-21T00:00:00Z"));
                        object.insert("updated_at".to_string(), Value::from("2026-08-21T00:00:00Z"));
                        rows.lock().unwrap().insert(id.clone(), record);
                        axum::Json(json!({ "id": id }))
                    }
                }),
            )
            .route(
                "/contacts/v1/:id",
                axum::routing::get(move |Path(id): Path<String>| {
                    let rows = get_rows.clone();
                    async move {
                        match rows.lock().unwrap().get(&id) {
                            Some(row) => axum::Json(row.clone()).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                })
                .put(
                    move |Path(id): Path<String>, axum::Json(body): axum::Json<Value>| {
                        let rows = update_rows.clone();
                        async move {
                            let mut guard = rows.lock().unwrap();
                            match guard.get_mut(&id) {
                                Some(existing) => {
                                    let target = existing.as_object_mut().unwrap();
                                    for (key, value) in body.as_object().unwrap() {
                                        target.insert(key.clone(), value.clone());
                                    }
                                    if let Some(Value::Object(later)) =
                                        target.remove("saved_elsewhere_next")
                                    {
                                        target.extend(later);
                                    }
                                    StatusCode::OK
                                }
                                None => StatusCode::NOT_FOUND,
                            }
                        }
                    },
                )
                .delete(move |Path(id): Path<String>| {
                    let rows = delete_rows.clone();
                    async move {
                        match rows.lock().unwrap().remove(&id) {
                            Some(_) => StatusCode::OK,
                            None => StatusCode::NOT_FOUND,
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, rows, list_calls)
    }

    async fn start_dav() -> (String, String, Rows, tempfile::TempDir) {
        let (base, auth, rows, _list_calls, dir) = start_dav_counting().await;
        (base, auth, rows, dir)
    }

    async fn start_dav_counting() -> (String, String, Rows, Arc<AtomicUsize>, tempfile::TempDir) {
        let (base, auth, rows, list_calls, dir, _task) =
            start_dav_scoped(crate::shutdown::ConnectionShutdown::never()).await;
        (base, auth, rows, list_calls, dir)
    }

    async fn start_dav_scoped(
        shutdown: crate::shutdown::ConnectionShutdown,
    ) -> (
        String,
        String,
        Rows,
        Arc<AtomicUsize>,
        tempfile::TempDir,
        tokio::task::JoinHandle<()>,
    ) {
        let (api_base, rows, list_calls) = stub_backend().await;

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Database::open_with_key(dir.path(), &[9u8; 32]).unwrap());
        let passwords = Arc::new(AppPasswords::new(db.clone()));
        let _ = passwords.store("test", "abcd-efgh-ijkl-mnop").unwrap();

        let session = Arc::new(RwLock::new(Session {
            data_kek: Some(zeroize::Zeroizing::new(STANDARD.encode([5u8; 32]))),
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: zeroize::Zeroizing::new("stub".to_string()),
            refresh_token: None,
            vault_passphrase: Vec::new(),
            identity_key: None,
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            send_identities: Vec::new(),
            default_sender_id: None,
            account_keys: Vec::new(),
            previous_keys: Default::default(),
            ratchet_recovery: Default::default(),
            external_pgp_key: None,
        }));

        let client = Arc::new(ApiClient::new_with_base_url(&api_base));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let auth = format!(
            "Basic {}",
            STANDARD.encode(b"tester@aster.test:abcd-efgh-ijkl-mnop")
        );

        let (s, c, p) = (session.clone(), client.clone(), passwords.clone());
        let task = tokio::spawn(shutdown.scope(async move {
            let _ = serve(listener, s, c, p).await;
        }));

        for _ in 0..200 {
            if reqwest::Client::new()
                .get(format!("{}/.well-known/carddav", base))
                .send()
                .await
                .is_ok()
            {
                return (base, auth, rows, list_calls, dir, task);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("carddav test server did not become ready")
    }

    fn dav_request(
        method: &str,
        url: &str,
        auth: &str,
    ) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), url)
            .header(reqwest::header::AUTHORIZATION, auth)
    }

    async fn tag_of(url: &str, auth: &str) -> String {
        let fetched = dav_request("GET", url, auth).send().await.unwrap();
        fetched.headers()["etag"].to_str().unwrap().to_string()
    }

    const CARD: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:ada-1\r\nFN:Ada Lovelace\r\nN:Lovelace;Ada;;;\r\nEMAIL;TYPE=INTERNET,WORK:ada@example.com\r\nTEL;TYPE=CELL:+15550000\r\nEND:VCARD\r\n";

    #[tokio::test]
    async fn a_put_does_not_hand_out_the_tag_of_a_card_the_client_never_saw() {
        let (base, auth, rows, _dir) = start_dav().await;
        let url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);
        let put = |card: String, tag: Option<reqwest::header::HeaderValue>| {
            let request = dav_request("PUT", &url, &auth).header("content-type", "text/vcard");
            match tag {
                Some(tag) => request.header("if-match", tag),
                None => request,
            }
            .body(card)
            .send()
        };
        assert_eq!(put(CARD.to_string(), None).await.unwrap().status(), 201);
        let opened = dav_request("GET", &url, &auth).send().await.unwrap();
        let opened_tag = opened.headers()["etag"].clone();

        let keys =
            crate::crypto::contacts::ContactsKeys::from_data_kek_b64(&STANDARD.encode([5u8; 32]))
                .unwrap();
        let stored = || {
            let row = rows.lock().unwrap().values().next().unwrap().clone();
            keys.decrypt_data(
                row["encrypted_data"].as_str().unwrap(),
                row["data_nonce"].as_str().unwrap(),
            )
            .unwrap()
        };
        let mut elsewhere = stored();
        elsewhere["notes"] = Value::from("added on another device");
        elsewhere["company"] = Value::from("Acme");
        let sealed = keys.encrypt_data(&elsewhere).unwrap();
        rows.lock().unwrap().values_mut().next().unwrap()["saved_elsewhere_next"] = json!({
            "encrypted_data": sealed.encrypted_data,
            "data_nonce": sealed.data_nonce,
            "integrity_hash": sealed.integrity_hash,
        });

        let first = CARD.replace("END:VCARD", "ORG:Acme\r\nEND:VCARD");
        let saved = put(first.clone(), Some(opened_tag.clone())).await.unwrap();
        assert_eq!(saved.status(), 204);
        let next_tag = saved.headers().get("etag").cloned().unwrap_or(opened_tag);

        let second = first.replace("END:VCARD", "TITLE:Countess\r\nEND:VCARD");
        assert_eq!(put(second, Some(next_tag)).await.unwrap().status(), 412);
        assert_eq!(stored()["notes"], Value::from("added on another device"));

        let fresh = dav_request("GET", &url, &auth).send().await.unwrap();
        let fresh_tag = fresh.headers()["etag"].clone();
        let card = fresh
            .text()
            .await
            .unwrap()
            .replace("END:VCARD", "TITLE:Countess\r\nEND:VCARD");
        assert_eq!(put(card, Some(fresh_tag)).await.unwrap().status(), 204);
        assert_eq!(stored()["notes"], Value::from("added on another device"));
        assert_eq!(stored()["job_title"], Value::from("Countess"));
    }

    #[tokio::test]
    async fn well_known_redirects_to_the_service_root() {
        let (base, _auth, _rows, _dir) = start_dav().await;
        let response = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(format!("{}/.well-known/carddav", base))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 301);
        assert_eq!(response.headers()["location"], "/");
    }

    #[tokio::test]
    async fn propfind_requires_authentication() {
        let (base, _auth, _rows, _dir) = start_dav().await;
        let response = reqwest::Client::new()
            .request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("{}/", base))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn a_bad_app_password_is_rejected() {
        let (base, _auth, _rows, _dir) = start_dav().await;
        let bad = format!(
            "Basic {}",
            STANDARD.encode(b"tester@aster.test:wrong-wrong-wrong")
        );
        let response = dav_request("PROPFIND", &format!("{}/", base), &bad)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn options_advertises_the_addressbook_capability() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let response = dav_request("OPTIONS", &format!("{}/", base), &auth)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 200);
        assert!(response.headers()["dav"]
            .to_str()
            .unwrap()
            .contains("addressbook"));
    }

    #[tokio::test]
    async fn discovery_walks_root_to_principal_to_addressbook() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let root = dav_request("PROPFIND", &format!("{}/", base), &auth)
            .header("depth", "0")
            .header("content-type", "application/xml")
            .body(r#"<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>"#)
            .send()
            .await
            .unwrap();
        assert_eq!(root.status(), 207);
        let body = root.text().await.unwrap();
        assert!(body.contains("<D:href>/principals/user/</D:href>"));

        let principal = dav_request("PROPFIND", &format!("{}/principals/user/", base), &auth)
            .header("depth", "0")
            .header("content-type", "application/xml")
            .body(r#"<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><C:addressbook-home-set/></D:prop></D:propfind>"#)
            .send()
            .await
            .unwrap();
        assert_eq!(principal.status(), 207);
        let body = principal.text().await.unwrap();
        assert!(body.contains("<D:href>/addressbooks/user/</D:href>"));

        let home = dav_request("PROPFIND", &format!("{}/addressbooks/user/", base), &auth)
            .header("depth", "1")
            .header("content-type", "application/xml")
            .body(r#"<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:displayname/></D:prop></D:propfind>"#)
            .send()
            .await
            .unwrap();
        assert_eq!(home.status(), 207);
        let body = home.text().await.unwrap();
        assert!(body.contains("<D:href>/addressbooks/user/contacts/</D:href>"));
        assert!(body.contains("<C:addressbook/>"));
    }

    #[tokio::test]
    async fn a_card_survives_put_get_and_delete() {
        let (base, auth, rows, _dir) = start_dav().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let created = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201);
        assert!(!created.headers().contains_key("etag"));
        assert_eq!(rows.lock().unwrap().len(), 1);

        let stored = rows.lock().unwrap().values().next().unwrap().clone();
        assert!(!stored["encrypted_data"].as_str().unwrap().is_empty());
        let blob = stored.to_string();
        assert!(!blob.contains("Lovelace"));
        assert!(!blob.contains("ada@example.com"));

        let fetched = dav_request("GET", &card_url, &auth).send().await.unwrap();
        assert_eq!(fetched.status(), 200);
        assert_eq!(
            fetched.headers()["content-type"],
            "text/vcard; charset=utf-8"
        );
        let text = fetched.text().await.unwrap();
        assert!(text.contains("UID:ada-1\r\n"));
        assert!(text.contains("FN:Ada Lovelace\r\n"));
        assert!(text.contains("ada@example.com"));
        assert!(text.contains("+15550000"));

        let updated = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(updated.status(), 204);
        assert_eq!(rows.lock().unwrap().len(), 1);

        let removed = dav_request("DELETE", &card_url, &auth).send().await.unwrap();
        assert_eq!(removed.status(), 204);
        assert!(rows.lock().unwrap().is_empty());

        let gone = dav_request("GET", &card_url, &auth).send().await.unwrap();
        assert_eq!(gone.status(), 404);
    }

    #[tokio::test]
    async fn the_addressbook_lists_cards_and_the_ctag_tracks_changes() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let book_url = format!("{}/addressbooks/user/contacts/", base);

        let ctag_body = r#"<D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/"><D:prop><CS:getctag/></D:prop></D:propfind>"#;
        let before = dav_request("PROPFIND", &book_url, &auth)
            .header("depth", "0")
            .header("content-type", "application/xml")
            .body(ctag_body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        dav_request("PUT", &format!("{}ada-1.vcf", book_url), &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();

        let listing = dav_request("PROPFIND", &book_url, &auth)
            .header("depth", "1")
            .header("content-type", "application/xml")
            .body(r#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#)
            .send()
            .await
            .unwrap();
        assert_eq!(listing.status(), 207);
        let body = listing.text().await.unwrap();
        assert!(body.contains("<D:href>/addressbooks/user/contacts/ada-1.vcf</D:href>"));

        let after = dav_request("PROPFIND", &book_url, &auth)
            .header("depth", "0")
            .header("content-type", "application/xml")
            .body(ctag_body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        assert_ne!(before, after);
    }

    #[tokio::test]
    async fn multiget_returns_the_requested_cards_with_data() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let book_url = format!("{}/addressbooks/user/contacts/", base);

        dav_request("PUT", &format!("{}ada-1.vcf", book_url), &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();

        let report = dav_request("REPORT", &book_url, &auth)
            .header("depth", "1")
            .header("content-type", "application/xml")
            .body(
                r#"<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
                    <D:prop><D:getetag/><C:address-data/></D:prop>
                    <D:href>/addressbooks/user/contacts/ada-1.vcf</D:href>
                    <D:href>/addressbooks/user/contacts/missing.vcf</D:href>
                  </C:addressbook-multiget>"#,
            )
            .send()
            .await
            .unwrap();

        assert_eq!(report.status(), 207);
        let body = report.text().await.unwrap();
        assert!(body.contains("BEGIN:VCARD"));
        assert!(body.contains("FN:Ada Lovelace"));
        assert!(body.contains("404 Not Found"));
    }

    #[tokio::test]
    async fn addressbook_query_returns_every_card() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let book_url = format!("{}/addressbooks/user/contacts/", base);

        dav_request("PUT", &format!("{}ada-1.vcf", book_url), &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();

        let report = dav_request("REPORT", &book_url, &auth)
            .header("depth", "1")
            .header("content-type", "application/xml")
            .body(
                r#"<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
                    <D:prop><D:getetag/><C:address-data/></D:prop><C:filter/>
                  </C:addressbook-query>"#,
            )
            .send()
            .await
            .unwrap();

        assert_eq!(report.status(), 207);
        assert!(report.text().await.unwrap().contains("FN:Ada Lovelace"));
    }

    #[tokio::test]
    async fn conditional_writes_are_honored() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let created = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-none-match", "*")
            .body(CARD)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201);
        let etag = tag_of(&card_url, &auth).await;

        let duplicate = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-none-match", "*")
            .body(CARD)
            .send()
            .await
            .unwrap();
        assert_eq!(duplicate.status(), 412);

        let stale = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-match", "\"stale\"")
            .body(CARD)
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), 412);

        let fresh = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-match", &etag)
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(fresh.status(), 204);
    }

    #[tokio::test]
    async fn conditional_writes_see_changes_made_elsewhere() {
        let (base, auth, rows, _dir) = start_dav().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let created = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201);
        let etag = tag_of(&card_url, &auth).await;

        for row in rows.lock().unwrap().values_mut() {
            row["updated_at"] = Value::from("2026-08-22T00:00:00Z");
        }

        let stale_put = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-match", &etag)
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_put.status(), 412);

        let stale_delete = dav_request("DELETE", &card_url, &auth)
            .header("if-match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(stale_delete.status(), 412);
        assert_eq!(rows.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn concurrent_conditional_writes_let_only_one_through() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let created = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();
        let etag = tag_of(&card_url, &auth).await;

        let send = |email: &str| {
            dav_request("PUT", &card_url, &auth)
                .header("content-type", "text/vcard")
                .header("if-match", &etag)
                .body(CARD.replace("ada@example.com", email))
                .send()
        };
        let (first, second) = tokio::join!(send("first@example.com"), send("second@example.com"));
        let mut statuses = vec![first.unwrap().status(), second.unwrap().status()];
        statuses.sort();
        assert_eq!(statuses, vec![StatusCode::NO_CONTENT, StatusCode::PRECONDITION_FAILED]);

        let (first, second) = tokio::join!(
            dav_request("PUT", &format!("{}/addressbooks/user/contacts/new-1.vcf", base), &auth)
                .header("content-type", "text/vcard")
                .header("if-none-match", "*")
                .body(CARD.replace("ada-1", "new-1"))
                .send(),
            dav_request("PUT", &format!("{}/addressbooks/user/contacts/new-1.vcf", base), &auth)
                .header("content-type", "text/vcard")
                .header("if-none-match", "*")
                .body(CARD.replace("ada-1", "new-1"))
                .send()
        );
        let mut statuses = vec![first.unwrap().status(), second.unwrap().status()];
        statuses.sort();
        assert_eq!(statuses, vec![StatusCode::CREATED, StatusCode::PRECONDITION_FAILED]);
    }

    #[tokio::test]
    async fn if_none_match_refuses_a_matching_etag() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let created = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();
        let etag = tag_of(&card_url, &auth).await;

        let refused = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-none-match", &etag)
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 412);

        let accepted = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-none-match", "\"other\"")
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(accepted.status(), 204);
    }

    #[tokio::test]
    async fn writes_do_not_reload_the_contact_list() {
        let (base, auth, _rows, list_calls, _dir) = start_dav_counting().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let created = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201);
        assert_eq!(list_calls.load(Ordering::SeqCst), 1);

        let updated = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(updated.status(), 204);
        let etag = tag_of(&card_url, &auth).await;

        let conditional = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-match", &etag)
            .body(CARD.replace("Ada Lovelace", "Ada C Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(conditional.status(), 204);

        let other_url = format!("{}/addressbooks/user/contacts/bob-1.vcf", base);
        let other = dav_request("PUT", &other_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD.replace("ada-1", "bob-1"))
            .send()
            .await
            .unwrap();
        assert_eq!(other.status(), 201);

        let deleted = dav_request("DELETE", &other_url, &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(deleted.status(), 204);
        let calls = list_calls.load(Ordering::SeqCst);
        assert!(calls < 5, "five writes reloaded the listing {} times", calls);
    }

    #[tokio::test]
    async fn sync_collection_is_answered_as_an_unsupported_report() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request(
            "REPORT",
            &format!("{}/addressbooks/user/contacts/", base),
            &auth,
        )
        .header("content-type", "application/xml")
        .body(r#"<D:sync-collection xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:sync-collection>"#)
        .send()
        .await
        .unwrap();

        assert_eq!(response.status(), 403);
        assert!(response.text().await.unwrap().contains("supported-report"));
    }

    #[tokio::test]
    async fn a_cross_site_request_is_blocked() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request("PROPFIND", &format!("{}/", base), &auth)
            .header("sec-fetch-site", "cross-site")
            .header("content-type", "application/xml")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 403);
    }

    #[tokio::test]
    async fn a_foreign_host_header_is_blocked() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request("PROPFIND", &format!("{}/", base), &auth)
            .header(reqwest::header::HOST, "evil.example")
            .header("content-type", "application/xml")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 403);
    }

    #[tokio::test]
    async fn a_doctype_in_a_propfind_body_is_rejected() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request("PROPFIND", &format!("{}/", base), &auth)
            .header("content-type", "application/xml")
            .body(
                r#"<!DOCTYPE propfind [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><D:propfind xmlns:D="DAV:"><D:prop><D:displayname>&xxe;</D:displayname></D:prop></D:propfind>"#,
            )
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 400);
    }

    #[tokio::test]
    async fn a_traversal_resource_name_is_not_found() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request(
            "GET",
            &format!("{}/addressbooks/user/contacts/%2e%2e%2fsecret", base),
            &auth,
        )
        .send()
        .await
        .unwrap();

        assert!(response.status() == 404 || response.status() == 400);
    }

    #[tokio::test]
    async fn closing_connections_drops_an_idle_keep_alive_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (trigger, shutdown) = crate::shutdown::channel();
        let (base, auth, _rows, _list_calls, _dir, task) = start_dav_scoped(shutdown).await;
        let host = base.trim_start_matches("http://").to_string();

        let mut stream = tokio::net::TcpStream::connect(&host).await.unwrap();
        let request = format!(
            "OPTIONS /dav/ HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\n\r\n",
            host, auth
        );
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut seen = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let wait = if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(20)
            };
            match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => panic!("the connection closed before the bridge stopped"),
                Ok(Ok(n)) => seen.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => panic!("read failed before the bridge stopped: {}", e),
                Err(_) => break,
            }
        }
        assert!(
            String::from_utf8_lossy(&seen).starts_with("HTTP/1.1 "),
            "response was {:?}",
            String::from_utf8_lossy(&seen)
        );

        trigger.close_connections();
        task.abort();

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
            .await
            .expect("a keep-alive connection stayed open after connections were closed")
            .ok();

        stream.write_all(request.as_bytes()).await.ok();
        let mut late = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut late)).await;
        assert!(late.is_empty(), "the closed connection still answered a request");
    }

    #[tokio::test]
    async fn an_infinite_depth_propfind_is_refused() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request("PROPFIND", &format!("{}/addressbooks/user/contacts/", base), &auth)
            .header("depth", "infinity")
            .header("content-type", "application/xml")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 403);
        assert!(response.text().await.unwrap().contains("<D:propfind-finite-depth/>"));
    }

    #[tokio::test]
    async fn a_filtered_addressbook_query_is_refused() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request("REPORT", &format!("{}/addressbooks/user/contacts/", base), &auth)
            .header("depth", "1")
            .header("content-type", "application/xml")
            .body(
                r#"<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
                    <D:prop><D:getetag/></D:prop>
                    <C:filter><C:prop-filter name="FN"><C:text-match>Ada</C:text-match></C:prop-filter></C:filter>
                  </C:addressbook-query>"#,
            )
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 403);
        assert!(response.text().await.unwrap().contains("<C:supported-filter/>"));
    }

    #[tokio::test]
    async fn an_encoded_resource_name_is_decoded_once() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let book_url = format!("{}/addressbooks/user/contacts/", base);

        let created = dav_request("PUT", &format!("{}a%40b.vcf", book_url), &auth)
            .header("content-type", "text/vcard")
            .body(CARD.replace("ada-1", "a@b"))
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201);

        let fetched = dav_request("GET", &format!("{}a@b.vcf", book_url), &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(fetched.status(), 200);

        let double = dav_request("GET", &format!("{}a%2540b.vcf", book_url), &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(double.status(), 404);

        let report = dav_request("REPORT", &book_url, &auth)
            .header("depth", "1")
            .header("content-type", "application/xml")
            .body(
                r#"<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
                    <D:prop><C:address-data/></D:prop>
                    <D:href>/addressbooks/user/contacts/a%40b.vcf</D:href>
                  </C:addressbook-multiget>"#,
            )
            .send()
            .await
            .unwrap();
        assert_eq!(report.status(), 207);
        assert!(report.text().await.unwrap().contains("FN:Ada Lovelace"));
    }

    #[tokio::test]
    async fn a_weak_if_match_never_matches() {
        let (base, auth, _rows, _dir) = start_dav().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let created = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(CARD)
            .send()
            .await
            .unwrap();
        let etag = tag_of(&card_url, &auth).await;

        let weak = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-match", format!("W/{}", etag))
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(weak.status(), 412);

        let weak_none = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .header("if-none-match", format!("W/{}", etag))
            .body(CARD.replace("Ada Lovelace", "Ada B Lovelace"))
            .send()
            .await
            .unwrap();
        assert_eq!(weak_none.status(), 412);
    }

    #[tokio::test]
    async fn a_body_with_markup_around_a_vcard_is_refused() {
        let (base, auth, rows, _dir) = start_dav().await;
        let card_url = format!("{}/addressbooks/user/contacts/ada-1.vcf", base);

        let response = dav_request("PUT", &card_url, &auth)
            .header("content-type", "text/vcard")
            .body(format!("<html>{}</html>", CARD))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 400);
        assert!(rows.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_card_put_with_another_content_type_is_refused() {
        let (base, auth, rows, _dir) = start_dav().await;

        let response = dav_request("PUT", &format!("{}/addressbooks/user/contacts/ada-1.vcf", base), &auth)
            .header("content-type", "text/plain")
            .body(CARD)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 415);
        assert!(rows.lock().unwrap().is_empty());
    }

    async fn call_router(app: &Router, mut req: axum::http::Request<Body>) -> Response {
        req.extensions_mut().insert(ConnectInfo(limit_test_peer()));
        let mut app = app.clone();
        match tower_service::Service::call(&mut app, req).await {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }

    fn propfind_with_host(host: Option<&str>) -> axum::http::Request<Body> {
        let mut builder = axum::http::Request::builder().method("PROPFIND").uri("/");
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn only_loopback_host_names_on_the_bound_port_pass() {
        let (app, _dir) = limit_test_app();

        for host in [
            "127.0.0.1:41443",
            "localhost:41443",
            "LOCALHOST:41443",
            "LocalHost:41443",
            "[::1]:41443",
        ] {
            let response = call_router(&app, propfind_with_host(Some(host))).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{}", host);
        }

        for host in [
            "evil.com",
            "evil.com:41443",
            "127.0.0.1.nip.io:41443",
            "localhost.evil.com:41443",
            "127.0.0.1:41443.evil.com",
            "localhost.:41443",
            "127.0.0.1.:41443",
            "localhost",
            "127.0.0.1",
            "[::1]",
            "127.0.0.1:1",
            "localhost:41444",
            "[::1]:1",
            "[0:0:0:0:0:0:0:1]:41443",
            "[::ffff:127.0.0.1]:41443",
            "127.1:41443",
            "2130706433:41443",
            "0.0.0.0:41443",
            "user@127.0.0.1:41443",
        ] {
            let response = call_router(&app, propfind_with_host(Some(host))).await;
            assert!(
                response.status() == StatusCode::FORBIDDEN || response.status() == StatusCode::BAD_REQUEST,
                "{} gave {}",
                host,
                response.status()
            );
            assert_ne!(response.status(), StatusCode::UNAUTHORIZED, "{}", host);
        }

        let response = call_router(&app, propfind_with_host(None)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_request_authority_is_checked_with_the_host() {
        let (app, _dir) = limit_test_app();

        let absolute = axum::http::Request::builder()
            .method("PROPFIND")
            .uri("http://127.0.0.1:41443/")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call_router(&app, absolute).await.status(), StatusCode::UNAUTHORIZED);

        let foreign = axum::http::Request::builder()
            .method("PROPFIND")
            .uri("http://evil.com:41443/")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call_router(&app, foreign).await.status(), StatusCode::FORBIDDEN);

        let mismatched = axum::http::Request::builder()
            .method("PROPFIND")
            .uri("http://127.0.0.1:41443/")
            .header(header::HOST, "localhost:41443")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call_router(&app, mismatched).await.status(), StatusCode::BAD_REQUEST);

        let doubled = axum::http::Request::builder()
            .method("PROPFIND")
            .uri("/")
            .header(header::HOST, "127.0.0.1:41443")
            .header(header::HOST, "evil.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call_router(&app, doubled).await.status(), StatusCode::BAD_REQUEST);
    }

    fn guarded_request(path: &str, headers: &[(&str, &str)]) -> axum::http::Request<Body> {
        let mut builder = axum::http::Request::builder()
            .method("PROPFIND")
            .uri(path)
            .header(header::HOST, "127.0.0.1:41443");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn browser_origins_and_fetch_sites_are_refused() {
        let (app, _dir) = limit_test_app();

        for path in ["/", "/calendars/user/default/", "/addressbooks/user/contacts/"] {
            for origin in [
                "http://evil.com",
                "null",
                "https://127.0.0.1:41443",
                "http://127.0.0.1:41444",
                "http://127.0.0.1:41443/x",
                "http://localhost.:41443",
            ] {
                let response = call_router(&app, guarded_request(path, &[("origin", origin)])).await;
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{} {}", path, origin);
            }

            let response = call_router(
                &app,
                guarded_request(
                    path,
                    &[("origin", "http://127.0.0.1:41443"), ("origin", "http://127.0.0.1:41443")],
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{} two origins", path);

            for site in ["cross-site", "same-site", "Cross-Site", ""] {
                let response = call_router(&app, guarded_request(path, &[("sec-fetch-site", site)])).await;
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{} {:?}", path, site);
            }

            let response = call_router(
                &app,
                guarded_request(path, &[("sec-fetch-site", "none"), ("sec-fetch-site", "cross-site")]),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{} mixed sites", path);
        }

        for headers in [
            vec![("origin", "http://127.0.0.1:41443")],
            vec![("origin", "http://localhost:41443")],
            vec![("sec-fetch-site", "same-origin")],
            vec![("sec-fetch-site", "none")],
            vec![],
        ] {
            let response = call_router(&app, guarded_request("/", &headers)).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{:?}", headers);
        }
    }

    #[tokio::test]
    async fn oversized_request_headers_are_refused() {
        let (app, _dir) = limit_test_app();

        let many: Vec<(String, String)> = (0..MAX_HEADER_COUNT + 1)
            .map(|i| (format!("x-h{}", i), "v".to_string()))
            .collect();
        let borrowed: Vec<(&str, &str)> = many.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        let response = call_router(&app, guarded_request("/", &borrowed)).await;
        assert_eq!(response.status(), StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);

        let big = "a".repeat(MAX_HEADER_BYTES + 1);
        let response = call_router(&app, guarded_request("/", &[("x-big", big.as_str())])).await;
        assert_eq!(response.status(), StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }

    fn assert_safe_headers(response: &Response) {
        let headers = response.headers();
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["content-security-policy"], "default-src 'none'; sandbox");
        assert_eq!(headers["referrer-policy"], "no-referrer");
        assert!(!has_cors_header(headers));
    }

    #[tokio::test]
    async fn every_response_carries_the_safe_headers() {
        let (app, _dir) = limit_test_app();

        let unauthorized = call_router(&app, guarded_request("/", &[])).await;
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        assert_safe_headers(&unauthorized);

        let forbidden = call_router(&app, propfind_with_host(Some("evil.com"))).await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert_safe_headers(&forbidden);

        let unsupported = call_router(
            &app,
            axum::http::Request::builder()
                .method("PUT")
                .uri("/addressbooks/user/contacts/a.vcf")
                .header(header::HOST, "127.0.0.1:41443")
                .header(header::CONTENT_TYPE, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(unsupported.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_safe_headers(&unsupported);

        let preflight = call_router(
            &app,
            axum::http::Request::builder()
                .method("OPTIONS")
                .uri("/")
                .header(header::HOST, "127.0.0.1:41443")
                .header("origin", "http://evil.com")
                .header("access-control-request-method", "PROPFIND")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(preflight.status(), StatusCode::FORBIDDEN);
        assert_safe_headers(&preflight);
    }

    #[tokio::test]
    async fn served_pages_carry_the_safe_headers() {
        let (base, auth, _rows, _dir) = start_dav().await;

        let response = dav_request("PROPFIND", &format!("{}/", base), &auth)
            .header("depth", "0")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 207);
        let headers = response.headers();
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["content-security-policy"], "default-src 'none'; sandbox");
        assert!(headers.get("access-control-allow-origin").is_none());
    }

    #[tokio::test]
    async fn the_unauthorized_challenge_names_utf8() {
        let (app, _dir) = limit_test_app();
        let response = call_router(&app, guarded_request("/", &[])).await;
        let challenge = response.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.starts_with("Basic realm="));
        assert!(challenge.contains("charset=\"UTF-8\""));
    }

    const LIMIT_TEST_PORT: u16 = 41443;

    fn limit_test_peer() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_dav_client_that_never_sends_is_dropped_before_sign_in() {
        use crate::conn_limit::test_support::{connect, read_until_closed};
        use crate::conn_limit::PRE_AUTH_IDLE_TIMEOUT;
        let (app, _dir) = limit_test_app();
        let started = tokio::time::Instant::now();
        let (mut reader, _writer) = connect(move |io| {
            crate::http_listener::serve_connection(
                io,
                limit_test_peer(),
                app,
                None,
                crate::shutdown::ConnectionShutdown::never(),
            )
        });
        let (out, closed) = read_until_closed(&mut reader, PRE_AUTH_IDLE_TIMEOUT * 2).await;
        assert!(closed, "a silent client kept its connection");
        assert!(out.is_empty(), "{}", out);
        assert!(started.elapsed() >= PRE_AUTH_IDLE_TIMEOUT);
        assert!(started.elapsed() < PRE_AUTH_IDLE_TIMEOUT + Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dav_client_that_never_reads_is_dropped_before_sign_in() {
        use crate::conn_limit::test_support::flood_without_reading;
        use crate::conn_limit::PRE_AUTH_IDLE_TIMEOUT;
        let (app, _dir) = limit_test_app();
        let started = tokio::time::Instant::now();
        let (finished, _reader) = flood_without_reading(
            move |io| {
                crate::http_listener::serve_connection(
                    io,
                    limit_test_peer(),
                    app,
                    None,
                    crate::shutdown::ConnectionShutdown::never(),
                )
            },
            REQUEST,
            PRE_AUTH_IDLE_TIMEOUT * 2,
        )
        .await;
        assert!(finished, "a client that never reads kept its connection");
        assert!(started.elapsed() >= PRE_AUTH_IDLE_TIMEOUT);
    }

    const REQUEST: &[u8] = b"PROPFIND /addressbooks/user/ HTTP/1.1\r\nHost: 127.0.0.1:41443\r\nDepth: 0\r\nContent-Length: 0\r\n\r\n";

    fn limit_test_app() -> (Router, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Database::open_with_key(dir.path(), &[9u8; 32]).unwrap());
        let passwords = Arc::new(AppPasswords::new(db));
        let session = Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: zeroize::Zeroizing::new("stub".to_string()),
            refresh_token: None,
            vault_passphrase: Vec::new(),
            identity_key: None,
            ratchet_identity_public: None,
            ratchet_keys: Vec::new(),
            inbound_keys: Vec::new(),
            send_identities: Vec::new(),
            default_sender_id: None,
            account_keys: Vec::new(),
            previous_keys: Default::default(),
            ratchet_recovery: Default::default(),
            external_pgp_key: None,
        }));
        let app = build_app(
            session,
            Arc::new(ApiClient::new()),
            passwords,
            LIMIT_TEST_PORT,
            false,
        );
        (app, dir)
    }
}
