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
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const UNSUBSCRIBE_META_KEY: &str = "unsubscribe";
const LONGEST_HEADER: usize = 4096;
const OWN_SERVERS: [&str; 5] =
    ["astermail.org", "aster.cx", "mx.astermail.org", "mx.aster.cx", "localhost"];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UnsubscribeHeaders {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_unclear: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub failed_checks: bool,
}

impl UnsubscribeHeaders {
    pub fn from_envelope(envelope: &Value) -> Self {
        let failed_checks = headers_named(envelope, "authentication-results")
            .first()
            .is_some_and(|results| checks_failed(results));
        let list = only_one(envelope, "list-unsubscribe", "list_unsubscribe");
        let post = only_one(envelope, "list-unsubscribe-post", "list_unsubscribe_post");
        match (list, post) {
            (Ok(list), Ok(post)) => Self { list, post, is_unclear: false, failed_checks },
            _ => Self { is_unclear: true, failed_checks, ..Self::default() },
        }
    }

    pub fn from_meta(meta: &Value) -> Option<Self> {
        serde_json::from_value(meta.get(UNSUBSCRIBE_META_KEY)?.clone()).ok()
    }

    pub fn write_to(&self, meta: &mut serde_json::Map<String, Value>) {
        if let Ok(value) = serde_json::to_value(self) {
            meta.insert(UNSUBSCRIBE_META_KEY.to_string(), value);
        }
    }
}

fn headers_named<'a>(envelope: &'a Value, name: &str) -> Vec<&'a str> {
    let headers = envelope["raw_headers"].as_array().map(Vec::as_slice).unwrap_or_default();
    headers
        .iter()
        .filter(|header| {
            header["name"].as_str().is_some_and(|found| found.trim().eq_ignore_ascii_case(name))
        })
        .filter_map(|header| header["value"].as_str())
        .map(str::trim)
        .collect()
}

fn only_one(envelope: &Value, name: &str, imported_as: &str) -> Result<Option<String>, ()> {
    let mut found = headers_named(envelope, name);
    if found.is_empty() {
        found.extend(envelope[imported_as].as_str().map(str::trim));
    }
    match found.as_slice() {
        [] | [""] => Ok(None),
        [one] if one.len() <= LONGEST_HEADER && !one.chars().any(char::is_control) => {
            Ok(Some(one.to_string()))
        }
        _ => Err(()),
    }
}

fn checks_failed(results: &str) -> bool {
    let results = results.to_ascii_lowercase();
    let (server, checks) = results.split_once(';').unwrap_or((&results, ""));
    let server = server.split_whitespace().next().unwrap_or_default();
    if !OWN_SERVERS.contains(&server) {
        return false;
    }
    let says = |result: &str| {
        checks
            .split([';', ','])
            .any(|check| check.split_whitespace().next() == Some(result))
    };
    says("dmarc=fail") || !["dmarc=pass", "dkim=pass", "spf=pass"].into_iter().any(says)
}
