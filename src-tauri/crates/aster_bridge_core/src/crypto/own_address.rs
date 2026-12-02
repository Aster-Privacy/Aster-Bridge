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
use std::collections::HashMap;
use std::sync::Mutex;

use uuid::Uuid;

use crate::auth::session::Session;
use crate::error::BridgeError;

pub const SELF_COPY_REQUIRED_CODE: &str = "SELF_COPY_REQUIRED";

const SHARED_DOMAINS: [&str; 5] = [
    "astermail.org",
    "aster.cx",
    "astermail.me",
    "astermail.net",
    "realiased.me",
];

static LEARNED: std::sync::LazyLock<Mutex<HashMap<Uuid, Vec<String>>>> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn canonical_own_form(address: &str) -> String {
    let lowered = address.trim().to_lowercase();
    let Some((local, domain)) = lowered.rsplit_once('@') else {
        return lowered;
    };
    let base = local.split('+').next().unwrap_or(local);
    if SHARED_DOMAINS.contains(&domain) {
        format!("{}@{}", base.replace('.', ""), domain)
    } else {
        format!("{}@{}", base, domain)
    }
}

fn known_own_addresses(session: &Session) -> Vec<String> {
    std::iter::once(session.email.as_str())
        .chain(session.send_identities.iter().map(|identity| identity.address.as_str()))
        .map(str::to_string)
        .collect()
}

pub fn is_own_form(session: &Session, address: &str) -> bool {
    let wanted = canonical_own_form(address);
    if known_own_addresses(session)
        .iter()
        .any(|own| canonical_own_form(own) == wanted)
    {
        return true;
    }
    LEARNED
        .lock()
        .map(|map| {
            map.get(&session.user_id)
                .is_some_and(|learned| learned.iter().any(|own| canonical_own_form(own) == wanted))
        })
        .unwrap_or(false)
}

fn domain_of(address: &str) -> Option<String> {
    address
        .trim()
        .to_lowercase()
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_string())
}

pub fn accept_learned(session: &Session, offered: &[String]) -> Vec<String> {
    let known = known_own_addresses(session);
    let own_domains: Vec<String> = known.iter().filter_map(|own| domain_of(own)).collect();
    offered
        .iter()
        .map(|address| address.trim().to_string())
        .filter(|address| !address.is_empty())
        .filter(|address| {
            let wanted = canonical_own_form(address);
            if known.iter().any(|own| canonical_own_form(own) == wanted) {
                return true;
            }
            domain_of(address).is_some_and(|domain| {
                !SHARED_DOMAINS.contains(&domain.as_str()) && own_domains.contains(&domain)
            })
        })
        .collect()
}

pub fn parse_self_copy_required(error: &BridgeError) -> Option<Vec<String>> {
    let BridgeError::Api(text) = error else {
        return None;
    };
    let (_, rest) = text.split_once(SELF_COPY_REQUIRED_CODE)?;
    let list: Vec<String> = rest
        .split(',')
        .map(|part| part.trim().to_string())
        .filter(|part| part.contains('@'))
        .collect();
    Some(list)
}

pub fn learn(session: &Session, error: &BridgeError) -> bool {
    let Some(offered) = parse_self_copy_required(error) else {
        return false;
    };
    let accepted = accept_learned(session, &offered);
    let known = known_own_addresses(session);
    let Ok(mut map) = LEARNED.lock() else {
        return false;
    };
    let entry = map.entry(session.user_id).or_default();
    let mut added = false;
    for address in accepted {
        let canonical = canonical_own_form(&address);
        if known.iter().any(|own| canonical_own_form(own) == canonical) {
            continue;
        }
        if !entry.iter().any(|own| canonical_own_form(own) == canonical) {
            entry.push(address);
            added = true;
        }
    }
    added
}

pub fn clear_learned(user_id: &Uuid) {
    if let Ok(mut map) = LEARNED.lock() {
        map.remove(user_id);
    }
}

pub fn clear_all_learned() {
    if let Ok(mut map) = LEARNED.lock() {
        map.clear();
    }
}

pub fn dedupe_own_forms(addresses: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for address in addresses {
        let canonical = canonical_own_form(address);
        if !seen.contains(&canonical) {
            seen.push(canonical);
            out.push(address.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_parity_vectors_match_the_server() {
        assert_eq!(canonical_own_form("A.B+tag@astermail.org"), "ab@astermail.org");
        assert_eq!(canonical_own_form("a.b@custom.example"), "a.b@custom.example");
        assert_eq!(canonical_own_form("a.b+x@custom.example"), "a.b@custom.example");
        assert_ne!(canonical_own_form("a.b@custom.example"), canonical_own_form("ab@custom.example"));
        assert_eq!(canonical_own_form("x.y@REALIASED.me"), "xy@realiased.me");
    }

    #[test]
    fn parses_the_structured_list_and_ignores_other_errors() {
        let error = BridgeError::Api("400 Bad Request: SELF_COPY_REQUIRED a@x.org,b@y.org".to_string());
        assert_eq!(
            parse_self_copy_required(&error),
            Some(vec!["a@x.org".to_string(), "b@y.org".to_string()])
        );
        assert_eq!(parse_self_copy_required(&BridgeError::Api("500: boom".to_string())), None);
        assert_eq!(
            parse_self_copy_required(&BridgeError::Crypto("SELF_COPY_REQUIRED a@x.org".to_string())),
            None
        );
    }

    #[test]
    fn dedupe_collapses_dotted_and_tagged_forms() {
        let list = vec![
            "a.b@astermail.org".to_string(),
            "AB+t@astermail.org".to_string(),
            "c@astermail.org".to_string(),
        ];
        assert_eq!(dedupe_own_forms(&list).len(), 2);
    }

    #[test]
    fn signing_out_forgets_every_learned_address() {
        let user = Uuid::new_v4();
        LEARNED.lock().unwrap().insert(user, vec!["x@custom.example".to_string()]);
        clear_all_learned();
        assert!(LEARNED.lock().unwrap().get(&user).is_none());
    }
}
