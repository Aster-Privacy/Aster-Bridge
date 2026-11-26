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
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::lexer::push_folded;
use super::parse::{parse_tree_relaxed, Node};
use super::write::{normalize_identifier, normalized_tags, string_field};
use super::{IcsError, MatchMode, Selection};

fn emit(node: &Node, selection: &Selection, out: &mut String) {
    push_folded(out, &format!("BEGIN:{}", node.name));
    for prop in &node.props {
        if selection.all_props {
            push_folded(out, &prop.raw);
            continue;
        }
        let Some(wanted) = selection
            .props
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&prop.name))
        else {
            continue;
        };
        if wanted.novalue {
            push_folded(out, &format!("{}:", prop.name));
        } else {
            push_folded(out, &prop.raw);
        }
    }
    for child in &node.children {
        if selection.all_comps {
            child.write_raw(out);
            continue;
        }
        if let Some(inner) = selection
            .comps
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&child.name))
        {
            emit(child, inner, out);
        }
    }
    push_folded(out, &format!("END:{}", node.name));
}

pub(crate) fn select(ics: &str, selection: &Selection) -> Result<Zeroizing<String>, IcsError> {
    let root = parse_tree_relaxed(ics.as_bytes())?;
    let mut out = Zeroizing::new(String::new());
    if !selection.name.eq_ignore_ascii_case(&root.name) {
        return Ok(out);
    }
    emit(&root, selection, &mut out);
    Ok(out)
}

pub(crate) fn values_of(blob: &Map<String, Value>, prop: &str) -> Vec<String> {
    match prop.to_ascii_uppercase().as_str() {
        "UID" => normalize_identifier(blob.get("uid")).into_iter().collect(),
        "SUMMARY" => vec![string_field(blob, "title").to_string()],
        "LOCATION" => vec![string_field(blob, "location").to_string()],
        "DESCRIPTION" => vec![string_field(blob, "description").to_string()],
        "CATEGORIES" => {
            let tags = normalized_tags(blob);
            if tags.is_empty() {
                Vec::new()
            } else {
                vec![tags.join(",")]
            }
        }
        _ => Vec::new(),
    }
}

fn matches(value: &str, needle: &str, mode: MatchMode) -> bool {
    match mode {
        MatchMode::Contains => value.contains(needle),
        MatchMode::Equals => value == needle,
        MatchMode::StartsWith => value.starts_with(needle),
        MatchMode::EndsWith => value.ends_with(needle),
    }
}

pub(crate) fn text_match(members: &[&Map<String, Value>], prop: &str, needle: &str, mode: MatchMode, negate: bool) -> bool {
    let needle = needle.to_lowercase();
    let found = members.iter().any(|blob| {
        values_of(blob, prop)
            .iter()
            .any(|value| matches(&value.to_lowercase(), &needle, mode))
    });
    found != negate
}
