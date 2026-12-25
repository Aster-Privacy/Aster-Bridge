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

use std::collections::BTreeMap;

use rmcp::model::{
    ElicitRequest, ElicitRequestParams, ElicitationSchema, InputRequest, InputRequiredResult,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::gateway::Reply;
use super::requests::{Choice, Preview};
use super::text;

pub(super) const APPROVAL: &str = "approval";
const NO: &str = "No";
const YES: &str = "Yes";
const ALWAYS: &str = "Yes, and always allow";
const MOST_SHOWN: usize = 4000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asked {
    pub id: String,
    pub code: String,
    pub message: String,
    pub always: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    Done(Reply),
    Waiting(Reply),
    Asks(Asked),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Taken {
    Now,
    TooLate,
    Refused,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Answered {
    pub id: String,
    pub code: String,
    pub choice: Choice,
    pub tool: String,
    pub arguments: Value,
}

pub(super) fn new_code() -> String {
    format!("{:032x}", rand::random::<u128>())
}

pub(super) fn elicitation(asked: &Asked) -> Result<ElicitRequest, String> {
    let requested_schema: ElicitationSchema =
        serde_json::from_value(form(asked.always)).map_err(|error| error.to_string())?;
    Ok(ElicitRequest::new(ElicitRequestParams::FormElicitationParams {
        meta: None,
        message: asked.message.clone(),
        requested_schema,
    }))
}

pub(super) fn input_required(asked: &Asked) -> Result<InputRequiredResult, String> {
    let request = InputRequest::Elicitation(elicitation(asked)?);
    let requests = BTreeMap::from([(APPROVAL.to_string(), request)]);
    Ok(InputRequiredResult::new(Some(requests), Some(format!("{}.{}", asked.id, asked.code))))
}

fn form(always: bool) -> Value {
    let mut choices = vec![NO, YES];
    choices.extend(always.then_some(ALWAYS));
    json!({
        "type": "object",
        "properties": {"answer": {"type": "string", "title": "Your answer", "enum": choices}},
        "required": ["answer"],
    })
}

pub(super) fn choice_in(answer: &Value) -> Choice {
    let content = answer["content"].as_object().filter(|content| content.len() == 1);
    let picked = content.and_then(|content| content.get("answer")?.as_str());
    match (answer["action"].as_str(), picked) {
        (Some("accept"), Some(YES)) => Choice::Approve,
        (Some("accept"), Some(ALWAYS)) => Choice::Always,
        _ => Choice::Decline,
    }
}

pub(super) fn message(app: &str, preview: &Preview) -> Option<String> {
    let app = quoted(&text::line(app, 60));
    let (people, others): (Vec<_>, Vec<_>) =
        preview.fields.iter().partition(|(name, _)| ["To", "Cc", "Bcc"].contains(&name.as_str()));
    let mut lines = vec![format!("{}.", plain(&preview.title))];
    lines.extend(people.into_iter().chain(others).map(|(name, value)| format!("{}: {}", plain(name), quoted(value))));
    lines.push(format!("Asked by {app}. Nothing happens unless you say yes."));
    if !preview.people.is_empty() {
        let people = quoted(&preview.people.join(", "));
        lines.push(format!("Always allow also lets {app} send to {people} without asking again."));
    }
    if let Some(body) = preview.body.as_deref().filter(|body| !body.is_empty()) {
        let body: Vec<String> = body.lines().map(|line| format!("> {}", plain(line))).collect();
        lines.push(format!("Text: \u{201c}\n{}\u{201d}", body.join("\n")));
    }
    let message = lines.join("\n");
    (message.chars().count() <= MOST_SHOWN).then_some(message)
}

fn quoted(value: &str) -> String {
    format!("\u{201c}{}\u{201d}", plain(value))
}

fn plain(value: &str) -> String {
    let is_quote = |ch: char| {
        matches!(ch, '"' | '\u{201c}'..='\u{201f}' | '\u{2033}' | '\u{2036}' | '\u{275d}' | '\u{275e}')
            || matches!(ch, '\u{301d}'..='\u{301f}' | '\u{ff02}')
    };
    value.replace(is_quote, "'")
}
