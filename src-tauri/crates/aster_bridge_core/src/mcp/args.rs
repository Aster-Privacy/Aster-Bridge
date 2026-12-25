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
use chrono::NaiveDate;
use serde_json::{Map, Value};

pub(super) struct Args(Map<String, Value>);

pub(super) fn as_flag(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(on) => Some(*on),
        Value::String(text) if text.trim().eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.trim().eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

pub(super) fn as_whole(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.trim().parse().ok())
}

pub(super) fn as_decimal(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_str()?.trim().parse().ok()).filter(|number| number.is_finite())
}

impl Args {
    pub fn new(value: Value) -> Result<Self, String> {
        match value {
            Value::Object(fields) => Ok(Self(fields)),
            Value::Null => Ok(Self(Map::new())),
            _ => Err("The arguments must be a JSON object.".to_string()),
        }
    }

    fn take(&mut self, name: &str) -> Option<Value> {
        self.0.remove(name).filter(|value| !value.is_null())
    }

    pub fn text(&mut self, name: &str) -> Result<Option<String>, String> {
        Ok(self.given_text(name)?.filter(|text| !text.is_empty()))
    }

    pub fn given_text(&mut self, name: &str) -> Result<Option<String>, String> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.trim().to_string())),
            Some(_) => Err(format!("\"{name}\" must be text.")),
        }
    }

    pub fn required(&mut self, name: &str) -> Result<String, String> {
        self.text(name)?
            .ok_or_else(|| format!("\"{name}\" is missing."))
    }

    pub fn list(&mut self, name: &str) -> Result<Vec<String>, String> {
        Ok(self.given_list(name)?.unwrap_or_default())
    }

    pub fn given_list(&mut self, name: &str) -> Result<Option<Vec<String>>, String> {
        let wrong = || format!("\"{name}\" must be a list of text.");
        let values = match self.take(name) {
            None => return Ok(None),
            Some(Value::Array(values)) => values,
            Some(value) => vec![value],
        };
        let mut texts = Vec::new();
        for value in values {
            let text = value.as_str().ok_or_else(wrong)?.trim();
            if !text.is_empty() {
                texts.push(text.to_string());
            }
        }
        Ok(Some(texts))
    }

    pub fn objects(&mut self, name: &str) -> Result<Option<Vec<Args>>, String> {
        let wrong = || format!("\"{name}\" must be a list of objects.");
        match self.take(name) {
            None => Ok(None),
            Some(Value::Array(values)) => values
                .into_iter()
                .map(|value| match value {
                    Value::Object(fields) => Ok(Args(fields)),
                    _ => Err(wrong()),
                })
                .collect::<Result<_, _>>()
                .map(Some),
            Some(_) => Err(wrong()),
        }
    }

    pub fn any(&mut self, name: &str) -> Option<Value> {
        self.take(name)
    }

    pub fn flag(&mut self, name: &str) -> Result<Option<bool>, String> {
        let Some(value) = self.take(name) else {
            return Ok(None);
        };
        as_flag(&value).map(Some).ok_or_else(|| format!("\"{name}\" must be true or false."))
    }

    pub fn number(&mut self, name: &str, least: usize) -> Result<Option<usize>, String> {
        let Some(value) = self.take(name) else {
            return Ok(None);
        };
        as_whole(&value)
            .and_then(|number| usize::try_from(number).ok())
            .filter(|number| *number >= least)
            .map(Some)
            .ok_or_else(|| format!("\"{name}\" must be a whole number, {least} or higher."))
    }

    pub fn day(&mut self, name: &str) -> Result<Option<NaiveDate>, String> {
        let Some(text) = self.text(name)? else {
            return Ok(None);
        };
        NaiveDate::parse_from_str(&text, "%Y-%m-%d")
            .map(Some)
            .map_err(|_| format!("\"{name}\" must be a date written as YYYY-MM-DD."))
    }

    pub fn finish(self) -> Result<(), String> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(name) => Err(format!(
                "\"{}\" isn't an argument of this tool.",
                super::text::line(name, 60)
            )),
        }
    }
}
