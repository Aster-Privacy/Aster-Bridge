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
use aster_bridge_core::account_state::{self, AccountState};
use aster_bridge_core::api_client::{
    ApiClient, CustomDomainResponse, DomainDnsRecord, DOMAIN_CHECK_TIMEOUT,
};
use aster_bridge_core::error::BridgeError;
use serde_json::{json, Value};

use super::common;
use crate::cli::DomainsCommand;
use crate::context::Context;
use crate::control;
use crate::exit::{
    CliError, CliResult, CODE_CONTROL_OUTDATED, CODE_DOMAIN, CODE_NOT_FOUND, EXIT_ERROR, EXIT_OK,
};
use crate::output::{terminal_width, visible_len, wrapped, Tone};
use crate::spinner;

const LONGEST_NAME: usize = 253;
const NARROWEST_PROSE: usize = 16;

const CHECKS: [(&str, &str); 5] = [
    ("ownership", "Ownership"),
    ("mx", "MX"),
    ("spf", "SPF"),
    ("dkim", "DKIM"),
    ("dmarc", "DMARC"),
];

pub async fn run(ctx: &Context, command: DomainsCommand) -> CliResult<i32> {
    common::require_account(&ctx.data_dir)?;
    match command {
        DomainsCommand::List => list(ctx).await,
        DomainsCommand::Records { domain } => records(ctx, &domain).await,
        DomainsCommand::Check { domain } => check(ctx, &domain).await,
    }
}

pub async fn answer(client: &ApiClient, access_token: &str, op: &str, args: &Value) -> CliResult<Value> {
    let domain = args.get("domain").and_then(Value::as_str).unwrap_or_default();
    match op {
        "domains_list" => {
            let domains = fetch_domains(client, access_token).await?;
            Ok(json!({ "domains": domains.iter().map(domain_json).collect::<Vec<_>>() }))
        }
        "domains_records" => {
            let found = find_own_domain(client, access_token, domain).await?;
            records_json(client, access_token, &found, &found.status).await
        }
        "domains_check" => {
            let found = find_own_domain(client, access_token, domain).await?;
            let checked = client
                .check_domain(access_token, &found.id, DOMAIN_CHECK_TIMEOUT)
                .await
                .map_err(|e| check_error(&found.domain_name, e))?;
            let mut result = records_json(client, access_token, &found, &checked.status).await?;
            result["message"] = json!(checked.message);
            Ok(result)
        }
        other => Err(CliError::usage(format!("Unknown operation: {}", other))),
    }
}

fn domain_name(domain: &str) -> CliResult<String> {
    let name = domain.trim().trim_end_matches('.').to_lowercase();
    let well_formed = name.contains('.')
        && name.chars().count() <= LONGEST_NAME
        && !name.contains(|c: char| c.is_whitespace() || c.is_control() || "@/:".contains(c));
    if !well_formed {
        return Err(CliError::usage("Enter the domain on its own.")
            .with_hint("For example: aster-bridge domains records example.com"));
    }
    Ok(name)
}

fn is_unreadable(error: &(dyn std::error::Error + 'static)) -> bool {
    error.source().is_some_and(|source| source.is::<serde_json::Error>())
}

fn is_about_account(error: &BridgeError) -> bool {
    account_state::classify_error(error) != Some(AccountState::DeletionScheduled)
        || error.to_string().contains("account is scheduled for deletion")
}

fn request_error(action: &str, error: BridgeError) -> CliError {
    if is_about_account(&error) {
        if let Some(state) = account_state::record_error(&error) {
            return common::account_state_error(state);
        }
    }
    match error {
        BridgeError::Network(e) if is_unreadable(&e) => CliError::coded(
            CODE_DOMAIN,
            format!("Couldn't {}: this version of Aster Bridge can't read the answer from Aster Mail.", action),
        )
        .with_hint("Update Aster Bridge, then try again."),
        BridgeError::PlanUpgradeRequired(_) => common::access_denied(None),
        BridgeError::Network(e) => common::network_error(&e.to_string()),
        other => CliError::coded(CODE_DOMAIN, format!("Couldn't {}: {}", action, other)),
    }
}

fn check_error(domain: &str, error: BridgeError) -> CliError {
    match error {
        BridgeError::Network(e) if e.is_timeout() && !e.is_connect() => {
            CliError::coded(CODE_DOMAIN, "The check is taking longer than expected.").with_hint(format!(
                "Aster Mail may still be checking. Wait a minute, then run: aster-bridge domains records {}",
                domain
            ))
        }
        other => request_error("check the domain", other),
    }
}

async fn fetch_domains(client: &ApiClient, access_token: &str) -> CliResult<Vec<CustomDomainResponse>> {
    client
        .list_domains(access_token)
        .await
        .map(|response| response.domains)
        .map_err(|e| request_error("list your domains", e))
}

async fn find_own_domain(client: &ApiClient, access_token: &str, domain: &str) -> CliResult<CustomDomainResponse> {
    let name = domain_name(domain)?;
    let found = fetch_domains(client, access_token)
        .await?
        .into_iter()
        .find(|entry| entry.is_named(&name))
        .ok_or_else(|| {
            CliError::new(EXIT_ERROR, CODE_NOT_FOUND, format!("{} isn't a custom domain on your account.", name))
                .with_hint("To see your domains, run: aster-bridge domains list")
        })?;
    if found.is_shared == Some(true) {
        return Err(CliError::coded(
            CODE_DOMAIN,
            format!("{} is shared with you, so only its owner can see and check its DNS records.", name),
        )
        .with_hint("Ask the owner of the domain to check it."));
    }
    Ok(found)
}

fn domain_json(domain: &CustomDomainResponse) -> Value {
    json!({
        "domain": domain.domain_name,
        "status": domain.status,
        "catch_all": domain.catch_all_enabled == Some(true),
        "shared": domain.is_shared == Some(true),
        "managed_by_aster": domain.is_purchased == Some(true),
        "found": {
            "ownership": domain.txt_verified == Some(true),
            "mx": domain.mx_verified == Some(true),
            "spf": domain.spf_verified == Some(true),
            "dkim": domain.dkim_verified == Some(true),
            "dmarc": domain.dmarc_configured == Some(true),
        },
    })
}

fn is_required(record: &DomainDnsRecord) -> bool {
    record.required.unwrap_or(true)
}

fn is_found(record: &DomainDnsRecord) -> bool {
    record.is_verified == Some(true)
}

fn note(record: &DomainDnsRecord) -> Option<String> {
    match record.caveat_key.as_deref()? {
        "mx_replaces_existing" => Some(
            "This replaces any existing MX records. Remove your old mail provider's MX records, or new mail won't reach Aster."
                .to_string(),
        ),
        "spf_single_record_other_senders" => {
            let include = record
                .value
                .split_whitespace()
                .find(|term| term.starts_with("include:"))
                .unwrap_or(&record.value);
            Some(format!(
                "Your domain can have only one TXT record that starts with v=spf1. If you already have one, add {} to it instead of adding a second record.",
                include
            ))
        }
        "dmarc_add_after_spf_dkim" => Some(
            "Add this last, after SPF and DKIM are both found. Publishing it early can send your own mail to spam."
                .to_string(),
        ),
        "dkim_long_value" => Some(
            "This value is longer than 255 characters, and some DNS hosts don't accept that. If yours rejects it, switch to a shorter key in Aster Mail."
                .to_string(),
        ),
        _ => None,
    }
}

async fn records_json(
    client: &ApiClient,
    access_token: &str,
    domain: &CustomDomainResponse,
    status: &str,
) -> CliResult<Value> {
    let records = client
        .get_domain_dns_records(access_token, &domain.id)
        .await
        .map_err(|e| request_error("read the DNS records", e))?
        .records;
    let ready = !records.is_empty()
        && records.iter().all(|record| is_found(record) || !is_required(record));
    let shown: Vec<Value> = records
        .iter()
        .map(|record| {
            json!({
                "type": record.record_type,
                "name": record.fqdn,
                "host": record.zone_host.as_deref().unwrap_or(&record.host),
                "zone": record.zone,
                "value": record.value,
                "priority": record.priority,
                "purpose": record.purpose,
                "required": is_required(record),
                "found": is_found(record),
                "note": note(record),
            })
        })
        .collect();
    Ok(json!({
        "domain": domain.domain_name,
        "status": status,
        "ready": ready,
        "managed_by_aster": domain.is_purchased == Some(true),
        "records": shown,
    }))
}

fn outdated() -> CliError {
    CliError::coded(
        CODE_CONTROL_OUTDATED,
        "The copy of Aster Bridge that's running is an older version without domains. Restart it, then try again.",
    )
}

fn explain(error: CliError) -> CliError {
    if control::unknown_operation(&error) {
        outdated()
    } else {
        error
    }
}

async fn call(ctx: &Context, op: &str, args: Value) -> CliResult<Value> {
    if let Some(value) = control::call_running(&ctx.data_dir, op, args.clone()).await.map_err(explain)? {
        return Ok(value);
    }
    let _offline = common::open_offline(ctx)?;
    let (client, session) = common::sign_in_offline(ctx).await?;
    answer(&client, &session.access_token, op, &args).await
}

async fn ask(ctx: &Context, doing: &str, op: &str, args: Value) -> CliResult<Value> {
    spinner::while_working(&ctx.out, ctx.out.json, doing, call(ctx, op, args)).await
}

async fn list(ctx: &Context) -> CliResult<i32> {
    let result = ask(ctx, "Reading your domains", "domains_list", Value::Null).await?;
    let out = &ctx.out;
    if out.json {
        out.json(result);
        return Ok(EXIT_OK);
    }
    let domains = result["domains"].as_array().cloned().unwrap_or_default();
    if domains.is_empty() {
        out.banner(Tone::Muted, "No custom domains");
        out.line(out.dim("To add one, open Settings in Aster Mail."));
        return Ok(EXIT_OK);
    }
    out.banner(Tone::Accent, "Custom domains");
    let rows: Vec<Vec<String>> = domains
        .iter()
        .map(|domain| {
            let missing: Vec<&str> = CHECKS
                .iter()
                .filter(|(key, _)| domain["found"][key] != json!(true))
                .map(|(_, label)| *label)
                .collect();
            let missing = if domain["shared"] == json!(true) {
                "Shared with you".to_string()
            } else if missing.is_empty() {
                "None".to_string()
            } else {
                missing.join(", ")
            };
            vec![
                text(&domain["domain"]),
                status_text(&domain["status"]),
                if domain["catch_all"] == json!(true) { "On" } else { "Off" }.to_string(),
                missing,
            ]
        })
        .collect();
    out.table(&["Domain", "Status", "Catch-all", "Missing records"], &rows);
    out.line(out.dim("To see the DNS records a domain needs, run: aster-bridge domains records <domain>"));
    Ok(EXIT_OK)
}

async fn records(ctx: &Context, domain: &str) -> CliResult<i32> {
    let name = domain_name(domain)?;
    let result = ask(ctx, "Reading the DNS records", "domains_records", json!({ "domain": name })).await?;
    print_records(ctx, &result);
    Ok(EXIT_OK)
}

async fn check(ctx: &Context, domain: &str) -> CliResult<i32> {
    let name = domain_name(domain)?;
    let result = ask(ctx, "Checking the DNS records", "domains_check", json!({ "domain": name })).await?;
    print_records(ctx, &result);
    Ok(EXIT_OK)
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).collect()
}

fn status_text(value: &Value) -> String {
    text(value).replace('_', " ")
}

fn prose(rows: &mut Vec<(&'static str, String)>, label: &'static str, words: &str, width: Option<usize>) {
    let labels = rows.iter().map(|(label, _)| visible_len(label)).max().unwrap_or(0).max(visible_len(label));
    let room = width.map_or(usize::MAX, |width| width.saturating_sub(labels + 5).max(NARROWEST_PROSE));
    for (at, row) in wrapped(words, room).into_iter().enumerate() {
        rows.push((if at == 0 { label } else { "" }, row));
    }
}

fn print_records(ctx: &Context, result: &Value) {
    let out = &ctx.out;
    if out.json {
        out.json(result.clone());
        return;
    }
    let domain = text(&result["domain"]);
    let ready = result["ready"] == json!(true);
    if ready {
        out.banner(Tone::Good, &format!("{} has every record it needs", domain));
    } else {
        out.banner(Tone::Accent, &format!("DNS records for {}", domain));
    }
    let managed = result["managed_by_aster"] == json!(true);
    let mut summary = vec![("Domain status", status_text(&result["status"]))];
    let message = text(&result["message"]);
    if !message.is_empty() {
        prose(&mut summary, "Message", &message, terminal_width());
    }
    out.fields(&summary);
    out.blank();
    for record in result["records"].as_array().into_iter().flatten() {
        let status = match (record["found"] == json!(true), record["required"] == json!(true)) {
            (true, _) => "Found",
            (false, true) => "Not found yet",
            (false, false) => "Not found yet (optional)",
        };
        let mut rows = vec![("Type", text(&record["type"])), ("Host", text(&record["host"]))];
        let name = text(&record["name"]);
        if !name.is_empty() {
            rows.push(("Full name", name));
        }
        if let Some(priority) = record["priority"].as_i64() {
            rows.push(("Priority", priority.to_string()));
        }
        rows.push(("Value", text(&record["value"])));
        rows.push(("Status", status.to_string()));
        let note = text(&record["note"]);
        if !note.is_empty() && !managed && record["found"] != json!(true) {
            prose(&mut rows, "Note", &note, terminal_width());
        }
        out.fields(&rows);
        out.blank();
    }
    if managed {
        out.line(out.dim("Aster manages the DNS records of this domain, so you don't need to add them."));
    } else if result["records"].as_array().is_none_or(Vec::is_empty) {
        out.line(out.dim("Aster Mail lists no DNS records for this domain. Try again in a few minutes."));
    } else if !ready {
        out.line(out.dim(&format!(
            "After you change your DNS records, run: aster-bridge domains check {}",
            domain
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_older_running_bridge_is_named_as_the_cause() {
        assert_eq!(explain(CliError::usage("Unknown operation: domains_list")).code, CODE_CONTROL_OUTDATED);
        assert_eq!(explain(CliError::usage("Enter the domain on its own.")).code, "usage");
    }

    #[test]
    fn names_are_cleaned_before_they_are_compared() {
        assert_eq!(domain_name(" Example.TEST. ").unwrap(), "example.test");
        assert_eq!(domain_name("mail.example.test").unwrap(), "mail.example.test");
        for wrong in ["", ".", "example", "me@example.test", "https://example.test", "a b.test"] {
            assert!(domain_name(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_long_note_stays_beside_its_label() {
        let note = "Remove your old mail provider's MX records, or new mail won't reach Aster.";
        let value = "v".repeat(90);
        let mut rows = vec![("Full name", value.clone())];
        prose(&mut rows, "Note", note, Some(50));
        assert_eq!(rows[0], ("Full name", value));
        assert_eq!(rows[1].0, "Note");
        assert!(rows.len() > 2 && rows[2..].iter().all(|(label, _)| label.is_empty()));
        assert!(rows[1..].iter().all(|(_, row)| 13 + visible_len(row) < 50));
        let words: Vec<&str> = rows[1..].iter().map(|(_, row)| row.as_str()).collect();
        assert_eq!(words.join(" "), note);

        let mut rows = Vec::new();
        prose(&mut rows, "Note", note, None);
        assert_eq!(rows, [("Note", note.to_string())]);
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn a_slow_check_says_that_it_may_still_be_running() {
        use axum::routing::post;
        use axum::Router;
        use std::time::Duration;

        let app = Router::new().route(
            "/addresses/v1/domains/:id/verify",
            post(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = ApiClient::new_with_base_url(&base);
        let slow = client.check_domain("token", "1", Duration::from_millis(80)).await.unwrap_err();
        let error = check_error("example.test", slow);
        assert_eq!(error.code, CODE_DOMAIN);
        assert!(error.hint.unwrap().contains("aster-bridge domains records example.test"));

        let gone = ApiClient::new_with_base_url("http://127.0.0.1:1");
        let unreachable = gone.check_domain("token", "1", Duration::from_secs(5)).await.unwrap_err();
        assert_eq!(check_error("example.test", unreachable).code, "network");
    }
}
