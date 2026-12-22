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
use std::sync::Arc;

use chrono::{SecondsFormat, Utc};
use zeroize::Zeroizing;

use super::args::Args;
use super::blocks::sender_value;
use super::changes::{finished, quiet, server_said, Desk, Job, Plan, ServerSaid};
use super::compose;
use super::contacts::{emails, explain};
use super::mail::{Answer, Stop};
use super::policy::{Action, BlockEffect};
use crate::api_client::BlockedSender;
use crate::crypto::ratchet_recovery::is_public_storage_key;
use crate::crypto::sender_block::{address_hash, address_token, domain_token, sealed_block};
use crate::error::BridgeError;
use crate::jmap::state::JmapContext;

const MOST_ADDRESSES: usize = 20;

#[derive(Default)]
pub(super) struct SenderBlocks {
    entries: Vec<BlockedSender>,
    keys: Vec<Zeroizing<[u8; 32]>>,
}

impl SenderBlocks {
    fn tokens_for(&self, address: &str) -> Vec<String> {
        let made: Vec<String> = self.keys.iter().map(|key| address_token(key, address)).collect();
        let hash = address_hash(address);
        self.entries
            .iter()
            .filter(|entry| !entry.is_domain)
            .filter(|entry| made.contains(&entry.sender_token) || entry.sender_hash.as_ref() == Some(&hash))
            .map(|entry| entry.sender_token.clone())
            .collect()
    }

    fn holds_domain(&self, domain: &str) -> bool {
        let made: Vec<String> = self.keys.iter().map(|key| domain_token(key, domain)).collect();
        self.entries.iter().any(|entry| entry.is_domain && made.contains(&entry.sender_token))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Blocked {
    address: String,
    tokens: Vec<String>,
}

pub(super) async fn load(ctx: &Arc<JmapContext>) -> Result<SenderBlocks, BridgeError> {
    let (access_token, keys) = {
        let session = ctx.session.read().await;
        (session.access_token.clone(), session.ratchet_recovery.storage_keys.clone())
    };
    let entries = ctx.client.list_blocked_senders(&access_token).await?;
    Ok(SenderBlocks { entries, keys })
}

fn addresses(args: &mut Args) -> Result<Vec<String>, Stop> {
    let mut all: Vec<String> = Vec::new();
    for written in args.list("addresses").map_err(Stop::Explain)? {
        let address = compose::address(&written).map_err(Stop::Explain)?;
        if !all.contains(&address) {
            all.push(address);
        }
    }
    if all.is_empty() || all.len() > MOST_ADDRESSES {
        return explain(format!("Give 1 to {MOST_ADDRESSES} addresses. Nothing changed."));
    }
    Ok(all)
}

fn not_by_domain(desk: &Desk<'_>, address: &str) -> Result<(), Stop> {
    let domain = address.rsplit('@').next().unwrap_or_default();
    if desk.sender_blocks.holds_domain(domain) {
        return explain(format!(
            "All mail from {domain} is already blocked, including {address}. Nothing changed. The user can \
             change that in Aster Mail."
        ));
    }
    Ok(())
}

fn in_contacts(desk: &Desk<'_>, address: &str) -> bool {
    desk.contacts
        .iter()
        .filter(|entry| entry.payload["deleted_at"].is_null())
        .flat_map(|entry| emails(&entry.payload))
        .any(|email| sender_value(&email).as_deref() == Some(address))
}

pub(super) fn block(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let addresses = addresses(&mut args)?;
    finished(args)?;
    for address in &addresses {
        if desk.own.holds(address) {
            return explain(format!("{address} is the user's own address, so it can't be blocked. Nothing changed."));
        }
        if desk.blocks.hides_address(address) {
            return Err(Stop::Blocked(format!(
                "{address} can't be blocked from here. Nothing changed. The user can block it in Aster Mail."
            )));
        }
        not_by_domain(desk, address)?;
        if !desk.sender_blocks.tokens_for(address).is_empty() {
            return explain(format!("{address} is already blocked. Nothing changed. Leave it out and try again."));
        }
    }
    let known: Vec<&str> =
        addresses.iter().map(String::as_str).filter(|address| in_contacts(desk, address)).collect();
    let mut preview = quiet("Block mail for your whole account".to_string());
    preview.fields.push(("Block".to_string(), addresses.join(", ")));
    if !known.is_empty() {
        preview.fields.push(("In your contacts".to_string(), known.join(", ")));
    }
    preview.fields.push(("Result".to_string(), "New mail from here goes to Spam.".to_string()));
    let effect = if known.is_empty() { BlockEffect::Stranger } else { BlockEffect::Contact };
    Ok(Plan {
        action: Action::BlockSender(effect),
        items: addresses.len(),
        preview,
        job: Job::BlockSenders(addresses),
    })
}

pub(super) fn unblock(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let addresses = addresses(&mut args)?;
    finished(args)?;
    let mut found = Vec::new();
    for address in addresses {
        let is_hidden = desk.blocks.hides_address(&address);
        if !is_hidden {
            not_by_domain(desk, &address)?;
        }
        let tokens = desk.sender_blocks.tokens_for(&address);
        if is_hidden || tokens.is_empty() {
            return explain(format!("There is no block on {address} that you can remove. Nothing changed."));
        }
        found.push(Blocked { address, tokens });
    }
    Ok(Plan {
        action: Action::UnblockSender,
        items: found.len(),
        preview: quiet("Unblock mail for your whole account".to_string()),
        job: Job::UnblockSenders(found),
    })
}

fn problem(error: &BridgeError) -> String {
    match server_said(error) {
        ServerSaid::Refused(reason) => format!("Aster didn't accept this change: {reason}"),
        ServerSaid::PlanLimit => "this account's plan doesn't allow this change".to_string(),
        ServerSaid::Missing | ServerSaid::Unclear => {
            "Aster couldn't confirm the change, so check blocked senders in Aster Mail".to_string()
        }
    }
}

fn ended() -> String {
    "this app's access ended or changed".to_string()
}

fn summary(done: &[String], problems: &[String], said: impl Fn(&str) -> String) -> Result<Answer, Stop> {
    let list = problems.join("\n");
    if done.is_empty() {
        return explain(format!("Nothing was changed.\n{list}"));
    }
    let mut text = said(&done.join(", "));
    if !problems.is_empty() {
        text.push_str(&format!("\nThese didn't change:\n{list}"));
    }
    Ok(Answer { text, items: done.len() })
}

pub(super) async fn save_blocks(
    ctx: &Arc<JmapContext>,
    addresses: &[String],
    may_go_on: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Answer, Stop> {
    let (mut done, mut problems) = (Vec::new(), Vec::new());
    for address in addresses {
        if !may_go_on() {
            problems.push(format!("{address}: {}", ended()));
            continue;
        }
        let (access_token, key) = {
            let session = ctx.session.read().await;
            let key = session.ratchet_recovery.storage_keys.first().cloned();
            (session.access_token.clone(), key.filter(|key| !is_public_storage_key(key)))
        };
        let Some(key) = key else {
            return explain(
                "Aster Bridge can't block senders until the user signs in to it again. Nothing was changed.",
            );
        };
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let body = sealed_block(&key, address, &now).map_err(|error| Stop::Broken(error.to_string()))?;
        match ctx.client.block_sender(&access_token, &body).await {
            Ok(()) => done.push(address.clone()),
            Err(error) => problems.push(format!("{address}: {}", problem(&error))),
        }
    }
    summary(&done, &problems, |list| {
        format!("Blocked {list} for the whole account. New mail goes to Spam. Mail that is already here didn't move.")
    })
}

async fn remove(ctx: &Arc<JmapContext>, blocked: &Blocked) -> Result<(), BridgeError> {
    let access_token = ctx.session.read().await.access_token.clone();
    for token in &blocked.tokens {
        ctx.client.unblock_sender(&access_token, token).await?;
    }
    Ok(())
}

pub(super) async fn remove_blocks(
    ctx: &Arc<JmapContext>,
    senders: &[Blocked],
    may_go_on: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Answer, Stop> {
    let (mut done, mut problems) = (Vec::new(), Vec::new());
    for blocked in senders {
        if !may_go_on() {
            problems.push(format!("{}: {}", blocked.address, ended()));
            continue;
        }
        match remove(ctx, blocked).await {
            Ok(()) => done.push(blocked.address.clone()),
            Err(error) => problems.push(format!("{}: {}", blocked.address, problem(&error))),
        }
    }
    summary(&done, &problems, |list| {
        format!("Unblocked {list} for the whole account. Mail that is already in Spam didn't move.")
    })
}
