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

use std::future::Future;
use std::pin::Pin;

use serde_json::{json, Value};

use super::{list, screens, text, Context, WATCH_FRAME, WATCH_POLL};
use crate::control;
use crate::exit::{CliError, CliResult, CODE_NOT_RUNNING, CODE_TERMINAL_REQUIRED, EXIT_OK};
use crate::keyboard::{Keyboard, Press};
use crate::signals;
use crate::spinner::Spinner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decided {
    Approved,
    Always,
    Declined,
    Ended,
    Left,
}

pub async fn waiting(ctx: &Context) -> CliResult<Vec<Value>> {
    let reply = ask_bridge(ctx, json!({ "do": "waiting" })).await?;
    Ok(list(&reply, "waiting").to_vec())
}

pub async fn waiting_if_running(ctx: &Context) -> CliResult<Vec<Value>> {
    match waiting(ctx).await {
        Err(error) if error.code == CODE_NOT_RUNNING => Ok(Vec::new()),
        answer => answer,
    }
}

pub async fn approve(ctx: &Context) -> CliResult<i32> {
    let mut requests = waiting(ctx).await?;
    let none_waiting = requests.is_empty();
    let stopped = signals::ctrl_c();
    tokio::pin!(stopped);
    let mut keyboard = None;
    while let Some(request) = requests.first() {
        let keyboard = match &mut keyboard {
            Some(keyboard) => keyboard,
            None => keyboard.insert(open_keyboard(ctx)?),
        };
        let decided = decide(ctx, keyboard, request, stopped.as_mut()).await?;
        if decided == Decided::Left {
            break;
        }
        requests = waiting(ctx).await?;
    }
    if ctx.out.json {
        ctx.out.json(json!({ "waiting": requests.len() }));
    } else if none_waiting {
        screens::nothing_waiting(&ctx.out);
    }
    Ok(EXIT_OK)
}

fn open_keyboard(ctx: &Context) -> CliResult<Keyboard> {
    let keyboard = if ctx.out.json { None } else { Keyboard::open() };
    keyboard.ok_or_else(|| {
        CliError::coded(
            CODE_TERMINAL_REQUIRED,
            "Only you can answer these requests, so this works in a terminal window only.",
        )
    })
}

pub async fn decide(
    ctx: &Context,
    keyboard: &mut Keyboard,
    request: &Value,
    mut stopped: Pin<&mut impl Future<Output = ()>>,
) -> CliResult<Decided> {
    let id = text(request, "id");
    let has_people = !list(request, "people").is_empty();
    let mut rest = screens::request(&ctx.out, request);
    let mut quiet = ctx.out;
    quiet.json = true;
    let live = if ctx.out.animates() { &ctx.out } else { &quiet };
    if !ctx.out.animates() {
        ctx.out.line(format!("{} to answer", screens::time_left(request)));
    }
    let mut spinner = Spinner::start(live, "Waiting for your answer");
    spinner.set_detail(screens::time_left(request));
    keyboard.settle();
    let mut frame = tokio::time::interval(WATCH_FRAME);
    frame.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let look_again = || async {
        tokio::time::sleep(WATCH_POLL).await;
        waiting(ctx).await
    };
    let mut open = Box::pin(look_again());
    let decided = loop {
        tokio::select! {
            _ = &mut stopped => break Decided::Left,
            found = &mut open => {
                open.set(look_again());
                match found?.iter().find(|open| open["id"] == request["id"]) {
                    Some(open) => spinner.set_detail(screens::time_left(open)),
                    None => break Decided::Ended,
                }
            }
            _ = frame.tick() => {
                spinner.tick();
                match keyboard.pressed() {
                    Press::Gone => break Decided::Left,
                    Press::Key('y') => break Decided::Approved,
                    Press::Key('a') if has_people => break Decided::Always,
                    Press::Key('n') => break Decided::Declined,
                    Press::Key('m') if !rest.is_empty() => {
                        spinner.clear();
                        screens::rest_of_request(&ctx.out, request, std::mem::take(&mut rest));
                        keyboard.settle();
                    }
                    _ => {}
                }
            }
        }
    };
    spinner.clear();
    let decided = match decided {
        Decided::Left | Decided::Ended => decided,
        _ => answer(ctx, id, decided).await?,
    };
    screens::decided(&ctx.out, request, decided);
    Ok(decided)
}

async fn answer(ctx: &Context, id: &str, decided: Decided) -> CliResult<Decided> {
    let request = json!({
        "do": "answer",
        "id": id,
        "yes": decided != Decided::Declined,
        "always": decided == Decided::Always,
    });
    let reply = ask_bridge(ctx, request).await?;
    Ok(if reply["answered"] == true { decided } else { Decided::Ended })
}

async fn ask_bridge(ctx: &Context, request: Value) -> CliResult<Value> {
    match control::call_running(&ctx.data_dir, "mcp", request).await {
        Ok(Some(reply)) => Ok(reply),
        Ok(None) => Err(CliError::not_running()),
        Err(error) if control::unknown_operation(&error) => Err(super::outdated()),
        Err(error) => Err(error),
    }
}
