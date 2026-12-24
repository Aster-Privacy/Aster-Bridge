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
mod asking;
mod screens;

use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

use aster_bridge_core::auth::app_passwords::clean_label;
use aster_bridge_core::mcp::entries::{is_from_another_bridge, mark_set_up, Launch};
use aster_bridge_core::mcp::{door, keys, manage};
use aster_bridge_core::mcp::policy::{Ability, Access, Mode};
use aster_bridge_core::mcp::relay::Relay;
use aster_bridge_core::mcp::setup::{self, as_text, find_known, KnownApp, Places};
use chrono::{Local, NaiveTime};
use serde_json::{json, Value};

use self::asking::Decided;
use super::{common, service};
use crate::cli::{AbilityChoice, BlockKind, BlockTarget, McpArgs, McpCommand, ModeChoice};
use crate::context::{self, Context};
use crate::control;
use crate::events;
use crate::exit::{
    CliError, CliResult, CODE_AI_APP_SETUP, CODE_CONTROL_OUTDATED, CODE_INTERNAL, CODE_NOT_FOUND,
    EXIT_NOT_READY, EXIT_OK, UPGRADE_URL,
};
use crate::keyboard::Keyboard;
use crate::output::Output;
use crate::picker::{self, Row};
use crate::prompt;
use crate::signals;
use crate::spinner::Spinner;
use crate::state;

const RECENT_EVENTS: usize = 50;
const TODAY_EVENTS: usize = 500;
const FIRST_WATCHED: usize = 10;
const WATCH_POLL: Duration = Duration::from_millis(500);
const WATCH_FRAME: Duration = Duration::from_millis(100);

impl ModeChoice {
    fn mode(self) -> Mode {
        match self {
            ModeChoice::ReadOnly => Mode::ReadOnly,
            ModeChoice::Ask => Mode::AskFirst,
            ModeChoice::Automatic => Mode::Automatic,
        }
    }
}

impl AbilityChoice {
    fn ability(self) -> Ability {
        match self {
            AbilityChoice::Read => Ability::ReadMail,
            AbilityChoice::Write => Ability::WriteMail,
            AbilityChoice::Organize => Ability::Organize,
            AbilityChoice::Attachments => Ability::Attachments,
            AbilityChoice::People => Ability::People,
            AbilityChoice::Rules => Ability::Rules,
        }
    }
}

struct Answer {
    value: Value,
    running: bool,
}

pub async fn run(ctx: &Context, args: McpArgs) -> CliResult<i32> {
    if let Some(McpCommand::Serve { app }) = args.command {
        return serve(ctx, app).await;
    }
    common::require_account(&ctx.data_dir)?;
    match args.command {
        None | Some(McpCommand::Serve { .. }) => home(ctx).await,
        Some(McpCommand::Connect { app, mode }) => connect(ctx, app, mode).await,
        Some(McpCommand::Show { app }) => show(ctx, &app).await,
        Some(McpCommand::Access { app, mode, on, off }) => access(ctx, &app, mode, &on, &off).await,
        Some(McpCommand::Disconnect { app }) => disconnect(ctx, &app).await,
        Some(McpCommand::Block { kind, value, app }) => block(ctx, kind, value, app).await,
        Some(McpCommand::Unblock { kind, value, app }) => unblock(ctx, kind, value, app).await,
        Some(McpCommand::Approve) => asking::approve(ctx).await,
        Some(McpCommand::Forget { app, address }) => forget(ctx, &app, &address).await,
        Some(McpCommand::Watch) => watch(ctx).await,
        Some(McpCommand::Log { today }) => log(ctx, today).await,
        Some(McpCommand::Check) => check(ctx).await,
        Some(McpCommand::Stop) => stop(ctx).await,
        Some(McpCommand::Start) => start(ctx).await,
    }
}

async fn serve(ctx: &Context, app: String) -> CliResult<i32> {
    Relay::new(ctx.data_dir.clone(), app)
        .explain_closed(plan_ended)
        .run(tokio::io::stdin(), tokio::io::stdout())
        .await
        .map_err(|e| CliError::coded(CODE_INTERNAL, format!("The connection to the AI app ended: {}", e)))?;
    Ok(EXIT_OK)
}

fn plan_ended(data_dir: &Path) -> Option<String> {
    let plan = state::load(data_dir).plan?;
    (!plan.has_bridge_access).then(|| {
        format!(
            "Aster Bridge stopped because the user's plan doesn't include it. Ask the user to upgrade at \
             {UPGRADE_URL}, and then start Aster Bridge again.",
        )
    })
}

async fn send(ctx: &Context, request: Value) -> CliResult<Answer> {
    match control::ask_running(&ctx.data_dir, "mcp", request.clone()).await {
        Ok(Some(value)) => Ok(Answer { value: settled(value)?, running: true }),
        Ok(None) => {
            let offline = common::open_offline(ctx)?;
            let data_dir = ctx.data_dir.clone();
            let value = tokio::task::spawn_blocking(move || {
                manage::handle(&offline.db, &data_dir, request, state::now())
            })
            .await
            .map_err(|e| CliError::coded(CODE_INTERNAL, e.to_string()))?
            .map_err(broken)?;
            Ok(Answer { value: settled(value)?, running: false })
        }
        Err(error) if control::unknown_operation(&error) => Err(outdated()),
        Err(error) => Err(error),
    }
}

fn outdated() -> CliError {
    CliError::coded(
        CODE_CONTROL_OUTDATED,
        "The copy of Aster Bridge that's running is an older version without AI apps. Restart it, then try again.",
    )
}

pub fn broken(error: String) -> CliError {
    CliError::coded(CODE_INTERNAL, format!("Couldn't finish the AI app request: {}", error))
}

fn settled(value: Value) -> CliResult<Value> {
    let Some(problem) = value.get("problem") else {
        return Ok(value);
    };
    let message = text(problem, "text").to_string();
    Err(match text(problem, "code") {
        "not_found" => CliError::coded(CODE_NOT_FOUND, message),
        _ => CliError::usage(message),
    })
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default()
}

fn is_on(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn access_of(app: &Value) -> Access {
    Access {
        mode: Mode::from_code(text(app, "mode")).unwrap_or(Mode::ReadOnly),
        abilities: list(app, "abilities")
            .iter()
            .filter_map(Value::as_str)
            .filter_map(Ability::from_code)
            .collect(),
    }
}

async fn overview(ctx: &Context) -> CliResult<Answer> {
    send(ctx, json!({ "do": "overview" })).await
}

fn places() -> Option<Places> {
    #[cfg(feature = "test-support")]
    if let Some(home) = std::env::var_os("ASTER_BRIDGE_TEST_HOME").map(std::path::PathBuf::from) {
        return Some(Places {
            config: home.join("config"),
            home,
            local: None,
            claude_code: None,
            codex: None,
            copilot: None,
        });
    }
    Places::here()
}

fn known_apps() -> Vec<KnownApp> {
    places().map(|places| setup::known_apps(&places)).unwrap_or_default()
}

fn stored_name(name: &str) -> String {
    find_known(known_apps(), name).map_or_else(|| clean_label(name, ""), |app| app.name.to_string())
}

fn find_app<'a>(overview: &'a Value, name: &str) -> Option<&'a Value> {
    let stored = stored_name(name).to_lowercase();
    list(overview, "apps")
        .iter()
        .find(|app| text(app, "id") == name.trim() || text(app, "name").to_lowercase() == stored)
}

fn required_app<'a>(overview: &'a Value, name: &str) -> CliResult<&'a Value> {
    find_app(overview, name).ok_or_else(|| {
        CliError::coded(CODE_NOT_FOUND, format!("No AI app called {} is connected.", screens::shown(name)))
            .with_hint("To see your AI apps, run: aster-bridge mcp")
    })
}

fn unchanged(ctx: &Context, still: &str) -> CliResult<i32> {
    if ctx.out.json {
        ctx.out.json(json!({ "changed": false }));
    } else {
        ctx.out.line(still);
    }
    Ok(EXIT_OK)
}

fn mark(ctx: &Context, overview: &mut Value) {
    if let Ok(launch) = launch_details(ctx) {
        mark_set_up(overview, &known_apps(), &launch);
    }
}

fn works_here(app: &Value) -> bool {
    app["set_up"] != json!(false)
}

async fn home(ctx: &Context) -> CliResult<i32> {
    let mut answer = overview(ctx).await?;
    mark(ctx, &mut answer.value);
    if ctx.out.json {
        answer.value["running"] = json!(answer.running);
        ctx.out.json(answer.value);
    } else {
        screens::home(&ctx.out, &answer.value, answer.running);
    }
    Ok(EXIT_OK)
}

fn app_rows(apps: &[(&str, bool, bool)]) -> Vec<Row> {
    let row = |name: &str, note: &str| Row { name: name.to_string(), note: note.to_string() };
    apps.iter()
        .map(|&(name, here, connected)| match (connected, here) {
            (true, _) => row(name, "Connected"),
            (false, true) => row(name, "On this computer"),
            (false, false) => row(name, ""),
        })
        .chain([row("Another app", "Any app that works with MCP")])
        .collect()
}

const MODES: [Mode; 3] = [Mode::ReadOnly, Mode::AskFirst, Mode::Automatic];

fn mode_rows(current: Mode) -> (Vec<Row>, usize) {
    let rows = MODES
        .iter()
        .map(|mode| Row {
            name: format!("{}{}", screens::mode_name(*mode), if *mode == current { " (now)" } else { "" }),
            note: screens::mode_line(*mode).to_string(),
        })
        .collect();
    (rows, MODES.iter().position(|mode| *mode == current).unwrap_or(0))
}

fn pick_app(out: &Output, overview: &Value) -> CliResult<Option<String>> {
    if !prompt::is_interactive() {
        return Err(CliError::usage("Say which AI app to connect, such as: aster-bridge mcp connect claude"));
    }
    let mut known = known_apps();
    known.sort_by_key(|app| !app.found);
    let apps: Vec<_> = known
        .iter()
        .map(|app| (app.name, app.found, find_app(overview, app.name).is_some_and(works_here)))
        .collect();
    let Some(picked) = picker::pick(out, "Which AI app do you want to connect?", &app_rows(&apps), 0)? else {
        return Ok(None);
    };
    match known.get(picked) {
        Some(app) => Ok(Some(app.name.to_string())),
        None => prompt::ask("Name of the app: ").map(Some),
    }
}

fn launch_details(ctx: &Context) -> CliResult<Launch> {
    let command = command_for(service::launch_command_from_env().as_deref())?;
    let data_dir = context::folder_tag(&ctx.data_dir)
        .map(|_| as_text(&ctx.data_dir))
        .transpose()
        .map_err(|problem| CliError::coded(CODE_AI_APP_SETUP, problem))?;
    Ok(Launch { command, data_dir })
}

fn command_for(launch_command: Option<&OsStr>) -> CliResult<String> {
    as_text(&service::service_exe(launch_command)?)
        .map_err(|problem| CliError::coded(CODE_AI_APP_SETUP, problem))
}

async fn connect(ctx: &Context, name: Option<String>, mode: Option<ModeChoice>) -> CliResult<i32> {
    common::ensure_plan_allows_bridge(&common::require_account(&ctx.data_dir)?)?;
    let mut before = overview(ctx).await?.value;
    mark(ctx, &mut before);
    let name = match name {
        Some(name) => name,
        None => match pick_app(&ctx.out, &before)? {
            Some(name) => name,
            None => return unchanged(ctx, "No app was connected."),
        },
    };
    let known = find_known(known_apps(), &name);
    let name = known.as_ref().map_or(name, |app| app.name.to_string());
    let mode = mode.map(ModeChoice::mode);
    if let Some(mode) = mode {
        let connected = find_app(&before, &name);
        let current = connected.map_or_else(|| Access::new(Mode::AskFirst), access_of);
        let wanted = Access { mode, abilities: current.abilities.clone() };
        if wanted.is_looser_than(&current) && !prompt::confirm(&screens::loosening(&name, &current, &wanted))? {
            return unchanged(ctx, &screens::kept(&name, connected.is_some()));
        }
    }

    let launch = launch_details(ctx)?;
    let taken = known.as_ref().is_some_and(|known| is_from_another_bridge(known, &launch, &before));
    if taken && !prompt::confirm(&screens::moving(&name))? {
        return unchanged(ctx, &screens::stays(&name));
    }
    let answer = send(ctx, json!({ "do": "connect", "name": name, "mode": mode.map(Mode::code) })).await?;
    let app = &answer.value["app"];
    let again = is_on(&answer.value, "again");
    let entry = launch.entry(text(app, "id"));
    if let Some(known) = &known {
        if let Err(problem) = known.add(&entry) {
            if again {
                send(ctx, json!({ "do": "set_access", "app": text(app, "id"), "mode": text(&answer.value, "mode_before") })).await?;
            } else {
                let _ = known.remove(text(app, "id"));
                send(ctx, json!({ "do": "disconnect", "app": text(app, "id") })).await?;
            }
            return Err(CliError::coded(CODE_AI_APP_SETUP, problem));
        }
    }
    if ctx.out.json {
        ctx.out.json(json!({
            "app": app,
            "again": again,
            "added": known.is_some(),
            "paste": entry.to_paste(),
        }));
    } else {
        let introduce = !is_on(&before, "introduced");
        screens::connected(
            &ctx.out,
            &screens::Connected {
                app,
                again,
                known: known.as_ref(),
                entry: &entry,
                running: answer.running,
                turned_on: is_on(&before, "on"),
                introduce,
            },
        );
        if introduce {
            let _ = send(ctx, json!({ "do": "introduced" })).await;
        }
    }
    Ok(EXIT_OK)
}

async fn check(ctx: &Context) -> CliResult<i32> {
    let Answer { value, running } = overview(ctx).await?;
    let on = is_on(&value, "on");
    let mut apps = Vec::new();
    for app in list(&value, "apps") {
        apps.push(check_app(ctx, app, running && on).await?);
    }
    let ready = running && on && !apps.is_empty() && apps.iter().all(Checked::is_ready);
    if ctx.out.json {
        let apps: Vec<Value> = apps.iter().map(Checked::to_json).collect();
        ctx.out.json(json!({ "ready": ready, "running": running, "on": on, "apps": apps }));
    } else {
        screens::check(&ctx.out, ready, running, on, &apps);
    }
    Ok(if ready { EXIT_OK } else { EXIT_NOT_READY })
}

pub struct Checked {
    id: String,
    name: String,
    known: Option<&'static str>,
    set_up: Option<bool>,
    tools: Option<usize>,
    problem: Option<String>,
}

impl Checked {
    fn is_ready(&self) -> bool {
        self.set_up != Some(false) && self.tools.is_some()
    }

    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "set_up": self.set_up,
            "tools": self.tools,
            "problem": self.problem,
        })
    }
}

async fn check_app(ctx: &Context, app: &Value, can_answer: bool) -> CliResult<Checked> {
    let (id, name) = (text(app, "id"), text(app, "name"));
    let mut problem = None;
    let known = find_known(known_apps(), name);
    let known_id = known.as_ref().map(|known| known.id);
    let set_up = match known {
        Some(known) => {
            let found = known.has(&launch_details(ctx)?.entry(id));
            Some(found.unwrap_or_else(|why| {
                problem = Some(why);
                false
            }))
        }
        None => None,
    };
    let tools = match can_answer {
        true => match tools_for(ctx, id).await {
            Ok(count) => Some(count),
            Err(why) => {
                problem.get_or_insert(why);
                None
            }
        },
        false => None,
    };
    Ok(Checked { id: id.to_string(), name: name.to_string(), known: known_id, set_up, tools, problem })
}

async fn tools_for(ctx: &Context, app_id: &str) -> Result<usize, String> {
    let token = keys::load(&ctx.data_dir, app_id)?
        .ok_or_else(|| "The key for this app is missing.".to_string())?;
    match door::tools(&ctx.data_dir, &door::Pass { app_id, token: &token }).await {
        Ok(Ok(tools)) => Ok(tools.len()),
        Ok(Err(reply)) => Err(reply.text),
        Err(_) => Err("Aster Bridge didn't answer.".to_string()),
    }
}

async fn show(ctx: &Context, name: &str) -> CliResult<i32> {
    let overview = overview(ctx).await?.value;
    let app = required_app(&overview, name)?;
    let blocks: Vec<&Value> = list(&overview, "blocks")
        .iter()
        .filter(|block| block["app_id"].is_null() || block["app_id"] == app["id"])
        .collect();
    if ctx.out.json {
        ctx.out.json(json!({ "app": app, "blocks": blocks, "hides_codes": is_on(&overview, "hides_codes") }));
    } else {
        screens::app(&ctx.out, app, &blocks, is_on(&overview, "hides_codes"));
    }
    Ok(EXIT_OK)
}

async fn access(
    ctx: &Context,
    name: &str,
    mode: Option<ModeChoice>,
    on: &[AbilityChoice],
    off: &[AbilityChoice],
) -> CliResult<i32> {
    let overview = overview(ctx).await?.value;
    let app = required_app(&overview, name)?;
    let current = access_of(app);
    let mut wanted = current.clone();
    if let Some(mode) = mode {
        wanted.mode = mode.mode();
    }
    if mode.is_none() && on.is_empty() && off.is_empty() {
        match pick_mode(&ctx.out, text(app, "name"), current.mode)? {
            Some(mode) => wanted.mode = mode,
            None => return unchanged(ctx, &screens::kept(text(app, "name"), true)),
        }
    }
    wanted.abilities.extend(on.iter().map(|choice| choice.ability()));
    for choice in off {
        wanted.abilities.remove(&choice.ability());
    }
    if wanted.is_looser_than(&current)
        && !prompt::confirm(&screens::loosening(text(app, "name"), &current, &wanted))?
    {
        return unchanged(ctx, &screens::kept(text(app, "name"), true));
    }
    let codes = |choices: &[AbilityChoice]| -> Vec<&str> {
        choices.iter().map(|choice| choice.ability().code()).collect()
    };
    let mut change = json!({"do": "set_access", "app": text(app, "id"), "on": codes(on), "off": codes(off)});
    if mode.is_some() || wanted.mode != current.mode {
        change["mode"] = json!(wanted.mode.code());
    }
    let answer = send(ctx, change).await?;
    if ctx.out.json {
        let changed = answer.value["app"]["mode"] != app["mode"] || answer.value["app"]["abilities"] != app["abilities"];
        ctx.out.json(json!({ "app": answer.value["app"], "changed": changed }));
    } else {
        screens::access(&ctx.out, &answer.value["app"]);
    }
    Ok(EXIT_OK)
}

fn pick_mode(out: &Output, name: &str, current: Mode) -> CliResult<Option<Mode>> {
    if !prompt::is_interactive() {
        return Err(CliError::usage("Say what to change with --mode, --on, or --off."));
    }
    let (rows, start) = mode_rows(current);
    let question = format!("What can {} do?", screens::shown(name));
    Ok(picker::pick(out, &question, &rows, start)?.map(|picked| MODES[picked]))
}

async fn disconnect(ctx: &Context, name: &str) -> CliResult<i32> {
    let before = overview(ctx).await?.value;
    let id = text(required_app(&before, name)?, "id").to_string();
    let answer = send(ctx, json!({ "do": "disconnect", "app": id })).await?;
    let mut removed = false;
    for known in known_apps() {
        match known.remove(&id) {
            Ok(found) => removed |= found,
            Err(problem) => ctx.out.warn(format!(
                "The app can't reach your mail anymore, but its old entry is still in the settings of {}. {}",
                known.name, problem
            )),
        }
    }
    let app = &answer.value["app"];
    if ctx.out.json {
        ctx.out.json(json!({ "app": app, "removed": removed }));
    } else {
        screens::disconnected(&ctx.out, app, removed);
    }
    Ok(EXIT_OK)
}

fn kind_and_value(target: BlockTarget, value: Option<String>) -> CliResult<(BlockKind, Option<String>)> {
    match target {
        BlockTarget::Kind(kind) => Ok((kind, value)),
        BlockTarget::Address(address) if value.is_none() => Ok((BlockKind::Sender, Some(address))),
        BlockTarget::Address(_) => Err(CliError::usage("Enter one address at a time.")),
    }
}

fn block_value(kind: BlockKind, value: Option<String>) -> CliResult<String> {
    value.ok_or_else(|| {
        CliError::usage(match kind {
            BlockKind::Sender => "Add the address to block, such as: aster-bridge mcp block bank@example.com",
            BlockKind::Folder => "Add the name of the folder, such as: aster-bridge mcp block folder Archive",
            _ => "Add the name of the label, such as: aster-bridge mcp block label Private",
        })
    })
}

fn no_extras(value: &Option<String>, app: &Option<String>) -> CliResult<()> {
    if value.is_some() || app.is_some() {
        return Err(CliError::usage("Hiding sign-in codes covers every AI app, so use codes on its own."));
    }
    Ok(())
}

async fn block(
    ctx: &Context,
    target: Option<BlockTarget>,
    value: Option<String>,
    app: Option<String>,
) -> CliResult<i32> {
    let Some(target) = target else {
        let overview = overview(ctx).await?.value;
        if ctx.out.json {
            ctx.out.json(json!({ "blocks": overview["blocks"], "hides_codes": overview["hides_codes"] }));
        } else {
            screens::blocks(&ctx.out, list(&overview, "blocks"), is_on(&overview, "hides_codes"));
        }
        return Ok(EXIT_OK);
    };
    let (kind, value) = kind_and_value(target, value)?;
    let answer = if kind == BlockKind::Codes {
        no_extras(&value, &app)?;
        send(ctx, json!({ "do": "hide_codes", "on": true })).await?
    } else {
        let value = block_value(kind, value)?;
        let app = app.map(|app| stored_name(&app));
        send(ctx, json!({ "do": "block", "kind": kind.code(), "value": value, "app": app })).await?
    };
    if ctx.out.json {
        ctx.out.json(answer.value);
    } else {
        screens::blocked(&ctx.out, answer.value.get("block"));
    }
    Ok(EXIT_OK)
}

fn blocks_of<'a>(overview: &'a Value, kind: BlockKind, wanted: &str) -> Vec<&'a Value> {
    let wanted = wanted.trim().to_lowercase();
    list(overview, "blocks")
        .iter()
        .filter(|block| text(block, "kind") == kind.code())
        .filter(|block| ["name", "value"].iter().any(|key| text(block, key).to_lowercase() == wanted))
        .collect()
}

async fn unblock(
    ctx: &Context,
    target: BlockTarget,
    value: Option<String>,
    app: Option<String>,
) -> CliResult<i32> {
    let (kind, value) = kind_and_value(target, value)?;
    if kind == BlockKind::Codes {
        no_extras(&value, &app)?;
        if !prompt::confirm("Let your AI apps see emails that hold sign-in codes?")? {
            return unchanged(ctx, "Sign-in codes stay hidden.");
        }
        let answer = send(ctx, json!({ "do": "hide_codes", "on": false })).await?;
        if ctx.out.json {
            ctx.out.json(answer.value);
        } else {
            screens::unblocked(&ctx.out, "Sign-in codes");
        }
        return Ok(EXIT_OK);
    }

    let value = block_value(kind, value)?;
    let overview = overview(ctx).await?.value;
    let app_id = match &app {
        Some(app) => required_app(&overview, app)?["id"].clone(),
        None => Value::Null,
    };
    let mut same = blocks_of(&overview, kind, &value);
    if same.is_empty() {
        let request = json!({ "do": "look_up", "kind": kind.code(), "value": value });
        match send(ctx, request).await {
            Ok(answer) => same = blocks_of(&overview, kind, text(&answer.value, "value")),
            Err(error) if error.code == CODE_NOT_FOUND => {}
            Err(error) => return Err(error),
        }
    }
    let Some(found) = same.iter().find(|block| block["app_id"] == app_id) else {
        let error = CliError::coded(CODE_NOT_FOUND, format!("{} isn't blocked.", screens::shown(&value)));
        return Err(match same.first() {
            Some(other) if app.is_none() => error.with_hint(format!(
                "It's blocked for {} only. To unblock it there, add: --app \"{}\"",
                screens::shown(text(other, "app")),
                screens::shown(text(other, "app"))
            )),
            _ => error.with_hint("To see what's blocked, run: aster-bridge mcp block"),
        });
    };
    let name = screens::shown(text(found, "name"));
    let who = match text(found, "app") {
        "" => "your AI apps".to_string(),
        app => screens::shown(app),
    };
    let place = match kind {
        BlockKind::Sender => format!("from {}", name),
        _ => format!("in {}", name),
    };
    if !prompt::confirm(&format!("Let {} see mail {}?", who, place))? {
        return unchanged(ctx, &format!("Mail {} stays hidden.", place));
    }
    let answer = send(ctx, json!({ "do": "unblock", "id": found["id"] })).await?;
    if ctx.out.json {
        ctx.out.json(answer.value);
    } else {
        screens::unblocked(&ctx.out, &name);
    }
    Ok(EXIT_OK)
}

fn start_of_today() -> i64 {
    Local::now()
        .date_naive()
        .and_time(NaiveTime::MIN)
        .and_local_timezone(Local)
        .earliest()
        .map_or(0, |midnight| midnight.timestamp())
}

async fn log(ctx: &Context, today: bool) -> CliResult<i32> {
    let (since, limit) = if today { (start_of_today(), TODAY_EVENTS) } else { (0, RECENT_EVENTS) };
    let answer = send(ctx, json!({ "do": "activity", "since": since, "limit": limit })).await?;
    if ctx.out.json {
        ctx.out.json(answer.value);
    } else {
        screens::log(&ctx.out, list(&answer.value, "events"), today);
    }
    Ok(EXIT_OK)
}

async fn new_events(ctx: &Context, after: i64, limit: usize) -> CliResult<Vec<Value>> {
    let request = json!({ "do": "activity", "after": after, "limit": limit });
    let answer = control::ask_running(&ctx.data_dir, "mcp", request)
        .await?
        .ok_or_else(CliError::not_running)?;
    Ok(list(&settled(answer)?, "events").to_vec())
}

async fn forget(ctx: &Context, app: &str, address: &str) -> CliResult<i32> {
    let overview = overview(ctx).await?.value;
    let app = text(required_app(&overview, app)?, "id");
    let answer = send(ctx, json!({ "do": "forget", "app": app, "address": address })).await?.value;
    if ctx.out.json {
        ctx.out.json(answer);
    } else {
        screens::forgotten(&ctx.out, &answer["app"], address);
    }
    Ok(EXIT_OK)
}

async fn watch(ctx: &Context) -> CliResult<i32> {
    let mut last = 0;
    let mut fresh = new_events(ctx, last, FIRST_WATCHED).await?;
    let mut quiet = ctx.out;
    quiet.json = true;
    if !ctx.out.json {
        screens::watching(&ctx.out);
    }
    let live = if ctx.out.animates() { &ctx.out } else { &quiet };
    let stopped = signals::ctrl_c();
    let mut keyboard = if ctx.out.json { None } else { Keyboard::open() };
    let mut seen: HashSet<(String, bool)> = HashSet::new();
    let mut requests: Vec<Value> = Vec::new();
    let mut spinner = Spinner::start(live, "Watching for activity. Press Ctrl+C to stop.");
    let mut frame = tokio::time::interval(WATCH_FRAME);
    let mut poll = tokio::time::interval(WATCH_POLL);
    frame.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(stopped);
    loop {
        if !fresh.is_empty() {
            spinner.clear();
        }
        for event in fresh.drain(..) {
            last = event["seq"].as_i64().unwrap_or(last).max(last);
            if ctx.out.json {
                events::emit_line("activity", event);
            } else {
                screens::event(&ctx.out, &event);
                spinner.keep_apart();
            }
        }
        for request in std::mem::take(&mut requests) {
            let Some(asks_here) = first_look(&mut seen, &request) else {
                continue;
            };
            spinner.clear();
            if ctx.out.json {
                events::emit_line("request", request);
            } else if let Some(keyboard) = keyboard.as_mut().filter(|_| asks_here) {
                if asking::decide(ctx, keyboard, &request, stopped.as_mut()).await? == Decided::Left {
                    return Ok(EXIT_OK);
                }
                break;
            } else {
                screens::unanswered(&ctx.out, &request);
                spinner.keep_apart();
            }
        }
        tokio::select! {
            _ = &mut stopped => {
                spinner.clear();
                return Ok(EXIT_OK);
            }
            _ = frame.tick() => spinner.tick(),
            _ = poll.tick() => {
                fresh = new_events(ctx, last, TODAY_EVENTS).await?;
                requests = asking::waiting_if_running(ctx).await?;
            }
        }
    }
}

fn first_look(seen: &mut HashSet<(String, bool)>, request: &Value) -> Option<bool> {
    let asks_here = !is_on(request, "in_app");
    seen.insert((text(request, "id").to_string(), asks_here)).then_some(asks_here)
}

async fn stop(ctx: &Context) -> CliResult<i32> {
    let answer = send(ctx, json!({ "do": "turn_off" })).await?;
    if ctx.out.json {
        ctx.out.json(answer.value);
    } else {
        screens::stopped(&ctx.out);
    }
    Ok(EXIT_OK)
}

async fn start(ctx: &Context) -> CliResult<i32> {
    let before = overview(ctx).await?.value;
    let answer = if is_on(&before, "on") {
        json!({ "on": true, "apps": list(&before, "apps").len() })
    } else {
        if !prompt::confirm("Let your connected AI apps use your mail again?")? {
            return unchanged(ctx, "Your AI apps stay off.");
        }
        send(ctx, json!({ "do": "turn_on" })).await?.value
    };
    if ctx.out.json {
        ctx.out.json(answer);
    } else {
        screens::started(&ctx.out, answer["apps"].as_u64().unwrap_or(0) as usize);
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_app_can_be_picked_and_shows_where_it_stands() {
        let rows = app_rows(&[("Claude", false, false), ("Cursor", true, false), ("Gemini CLI", true, true)]);
        let rows: Vec<(&str, &str)> = rows.iter().map(|row| (row.name.as_str(), row.note.as_str())).collect();
        assert_eq!(
            rows,
            [
                ("Claude", ""),
                ("Cursor", "On this computer"),
                ("Gemini CLI", "Connected"),
                ("Another app", "Any app that works with MCP"),
            ]
        );
    }

    #[test]
    fn the_current_mode_is_marked_and_picked_first() {
        let (rows, start) = mode_rows(Mode::AskFirst);
        assert_eq!(MODES[start], Mode::AskFirst);
        let marked: Vec<bool> = rows.iter().map(|row| row.name.ends_with("(now)")).collect();
        assert_eq!(marked, [false, true, false]);
        assert!(rows.iter().all(|row| !row.note.is_empty()));
    }

    #[test]
    fn a_question_asked_in_the_ai_app_is_asked_here_only_after_it_comes_back() {
        let mut seen = HashSet::new();
        let request = |in_app: bool| json!({"id": "one", "in_app": in_app});
        assert_eq!(first_look(&mut seen, &request(true)), Some(false));
        assert_eq!(first_look(&mut seen, &request(true)), None);
        assert_eq!(first_look(&mut seen, &request(false)), Some(true));
        assert_eq!(first_look(&mut seen, &request(false)), None);
    }

    #[test]
    fn ai_apps_start_bridge_through_its_launch_command() {
        let launcher = std::env::temp_dir().join("aster-bridge-launcher");
        let command = command_for(Some(launcher.as_os_str())).unwrap();
        assert_eq!(command, launcher.display().to_string());
    }
}
