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
use std::sync::Arc;

use super::args::Args;
use super::changes::{finished, label_problem, one_folder, quiet, Desk, Job, Plan};
use super::contacts::explain;
use super::mail::{folder_tree, Answer, Folder, Stop};
use super::policy::Action;
use super::text;
use crate::db::{CustomFolder, CustomTag};
use crate::folder_ops::{self, FolderOpError};
use crate::folders::{token_of_label, MAX_NAME_CHARS};
use crate::jmap::state::{JmapContext, StateChange};
use crate::sync::poller::{record_mailbox_diff, try_kick_sync};
use crate::tag_ops::{self, TagOpError};
use crate::tags::match_key;

pub(super) const COLORS: [(&str, &str); 17] = [
    ("red", "#ef4444"),
    ("orange", "#f97316"),
    ("amber", "#f59e0b"),
    ("yellow", "#eab308"),
    ("lime", "#84cc16"),
    ("green", "#22c55e"),
    ("emerald", "#10b981"),
    ("teal", "#14b8a6"),
    ("cyan", "#06b6d4"),
    ("sky", "#0ea5e9"),
    ("blue", "#3b82f6"),
    ("indigo", "#6366f1"),
    ("violet", "#8b5cf6"),
    ("purple", "#a855f7"),
    ("fuchsia", "#d946ef"),
    ("pink", "#ec4899"),
    ("rose", "#f43f5e"),
];

type Color = (&'static str, &'static str);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Place {
    NewFolder { name: String, parent: Option<String>, color: Option<Color>, path: String },
    Folder { token: String, name: Option<String>, color: Option<Color>, path: String },
    GoneFolder { token: String, path: String },
    NewLabel { name: String, color: Option<Color> },
    Label { token: String, name: Option<String>, color: Option<Color>, shown: String },
}

fn chosen_color(args: &mut Args) -> Result<Option<Color>, Stop> {
    let Some(wanted) = args.text("color").map_err(Stop::Explain)? else {
        return Ok(None);
    };
    let wanted = wanted.to_lowercase();
    match COLORS.into_iter().find(|(name, _)| *name == wanted) {
        Some(color) => Ok(Some(color)),
        None => explain(format!("\"color\" must be one of: {}.", COLORS.map(|(name, _)| name).join(", "))),
    }
}

fn plain_name(name: &str, kind: &str) -> Result<(), Stop> {
    if name.chars().count() > MAX_NAME_CHARS {
        return explain(format!("A {kind} name can have up to {MAX_NAME_CHARS} characters."));
    }
    if text::line(name, MAX_NAME_CHARS * 4) != name {
        return explain(format!("A {kind} name can't have hidden characters, line breaks, or extra spaces."));
    }
    if name.contains('/') {
        let instead = match kind {
            "folder" => " To put a folder inside another, use create_folder with \"inside\".",
            _ => "",
        };
        return explain(format!("A {kind} name can't have a slash.{instead}"));
    }
    Ok(())
}

fn alike(one: &str, other: &str) -> bool {
    let key = match_key(one);
    one.trim().to_lowercase() == other.trim().to_lowercase() || (!key.is_empty() && key == match_key(other))
}

fn folder_name(desk: &Desk<'_>, name: &str) -> Result<(), Stop> {
    plain_name(name, "folder")?;
    let hidden = |folder: &Folder| desk.blocks.hides_folder(&folder.row.folder_label);
    if folder_tree(desk.db)?.iter().any(|folder| hidden(folder) && alike(&folder.row.name, name)) {
        return Err(Stop::Blocked(format!("The folder \"{name}\" can't be used.")));
    }
    Ok(())
}

fn label_name(desk: &Desk<'_>, name: &str) -> Result<Vec<CustomTag>, Stop> {
    plain_name(name, "label")?;
    let tags = desk.db.list_custom_tags()?;
    if tags.iter().any(|tag| desk.blocks.hides_label(&tag.tag_token) && alike(&tag.name, name)) {
        return Err(Stop::Blocked(format!("The label \"{name}\" can't be used.")));
    }
    Ok(tags)
}

fn taken<T>(kind: &str, name: &str) -> Result<T, Stop> {
    explain(format!("There is already a {kind} named \"{name}\". Nothing was changed."))
}

fn own_folder(folder: &Folder, instead: &str) -> Result<String, Stop> {
    match token_of_label(&folder.row.folder_label) {
        Some(token) => Ok(token.to_string()),
        None => explain(format!("\"{}\" is one of Aster's own folders, so {instead}.", folder.path)),
    }
}

fn parent_of<'a>(folders: &'a [CustomFolder], token: &str) -> Option<&'a str> {
    let parent = folders.iter().find(|folder| folder.label_token == token)?.parent_token.as_deref()?;
    folders.iter().any(|folder| folder.label_token == parent && parent != token).then_some(parent)
}

fn plan(action: Action, title: &str, fields: Vec<(&str, String)>, place: Place) -> Plan {
    let mut preview = quiet(title.to_string());
    preview.fields = fields.into_iter().map(|(name, value)| (name.to_string(), value)).collect();
    Plan { action, items: 1, preview, job: Job::Place(place) }
}

fn changed_fields<'a>(
    kind: &'a str,
    shown: &str,
    name: &Option<String>,
    color: Option<Color>,
) -> Vec<(&'a str, String)> {
    let mut fields = vec![(kind, shown.to_string())];
    fields.extend(name.iter().map(|name| ("New name", name.clone())));
    fields.extend(color.map(|(color, _)| ("Color", color.to_string())));
    fields
}

pub(super) fn create_folder(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let name = args.required("name").map_err(Stop::Explain)?;
    let inside = args.text("inside").map_err(Stop::Explain)?;
    let color = chosen_color(&mut args)?;
    finished(args)?;
    folder_name(desk, &name)?;
    let inside = inside.map(|inside| one_folder(desk, &inside)).transpose()?;
    let parent = inside.as_ref().map(|folder| own_folder(folder, "it can't hold other folders")).transpose()?;
    if folder_ops::sibling_conflict(&desk.db.list_custom_folders()?, parent.as_deref(), &name, None) {
        return taken("folder", &name);
    }
    let path = inside.map_or_else(|| name.clone(), |folder| format!("{}/{name}", folder.path));
    let fields = changed_fields("Folder", &path, &None, color);
    Ok(plan(Action::ChangeFolder, "Create a folder", fields, Place::NewFolder { name, parent, color, path }))
}

pub(super) fn change_folder(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let wanted = args.required("folder").map_err(Stop::Explain)?;
    let name = args.text("name").map_err(Stop::Explain)?;
    let color = chosen_color(&mut args)?;
    finished(args)?;
    let folder = one_folder(desk, &wanted)?;
    let token = own_folder(&folder, "it can't be changed")?;
    if let Some(name) = &name {
        folder_name(desk, name)?;
        let folders = desk.db.list_custom_folders()?;
        if folder_ops::sibling_conflict(&folders, parent_of(&folders, &token), name, Some(&token)) {
            return taken("folder", name);
        }
    }
    let name = name.filter(|name| *name != folder.row.name);
    if name.is_none() && color.is_none() {
        return explain("There is nothing to change. Give a new \"name\" or a \"color\".");
    }
    let fields = changed_fields("Folder", &folder.path, &name, color);
    let place = Place::Folder { token, name, color, path: folder.path };
    Ok(plan(Action::ChangeFolder, "Change a folder", fields, place))
}

pub(super) fn delete_folder(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let wanted = args.required("folder").map_err(Stop::Explain)?;
    finished(args)?;
    let folder = one_folder(desk, &wanted)?;
    let token = own_folder(&folder, "it can't be deleted")?;
    let folders = desk.db.list_custom_folders()?;
    if folder_ops::has_children(&folders, &token) {
        let shown = folders
            .into_iter()
            .filter(|inner| !desk.blocks.hides_folder(&crate::folders::folder_label(&inner.label_token)))
            .collect::<Vec<_>>();
        if folder_ops::has_children(&shown, &token) {
            return Err(folder_problem(FolderOpError::HasChildren));
        }
        return Err(Stop::Blocked(format!("The folder \"{}\" can't be deleted.", folder.path)));
    }
    let result = "Its emails move to the inbox, including any you blocked. Mail rules that use this folder stop using it.";
    let fields = vec![("Folder", folder.path.clone()), ("Result", result.to_string())];
    Ok(plan(Action::DeleteFolder, "Delete a folder", fields, Place::GoneFolder { token, path: folder.path }))
}

pub(super) fn create_label(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let name = args.required("name").map_err(Stop::Explain)?;
    let color = chosen_color(&mut args)?;
    finished(args)?;
    let tags = label_name(desk, &name)?;
    if tag_ops::name_is_taken(&tags, &name, None) {
        return taken("label", &name);
    }
    let fields = changed_fields("Label", &name, &None, color);
    Ok(plan(Action::ChangeLabel, "Create a label", fields, Place::NewLabel { name, color }))
}

pub(super) fn change_label(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let wanted = args.required("label").map_err(Stop::Explain)?;
    let name = args.text("name").map_err(Stop::Explain)?;
    let color = chosen_color(&mut args)?;
    finished(args)?;
    let label = tag_ops::find_label_by_name(desk.db, &wanted).map_err(label_problem)?;
    let Some(label) = label.filter(|label| !desk.blocks.hides_label(&label.tag_token)) else {
        return explain(format!("There is no label named \"{}\".", text::line(&wanted, 100)));
    };
    if let Some(name) = &name {
        let tags = label_name(desk, name)?;
        if tag_ops::name_is_taken(&tags, name, Some(&label)) {
            return taken("label", name);
        }
    }
    let name = name.filter(|name| *name != label.name);
    if name.is_none() && color.is_none() {
        return explain("There is nothing to change. Give a new \"name\" or a \"color\".");
    }
    let shown = text::line(&label.name, 100);
    let fields = changed_fields("Label", &shown, &name, color);
    let place = Place::Label { token: label.tag_token, name, color, shown };
    Ok(plan(Action::ChangeLabel, "Change a label", fields, place))
}

fn folder_problem(error: FolderOpError) -> Stop {
    Stop::Explain(match error {
        FolderOpError::Locked => "Aster Bridge can't change folders until you sign in to it again.".into(),
        FolderOpError::Invalid(reason) => format!("That folder name can't be used: {}", text::line(&reason, 200)),
        FolderOpError::AlreadyExists => "There is already a folder with that name there. Nothing was changed.".into(),
        FolderOpError::NotFound | FolderOpError::ParentNotFound => {
            "That folder is no longer there. To see the folders, use list_folders.".into()
        }
        FolderOpError::HasChildren => {
            "This folder has folders inside it. Delete those first. Nothing was changed.".into()
        }
        FolderOpError::Busy => "Too many folder changes at once. Try again in a moment.".into(),
        FolderOpError::SystemMailbox | FolderOpError::Cycle | FolderOpError::Server(_) => {
            "Aster couldn't confirm the change. Check with list_folders before trying again.".into()
        }
    })
}

fn changed_label_problem(error: TagOpError) -> Stop {
    match error {
        TagOpError::AlreadyExists => {
            Stop::Explain("There is already a label with that name there. Nothing was changed.".into())
        }
        TagOpError::NotFound => Stop::Explain("That label is no longer there. Nothing was changed.".into()),
        TagOpError::Server(_) => Stop::Explain(
            "Aster couldn't confirm the change. Ask the user to check their labels before you try again.".into(),
        ),
        other => label_problem(other),
    }
}

fn announce(ctx: &JmapContext, kinds: &[&str]) {
    let changed: HashMap<String, String> = kinds
        .iter()
        .map(|kind| (kind.to_string(), ctx.db.jmap_state_get(kind).unwrap_or(0).to_string()))
        .collect();
    let _ = ctx.broadcaster.send(StateChange { changed });
    try_kick_sync();
}

fn done(what: &str, name: &Option<String>, color: Option<Color>) -> String {
    let mut done = Vec::new();
    done.extend(name.iter().map(|name| format!("Renamed {what} to \"{name}\".")));
    done.extend(color.map(|(color, _)| format!("Set the color of {what} to {color}.")));
    done.join(" ")
}

pub(super) async fn carry_out(ctx: &Arc<JmapContext>, place: &Place) -> Result<Answer, Stop> {
    let (access_token, identity_key) = {
        let session = ctx.session.read().await;
        (session.access_token.clone(), session.identity_key.clone().map(zeroize::Zeroizing::new))
    };
    let (db, client) = (&ctx.db, &ctx.client);
    let before = db.list_custom_folders()?;
    let hex = |color: &Option<Color>| color.map(|(_, hex)| hex);
    let mut kinds = Vec::new();
    let text = match place {
        Place::NewFolder { name, parent, color, path } => {
            let key = identity_key.ok_or_else(|| folder_problem(FolderOpError::Locked))?;
            let parent = parent.as_deref();
            folder_ops::create_colored(db, client, &access_token, &key, name, parent, hex(color))
                .await
                .map_err(folder_problem)?;
            format!("Created the folder \"{path}\".")
        }
        Place::Folder { token, name, color, path } => {
            let key = identity_key.ok_or_else(|| folder_problem(FolderOpError::Locked))?;
            let name_now = name.as_deref();
            folder_ops::update_colored(db, client, &access_token, &key, token, name_now, None, hex(color))
                .await
                .map_err(folder_problem)?;
            done(&format!("the folder \"{path}\""), name, *color)
        }
        Place::GoneFolder { token, path } => {
            let moved = folder_ops::delete(db, client, &access_token, token).await.map_err(folder_problem)?;
            if !moved.is_empty() {
                kinds.push("Email");
            }
            format!("Deleted the folder \"{path}\". Its emails are in the inbox.")
        }
        Place::NewLabel { name, color } => {
            let key = identity_key.ok_or_else(|| label_problem(TagOpError::Locked))?;
            tag_ops::add_label(db, client, &access_token, &key, name, hex(color))
                .await
                .map_err(changed_label_problem)?;
            format!("Created the label \"{name}\".")
        }
        Place::Label { token, name, color, shown } => {
            let key = identity_key.ok_or_else(|| label_problem(TagOpError::Locked))?;
            tag_ops::change_label(db, client, &access_token, &key, token, name.as_deref(), hex(color))
                .await
                .map_err(changed_label_problem)?;
            if name.is_some() {
                let labeled = db.messages_with_tag(token)?;
                let ids: Vec<&str> = labeled.iter().map(String::as_str).collect();
                let _ = db.jmap_record_updated_batch("Email", &ids);
                kinds.push("Email");
            }
            done(&format!("the label \"{shown}\""), name, *color)
        }
    };
    if record_mailbox_diff(db, &before, &db.list_custom_folders()?) {
        kinds.push("Mailbox");
    }
    if !kinds.is_empty() {
        announce(ctx, &kinds);
    }
    Ok(Answer { text, items: 1 })
}
