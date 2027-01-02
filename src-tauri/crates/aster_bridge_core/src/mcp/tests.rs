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
use super::activity::{self, Outcome};
use super::apps::{self, App, Entry};
use super::blocks::{self, BlockSet, Target};
use super::policy::*;
use crate::db::Database;

fn open_db() -> (tempfile::TempDir, Database) {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
    (dir, db)
}

fn mail(db: &Database, id: &str, folder: &str, sender: &str) {
    text_mail(db, id, folder, sender, "Hello", "Plain words");
}

fn text_mail(db: &Database, id: &str, folder: &str, sender: &str, subject: &str, body: &str) {
    db.upsert_cached_message(
        id,
        folder,
        Some(subject),
        Some(sender),
        Some("me@astermail.org"),
        None,
        10,
        Some(body),
        None,
    )
    .unwrap();
}

fn app(db: &Database, name: &str) -> App {
    apps::connect(db, name, Mode::AskFirst, 100).unwrap().app
}

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn all_abilities(mode: Mode) -> Access {
    Access {
        mode,
        abilities: Ability::ALL.into_iter().collect(),
    }
}

const READS: [Action; 12] = [
    Action::ListFolders,
    Action::WhatsNew,
    Action::SearchMail,
    Action::ReadMessage,
    Action::ReadConversation,
    Action::ReadAttachment,
    Action::ReadContacts,
    Action::ReadCalendar,
    Action::ReadRules,
    Action::ReadAliases,
    Action::ListScheduled,
    Action::ReadVacation,
];

const UNDOABLE_CHANGES: [Action; 18] = [
    Action::SaveDraft,
    Action::MoveMail,
    Action::LabelMail,
    Action::MarkMail,
    Action::TrashMail,
    Action::SaveAttachment,
    Action::ChangeContact(Edit::Adds),
    Action::ChangeEvent(Edit::Adds),
    Action::ChangeTask(Edit::Adds),
    Action::ChangeRule(RuleEffect::SortsMail),
    Action::ChangeAlias(AliasEffect::Adjusts),
    Action::ChangeFolder,
    Action::ChangeLabel,
    Action::ReportSpam,
    Action::NotSpam,
    Action::UnblockSender,
    Action::CancelScheduled,
    Action::StopVacation,
];

const SENDS_TO_KNOWN: [Action; 2] = [
    Action::SendMail(Recipients::AllKnown, MailContent::Written),
    Action::ScheduleMail(Recipients::AllKnown, MailContent::Written),
];

const SENDS_TO_ALLOWED: [Action; 2] = [
    Action::SendMail(Recipients::AlwaysAllowed, MailContent::Written),
    Action::ScheduleMail(Recipients::AlwaysAllowed, MailContent::Written),
];

#[test]
fn ask_first_asks_before_mail_goes_out_of_sight() {
    for action in [
        Action::ChangeRule(RuleEffect::Hides),
        Action::BlockSender(BlockEffect::Stranger),
    ] {
        assert_eq!(
            decide(&all_abilities(Mode::AskFirst), action, Pace::Usual),
            Decision::Ask(AskReason::StopsMail),
            "{action:?}"
        );
        assert_eq!(
            decide(&all_abilities(Mode::Automatic), action, Pace::Usual),
            Decision::Allow,
            "{action:?}"
        );
    }
}

const RISKY_CHANGES: [(Action, AskReason); 21] = [
    (Action::SetVacation, AskReason::LeavesAccount),
    (
        Action::ScheduleMail(Recipients::SomeNew, MailContent::Written),
        AskReason::NewRecipient,
    ),
    (Action::ChangeContact(Edit::Removes), AskReason::PermanentDelete),
    (Action::ChangeEvent(Edit::Removes), AskReason::PermanentDelete),
    (Action::ChangeRule(RuleEffect::SortsOldMail), AskReason::OldMail),
    (Action::ChangeAlias(AliasEffect::TurnsOff), AskReason::StopsMail),
    (Action::BlockSender(BlockEffect::Contact), AskReason::StopsMail),
    (Action::Unsubscribe, AskReason::LeavesAccount),
    (
        Action::SendMail(Recipients::AllKnown, MailContent::WithFiles),
        AskReason::LeavesAccount,
    ),
    (
        Action::SendMail(Recipients::AlwaysAllowed, MailContent::WithFiles),
        AskReason::LeavesAccount,
    ),
    (Action::DeleteRule, AskReason::PermanentDelete),
    (Action::DeleteAlias, AskReason::PermanentDelete),
    (Action::DeleteFolder, AskReason::PermanentDelete),
    (Action::ChangeRule(RuleEffect::TouchesBlocked), AskReason::OpensBlocked),
    (Action::DeleteForever, AskReason::PermanentDelete),
    (Action::DeleteContact, AskReason::PermanentDelete),
    (
        Action::SendMail(Recipients::SomeNew, MailContent::Written),
        AskReason::NewRecipient,
    ),
    (
        Action::SendMail(Recipients::AlwaysAllowed, MailContent::Forwarded),
        AskReason::LeavesAccount,
    ),
    (
        Action::SendMail(Recipients::AllKnown, MailContent::Forwarded),
        AskReason::LeavesAccount,
    ),
    (
        Action::SendMail(Recipients::SomeNew, MailContent::Forwarded),
        AskReason::LeavesAccount,
    ),
    (
        Action::ChangeRule(RuleEffect::ForwardsOrDeletes),
        AskReason::LeavesAccount,
    ),
];

fn every_change() -> Vec<Action> {
    let mut list = UNDOABLE_CHANGES.to_vec();
    list.extend(SENDS_TO_KNOWN);
    list.extend(SENDS_TO_ALLOWED);
    list.extend([Action::TrashEvent, Action::TrashTask]);
    list.push(Action::ChangeRule(RuleEffect::Hides));
    list.push(Action::BlockSender(BlockEffect::Stranger));
    list.extend(RISKY_CHANGES.iter().map(|(a, _)| *a));
    list
}

#[test]
fn reads_never_ask_in_any_mode() {
    for mode in [Mode::ReadOnly, Mode::AskFirst, Mode::Automatic] {
        for action in READS {
            for pace in [Pace::Usual, Pace::Unusual] {
                assert_eq!(
                    decide(&all_abilities(mode), action, pace),
                    Decision::Allow,
                    "{mode:?} {action:?}"
                );
            }
        }
    }
}

#[test]
fn read_only_refuses_every_change() {
    for action in every_change() {
        assert_eq!(
            decide(&all_abilities(Mode::ReadOnly), action, Pace::Usual),
            Decision::Refuse(RefuseReason::ReadOnly),
            "{action:?}"
        );
    }
}

#[test]
fn changes_that_can_be_undone_never_ask() {
    for mode in [Mode::AskFirst, Mode::Automatic] {
        for action in UNDOABLE_CHANGES {
            for pace in [Pace::Usual, Pace::Unusual] {
                assert_eq!(
                    decide(&all_abilities(mode), action, pace),
                    Decision::Allow,
                    "{mode:?} {action:?}"
                );
            }
        }
    }
}

#[test]
fn ask_first_asks_before_sending() {
    for action in SENDS_TO_KNOWN {
        assert_eq!(
            decide(&all_abilities(Mode::AskFirst), action, Pace::Usual),
            Decision::Ask(AskReason::Send),
            "{action:?}"
        );
    }
}

#[test]
fn ask_first_does_not_ask_again_about_people_the_user_always_allows() {
    for action in SENDS_TO_ALLOWED {
        assert_eq!(
            decide(&all_abilities(Mode::AskFirst), action, Pace::Usual),
            Decision::Allow,
            "{action:?}"
        );
    }
}

#[test]
fn automatic_sends_to_known_people_alone() {
    for action in SENDS_TO_KNOWN.into_iter().chain(SENDS_TO_ALLOWED) {
        assert_eq!(
            decide(&all_abilities(Mode::Automatic), action, Pace::Usual),
            Decision::Allow,
            "{action:?}"
        );
    }
}

#[test]
fn risky_changes_ask_in_both_modes() {
    for mode in [Mode::AskFirst, Mode::Automatic] {
        for (action, reason) in RISKY_CHANGES {
            assert_eq!(
                decide(&all_abilities(mode), action, Pace::Usual),
                Decision::Ask(reason),
                "{mode:?} {action:?}"
            );
        }
    }
}

#[test]
fn a_burst_of_sends_asks_even_for_allowed_people() {
    let allowed = SENDS_TO_ALLOWED.map(|action| (Mode::AskFirst, action));
    let automatic = SENDS_TO_KNOWN
        .into_iter()
        .chain(SENDS_TO_ALLOWED)
        .map(|action| (Mode::Automatic, action));
    for (mode, action) in allowed.into_iter().chain(automatic) {
        assert_eq!(
            decide(&all_abilities(mode), action, Pace::Unusual),
            Decision::Ask(AskReason::UnusualPace),
            "{mode:?} {action:?}"
        );
    }
}

#[test]
fn an_ability_that_is_off_refuses_its_actions_in_every_mode() {
    let mut actions = every_change();
    actions.extend(READS);
    for mode in [Mode::ReadOnly, Mode::AskFirst, Mode::Automatic] {
        for action in &actions {
            let mut access = all_abilities(mode);
            access.abilities.remove(&action.ability());
            assert_eq!(
                decide(&access, *action, Pace::Usual),
                Decision::Refuse(RefuseReason::AbilityOff),
                "{mode:?} {action:?}"
            );
        }
    }
}

#[test]
fn a_new_app_starts_with_every_ability() {
    assert_eq!(Access::new(Mode::AskFirst), all_abilities(Mode::AskFirst));
}

#[test]
fn moving_events_and_tasks_to_the_trash_asks_only_in_ask_first() {
    for action in [Action::TrashEvent, Action::TrashTask] {
        let decided = |mode| decide(&all_abilities(mode), action, Pace::Usual);
        assert_eq!(decided(Mode::ReadOnly), Decision::Refuse(RefuseReason::ReadOnly));
        assert_eq!(decided(Mode::AskFirst), Decision::Ask(AskReason::Trashes));
        assert_eq!(decided(Mode::Automatic), Decision::Allow);
    }
}

#[test]
fn replacing_what_was_there_asks_only_in_ask_first() {
    for replace in [
        Action::ChangeContact(Edit::Replaces),
        Action::ChangeEvent(Edit::Replaces),
        Action::ChangeTask(Edit::Replaces),
        Action::ChangeRule(RuleEffect::Replaces),
        Action::ChangeAlias(AliasEffect::Replaces),
    ] {
        let decided = |mode| decide(&all_abilities(mode), replace, Pace::Usual);
        assert_eq!(decided(Mode::ReadOnly), Decision::Refuse(RefuseReason::ReadOnly));
        assert_eq!(decided(Mode::AskFirst), Decision::Ask(AskReason::Replaces));
        assert_eq!(decided(Mode::Automatic), Decision::Allow);
    }
}

#[test]
fn action_codes_are_distinct() {
    let one_of_each: Vec<Action> = READS
        .into_iter()
        .chain(UNDOABLE_CHANGES)
        .chain(SENDS_TO_KNOWN)
        .chain([
            Action::DeleteForever,
            Action::DeleteContact,
            Action::DeleteRule,
            Action::DeleteAlias,
            Action::DeleteFolder,
        ])
        .collect();
    let codes: std::collections::BTreeSet<_> = one_of_each.iter().map(|a| a.code()).collect();
    assert_eq!(codes.len(), one_of_each.len());
}

#[test]
fn stored_codes_round_trip_and_unknown_codes_are_rejected() {
    for mode in [Mode::ReadOnly, Mode::AskFirst, Mode::Automatic] {
        assert_eq!(Mode::from_code(mode.code()), Some(mode));
    }
    for ability in Ability::ALL {
        assert_eq!(Ability::from_code(ability.code()), Some(ability));
    }
    assert_eq!(Mode::from_code("full"), None);
    assert_eq!(Ability::from_code(""), None);
}

#[test]
fn more_freedom_counts_as_looser_and_less_does_not() {
    let all = Access::new(Mode::AskFirst);
    let mut without_rules = all.clone();
    without_rules.abilities.remove(&Ability::Rules);
    assert!(Access::new(Mode::Automatic).is_looser_than(&all));
    assert!(all.is_looser_than(&without_rules));
    assert!(!without_rules.is_looser_than(&all));
    assert!(!all.is_looser_than(&all));
    assert!(Access::new(Mode::ReadOnly).is_looser_than(&without_rules));
}

#[test]
fn a_connected_app_gets_in_with_its_own_token_only() {
    let (_d, db) = open_db();
    let one = apps::connect(&db, "Claude", Mode::ReadOnly, 100).unwrap();
    let two = apps::connect(&db, "Cursor", Mode::Automatic, 100).unwrap();
    match apps::authenticate(&db, &one.app.id, &one.token, 200).unwrap() {
        Entry::Ready(found) => {
            assert_eq!(found.id, one.app.id);
            assert_eq!(found.access.mode, Mode::ReadOnly);
        }
        other => panic!("{other:?}"),
    }
    for (id, token) in [
        (one.app.id.as_str(), two.token.as_str()),
        (one.app.id.as_str(), ""),
        ("", one.token.as_str()),
        ("nobody", one.token.as_str()),
    ] {
        assert_eq!(
            apps::authenticate(&db, id, token, 200).unwrap(),
            Entry::Unknown
        );
    }
    assert_eq!(apps::list(&db).unwrap()[0].last_used_at, Some(200));
    assert_eq!(apps::list(&db).unwrap()[1].last_used_at, None);
}

#[test]
fn the_token_is_never_stored() {
    let (_d, db) = open_db();
    let new = apps::connect(&db, "Claude", Mode::ReadOnly, 100).unwrap();
    assert!(new.token.len() >= 43);
    let stored: String = db
        .with_conn(|c| {
            c.query_row(
                "SELECT id || name || token_hash || mode || abilities FROM mcp_app",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert!(!stored.contains(new.token.as_str()));
    let secret = new.token.rsplit('_').next().unwrap();
    assert!(!stored.contains(secret));
}

#[test]
fn a_disconnected_app_is_locked_out_at_once() {
    let (_d, db) = open_db();
    let new = apps::connect(&db, "Claude", Mode::ReadOnly, 100).unwrap();
    blocks::add(
        &db,
        &Target::Folder("archive".into()),
        Some(&new.app.id),
        100,
    )
    .unwrap();
    assert!(apps::disconnect(&db, &new.app.id).unwrap());
    assert_eq!(
        apps::authenticate(&db, &new.app.id, &new.token, 200).unwrap(),
        Entry::Unknown
    );
    assert!(blocks::list(&db).unwrap().is_empty());
    assert!(!apps::disconnect(&db, &new.app.id).unwrap());
}

#[test]
fn turning_ai_apps_off_stops_every_app_and_keeps_their_settings() {
    let (_d, db) = open_db();
    let new = apps::connect(&db, "Claude", Mode::Automatic, 100).unwrap();
    assert!(apps::turned_on(&db).unwrap());
    apps::set_turned_on(&db, false).unwrap();
    assert_eq!(
        apps::authenticate(&db, &new.app.id, &new.token, 200).unwrap(),
        Entry::TurnedOff
    );
    assert_eq!(
        apps::authenticate(&db, &new.app.id, "wrong", 200).unwrap(),
        Entry::Unknown
    );
    apps::set_turned_on(&db, true).unwrap();
    assert!(
        matches!(apps::authenticate(&db, &new.app.id, &new.token, 200).unwrap(), Entry::Ready(a) if a.access.mode == Mode::Automatic)
    );
}

#[test]
fn an_unreadable_switch_counts_as_off() {
    let (_d, db) = open_db();
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO mcp_setting (key, value) VALUES ('turned_on', 'maybe')",
            [],
        )
    })
    .unwrap();
    assert!(!apps::turned_on(&db).unwrap());
}

#[test]
fn an_unreadable_mode_locks_the_app_out() {
    let (_d, db) = open_db();
    let new = apps::connect(&db, "Claude", Mode::ReadOnly, 100).unwrap();
    db.with_conn(|c| c.execute("UPDATE mcp_app SET mode = 'everything'", []))
        .unwrap();
    assert!(!matches!(
        apps::authenticate(&db, &new.app.id, &new.token, 200),
        Ok(Entry::Ready(_))
    ));
}

#[test]
fn changed_access_applies_to_the_next_call() {
    let (_d, db) = open_db();
    let new = apps::connect(&db, "Claude", Mode::Automatic, 100).unwrap();
    let mut tighter = Access::new(Mode::ReadOnly);
    tighter.abilities.remove(&Ability::Attachments);
    assert!(apps::set_access(&db, &new.app.id, &tighter).unwrap());
    assert!(
        matches!(apps::authenticate(&db, &new.app.id, &new.token, 200).unwrap(), Entry::Ready(a) if a.access == tighter)
    );
    assert!(!apps::set_access(&db, "nobody", &tighter).unwrap());
}

#[test]
fn app_names_are_cleaned_and_kept_apart() {
    let (_d, db) = open_db();
    assert_eq!(app(&db, "Cla\u{202E}ude\u{1b}[2J\n").name, "Claude[2J");
    assert_eq!(app(&db, "Cursor").name, "Cursor");
    assert_eq!(app(&db, "cursor").name, "cursor 2");
    assert_eq!(app(&db, "Cursor").name, "Cursor 3");
    assert_eq!(app(&db, "  ").name, "AI app");
}

#[test]
fn nothing_else_is_hidden_once_codes_are_shown() {
    let (_d, db) = open_db();
    blocks::set_hides_codes(&db, false).unwrap();
    let a = app(&db, "Claude");
    text_mail(
        &db,
        "m1",
        "inbox",
        "x@example.com",
        "Your verification code",
        "Code: 123456",
    );
    let set = BlockSet::load(&db, &a.id).unwrap();
    assert_eq!(set.visible(&db, &ids(&["m1"])).unwrap(), ids(&["m1"]));
    assert!(!set.hides_folder("inbox"));
}

#[test]
fn visible_keeps_order_and_drops_unknown_ids() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    for i in 0..1200 {
        mail(&db, &format!("m{i}"), "inbox", "x@example.com");
    }
    let mut asked: Vec<String> = (0..1200).rev().map(|i| format!("m{i}")).collect();
    let expected = asked.clone();
    asked.insert(5, "ghost".into());
    assert_eq!(
        BlockSet::load(&db, &a.id)
            .unwrap()
            .visible(&db, &asked)
            .unwrap(),
        expected
    );
}

#[test]
fn a_blocked_folder_hides_its_mail_and_its_subfolders() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    db.with_conn(|c| {
        c.execute_batch(
            "INSERT INTO custom_folder (label_token, server_id, name, parent_token) VALUES
             ('med', 's1', 'Medical', NULL), ('lab', 's2', 'Lab', 'med'), ('deep', 's3', 'Deep', 'lab'),
             ('loop1', 's4', 'L1', 'loop2'), ('loop2', 's5', 'L2', 'loop1'), ('other', 's6', 'Other', NULL);",
        )
    })
    .unwrap();
    mail(&db, "m1", "folder:med", "x@example.com");
    mail(&db, "m2", "folder:deep", "x@example.com");
    mail(&db, "m3", "folder:other", "x@example.com");
    mail(&db, "m4", "folder:loop2", "x@example.com");
    blocks::add(&db, &Target::Folder("folder:med".into()), None, 100).unwrap();
    blocks::add(&db, &Target::Folder("folder:loop1".into()), None, 100).unwrap();
    let set = BlockSet::load(&db, &a.id).unwrap();
    assert_eq!(
        set.visible(&db, &ids(&["m1", "m2", "m3", "m4"])).unwrap(),
        ids(&["m3"])
    );
    assert!(set.hides_folder("folder:lab"));
    assert!(!set.hides_folder("folder:other"));
}

#[test]
fn a_blocked_label_hides_its_mail() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    mail(&db, "m1", "inbox", "x@example.com");
    mail(&db, "m2", "inbox", "x@example.com");
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO message_tag (aster_id, tag_token) VALUES ('m1', 'family')",
            [],
        )
    })
    .unwrap();
    blocks::add(&db, &Target::Label("family".into()), None, 100).unwrap();
    let set = BlockSet::load(&db, &a.id).unwrap();
    assert_eq!(set.visible(&db, &ids(&["m1", "m2"])).unwrap(), ids(&["m2"]));
}

#[test]
fn a_blocked_address_matches_however_it_is_written() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    blocks::add(
        &db,
        &Target::Sender(" Doctor@Clinic.Example ".into()),
        None,
        100,
    )
    .unwrap();
    let set = BlockSet::load(&db, &a.id).unwrap();
    for hidden in [
        "doctor@clinic.example",
        "Dr. Who <DOCTOR@clinic.EXAMPLE>",
        "\"Who, Dr\" <doctor@clinic.example>",
        "x@example.com, doctor@clinic.example",
        "<doctor@clinic.example.>",
    ] {
        assert!(set.hides_address(hidden), "{hidden}");
    }
    for shown in [
        "doctor@clinic.example.org",
        "otherdoctor@clinic.example",
        "nurse@clinic.example",
        "Doctor",
    ] {
        assert!(!set.hides_address(shown), "{shown}");
    }
}

#[test]
fn a_blocked_domain_covers_its_subdomains() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    blocks::add(&db, &Target::Sender("@Bank.example".into()), None, 100).unwrap();
    blocks::add(&db, &Target::Sender("münchen.example".into()), None, 100).unwrap();
    let set = BlockSet::load(&db, &a.id).unwrap();
    for hidden in [
        "a@bank.example",
        "a@alerts.bank.example",
        "a@xn--mnchen-3ya.example",
        "a@MÜNCHEN.example",
    ] {
        assert!(set.hides_address(hidden), "{hidden}");
    }
    for shown in [
        "a@notbank.example",
        "a@bank.example.net",
        "bank.example@other.net",
    ] {
        assert!(!set.hides_address(shown), "{shown}");
    }
}

#[test]
fn mail_with_no_readable_sender_is_hidden_while_senders_are_blocked() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    db.upsert_cached_message("m1", "inbox", None, None, None, None, 10, None, None)
        .unwrap();
    assert_eq!(
        BlockSet::load(&db, &a.id)
            .unwrap()
            .visible(&db, &ids(&["m1"]))
            .unwrap(),
        ids(&["m1"])
    );
    blocks::add(&db, &Target::Sender("bank.example".into()), None, 100).unwrap();
    assert!(BlockSet::load(&db, &a.id)
        .unwrap()
        .visible(&db, &ids(&["m1"]))
        .unwrap()
        .is_empty());
}

#[test]
fn a_block_for_one_app_leaves_the_others_alone() {
    let (_d, db) = open_db();
    let (one, two) = (app(&db, "Claude"), app(&db, "Cursor"));
    mail(&db, "m1", "archive", "x@example.com");
    let block = blocks::add(&db, &Target::Folder("archive".into()), Some(&one.id), 100).unwrap();
    assert!(BlockSet::load(&db, &one.id)
        .unwrap()
        .visible(&db, &ids(&["m1"]))
        .unwrap()
        .is_empty());
    assert_eq!(
        BlockSet::load(&db, &two.id)
            .unwrap()
            .visible(&db, &ids(&["m1"]))
            .unwrap(),
        ids(&["m1"])
    );
    assert!(blocks::add(&db, &Target::Folder("archive".into()), Some("nobody"), 100).is_err());
    assert!(blocks::remove(&db, block.id).unwrap());
    assert!(!blocks::remove(&db, block.id).unwrap());
    assert_eq!(
        BlockSet::load(&db, &one.id)
            .unwrap()
            .visible(&db, &ids(&["m1"]))
            .unwrap(),
        ids(&["m1"])
    );
}

#[test]
fn the_same_block_is_kept_once_and_nonsense_is_refused() {
    let (_d, db) = open_db();
    let first = blocks::add(&db, &Target::Sender("bank.example".into()), None, 100).unwrap();
    let again = blocks::add(&db, &Target::Sender("BANK.example".into()), None, 200).unwrap();
    assert_eq!(first, again);
    assert_eq!(blocks::list(&db).unwrap(), vec![first]);
    for bad in [
        "",
        "@",
        "a@",
        "com",
        "two words.example",
        "a@b@c.example",
        "bank..example",
    ] {
        assert!(
            blocks::add(&db, &Target::Sender(bad.into()), None, 100).is_err(),
            "{bad}"
        );
    }
    assert!(blocks::add(&db, &Target::Folder(String::new()), None, 100).is_err());
}

#[test]
fn sign_in_codes_are_hidden_until_the_user_shows_them() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    text_mail(
        &db,
        "m1",
        "inbox",
        "x@example.com",
        "Sign in",
        "Your code is 482913",
    );
    text_mail(
        &db,
        "m2",
        "inbox",
        "x@example.com",
        "Lunch",
        "See you at noon",
    );
    assert!(blocks::hides_codes(&db).unwrap());
    let set = BlockSet::load(&db, &a.id).unwrap();
    assert_eq!(set.visible(&db, &ids(&["m1", "m2"])).unwrap(), ids(&["m2"]));
    blocks::set_hides_codes(&db, false).unwrap();
    assert!(!blocks::hides_codes(&db).unwrap());
    let set = BlockSet::load(&db, &a.id).unwrap();
    assert_eq!(set.visible(&db, &ids(&["m1", "m2"])).unwrap(), ids(&["m1", "m2"]));
}

#[test]
fn code_and_reset_mail_is_recognized() {
    for (subject, body) in [
        ("Your verification code", ""),
        ("482913 is your code", ""),
        ("Hello", "Use code: 48-29-13 to continue"),
        ("Hello", "Your one-time password is below"),
        ("Reset your password", "Click the link"),
        ("Hello", "ver\u{200B}ification co\u{200B}de"),
        ("Ihr Bestätigungscode", ""),
        ("Votre code de vérification", ""),
        ("您的验证码", ""),
        ("認証コードのお知らせ", ""),
        ("Hello", "G-482913 is your Example code"),
        ("Hello", "Your codes: 482913 and 119204"),
        ("Hello", "Passcodes 4829 and 1192"),
        ("Hello", "Your code is A7K9Q2"),
        ("Hello", "Your code is AB1234"),
        ("Hello", "Your verification code: 4829KX"),
        ("Hello", "Enter ABC123 to sign in"),
        ("Hello", "Enter 9F3K-2LX8 as the code"),
        ("Your backup codes", ""),
        ("Your recovery code", ""),
        ("Hello", "<p>Tu c&oacute;digo</p><p>847291</p>"),
        ("Hello", "<p>Tu c&#243;digo</p><p>847291</p>"),
        ("Hello", "<p>Tu c&#xF3;digo</p><p>847291</p>"),
        ("Hello", "<h1>Your code</h1><h2>847&nbsp;291</h2>"),
        ("Hello", "<h1>Your c&#111;de</h1><h2>&#56;47291</h2>"),
        ("Tu c&oacute;digo", "847291"),
        ("Hello", "Tu c&oacute;digo\n847&#160;291"),
    ] {
        assert!(blocks::looks_like_code(subject, body), "{subject} {body}");
    }
    for (subject, body) in [
        ("Lunch", "See you at noon"),
        ("Code review", "Please look at the change"),
        ("Invoice 482913", "Thanks for your order"),
        ("Decoder 1234", "A new device"),
        ("Sale", "Use code SAVE20 today"),
        ("Your trip", "Flight LH1234 leaves at noon"),
        ("Your order", "Order AB482913 has shipped"),
        ("Hello", "Use AB1234 as the title"),
        ("Dress code", "The party starts at 10am on the 22nd"),
        ("Hello", "<p>C&oacute;digo postal</p><p>28013&nbsp;Madrid</p>"),
        ("Hello", "<p>Use promo code</p><p>SAVE20&nbsp;today</p>"),
        ("Hello", "<p>Dein Code gilt f&uuml;r dich</p><p>bis 31.12.2026</p>"),
        ("Hello", "<p>Votre code est arriv&eacute;</p><p>Total 1299 €</p>"),
        ("Invoice&nbsp;482913", "<p>Thanks for your order</p><p>482913</p>"),
    ] {
        assert!(!blocks::looks_like_code(subject, body), "{subject} {body}");
    }
}

#[test]
fn activity_is_listed_in_order_and_can_be_followed() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    activity::record(&db, &a, Action::SearchMail, 14, Outcome::Done, 100).unwrap();
    activity::record(&db, &a, Action::MoveMail, 1, Outcome::ReadOnly, 110).unwrap();
    apps::disconnect(&db, &a.id).unwrap();
    let all = activity::since(&db, 0, 0, 50).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(
        (
            all[0].app_name.as_str(),
            all[0].action.as_str(),
            all[0].items
        ),
        ("Claude", Action::SearchMail.code(), 14)
    );
    assert_eq!(all[1].outcome, Outcome::ReadOnly);
    assert_eq!(activity::since(&db, 105, 0, 50).unwrap().len(), 1);
    assert_eq!(
        activity::since(&db, 0, all[0].seq, 50).unwrap(),
        all[1..].to_vec()
    );
    assert_eq!(activity::since(&db, 0, 0, 1).unwrap(), all[1..].to_vec());
}

#[test]
fn only_a_burst_of_sends_is_unusual() {
    let (_dir, db) = open_db();
    let a = app(&db, "Claude");
    let b = app(&db, "Cursor");
    let send = Action::SendMail(Recipients::AllKnown, MailContent::Written);
    for i in 0..25 {
        assert_eq!(
            activity::pace(&db, &a.id, send, 1, 1000 + i).unwrap(),
            Pace::Usual,
            "{i}"
        );
        activity::record(&db, &a, send, 1, Outcome::Done, 1000 + i).unwrap();
    }
    assert_eq!(
        activity::pace(&db, &a.id, send, 1, 1030).unwrap(),
        Pace::Unusual
    );
    assert_eq!(activity::pace(&db, &b.id, send, 1, 1030).unwrap(), Pace::Usual);
    assert_eq!(activity::pace(&db, &a.id, send, 1, 1700).unwrap(), Pace::Usual);
}

#[test]
fn tidying_thousands_of_messages_is_never_unusual() {
    let (_dir, db) = open_db();
    let a = app(&db, "Claude");
    for i in 0..60 {
        activity::record(&db, &a, Action::TrashMail, 500, Outcome::Done, 1000 + i).unwrap();
    }
    assert_eq!(
        activity::pace(&db, &a.id, Action::TrashMail, 1, 1060).unwrap(),
        Pace::Usual
    );
    assert_eq!(
        activity::pace(
            &db,
            &a.id,
            Action::SendMail(Recipients::AllKnown, MailContent::Written),
            1,
            1060
        )
        .unwrap(),
        Pace::Usual
    );
}

#[test]
fn approving_a_burst_once_lets_the_work_continue() {
    let (_dir, db) = open_db();
    let a = app(&db, "Claude");
    let send = Action::SendMail(Recipients::AllKnown, MailContent::Written);
    for _ in 0..25 {
        activity::record(&db, &a, send, 1, Outcome::Done, 1000).unwrap();
    }
    assert_eq!(
        activity::pace(&db, &a.id, send, 1, 1001).unwrap(),
        Pace::Unusual
    );
    activity::record(&db, &a, Action::DeleteForever, 1, Outcome::Approved, 1002).unwrap();
    assert_eq!(
        activity::pace(&db, &a.id, send, 1, 1003).unwrap(),
        Pace::Unusual
    );
    let ended = activity::Ended { items: 1, outcome: Outcome::Approved, covers_burst: true };
    activity::record_result(&db, &a, send, ended, None, 1004, db.clears()).unwrap();
    assert_eq!(activity::pace(&db, &a.id, send, 25, 1005).unwrap(), Pace::Usual);
    assert_eq!(activity::pace(&db, &a.id, send, 26, 1005).unwrap(), Pace::Unusual);
}

#[test]
fn refused_sends_do_not_count_toward_a_burst() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    let send = Action::SendMail(Recipients::AllKnown, MailContent::Written);
    for i in 0..30 {
        let outcome = if i % 2 == 0 {
            Outcome::Expired
        } else {
            Outcome::Declined
        };
        activity::record(&db, &a, send, 1, outcome, 1000).unwrap();
    }
    assert_eq!(activity::pace(&db, &a.id, send, 1, 1001).unwrap(), Pace::Usual);
}

#[test]
fn a_flood_of_reads_cannot_push_changes_out_of_the_log() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    activity::record(&db, &a, Action::TrashMail, 1, Outcome::Done, 1000).unwrap();
    db.with_conn(|c| {
        c.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 25000)
             INSERT INTO mcp_activity (at, app_id, app_name, action, is_change, items, outcome)
             SELECT 1000, ?1, 'Claude', 'search_mail', 0, 1, 'done' FROM n",
            [&a.id],
        )
    })
    .unwrap();
    activity::record(&db, &a, Action::SearchMail, 1, Outcome::Done, 1001).unwrap();
    let (rows, changes): (i64, i64) = db
        .with_conn(|c| {
            c.query_row(
                "SELECT COUNT(*), SUM(is_change) FROM mcp_activity",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    assert!(rows <= 20_001, "{rows}");
    assert_eq!(changes, 1);
}

#[test]
fn old_activity_is_removed() {
    let (_d, db) = open_db();
    let a = app(&db, "Claude");
    let day = 86_400;
    activity::record(&db, &a, Action::TrashMail, 1, Outcome::Done, day).unwrap();
    activity::record(&db, &a, Action::SearchMail, 1, Outcome::Done, 92 * day).unwrap();
    assert_eq!(activity::since(&db, 0, 0, 50).unwrap().len(), 1);
}

#[test]
fn signing_out_forgets_everything() {
    let (_d, db) = open_db();
    for full in [false, true] {
        let new = apps::connect(&db, "Claude", Mode::ReadOnly, 100).unwrap();
        blocks::add(&db, &Target::Sender("bank.example".into()), None, 100).unwrap();
        blocks::set_hides_codes(&db, false).unwrap();
        activity::record(&db, &new.app, Action::SearchMail, 1, Outcome::Done, 100).unwrap();
        if full {
            db.clear_all_user_data().unwrap()
        } else {
            db.clear_user_data().unwrap()
        }
        assert_eq!(
            apps::authenticate(&db, &new.app.id, &new.token, 200).unwrap(),
            Entry::Unknown
        );
        assert!(blocks::list(&db).unwrap().is_empty());
        assert!(blocks::hides_codes(&db).unwrap());
        assert!(activity::since(&db, 0, 0, 50).unwrap().is_empty());
    }
}

#[test]
fn codes_are_recognized_in_many_languages() {
    for text in [
        "Enter 482913 to sign in",
        "Enter 482-913 on the sign-in page",
        "Use 4829 to log in to Example",
        "Type A7K9Q2 to verify your account",
        "Introduce 482913 para iniciar sesión",
        "Saisissez 482913 pour vous connecter",
        "Tu código es 482913",
        "Contraseña de un solo uso: 482913",
        "Votre code est 482 913",
        "Mot de passe à usage unique : 482913",
        "Ihr Einmalpasswort lautet 482913",
        "482913 ist dein Anmeldecode",
        "Il tuo codice è 482913",
        "Password monouso: 482913",
        "Seu código é 482913",
        "Código de verificação: 482913",
        "Je verificatiecode is 482913",
        "Eenmalig wachtwoord: 482913",
        "Twój kod to 482913",
        "Hasło jednorazowe: 482913",
        "Din kod är 482913",
        "Ditt engångslösenord: 482913",
        "Doğrulama kodunuz: 482913",
        "Tek kullanımlık şifre: 482913",
        "Ваш код: 482913",
        "Одноразовый пароль 482913",
        "Ваш код підтвердження: 482913",
        "Одноразовий пароль: 482913",
        "ワンタイムパスワードは482913です",
        "コード：４８２９１３",
        "动态密码482913，5分钟内有效",
        "一次性密碼為482913",
        "인증번호는 482913입니다",
        "일회용 비밀번호: 482913",
        "رمز التحقق هو 482913",
        "رمزك هو ٤٨٢٩١٣",
        "आपका कोड 482913 है",
        "सत्यापन कोड: ४८२९१३",
    ] {
        assert!(blocks::looks_like_code("Hello", text), "{text}");
    }
}

#[test]
fn a_long_email_that_only_mentions_a_code_is_shown() {
    let filler = "The team wrote about gardens, music, and the weather this month. ".repeat(40);
    for mention in [
        "We never ask for your access code or your card.",
        "Keep the security code of your card private.",
        "Print the confirmation code at the desk when you arrive.",
    ] {
        let body = format!("{filler}{mention} {filler}");
        assert!(!blocks::looks_like_code("Monthly news", &body), "{mention}");
        assert!(blocks::looks_like_code("Monthly news", mention), "{mention}");
    }
    for given in [
        "Your security code: 482913",
        "Your access code is hunter-blue-fox",
        "Use the verification code below to go on",
        "Here is the login code you asked for. Type it on the page that is still open: 7KQ2X9",
        "To choose a new one, reset your password here",
        "Save your backup codes",
    ] {
        let body = format!("{filler}{given} {filler}");
        assert!(blocks::looks_like_code("Monthly news", &body), "{given}");
        assert!(blocks::looks_like_code("Your security code", &filler), "{given}");
    }
}

#[test]
fn ordinary_numbers_are_not_codes_in_any_language() {
    for text in [
        "Enter 2026 with a smile",
        "Use 4829 bricks to build the wall",
        "Enter the draw to win 5000 points",
        "Your order 482913 has shipped to 90210",
        "Our postal code is 90210",
        "Use promo code 482913 at checkout",
        "Factura 482913, código postal 28013 Madrid",
        "Código de descuento 2026 para tu pedido 482913",
        "Código promocional VERANO2026",
        "Commande 482913, code postal 75011 Paris",
        "Code promo 2026, -20 % sur la facture 482913",
        "Code de réduction 4829",
        "Rechnung 482913 vom 18.12.2026, PLZ 10115 Berlin",
        "Gutscheincode SOMMER2026 bis 31.12.2026",
        "Fattura 482913, codice postale 00184 Roma",
        "Codice sconto 2026",
        "Código de rastreio 482913",
        "Factuur 482913, postcode 1012 AB",
        "Faktura 482913, kod pocztowy 00-950",
        "Kod rabatowy 2026",
        "Faktura 482913, postnummer 11122, rabattkod 2026",
        "Posta kodu 34000, fatura 482913",
        "İndirim kodu 2026",
        "Заказ 482913, промокод 2026, индекс 101000",
        "Код товара 482913",
        "Рахунок 482913, код знижки 2026",
        "ご注文番号 482913、合計 12800円",
        "クーポンコード 2026",
        "コードレス掃除機 12800円",
        "订单482913，邮政编码100000",
        "할인 코드 2026, 주문 482913",
        "우편번호 04524",
        "الرمز البريدي 11564",
        "रसीद 482913, पिन कोड 110001",
        "प्रोमो कोड 482913",
        "Dein Code gilt bis 31.12.2026",
        "Tu código vence el 2026-12-31",
        "Votre code est utile, appelez le +33 1 42 68 53 00",
        "Twój kod daje rabat, zapłacisz 1299 zł",
    ] {
        assert!(!blocks::looks_like_code("Hello", text), "{text}");
    }
}

#[test]
fn a_burst_counts_emails_and_not_calls() {
    let send = Action::SendMail(Recipients::AllKnown, MailContent::Written);
    for (rows, expected) in [
        (vec![(20, Outcome::Done), (4, Outcome::Failed)], Pace::Usual),
        (vec![(20, Outcome::Done), (5, Outcome::Failed)], Pace::Unusual),
        (vec![(0, Outcome::Done); 25], Pace::Unusual),
        (vec![(0, Outcome::Failed); 40], Pace::Usual),
        (vec![(40, Outcome::Declined), (40, Outcome::Expired), (40, Outcome::Blocked)], Pace::Usual),
        (vec![(20, Outcome::Done), (4, Outcome::Approved)], Pace::Usual),
        (vec![(20, Outcome::Done), (5, Outcome::Approved)], Pace::Unusual),
    ] {
        let (_dir, db) = open_db();
        let a = app(&db, "Claude");
        for (items, outcome) in &rows {
            activity::record(&db, &a, send, *items, *outcome, 1000).unwrap();
        }
        assert_eq!(activity::pace(&db, &a.id, send, 1, 1001).unwrap(), expected, "{rows:?}");
    }
}

#[test]
fn deleting_an_alias_waits_for_other_changes() {
    assert!(Action::DeleteAlias.takes_turns());
}
