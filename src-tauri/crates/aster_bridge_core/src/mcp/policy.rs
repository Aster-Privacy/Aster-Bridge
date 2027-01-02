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
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    ReadOnly,
    AskFirst,
    Automatic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ability {
    ReadMail,
    WriteMail,
    Organize,
    Attachments,
    People,
    Rules,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub mode: Mode,
    pub abilities: BTreeSet<Ability>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Recipients {
    AlwaysAllowed,
    AllKnown,
    SomeNew,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MailContent {
    Written,
    WithFiles,
    Forwarded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleEffect {
    SortsMail,
    SortsOldMail,
    Hides,
    Replaces,
    TouchesBlocked,
    ForwardsOrDeletes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pace {
    Usual,
    Unusual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Edit {
    Adds,
    Replaces,
    Removes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    ListFolders,
    SearchMail,
    WhatsNew,
    ReadMessage,
    ReadConversation,
    SaveDraft,
    SendMail(Recipients, MailContent),
    MoveMail,
    LabelMail,
    MarkMail,
    TrashMail,
    DeleteForever,
    ReadAttachment,
    SaveAttachment,
    ReadContacts,
    ChangeContact(Edit),
    DeleteContact,
    ReadCalendar,
    ChangeEvent(Edit),
    TrashEvent,
    ChangeTask(Edit),
    TrashTask,
    ReadRules,
    ChangeRule(RuleEffect),
    DeleteRule,
    ReadAliases,
    ChangeAlias(AliasEffect),
    DeleteAlias,
    ChangeFolder,
    DeleteFolder,
    ChangeLabel,
    ReportSpam,
    NotSpam,
    BlockSender(BlockEffect),
    UnblockSender,
    Unsubscribe,
    ScheduleMail(Recipients, MailContent),
    ListScheduled,
    CancelScheduled,
    ReadVacation,
    SetVacation,
    StopVacation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockEffect {
    Stranger,
    Contact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AliasEffect {
    Adjusts,
    Replaces,
    TurnsOff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AskReason {
    OldMail,
    StopsMail,
    Send,
    PermanentDelete,
    Replaces,
    Trashes,
    NewRecipient,
    LeavesAccount,
    OpensBlocked,
    UnusualPace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefuseReason {
    ReadOnly,
    AbilityOff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    Allow,
    Ask(AskReason),
    Refuse(RefuseReason),
}

impl Mode {
    const ALL: [Mode; 3] = [Mode::ReadOnly, Mode::AskFirst, Mode::Automatic];

    pub fn code(self) -> &'static str {
        match self {
            Mode::ReadOnly => "read_only",
            Mode::AskFirst => "ask",
            Mode::Automatic => "automatic",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.code() == code)
    }
}

impl Ability {
    pub const ALL: [Ability; 6] = [
        Ability::ReadMail,
        Ability::WriteMail,
        Ability::Organize,
        Ability::Attachments,
        Ability::People,
        Ability::Rules,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Ability::ReadMail => "read",
            Ability::WriteMail => "write",
            Ability::Organize => "organize",
            Ability::Attachments => "attachments",
            Ability::People => "people",
            Ability::Rules => "rules",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|ability| ability.code() == code)
    }
}

impl Access {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            abilities: Ability::ALL.into_iter().collect(),
        }
    }

    pub fn is_looser_than(&self, current: &Access) -> bool {
        self.mode > current.mode || !self.abilities.is_subset(&current.abilities)
    }
}

impl Action {
    pub fn code(self) -> &'static str {
        match self {
            Action::ListFolders => "list_folders",
            Action::SearchMail => "search_mail",
            Action::WhatsNew => "whats_new",
            Action::ReadMessage => "read_message",
            Action::ReadConversation => "read_conversation",
            Action::SaveDraft => "save_draft",
            Action::SendMail(..) => "send_mail",
            Action::MoveMail => "move_mail",
            Action::LabelMail => "label_mail",
            Action::MarkMail => "mark_mail",
            Action::TrashMail => "trash_mail",
            Action::DeleteForever => "delete_forever",
            Action::ReadAttachment => "read_attachment",
            Action::SaveAttachment => "save_attachment",
            Action::ReadContacts => "read_contacts",
            Action::ChangeContact(_) => "change_contact",
            Action::DeleteContact => "delete_contact",
            Action::ReadCalendar => "read_calendar",
            Action::ChangeEvent(_) => "change_event",
            Action::TrashEvent => "trash_event",
            Action::ChangeTask(_) => "change_task",
            Action::TrashTask => "trash_task",
            Action::ReadRules => "read_rules",
            Action::ChangeRule(_) => "change_rule",
            Action::DeleteRule => "delete_rule",
            Action::ReadAliases => "read_aliases",
            Action::ChangeAlias(_) => "change_alias",
            Action::DeleteAlias => "delete_alias",
            Action::ChangeFolder => "change_folder",
            Action::DeleteFolder => "delete_folder",
            Action::ChangeLabel => "change_label",
            Action::ReportSpam => "report_spam",
            Action::NotSpam => "not_spam",
            Action::BlockSender(_) => "block_sender",
            Action::UnblockSender => "unblock_sender",
            Action::Unsubscribe => "unsubscribe",
            Action::ScheduleMail(..) => "schedule_mail",
            Action::ListScheduled => "list_scheduled",
            Action::CancelScheduled => "cancel_scheduled",
            Action::ReadVacation => "read_vacation",
            Action::SetVacation => "set_vacation",
            Action::StopVacation => "stop_vacation",
        }
    }

    pub fn ability(self) -> Ability {
        match self {
            Action::ListFolders
            | Action::SearchMail
            | Action::WhatsNew
            | Action::ReadMessage
            | Action::ReadConversation => Ability::ReadMail,
            Action::SaveDraft
            | Action::SendMail(..)
            | Action::ScheduleMail(..)
            | Action::ListScheduled
            | Action::CancelScheduled
            | Action::ReadVacation
            | Action::SetVacation
            | Action::StopVacation
            | Action::Unsubscribe => Ability::WriteMail,
            Action::MoveMail
            | Action::LabelMail
            | Action::MarkMail
            | Action::TrashMail
            | Action::DeleteForever
            | Action::ChangeFolder
            | Action::DeleteFolder
            | Action::ChangeLabel
            | Action::ReportSpam
            | Action::NotSpam
            | Action::BlockSender(_)
            | Action::UnblockSender => Ability::Organize,
            Action::ReadAttachment | Action::SaveAttachment => Ability::Attachments,
            Action::ReadContacts
            | Action::ChangeContact(_)
            | Action::DeleteContact
            | Action::ReadCalendar
            | Action::ChangeEvent(_)
            | Action::TrashEvent
            | Action::ChangeTask(_)
            | Action::TrashTask => Ability::People,
            Action::ReadRules
            | Action::ChangeRule(_)
            | Action::DeleteRule
            | Action::ReadAliases
            | Action::ChangeAlias(_)
            | Action::DeleteAlias => Ability::Rules,
        }
    }

    pub fn is_change(self) -> bool {
        !matches!(
            self,
            Action::ListFolders
                | Action::SearchMail
                | Action::WhatsNew
                | Action::ReadMessage
                | Action::ReadConversation
                | Action::ReadAttachment
                | Action::ReadContacts
                | Action::ReadCalendar
                | Action::ReadRules
                | Action::ReadAliases
                | Action::ListScheduled
                | Action::ReadVacation
        )
    }

    pub fn sends_to(self) -> Option<Recipients> {
        match self {
            Action::SendMail(recipients, _) | Action::ScheduleMail(recipients, _) => Some(recipients),
            Action::Unsubscribe => Some(Recipients::SomeNew),
            _ => None,
        }
    }

    pub fn takes_turns(self) -> bool {
        matches!(
            self,
            Action::SendMail(..)
                | Action::ScheduleMail(..)
                | Action::ChangeContact(_)
                | Action::ChangeEvent(_)
                | Action::ChangeTask(_)
                | Action::ChangeRule(_)
                | Action::ChangeAlias(_)
                | Action::DeleteAlias
                | Action::ChangeFolder
                | Action::DeleteFolder
                | Action::ChangeLabel
                | Action::LabelMail
                | Action::BlockSender(_)
                | Action::UnblockSender
                | Action::Unsubscribe
                | Action::SetVacation
        )
    }

    pub fn can_be_always_allowed(self) -> bool {
        matches!(self, Action::SendMail(_, MailContent::Written))
    }

    fn risk(self) -> Option<AskReason> {
        match self {
            Action::DeleteForever
            | Action::DeleteContact
            | Action::ChangeContact(Edit::Removes)
            | Action::ChangeEvent(Edit::Removes)
            | Action::ChangeTask(Edit::Removes)
            | Action::DeleteRule
            | Action::DeleteAlias
            | Action::DeleteFolder => Some(AskReason::PermanentDelete),
            Action::ChangeRule(RuleEffect::SortsOldMail) => Some(AskReason::OldMail),
            Action::ChangeAlias(AliasEffect::TurnsOff) | Action::BlockSender(BlockEffect::Contact) => {
                Some(AskReason::StopsMail)
            }
            Action::ChangeRule(RuleEffect::TouchesBlocked) => Some(AskReason::OpensBlocked),
            Action::SendMail(_, MailContent::Forwarded | MailContent::WithFiles)
            | Action::ScheduleMail(_, MailContent::Forwarded | MailContent::WithFiles)
            | Action::ChangeRule(RuleEffect::ForwardsOrDeletes)
            | Action::SetVacation
            | Action::Unsubscribe => Some(AskReason::LeavesAccount),
            Action::SendMail(Recipients::SomeNew, _) | Action::ScheduleMail(Recipients::SomeNew, _) => {
                Some(AskReason::NewRecipient)
            }
            _ => None,
        }
    }
}

pub fn decide(access: &Access, action: Action, pace: Pace) -> Decision {
    if !access.abilities.contains(&action.ability()) {
        return Decision::Refuse(RefuseReason::AbilityOff);
    }
    if !action.is_change() {
        return Decision::Allow;
    }
    if access.mode == Mode::ReadOnly {
        return Decision::Refuse(RefuseReason::ReadOnly);
    }
    if let Some(reason) = action.risk() {
        return Decision::Ask(reason);
    }
    if access.mode == Mode::AskFirst && matches!(
            action,
            Action::ChangeContact(Edit::Replaces)
                | Action::ChangeEvent(Edit::Replaces)
                | Action::ChangeTask(Edit::Replaces)
                | Action::ChangeRule(RuleEffect::Replaces)
                | Action::ChangeAlias(AliasEffect::Replaces)
        ) {
        return Decision::Ask(AskReason::Replaces);
    }
    if access.mode == Mode::AskFirst && matches!(action, Action::TrashEvent | Action::TrashTask) {
        return Decision::Ask(AskReason::Trashes);
    }
    if access.mode == Mode::AskFirst && matches!(
            action,
            Action::ChangeRule(RuleEffect::Hides) | Action::BlockSender(BlockEffect::Stranger)
        ) {
        return Decision::Ask(AskReason::StopsMail);
    }
    match (action.sends_to(), access.mode, pace) {
        (None, _, _) => Decision::Allow,
        (Some(Recipients::AllKnown), Mode::AskFirst, _) => Decision::Ask(AskReason::Send),
        (Some(_), _, Pace::Unusual) => Decision::Ask(AskReason::UnusualPace),
        (Some(_), _, Pace::Usual) => Decision::Allow,
    }
}
