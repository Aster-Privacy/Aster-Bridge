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
use rmcp::model::{GetPromptResult, Prompt, PromptMessage, Role};

struct Ready {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    text: &'static str,
}

const READY: [Ready; 5] = [
    Ready {
        name: "catch_up",
        title: "Catch up on today",
        description: "A short summary of today's mail and what needs an answer.",
        text: "Catch me up on today's mail. Get today's date from list_folders, then use search_mail for messages from \
               today. Tell me in a few lines what matters most, what needs an answer from me, and what can wait. Don't \
               send, move, or delete anything.",
    },
    Ready {
        name: "draft_reply",
        title: "Draft a reply",
        description: "Reads a conversation and saves a reply as a draft.",
        text: "Help me answer an email. If I haven't said which one, ask me. Read the whole conversation with \
               read_conversation, then write a reply that matches how I write there. Show it to me and save it with \
               save_draft. Don't send it.",
    },
    Ready {
        name: "find_file",
        title: "Find a file",
        description: "Looks for an attachment in your mail.",
        text: "Help me find a file that someone sent me. If I haven't said what it is, ask me. Use search_mail to look \
               for messages with attachments, and tell me who sent the file, when, and in which message. If several \
               could match, list them and ask me which one I mean.",
    },
    Ready {
        name: "clean_up_newsletters",
        title: "Clean up newsletters",
        description: "Lists the newsletters you get and tidies the ones you choose.",
        text: "Help me clean up newsletters. Use search_mail to find newsletters and other bulk mail from the last \
               month, and list the senders with how many messages each one sent. Ask me which ones to keep. Then move \
               the rest to the trash with trash_mail. Don't delete anything forever.",
    },
    Ready {
        name: "plan_week",
        title: "Plan the week",
        description: "Puts your events and the mail that goes with them side by side.",
        text: "Help me plan the next seven days. Use find_events for my calendar and search_mail for recent messages \
               about those events. Give me a short plan for each day, and point out conflicts and anything I still \
               need to answer. Don't change my calendar.",
    },
];

pub(super) fn all() -> Vec<Prompt> {
    READY
        .iter()
        .map(|ready| Prompt::new(ready.name, Some(ready.description), None).with_title(ready.title))
        .collect()
}

pub(super) fn named(name: &str) -> Option<GetPromptResult> {
    let ready = READY.iter().find(|ready| ready.name == name)?;
    let message = PromptMessage::new_text(Role::User, ready.text);
    Some(GetPromptResult::new(vec![message]).with_description(ready.description))
}
