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
use std::sync::Arc;
use std::time::Duration;

use super::asking::{Asked, Taken};
use super::gateway::Reply;
use super::requests::{Choice, Key, Opened, Preview, Progress, Requests, Verdict, ANSWER_WITHIN, KEEP_RESULTS, MOST_KEPT};

const KEY: Key = [1; 32];
const OTHER_KEY: Key = [2; 32];

fn preview(title: &str) -> Preview {
    Preview {
        title: title.to_string(),
        fields: vec![("To".to_string(), "rosa@friends.test".to_string())],
        body: Some("See you there.".to_string()),
        people: vec!["rosa@friends.test".to_string()],
    }
}

fn open(requests: &Requests, app: &str, key: Key) -> String {
    match requests.open(app, app, key) {
        Opened::New(id) => id,
        other => panic!("{other:?}"),
    }
}

fn asked(requests: &Arc<Requests>, id: &str) -> tokio::task::JoinHandle<Verdict> {
    let (requests, id) = (requests.clone(), id.to_string());
    tokio::spawn(async move { requests.ask(&id, preview("Send an email")).await })
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

fn done(text: &str) -> Reply {
    Reply {
        text: text.to_string(),
        failed: false,
    }
}

#[tokio::test(start_paused = true)]
async fn an_approval_reaches_the_request_that_asked() {
    let requests = Arc::new(Requests::default());
    let id = open(&requests, "claude", KEY);
    let verdict = asked(&requests, &id);
    settle().await;

    let waiting = requests.waiting();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, id);
    assert_eq!(waiting[0].preview, preview("Send an email"));
    assert!(waiting[0].seconds_left <= ANSWER_WITHIN.as_secs());

    assert!(requests.answer(&id, Choice::Approve));
    assert_eq!(verdict.await.unwrap(), Verdict::Approved);
    assert!(requests.waiting().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_request_can_be_answered_only_once() {
    let requests = Arc::new(Requests::default());
    let id = open(&requests, "claude", KEY);
    let verdict = asked(&requests, &id);
    settle().await;

    assert!(requests.answer(&id, Choice::Decline));
    assert!(!requests.answer(&id, Choice::Approve));
    assert_eq!(verdict.await.unwrap(), Verdict::Declined);
}

#[tokio::test(start_paused = true)]
async fn an_answer_for_one_request_leaves_the_others_waiting() {
    let requests = Arc::new(Requests::default());
    let first = open(&requests, "claude", KEY);
    let second = open(&requests, "claude", OTHER_KEY);
    let (_first, second_verdict) = (asked(&requests, &first), asked(&requests, &second));
    settle().await;

    assert!(requests.answer(&second, Choice::Always));
    assert_eq!(second_verdict.await.unwrap(), Verdict::AlwaysApproved);
    let left: Vec<String> = requests.waiting().into_iter().map(|one| one.id).collect();
    assert_eq!(left, [first]);
}

#[tokio::test(start_paused = true)]
async fn a_request_that_never_asked_cannot_be_answered() {
    let requests = Requests::default();
    let id = open(&requests, "claude", KEY);
    assert!(!requests.answer(&id, Choice::Approve));
    assert!(!requests.answer("missing", Choice::Approve));
    assert!(requests.waiting().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_request_expires() {
    let requests = Arc::new(Requests::default());
    let id = open(&requests, "claude", KEY);
    let verdict = asked(&requests, &id);
    settle().await;
    tokio::time::sleep(ANSWER_WITHIN).await;

    assert!(!requests.answer(&id, Choice::Approve));
    assert_eq!(verdict.await.unwrap(), Verdict::Expired);
    assert!(requests.waiting().is_empty());
}

#[tokio::test(start_paused = true)]
async fn cancelling_an_app_ends_only_its_requests() {
    let requests = Arc::new(Requests::default());
    let claude = open(&requests, "claude", KEY);
    let cursor = open(&requests, "cursor", KEY);
    let (claude_verdict, _cursor) = (asked(&requests, &claude), asked(&requests, &cursor));
    settle().await;

    requests.cancel(|app_id| app_id == "claude");
    assert_eq!(claude_verdict.await.unwrap(), Verdict::Cancelled);
    assert_eq!(requests.waiting().len(), 1);
    assert_eq!(requests.waiting()[0].id, cursor);
}

#[tokio::test(start_paused = true)]
async fn the_same_request_joins_the_one_in_progress() {
    let requests = Requests::default();
    let id = open(&requests, "claude", KEY);
    assert_eq!(requests.open("claude", "claude", KEY), Opened::Joined(id.clone()));
    assert_ne!(open(&requests, "cursor", KEY), id);

    requests.finish(&id, done("Sent."));
    assert_ne!(open(&requests, "claude", KEY), id);
}

#[tokio::test(start_paused = true)]
async fn an_app_can_only_keep_so_many_requests_open() {
    let requests = Requests::default();
    for number in 0..super::requests::MOST_OPEN {
        open(&requests, "claude", [number as u8; 32]);
    }
    assert_eq!(requests.open("claude", "claude", [200; 32]), Opened::TooMany);
    open(&requests, "cursor", [200; 32]);
}

#[tokio::test(start_paused = true)]
async fn a_result_is_kept_for_the_app_that_asked() {
    let requests = Requests::default();
    let id = open(&requests, "claude", KEY);
    assert_eq!(requests.result("claude", &id, Duration::from_secs(1)).await, Some(None));
    requests.finish(&id, done("Sent."));

    assert_eq!(
        requests.result("claude", &id, Duration::ZERO).await,
        Some(Some(done("Sent.")))
    );
    assert_eq!(requests.result("cursor", &id, Duration::ZERO).await, None);

    tokio::time::sleep(KEEP_RESULTS + Duration::from_secs(1)).await;
    assert_eq!(requests.result("claude", &id, Duration::ZERO).await, None);
}

#[tokio::test(start_paused = true)]
async fn only_the_latest_results_of_each_app_are_kept() {
    let requests = Requests::default();
    let other = open(&requests, "cursor", KEY);
    requests.finish(&other, done("Sent."));
    let ids: Vec<String> = (0..=MOST_KEPT)
        .map(|_| {
            let id = open(&requests, "claude", KEY);
            requests.finish(&id, done("Found."));
            id
        })
        .collect();
    let found = Some(Some(done("Found.")));
    assert_eq!(requests.result("claude", &ids[0], Duration::ZERO).await, None);
    assert_eq!(requests.result("claude", &ids[1], Duration::ZERO).await, found);
    assert_eq!(requests.result("claude", &ids[MOST_KEPT], Duration::ZERO).await, found);
    assert!(requests.result("cursor", &other, Duration::ZERO).await.is_some());
}

#[tokio::test(start_paused = true)]
async fn waiting_for_a_result_ends_when_it_arrives() {
    let requests = Arc::new(Requests::default());
    let id = open(&requests, "claude", KEY);
    let (waiter, wanted) = (requests.clone(), id.clone());
    let waited =
        tokio::spawn(async move { waiter.result("claude", &wanted, Duration::from_secs(40)).await });
    settle().await;
    requests.finish(&id, done("Sent."));
    assert_eq!(waited.await.unwrap(), Some(Some(done("Sent."))));
}

#[tokio::test(start_paused = true)]
async fn a_repeated_send_is_noticed_for_a_while() {
    let requests = Requests::default();
    assert_eq!(requests.sent_lately("claude", KEY), None);
    requests.note_sent("claude", KEY, None);
    requests.note_sent("claude", KEY, Some("v2".to_string()));
    assert_eq!(requests.sent_lately("claude", KEY), Some(Some("v2".to_string())));
    assert_eq!(requests.sent_lately("cursor", KEY), None);
    assert_eq!(requests.sent_lately("claude", OTHER_KEY), None);
    tokio::time::sleep(KEEP_RESULTS + Duration::from_secs(1)).await;
    assert_eq!(requests.sent_lately("claude", KEY), None);
}

#[tokio::test(start_paused = true)]
async fn a_watcher_hears_when_requests_come_and_go() {
    let requests = Arc::new(Requests::default());
    let mut changes = requests.changes();
    let id = open(&requests, "claude", KEY);
    assert!(!changes.has_changed().unwrap());

    let first = asked(&requests, &id);
    settle().await;
    assert!(changes.has_changed().unwrap());
    changes.mark_unchanged();
    assert!(requests.answer(&id, Choice::Approve));
    assert!(changes.has_changed().unwrap());
    first.await.unwrap();
    requests.finish(&id, done("Sent."));

    let id = open(&requests, "claude", OTHER_KEY);
    let second = asked(&requests, &id);
    settle().await;
    changes.mark_unchanged();
    assert_eq!(second.await.unwrap(), Verdict::Expired);
    assert!(changes.has_changed().unwrap());

    let id = open(&requests, "cursor", KEY);
    let third = asked(&requests, &id);
    settle().await;
    changes.mark_unchanged();
    requests.finish(&id, done("Stopped."));
    assert!(changes.has_changed().unwrap());
    third.abort();

    let id = open(&requests, "claude", [9; 32]);
    let third = asked(&requests, &id);
    settle().await;
    changes.mark_unchanged();
    requests.cancel(|_| true);
    assert!(changes.has_changed().unwrap());
    assert_eq!(third.await.unwrap(), Verdict::Cancelled);
}

#[tokio::test(start_paused = true)]
async fn hidden_text_never_reaches_the_person_who_answers() {
    let requests = Arc::new(Requests::default());
    let sneaky = Preview {
        title: "Send an email".to_string(),
        fields: vec![("To".to_string(), "rosa\u{202E}@aster.test\nBcc: x".to_string())],
        body: Some("Hi\u{200B} Rosa\u{E0041}\nBye".to_string()),
        people: vec!["rosa\u{2066}@aster.test".to_string()],
    };
    let id = open(&requests, "claude", KEY);
    let asking = (requests.clone(), id.clone());
    let _answer = tokio::spawn(async move { asking.0.ask(&asking.1, sneaky).await });
    settle().await;
    let shown = requests.waiting().remove(0).preview;
    assert_eq!(shown.fields[0].1, "rosa@aster.test Bcc: x");
    assert_eq!(shown.body.as_deref(), Some("Hi Rosa\nBye"));
    assert_eq!(shown.people, ["rosa@aster.test"]);
}

async fn asked_in_app(requests: &Arc<Requests>, key: Key) -> (Asked, tokio::task::JoinHandle<Verdict>) {
    let id = open(requests, "claude", key);
    requests.ask_in_app(&id);
    let verdict = asked(requests, &id);
    match requests.progress("claude", &id, Duration::from_secs(1)).await {
        Some(Progress::Asked(asked)) => (asked, verdict),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_from_the_app_counts_once_and_only_for_its_own_request() {
    let requests = Arc::new(Requests::default());
    let (first, mut verdict) = asked_in_app(&requests, KEY).await;
    let (second, _second) = asked_in_app(&requests, OTHER_KEY).await;
    let yes = |app: &str, id: &str, key, code: &str| requests.answer_in_app(app, id, key, code, Choice::Approve);
    assert_eq!(yes("cursor", &first.id, KEY, &first.code), Taken::Refused);
    assert_eq!(yes("claude", &first.id, OTHER_KEY, &first.code), Taken::Refused);
    assert_eq!(yes("claude", &first.id, KEY, &second.code), Taken::Refused);
    assert_eq!(yes("claude", "00000000", KEY, &first.code), Taken::Refused);
    assert!(!verdict.is_finished());
    assert_eq!(yes("claude", &first.id, KEY, &first.code), Taken::Now);
    assert_eq!(yes("claude", &first.id, KEY, &first.code), Taken::TooLate);
    assert_eq!((&mut verdict).await.unwrap(), Verdict::Approved);
    assert_eq!(requests.waiting().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_answer_from_the_app_after_the_time_is_up_changes_nothing() {
    let requests = Arc::new(Requests::default());
    let (question, verdict) = asked_in_app(&requests, KEY).await;
    tokio::time::sleep(ANSWER_WITHIN).await;
    let taken = requests.answer_in_app("claude", &question.id, KEY, &question.code, Choice::Approve);
    assert_eq!(taken, Taken::TooLate);
    assert_eq!(verdict.await.unwrap(), Verdict::Expired);
}

#[tokio::test(start_paused = true)]
async fn a_question_handed_back_can_be_answered_only_in_bridge() {
    let requests = Arc::new(Requests::default());
    let (question, verdict) = asked_in_app(&requests, KEY).await;
    assert_eq!(requests.hand_back("cursor", &question.id, &question.code), Taken::Refused);
    assert!(requests.waiting()[0].in_app);
    assert_eq!(requests.hand_back("claude", &question.id, &question.code), Taken::Now);
    assert!(!requests.waiting()[0].in_app);
    let taken = requests.answer_in_app("claude", &question.id, KEY, &question.code, Choice::Approve);
    assert_eq!(taken, Taken::Refused);
    assert!(requests.answer(&question.id, Choice::Decline));
    assert_eq!(verdict.await.unwrap(), Verdict::Declined);
}

#[tokio::test(start_paused = true)]
async fn always_from_the_app_means_no_when_it_was_not_offered() {
    let requests = Arc::new(Requests::default());
    let id = open(&requests, "claude", KEY);
    requests.ask_in_app(&id);
    let waiting = requests.clone();
    let mut nobody = preview("Delete 1 message forever");
    nobody.people.clear();
    let asking = id.clone();
    let verdict = tokio::spawn(async move { waiting.ask(&asking, nobody).await });
    let Some(Progress::Asked(question)) = requests.progress("claude", &id, Duration::from_secs(1)).await else {
        panic!("nothing was asked");
    };
    assert!(!question.always);
    assert_eq!(requests.answer_in_app("claude", &id, KEY, &question.code, Choice::Always), Taken::Now);
    assert_eq!(verdict.await.unwrap(), Verdict::Declined);
}
