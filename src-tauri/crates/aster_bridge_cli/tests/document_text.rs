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
use std::io::Write;
use std::process::{Command, Output, Stdio};

const TOO_BIG: usize = (32 << 20) + 1;

fn read(data: &[u8], home: &std::path::Path) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aster-bridge"));
    command
        .arg("read-document-text")
        .env_clear()
        .env("ASTER_BRIDGE_DATA_DIR", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(system) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", system);
    }
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let data = data.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = input.write_all(&data);
    });
    let output = child.wait_with_output().unwrap();
    feeder.join().unwrap();
    output
}

fn pdf() -> Vec<u8> {
    let page = "BT /F1 12 Tf 50 700 Td (Hello from a page) Tj ET";
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Count 1 /Kids [4 0 R] >>".to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 5 0 R \
         /Resources << /Font << /F1 3 0 R >> >> >>"
            .to_string(),
        format!("<< /Length {} >>\nstream\n{page}\nendstream", page.len()),
    ];
    let mut all = "%PDF-1.4\n".to_string();
    let mut places = String::new();
    for (at, object) in objects.iter().enumerate() {
        places.push_str(&format!("{:010} 00000 n \n", all.len()));
        all.push_str(&format!("{} 0 obj\n{object}\nendobj\n", at + 1));
    }
    let start = all.len();
    all.push_str(&format!("xref\n0 6\n0000000000 65535 f \n{places}"));
    all.push_str(&format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{start}\n%%EOF"));
    all.into_bytes()
}

#[test]
fn text_comes_back_and_nothing_else_happens() {
    let home = tempfile::tempdir().unwrap();
    let output = read(&pdf(), home.path());
    assert!(output.status.success(), "{:?} {}", output.status, String::from_utf8_lossy(&output.stderr));
    assert!(output.stderr.is_empty());
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer["Ok"]["text"], "Page 1:\nHello from a page");
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn files_that_cannot_be_read_get_a_plain_answer() {
    let home = tempfile::tempdir().unwrap();
    let mut big = b"%PDF-".to_vec();
    big.resize(TOO_BIG, b' ');
    for (data, wanted) in [(b"nonsense".to_vec(), "unsupported"), (b"PK\x03\x04".to_vec(), "damaged"), (big, "too_big")] {
        let output = read(&data, home.path());
        assert!(output.status.success(), "{:?}", output.status);
        let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(answer["Err"], wanted);
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}
