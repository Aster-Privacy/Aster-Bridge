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
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::auth::device_identity::write_private_file;
use crate::secrets::restrict_permissions;

const FOLDER: &str = "ai_apps";

pub fn save(data_dir: &Path, app_id: &str, token: &str) -> Result<(), String> {
    let path = key_path(data_dir, app_id)?;
    let folder = data_dir.join(FOLDER);
    if !folder.is_dir() {
        std::fs::create_dir_all(&folder).map_err(|error| describe(&folder, &error))?;
        restrict_permissions(&folder, true);
    }
    write_private_file(&path, token.as_bytes()).map_err(|error| describe(&path, &error))
}

pub fn load(data_dir: &Path, app_id: &str) -> Result<Option<Zeroizing<String>>, String> {
    let path = key_path(data_dir, app_id)?;
    match std::fs::read_to_string(&path) {
        Ok(token) => Ok(Some(Zeroizing::new(token))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(describe(&path, &error)),
    }
}

pub fn remove(data_dir: &Path, app_id: &str) -> Result<(), String> {
    let path = key_path(data_dir, app_id)?;
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(describe(&path, &error)),
        _ => Ok(()),
    }
}

fn key_path(data_dir: &Path, app_id: &str) -> Result<PathBuf, String> {
    let id = uuid::Uuid::parse_str(app_id).map_err(|_| "This app ID isn't valid.".to_string())?;
    Ok(data_dir
        .join(FOLDER)
        .join(format!("{}.token", id.hyphenated())))
}

fn describe(path: &Path, error: &impl std::fmt::Display) -> String {
    format!("{}: {error}", path.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "6f1c2c5e-8f0a-4a55-9a51-0d6d0f5b7a11";

    #[test]
    fn a_saved_key_loads_and_goes_away_when_removed() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path(), APP).unwrap().is_none());
        save(dir.path(), APP, "aster_mcp_one").unwrap();
        save(dir.path(), APP, "aster_mcp_two").unwrap();
        assert_eq!(load(dir.path(), APP).unwrap().unwrap().as_str(), "aster_mcp_two");
        remove(dir.path(), APP).unwrap();
        remove(dir.path(), APP).unwrap();
        assert!(load(dir.path(), APP).unwrap().is_none());
    }

    #[test]
    fn an_app_id_cannot_point_at_another_file() {
        let dir = tempfile::tempdir().unwrap();
        for id in ["", "..", "../secrets", "a/b", "a\\b", "C:evil", "nul"] {
            assert!(save(dir.path(), id, "x").is_err(), "{id}");
            assert!(load(dir.path(), id).is_err(), "{id}");
            assert!(remove(dir.path(), id).is_err(), "{id}");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_a_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), APP, "aster_mcp_one").unwrap();
        let folder = dir.path().join("ai_apps");
        assert_eq!(folder.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        for entry in std::fs::read_dir(folder).unwrap() {
            let mode = entry.unwrap().metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
