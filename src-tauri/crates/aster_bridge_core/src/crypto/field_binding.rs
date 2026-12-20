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
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use uuid::Uuid;

pub(crate) const RESEALED: &[u8] = b"aster-resealed-field-v2:ASTERR02";
pub(crate) const PREFIX: &[u8] = b"ASTERR02";

pub(crate) fn field_bytes<'a>(data: &'a [u8], aad: &[u8]) -> Option<&'a [u8]> {
    if aad == RESEALED {
        data.strip_prefix(PREFIX)
    } else {
        (!data.starts_with(PREFIX)).then_some(data)
    }
}

pub(crate) fn row_aad(owner: &Uuid, id: &str, kind: &str, field: &str) -> Option<String> {
    if id.is_empty() || id.contains(['/', '|']) || id.chars().any(char::is_control) {
        return None;
    }
    Some(format!("aster-field-v2|kind={kind}|field={field}|record={owner}/{id}"))
}

pub(crate) fn open_generic(cipher: &Aes256Gcm, nonce: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if nonce.len() != 12 {
        return None;
    }
    let iv = Nonce::from_slice(nonce);
    match data.strip_prefix(PREFIX) {
        Some(msg) => cipher.decrypt(iv, Payload { msg, aad: RESEALED }).ok(),
        None => cipher.decrypt(iv, data).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::KeyInit;

    #[test]
    fn generic_reads_do_not_accept_row_bound_ciphertext() {
        let cipher = Aes256Gcm::new_from_slice(&[3; 32]).unwrap();
        let nonce = [6; 12];
        let row = row_aad(&Uuid::nil(), "row", "contact", "data").unwrap();
        for aad in [RESEALED, &[][..], row.as_bytes()] {
            let data = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: b"field", aad }).unwrap();
            let framed = [PREFIX, data.as_slice()].concat();
            assert_eq!(open_generic(&cipher, &nonce, &data).is_some(), aad.is_empty());
            assert_eq!(open_generic(&cipher, &nonce, &framed).is_some(), aad == RESEALED);
        }
    }
}
