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
pub mod account_key;
pub mod address_directory;
pub mod address_identity;
pub mod alias;
pub mod attachment;
pub mod contacts;
pub mod derived_key_cache;
pub mod draft;
pub mod envelope;
pub mod envelope_capability;
pub mod envelope_v2;
pub mod login_salt_guard;
pub mod external_pgp_key;
pub(crate) mod field_binding;
pub mod folder;
pub mod inbound;
pub mod internal_send;
pub mod key_commitment;
pub mod lane_key;
pub mod lane_storage;
pub mod lane_replay;
pub mod own_address;
pub mod mail_legacy_retirement;
pub mod one_time_prekeys;
pub mod opening_records;
pub mod pgp_mime;
pub mod preferences;
pub mod ratchet;
pub mod ratchet_recovery;
pub mod recovery_lane_bound;
pub mod recipient_trust;
#[cfg(test)]
mod ecc_interop_tests;
#[cfg(test)]
mod rsa_interop_tests;
pub mod sealed_details;
pub mod sender_block;
pub mod sender_key_directory;
pub mod sender_key_retirement;
pub mod sent_copy;
#[cfg(test)]
mod storage_key_call_sites;
pub mod tag;
pub mod vault;
