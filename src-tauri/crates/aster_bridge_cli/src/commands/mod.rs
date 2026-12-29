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
pub mod app_password;
pub mod common;
pub mod domains;
pub mod guard_text;
pub mod login;
pub mod logout;
pub mod mcp;
pub mod misc;
pub mod outbox;
pub mod recipient_key;
pub mod serve;
pub mod service;
pub mod status;
pub mod stop;
pub mod tags;

use crate::cli::{Cli, Command, SecretKeyCommand, SyncCommand, TlsCommand};
use crate::context::{self, Context};
use crate::exit::CliResult;
use crate::output::Output;

pub async fn dispatch(cli: Cli, out: Output) -> CliResult<i32> {
    let Cli { global, command } = cli;
    if matches!(command, Command::Version) {
        return misc::version(&out);
    }
    if let Command::Errors { code } = &command {
        return misc::errors(&out, code.as_deref());
    }
    if let Command::SecretKey(SecretKeyCommand::Create) = &command {
        return misc::secret_key_create(&out);
    }
    let ctx = Context::new(global, out)?;
    let _log = match command {
        Command::Serve { .. } => None,
        _ => Some(context::init_logging(&ctx, false)),
    };
    match command {
        Command::Login { no_wait } => login::run(&ctx, no_wait).await,
        Command::Logout { keep_cache } => logout::run(&ctx, keep_cache).await,
        Command::Serve {
            json_events,
            service,
            listen,
            allow_from,
            hostnames,
            tls_cert,
            tls_key,
        } => {
            let network = serve::ServeNetwork {
                listen,
                allow_from,
                hostnames,
                tls_cert,
                tls_key,
            };
            serve::run(&ctx, json_events, service, network).await
        }
        Command::Status { refresh, live } => status::run(&ctx, refresh, live).await,
        Command::Healthcheck => status::healthcheck(&ctx).await,
        Command::Stop => stop::run(&ctx).await,
        Command::AppPassword(command) => app_password::run(&ctx, command).await,
        Command::Mcp(args) => mcp::run(&ctx, args).await,
        Command::Outbox(command) => outbox::run(&ctx, command).await,
        Command::Sync(SyncCommand::Now) => misc::sync_now(&ctx).await,
        Command::Tls(TlsCommand::Fingerprint) => misc::tls_fingerprint(&ctx),
        Command::Tls(TlsCommand::Trust) => misc::tls_trust(&ctx),
        Command::SecretKey(SecretKeyCommand::Create) => misc::secret_key_create(&ctx.out),
        Command::Config(command) => misc::config(&ctx, command).await,
        Command::RepairCache => misc::repair_cache(&ctx).await,
        Command::RepairThreads => misc::repair_threads(&ctx).await,
        Command::RecipientKey(command) => recipient_key::run(&ctx, command).await,
        Command::Tags(command) => tags::run(&ctx, command).await,
        Command::Domains(command) => domains::run(&ctx, command).await,
        Command::Service(command) => service::run(&ctx, command).await,
        Command::Errors { code } => misc::errors(&ctx.out, code.as_deref()),
        Command::Version => misc::version(&ctx.out),
    }
}
