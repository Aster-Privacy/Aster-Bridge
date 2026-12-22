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
mod cli;
mod commands;
mod container;
mod context;
mod control;
mod events;
mod exit;
mod lock;
mod output;
mod privileges;
mod keyboard;
mod picker;
mod prompt;
mod secret_backend;
mod signals;
mod spinner;
mod state;
mod theme;

use std::ffi::OsString;
use std::time::Duration;

use aster_bridge_core::mcp::documents;
use clap::error::ErrorKind;
use clap::Parser;

fn main() {
    if documents::asked(std::env::args_os()) {
        documents::serve();
    }
    let code = run();
    output::restore_console();
    std::process::exit(code);
}

fn run() -> i32 {
    let args: Vec<OsString> = std::env::args_os().collect();
    let cli = match cli::Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = match error.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => exit::EXIT_OK,
                _ => exit::EXIT_USAGE,
            };
            let _ = cli::explain(error, &args).print();
            return code;
        }
    };
    let health = matches!(cli.command, cli::Command::Healthcheck);
    let out = output::Output::new(&cli.global);
    match privileges::drop_root(cli.global.data_dir.as_deref()) {
        Ok(Some(notice)) => out.warn(&notice),
        Ok(None) => {}
        Err(error) => {
            out.error(&error);
            return if health { commands::status::UNHEALTHY } else { error.exit_code };
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            out.error(&exit::CliError::coded(
                exit::CODE_SERVER_START,
                format!("Aster Bridge couldn't start: {}", e),
            ));
            return exit::EXIT_ERROR;
        }
    };
    let result = runtime.block_on(commands::dispatch(cli, out));
    runtime.shutdown_timeout(Duration::from_secs(1));
    let code = match result {
        Ok(code) => code,
        Err(error) => {
            out.error(&error);
            error.exit_code
        }
    };
    if health && code != exit::EXIT_OK {
        commands::status::UNHEALTHY
    } else {
        code
    }
}
