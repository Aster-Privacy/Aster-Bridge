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
use std::ffi::OsString;
use std::path::PathBuf;

use clap::builder::styling::{Ansi256Color, AnsiColor, RgbColor, Style};
use clap::builder::Styles;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

use crate::output::error_colors_ready;
use crate::theme::{detect_appearance, detect_depth, to_ansi256, ColorDepth, Palette, Role};

#[derive(Parser, Debug)]
#[command(
    name = "aster-bridge",
    version,
    about = "Aster Bridge for servers and terminals",
    long_about = "Aster Bridge connects email apps to your Aster Mail account over IMAP, SMTP, POP3, JMAP, CardDAV, and CalDAV on this computer.",
    propagate_version = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,
    #[command(subcommand)]
    pub command: Command,
}

pub fn explain(error: clap::Error, args: &[OsString]) -> clap::Error {
    let palette = palette_for(args, error_colors_ready());
    let color = match palette.depth {
        ColorDepth::None => clap::ColorChoice::Never,
        _ => clap::ColorChoice::Auto,
    };
    command(palette).color(color).try_get_matches_from(args).err().unwrap_or(error)
}

fn command(palette: Palette) -> clap::Command {
    let style = |role| style_of(&palette, role);
    let styles = Styles::plain()
        .header(style(Role::Muted))
        .usage(style(Role::Muted))
        .literal(style(Role::Accent))
        .valid(style(Role::Accent))
        .invalid(style(Role::AccentSoft))
        .placeholder(style(Role::Muted))
        .error(style(Role::Bad));
    Cli::command().styles(styles)
}

fn style_of(palette: &Palette, role: Role) -> Style {
    let color = palette.rgb(role);
    let shade = match palette.depth {
        ColorDepth::None => return Style::new(),
        ColorDepth::TrueColor => RgbColor(color.0, color.1, color.2).into(),
        ColorDepth::Ansi256 => Ansi256Color(to_ansi256(color)).into(),
        ColorDepth::Ansi16 => basic_color(palette, role).into(),
    };
    Style::new().fg_color(Some(shade))
}

fn basic_color(palette: &Palette, role: Role) -> AnsiColor {
    match palette.sequence(role).as_str() {
        "34" => AnsiColor::Blue,
        "94" => AnsiColor::BrightBlue,
        "31" => AnsiColor::Red,
        "90" => AnsiColor::BrightBlack,
        _ => AnsiColor::White,
    }
}

fn palette_for(args: &[OsString], vt_ready: bool) -> Palette {
    let color = asked(args, "--color", "ASTER_BRIDGE_COLOR").unwrap_or(ColorChoice::Auto);
    let theme = asked(args, "--theme", "ASTER_BRIDGE_THEME").unwrap_or_default();
    Palette::new(detect_appearance(theme), detect_depth(color, true, vt_ready))
}

fn asked<T: ValueEnum>(args: &[OsString], flag: &str, variable: &str) -> Option<T> {
    let mut words = args.iter().filter_map(|arg| arg.to_str());
    let given = words.find_map(|word| match word.strip_prefix(flag)? {
        "" => Some(None),
        rest => rest.strip_prefix('=').map(|value| Some(value.to_string())),
    });
    let value = match given {
        Some(Some(value)) => Some(value),
        Some(None) => words.next().map(str::to_string),
        None => std::env::var(variable).ok(),
    };
    T::from_str(&value?, true).ok()
}

#[derive(Args, Debug, Clone)]
pub struct GlobalArgs {
    #[arg(long, global = true, env = "ASTER_BRIDGE_DATA_DIR", value_name = "PATH", help = "Folder that stores the account, cache, and settings")]
    pub data_dir: Option<PathBuf>,
    #[arg(long, global = true, help = "Print machine-readable JSON")]
    pub json: bool,
    #[arg(long, global = true, value_enum, value_name = "LEVEL", help = "Log detail written to stderr")]
    pub log_level: Option<LogLevel>,
    #[arg(long, global = true, value_enum, env = "ASTER_BRIDGE_SECRET_BACKEND", default_value_t = SecretBackendChoice::Auto, help = "Where to keep encryption keys")]
    pub secret_backend: SecretBackendChoice,
    #[arg(long, global = true, value_enum, env = "ASTER_BRIDGE_COLOR", default_value_t = ColorChoice::Auto, help = "When to color the output")]
    pub color: ColorChoice,
    #[arg(long, global = true, value_enum, env = "ASTER_BRIDGE_THEME", default_value_t = ThemeChoice::Auto, help = "Terminal background the colors are tuned for")]
    pub theme: ThemeChoice,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeChoice {
    #[default]
    Auto,
    Dark,
    Light,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretBackendChoice {
    Auto,
    Keyring,
    File,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    #[command(about = "Link this device to your Aster Mail account")]
    Login {
        #[arg(long, help = "Print the code and exit without waiting for confirmation")]
        no_wait: bool,
    },
    #[command(about = "Sign this device out")]
    Logout {
        #[arg(long, help = "Keep the local mail cache")]
        keep_cache: bool,
    },
    #[command(about = "Run the mail servers in the foreground")]
    Serve {
        #[arg(long, help = "Print events as JSON lines on stdout")]
        json_events: bool,
        #[arg(long, help = "Behave as a background service")]
        service: bool,
        #[arg(long, env = "ASTER_BRIDGE_LISTEN", value_name = "ADDRESS", help = "Address the mail servers listen on, such as 0.0.0.0 to accept connections from other devices (default: 127.0.0.1)")]
        listen: Option<String>,
        #[arg(long = "allow-from", env = "ASTER_BRIDGE_ALLOW_FROM", value_name = "RANGES", help = "Comma-separated addresses or CIDR ranges that can connect when listening beyond this device (default: private network ranges)")]
        allow_from: Option<String>,
        #[arg(long = "hostname", env = "ASTER_BRIDGE_HOSTNAMES", value_name = "NAMES", help = "Comma-separated host names that mail apps use to reach this bridge")]
        hostnames: Option<String>,
        #[arg(long = "tls-cert", env = "ASTER_BRIDGE_TLS_CERT_FILE", value_name = "PATH", requires = "tls_key", help = "PEM certificate chain to serve instead of the generated certificate")]
        tls_cert: Option<PathBuf>,
        #[arg(long = "tls-key", env = "ASTER_BRIDGE_TLS_KEY_FILE", value_name = "PATH", requires = "tls_cert", help = "PEM private key for the certificate given with --tls-cert")]
        tls_key: Option<PathBuf>,
    },
    #[command(about = "Show account, plan, and server status")]
    Status {
        #[arg(long, help = "Check the plan with Aster Mail")]
        refresh: bool,
        #[arg(long, conflicts_with = "refresh", help = "Keep the status on screen and update it")]
        live: bool,
    },
    #[command(about = "Exit 0 when the mail servers are running and 1 otherwise, for container health checks")]
    Healthcheck,
    #[command(about = "Stop the mail servers running on this computer")]
    Stop,
    #[command(subcommand, about = "Manage passwords for email apps")]
    AppPassword(AppPasswordCommand),
    #[command(about = "Connect AI apps to your mail and choose what they can do")]
    Mcp(McpArgs),
    #[command(subcommand, about = "Inspect and retry outgoing mail")]
    Outbox(OutboxCommand),
    #[command(subcommand, about = "Sync mail")]
    Sync(SyncCommand),
    #[command(subcommand, about = "Show TLS certificate details")]
    Tls(TlsCommand),
    #[command(subcommand, name = "secret-key", about = "Create the key file that protects stored secrets")]
    SecretKey(SecretKeyCommand),
    #[command(subcommand, about = "Read and change settings")]
    Config(ConfigCommand),
    #[command(about = "Rebuild the local mail cache")]
    RepairCache,
    #[command(
        name = "repair-threads",
        about = "Put cached mail back into the right conversations, without downloading it again"
    )]
    RepairThreads,
    #[command(subcommand, about = "Accept a recipient's changed encryption key")]
    RecipientKey(RecipientKeyCommand),
    #[command(subcommand, about = "Choose the labels that built-in email app tags sync to")]
    Tags(TagsCommand),
    #[command(subcommand, about = "See your custom domains and check their DNS records")]
    Domains(DomainsCommand),
    #[command(subcommand, about = "Run Aster Bridge in the background at sign-in")]
    Service(ServiceCommand),
    #[command(about = "Explain an error code")]
    Errors {
        #[arg(value_name = "CODE", help = "Reference such as ASTER-1005, or a code such as sync_failed")]
        code: Option<String>,
    },
    #[command(about = "Show version and platform")]
    Version,
}

#[derive(Args, Debug)]
pub struct McpArgs {
    #[command(subcommand)]
    pub command: Option<McpCommand>,
}

#[derive(Subcommand, Debug)]
pub enum McpCommand {
    #[command(about = "Connect an AI app")]
    Connect {
        #[arg(value_name = "APP", help = "Such as claude, chatgpt, cursor, grok, or any other name")]
        app: Option<String>,
        #[arg(long, value_enum, help = "How much the app does on its own")]
        mode: Option<ModeChoice>,
    },
    #[command(about = "Show what an AI app can do")]
    Show {
        #[arg(value_name = "APP")]
        app: String,
    },
    #[command(about = "Change what an AI app can do")]
    Access {
        #[arg(value_name = "APP")]
        app: String,
        #[arg(long, value_enum, help = "How much the app does on its own")]
        mode: Option<ModeChoice>,
        #[arg(long, value_enum, value_delimiter = ',', help = "Abilities to turn on")]
        on: Vec<AbilityChoice>,
        #[arg(long, value_enum, value_delimiter = ',', help = "Abilities to turn off")]
        off: Vec<AbilityChoice>,
    },
    #[command(about = "Disconnect an AI app")]
    Disconnect {
        #[arg(value_name = "APP")]
        app: String,
    },
    #[command(about = "Hide mail from AI apps, or list what's hidden")]
    Block {
        #[arg(value_parser = block_target, value_name = "TYPE", help = "An email address, or sender, folder, label, or codes")]
        kind: Option<BlockTarget>,
        #[arg(value_name = "NAME", help = "The address, folder, or label")]
        value: Option<String>,
        #[arg(long, value_name = "APP", help = "Hide it from one app only")]
        app: Option<String>,
    },
    #[command(about = "Let AI apps see hidden mail again")]
    Unblock {
        #[arg(value_parser = block_target, value_name = "TYPE", help = "An email address, or sender, folder, label, or codes")]
        kind: BlockTarget,
        #[arg(value_name = "NAME", help = "The address, folder, or label")]
        value: Option<String>,
        #[arg(long, value_name = "APP", help = "The app that it's hidden from")]
        app: Option<String>,
    },
    #[command(about = "Answer AI apps that are waiting for you")]
    Approve,
    #[command(about = "Stop always letting an app send mail to someone")]
    Forget {
        #[arg(value_name = "APP")]
        app: String,
        #[arg(value_name = "ADDRESS")]
        address: String,
    },
    #[command(about = "Watch what AI apps do as it happens")]
    Watch,
    #[command(about = "Show what AI apps did")]
    Log {
        #[arg(long, help = "Show today only")]
        today: bool,
    },
    #[command(about = "Check that your AI apps can reach your mail")]
    Check,
    #[command(about = "Turn off every AI app at once")]
    Stop,
    #[command(about = "Turn AI apps on again")]
    Start,
    #[command(about = "Run the connection that an AI app starts by itself", hide = true)]
    Serve {
        #[arg(long, value_name = "ID")]
        app: String,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeChoice {
    ReadOnly,
    Ask,
    Automatic,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbilityChoice {
    Read,
    Write,
    Organize,
    Attachments,
    People,
    Rules,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockKind {
    Sender,
    Folder,
    Label,
    Codes,
}

impl BlockKind {
    pub fn code(self) -> &'static str {
        match self {
            BlockKind::Sender => "sender",
            BlockKind::Folder => "folder",
            BlockKind::Label => "label",
            BlockKind::Codes => "codes",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockTarget {
    Kind(BlockKind),
    Address(String),
}

fn block_target(text: &str) -> Result<BlockTarget, String> {
    if text.contains('@') {
        return Ok(BlockTarget::Address(text.to_string()));
    }
    BlockKind::from_str(text, true)
        .map(BlockTarget::Kind)
        .map_err(|_| "Enter an email address, or one of these: sender, folder, label, codes.".to_string())
}

#[derive(Subcommand, Debug)]
pub enum AppPasswordCommand {
    #[command(about = "Create a password for an email app")]
    Create {
        #[arg(long, help = "Name that helps you recognize the app")]
        label: Option<String>,
    },
    #[command(about = "List app passwords")]
    List,
    #[command(about = "Revoke an app password")]
    Revoke { id: String },
}

#[derive(Subcommand, Debug)]
pub enum OutboxCommand {
    #[command(about = "List messages waiting to send")]
    List,
    #[command(about = "Try sending queued messages again")]
    Retry { id: Option<i64> },
}

#[derive(Subcommand, Debug)]
pub enum RecipientKeyCommand {
    #[command(about = "Show the fingerprint of the key a recipient publishes now")]
    Show {
        #[arg(value_name = "ADDRESS", help = "The recipient's email address")]
        address: String,
    },
    #[command(about = "Trust the key a recipient publishes now, after you confirm its fingerprint with them")]
    Accept {
        #[arg(value_name = "ADDRESS", help = "The recipient's email address")]
        address: String,
        #[arg(long, value_name = "FINGERPRINT", help = "The fingerprint you confirmed with the recipient")]
        fingerprint: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum SyncCommand {
    #[command(about = "Sync mail now")]
    Now,
}

#[derive(Subcommand, Debug)]
pub enum TlsCommand {
    #[command(about = "Print the certificate SHA-256 fingerprint")]
    Fingerprint,
    #[command(about = "Trust the Aster Bridge certificate for mail apps on this Mac (macOS only, asks for your password)")]
    Trust,
}

#[derive(Subcommand, Debug)]
pub enum SecretKeyCommand {
    #[command(about = "Create a new key at ASTER_BRIDGE_SECRET_KEY_FILE without replacing an existing one")]
    Create,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    #[command(about = "Print one setting or all settings")]
    Get { key: Option<String> },
    #[command(about = "Change a setting")]
    Set { key: String, value: String },
}

#[derive(Subcommand, Debug)]
pub enum TagsCommand {
    #[command(about = "Show the label each built-in tag syncs to")]
    List,
    #[command(about = "Choose the label a built-in tag syncs to")]
    Set {
        #[arg(
            value_name = "TAG",
            value_parser = clap::value_parser!(u8).range(1..=5),
            help = "Built-in tag number, from 1 to 5"
        )]
        slot: u8,
        #[arg(long, conflicts_with_all = ["off", "label"], help = "Sync to the label whose name matches the tag's default name")]
        auto: bool,
        #[arg(long, conflicts_with_all = ["auto", "label"], help = "Keep this tag on this computer only")]
        off: bool,
        #[arg(long, value_name = "NAME", conflicts_with_all = ["auto", "off"], help = "Sync to the label with this name")]
        label: Option<String>,
        #[arg(long, requires = "label", help = "Create the label if it doesn't exist")]
        create: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DomainsCommand {
    #[command(about = "List your custom domains")]
    List,
    #[command(about = "Show the DNS records a domain needs")]
    Records {
        #[arg(value_name = "DOMAIN", help = "A custom domain on your account, such as example.com")]
        domain: String,
    },
    #[command(about = "Check a domain's DNS records now")]
    Check {
        #[arg(value_name = "DOMAIN", help = "A custom domain on your account, such as example.com")]
        domain: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ServiceCommand {
    #[command(about = "Install and start the background service")]
    Install,
    #[command(about = "Stop and remove the background service")]
    Uninstall,
    #[command(about = "Show the background service state")]
    Status,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Appearance;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    fn mistake(depth: ColorDepth, args: &[&str]) -> String {
        let palette = Palette::new(Appearance::Dark, depth);
        command(palette).try_get_matches_from(args).unwrap_err().render().ansi().to_string()
    }

    #[test]
    fn a_mistyped_command_is_answered_in_our_colors() {
        for args in [["aster-bridge", "mpc"].as_slice(), &["aster-bridge", "mcp", "block", "nothing"]] {
            let words = mistake(ColorDepth::TrueColor, args);
            assert!(words.contains("38;2;248;113;113"), "{words:?}");
            assert!(words.contains("38;2;96;165;250"), "{words:?}");
            for stock in ["\x1b[32m", "\x1b[33m", "\x1b[31m"] {
                assert!(!words.contains(stock), "{words:?}");
            }
        }
        assert!(!mistake(ColorDepth::Ansi256, &["aster-bridge", "mpc"]).contains("38;2;"));
        assert!(!mistake(ColorDepth::None, &["aster-bridge", "mpc"]).contains('\x1b'));
    }

    #[test]
    fn a_mistake_keeps_the_colors_you_asked_for() {
        let depth = |args: &[&str]| {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            palette_for(&args, true).depth
        };
        assert_eq!(depth(&["aster-bridge", "--color", "never", "mpc"]), ColorDepth::None);
        assert_eq!(depth(&["aster-bridge", "mpc", "--color=never"]), ColorDepth::None);
        assert_ne!(depth(&["aster-bridge", "--color", "always", "mpc"]), ColorDepth::None);
        assert_ne!(depth(&["aster-bridge", "--color=always", "mpc"]), ColorDepth::None);
    }

    #[test]
    fn a_wrong_thing_to_block_is_explained() {
        let words = mistake(ColorDepth::None, &["aster-bridge", "mcp", "block", "nothing"]);
        assert!(words.contains("Enter an email address, or one of these: sender, folder, label, codes."), "{words}");
    }

    #[test]
    fn recipient_key_accept_takes_one_address_and_the_confirmed_fingerprint() {
        let cli = Cli::try_parse_from([
            "aster-bridge",
            "recipient-key",
            "accept",
            "bob@astermail.org",
            "--fingerprint",
            "C5DFC7E1",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::RecipientKey(RecipientKeyCommand::Accept { ref address, ref fingerprint })
                if address == "bob@astermail.org" && fingerprint == "C5DFC7E1"
        ));
        assert!(Cli::try_parse_from(["aster-bridge", "recipient-key", "accept"]).is_err());
        assert!(Cli::try_parse_from(["aster-bridge", "recipient-key", "accept", "bob@astermail.org"]).is_err());
    }

    #[test]
    fn recipient_key_show_takes_one_address() {
        let cli = Cli::try_parse_from(["aster-bridge", "recipient-key", "show", "bob@astermail.org"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::RecipientKey(RecipientKeyCommand::Show { ref address }) if address == "bob@astermail.org"
        ));
    }

    #[test]
    fn live_and_refresh_conflict() {
        assert!(Cli::try_parse_from(["aster-bridge", "status", "--live", "--refresh"]).is_err());
    }

    #[test]
    fn color_and_theme_default_to_auto() {
        let cli = Cli::try_parse_from(["aster-bridge", "status"]).unwrap();
        assert_eq!(cli.global.color, ColorChoice::Auto);
        assert_eq!(cli.global.theme, ThemeChoice::Auto);
        let cli =
            Cli::try_parse_from(["aster-bridge", "status", "--color", "never", "--theme", "light"])
                .unwrap();
        assert_eq!(cli.global.color, ColorChoice::Never);
        assert_eq!(cli.global.theme, ThemeChoice::Light);
    }

    #[test]
    fn global_flags_work_after_subcommand() {
        let cli = Cli::try_parse_from(["aster-bridge", "status", "--json", "--data-dir", "x"]).unwrap();
        assert!(cli.global.json);
        assert_eq!(cli.global.data_dir, Some(PathBuf::from("x")));
    }

    #[test]
    fn tags_set_parses_one_choice() {
        let cli = Cli::try_parse_from(["aster-bridge", "tags", "set", "4", "--label", "Por fazer", "--create"])
            .unwrap();
        match cli.command {
            Command::Tags(TagsCommand::Set { slot, auto, off, label, create }) => {
                assert_eq!(slot, 4);
                assert!(!auto && !off && create);
                assert_eq!(label.as_deref(), Some("Por fazer"));
            }
            other => panic!("unexpected command: {:?}", other),
        }
        assert!(Cli::try_parse_from(["aster-bridge", "tags", "set", "1", "--auto", "--off"]).is_err());
        assert!(Cli::try_parse_from(["aster-bridge", "tags", "set", "1", "--off", "--label", "x"]).is_err());
        assert!(Cli::try_parse_from(["aster-bridge", "tags", "set", "1", "--create"]).is_err());
        assert!(Cli::try_parse_from(["aster-bridge", "tags", "set", "0", "--auto"]).is_err());
        assert!(Cli::try_parse_from(["aster-bridge", "tags", "set", "6", "--auto"]).is_err());
        assert!(Cli::try_parse_from(["aster-bridge", "tags", "list"]).is_ok());
    }
}
