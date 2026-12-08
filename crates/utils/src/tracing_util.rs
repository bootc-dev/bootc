//! Helpers related to tracing, used by main entrypoints

use tracing_subscriber::prelude::*;

/// Initialize tracing with the default configuration.
pub fn initialize_tracing() {
    // Always try to use journald subscriber if we're running as root;
    // This ensures key messages (info, warn, error) go to the journal
    let journald_layer = if rustix::process::getuid().is_root() {
        tracing_journald::layer().ok().map(|layer| {
            // By default tracing-journald writes every field except `message`
            // with an `F_` prefix, so `message_id` would become `F_MESSAGE_ID`
            // and `journalctl MESSAGE_ID=...` would match nothing. Write fields
            // unprefixed instead.
            //
            // An unprefixed field can now duplicate one that journald defines
            // (see systemd.journal-fields(7)), such as `PRIORITY`, `ERRNO`,
            // `UNIT` or `SYSLOG_IDENTIFIER`, or one that tracing-journald sets:
            // `TARGET`, `CODE_FILE` or `CODE_LINE`. The journal then holds both
            // values. Name custom fields `bootc.*`; they become `BOOTC_*`.
            layer
                .with_field_prefix(None)
                .with_filter(tracing_subscriber::filter::LevelFilter::INFO)
        })
    } else {
        None
    };

    // Always add the stdout/stderr layer for RUST_LOG support
    // This preserves the existing workflow for users
    let format = tracing_subscriber::fmt::format()
        .without_time()
        .with_target(false)
        .compact();

    let fmt_layer = tracing_subscriber::fmt::layer()
        .event_format(format)
        .with_writer(std::io::stderr)
        .with_filter(tracing_subscriber::EnvFilter::from_default_env());

    // Build the registry with layers, handling the journald layer conditionally
    match journald_layer {
        Some(journald) => {
            tracing_subscriber::registry()
                .with(fmt_layer)
                .with(journald)
                .init();
        }
        None => {
            tracing_subscriber::registry().with(fmt_layer).init();
        }
    }
}
