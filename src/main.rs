//! sap-http-session-initializer: sapcli auth plugin that opens an SAP HTTP
//! session with a client certificate from the OS keystore.
//!
//! Without a subcommand it runs in plugin mode: a JSON request on stdin, the
//! JSON cookie response on stdout, diagnostics on stderr.

use std::io::Read;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use sap_http_session_initializer::cert;
use sap_http_session_initializer::diag;
use sap_http_session_initializer::platform::{Identity, IdentityStore, NativeStore};
use sap_http_session_initializer::protocol::{PluginParameters, PluginRequest};
use sap_http_session_initializer::session;
use sap_http_session_initializer::{GIT_BRANCH, GIT_HASH, VERSION};

#[derive(Parser)]
#[command(
    name = "sap-http-session-initializer",
    version,
    about = "sapcli auth plugin: open an SAP HTTP session with a client certificate from the OS \
             keystore.\n\nWithout a command it runs as the plugin: reads the sapcli request \
             (JSON) from stdin and prints the session cookies (JSON) to stdout."
)]
struct Cli {
    /// Print diagnostics to stderr
    #[arg(long, global = true)]
    verbose: bool,

    /// NSS database to use, e.g. sql:$HOME/.pki/nssdb (same as the nss_db parameter)
    #[cfg(nss_backend)]
    #[arg(long, global = true, value_name = "DIR")]
    nss_db: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// List the certificates with a private key, one subject per line, in the
    /// form the cert_subject parameter expects
    ListMyCerts,
    /// Check which certificate cert_subject would select
    FindMyCerts {
        /// The subject, as printed by list-my-certs
        subject: String,
    },
    /// Print version information
    Version,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    diag::set_verbose(cli.verbose);

    let result = match &cli.command {
        None => plugin(),
        Some(Command::ListMyCerts) => list_my_certs(&cli),
        Some(Command::FindMyCerts { subject }) => find_my_certs(&cli, subject),
        Some(Command::Version) => {
            println!("Version: {VERSION}");
            println!("Git branch: {GIT_BRANCH}");
            println!("Git hash: {GIT_HASH}");
            Ok(())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Plugin mode: JSON request on stdin, JSON response on stdout.
fn plugin() -> Result<()> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("cannot read the request from stdin")?;
    let request: PluginRequest =
        serde_json::from_str(&input).context("cannot parse the plugin request (JSON on stdin)")?;
    eprintln!("Received request: {}", request.summary());

    let response = session::run_native(&request)?;
    println!("{}", serde_json::to_string(&response)?);
    Ok(())
}

/// The plugin parameters the CLI options stand for.
fn cli_parameters(cli: &Cli) -> PluginParameters {
    #[allow(unused_mut)]
    let mut params = PluginParameters::new();
    #[cfg(nss_backend)]
    if let Some(db) = &cli.nss_db {
        params.insert(
            sap_http_session_initializer::protocol::PARAM_NSS_DB,
            db.clone(),
        );
    }
    #[cfg(not(nss_backend))]
    let _ = cli;
    params
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn list_my_certs(cli: &Cli) -> Result<()> {
    let store = NativeStore::open(&cli_parameters(cli))?;
    let identities = store.identities()?;
    if identities.is_empty() {
        eprintln!(
            "No certificate with a private key found in {}.",
            store.describe()
        );
        if let Some(hint) = store.hint_when_empty() {
            eprintln!("{hint}");
        }
        return Ok(());
    }

    let now = now();
    for identity in identities {
        let info = match cert::parse(identity.cert_der()) {
            Ok(info) => info,
            Err(err) => {
                eprintln!("warning: skipping a certificate that cannot be parsed: {err:#}");
                continue;
            }
        };
        // stdout: exactly the value for cert_subject.
        println!("{}", info.subject);

        let reasons = info.unusable_reasons(now);
        if !reasons.is_empty() {
            let reasons: Vec<String> = reasons.iter().map(ToString::to_string).collect();
            eprintln!("  ^ cannot be used: {}", reasons.join(", "));
        }
        // Migration safety net: the shared formatter must reproduce what
        // Windows printed (CertNameToStrW); report any difference.
        if let Some(native) = identity.native_subject() {
            // Same escaping as the shared formatter: no raw control characters.
            let native = cert::printable(&native);
            if native != info.subject {
                eprintln!(
                    "  ^ note: Windows formats this subject as \"{native}\"; both forms are \
                     accepted in cert_subject. Please report this difference."
                );
            } else {
                sap_http_session_initializer::verbose!("  native subject: identical");
            }
        }
        if diag::verbose() {
            print_details(&info);
        }
    }
    Ok(())
}

fn print_details(info: &cert::CertInfo) {
    eprintln!("  issuer:     {}", info.issuer);
    eprintln!("  serial:     {}", info.serial);
    eprintln!(
        "  valid:      {} .. {}",
        cert::format_date(info.not_before),
        cert::format_date(info.not_after)
    );
    eprintln!("  key:        {}", info.key);
    eprintln!(
        "  client EKU: {}",
        match info.client_auth {
            cert::ClientAuthUsage::NoExtension => "no EKU extension (allowed)",
            cert::ClientAuthUsage::Allowed => "allowed",
            cert::ClientAuthUsage::NotAllowed => "not allowed",
        }
    );
    diag::hexdump("  subject (DER)", &info.subject_der);
}

fn find_my_certs(cli: &Cli, subject: &str) -> Result<()> {
    let store = NativeStore::open(&cli_parameters(cli))?;
    let chosen = cert::select(
        cert::candidates(store.identities()?),
        Some(subject),
        now(),
        &store.describe(),
    )?;
    println!("Found certificate with subject: {}", chosen.info.subject);
    if diag::verbose() {
        print_details(&chosen.info);
    }
    Ok(())
}
