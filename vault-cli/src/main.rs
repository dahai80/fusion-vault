use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use vault_cli::{call_ctrl, read_pem, read_stdin_line, run_serve};

#[derive(Parser)]
#[command(
    name = "fusion-vault",
    version,
    about = "Unified local credential vault + SSH agent"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the agent daemon (ssh-agent socket + control socket)
    Serve {
        #[arg(long)]
        sock: Option<PathBuf>,
        #[arg(long)]
        ctrl: Option<PathBuf>,
        #[arg(long, default_value_t = vault_agent::state::DEFAULT_IDLE_LOCK_SECS)]
        idle_lock_secs: u64,
    },
    /// Unlock the vault in the running daemon
    Unlock {
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Passphrase; omit to read from stdin
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Lock the vault in the running daemon
    Lock,
    /// Show lock state and entry count
    Status,
    /// List entries (no secrets)
    List,
    /// Print one entry's secret
    Get { id: String },
    /// Print an SSH entry's public key line
    Pub { id: String },
    /// Import an unencrypted OpenSSH private key
    AddSsh {
        /// Path to private key file, or "-" for stdin
        #[arg(default_value = "-")]
        pem_path: String,
        #[arg(long, default_value = "")]
        comment: String,
    },
    /// Store an API key
    AddApi {
        service: String,
        #[arg(long, default_value = "default")]
        env: String,
        /// Secret value; omit to read from stdin
        #[arg(long)]
        secret: Option<String>,
    },
    /// Remove an entry
    Rm { id: String },
    /// Sync the vault with a remote host (scp/ssh transport)
    Sync {
        #[command(subcommand)]
        dir: SyncDir,
    },
}

#[derive(Subcommand)]
enum SyncDir {
    /// Upload local vault to remote host
    Push {
        /// ssh target like user@host
        target: String,
    },
    /// Download remote vault if newer than local
    Pull {
        /// ssh target like user@host
        target: String,
    },
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let code = run(cli);
    std::process::exit(code);
}

fn run(cli: Cli) -> i32 {
    match cli.cmd {
        Cmd::Serve {
            sock,
            ctrl,
            idle_lock_secs,
        } => {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            match rt.block_on(run_serve(
                sock.unwrap_or_else(vault_store::default_socket_path),
                ctrl.unwrap_or_else(vault_store::default_ctrl_path),
                idle_lock_secs,
            )) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("daemon error: {e}");
                    1
                }
            }
        }
        Cmd::Unlock { vault, passphrase } => {
            let pass = match passphrase {
                Some(p) => p,
                None => match read_stdin_line("passphrase: ") {
                    Some(p) => p,
                    None => return 2,
                },
            };
            let mut params = json!({"passphrase": pass});
            if let Some(v) = vault {
                params["vault_path"] = json!(v.display().to_string());
            }
            print_resp(call_ctrl("unlock", &params))
        }
        Cmd::Lock => print_resp(call_ctrl("lock", &json!({}))),
        Cmd::Status => print_resp(call_ctrl("status", &json!({}))),
        Cmd::List => print_resp(call_ctrl("list", &json!({}))),
        Cmd::Get { id } => print_resp(call_ctrl("get", &json!({"id": id}))),
        Cmd::Pub { id } => print_resp(call_ctrl("pub", &json!({"id": id}))),
        Cmd::AddSsh { pem_path, comment } => {
            let pem = match read_pem(&pem_path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 2;
                }
            };
            print_resp(call_ctrl(
                "add_ssh",
                &json!({"pem": pem, "comment": comment}),
            ))
        }
        Cmd::AddApi {
            service,
            env,
            secret,
        } => {
            let sec = match secret {
                Some(s) => s,
                None => match read_stdin_line("secret: ") {
                    Some(s) => s,
                    None => return 2,
                },
            };
            print_resp(call_ctrl(
                "add_api",
                &json!({"service": service, "env": env, "secret": sec}),
            ))
        }
        Cmd::Rm { id } => print_resp(call_ctrl("rm", &json!({"id": id}))),
        Cmd::Sync { dir } => {
            let (method, target) = match dir {
                SyncDir::Push { target } => ("sync_push", target),
                SyncDir::Pull { target } => ("sync_pull", target),
            };
            print_resp(call_ctrl(method, &json!({"target": target})))
        }
    }
}

fn print_resp(res: Result<Value, String>) -> i32 {
    match res {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
