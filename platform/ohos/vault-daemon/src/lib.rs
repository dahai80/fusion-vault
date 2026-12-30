//! In-process daemon entry for OHOS. The app's SELinux domain denies execv of
//! app-shipped binaries (same finding as fusion-gateway-shell), so the daemon
//! is loaded as a cdylib via dlopen and runs the agent on its own thread.

use std::ffi::{c_char, CStr};
use std::sync::atomic::{AtomicI32, Ordering};

use vault_agent::state::DEFAULT_IDLE_LOCK_SECS;

static RUNNING: AtomicI32 = AtomicI32::new(0);

/// Start the daemon serving ssh-agent + ctrl sockets under
/// `<home>/.fusion-vault/`. Returns 0 on success, 1 if already running.
/// # Safety
/// `home` must be a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn vault_start(home: *const c_char) -> i32 {
    if RUNNING.load(Ordering::SeqCst) == 1 {
        tracing::info!("vault_start: daemon already running");
        return 1;
    }
    if home.is_null() {
        return 2;
    }
    let home = unsafe { CStr::from_ptr(home) }
        .to_string_lossy()
        .into_owned();
    std::env::set_var("FUSION_VAULT_HOME", &home);
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    tracing::info!("vault daemon starting, home={home}");

    std::thread::spawn(move || {
        RUNNING.store(1, Ordering::SeqCst);
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!("tokio runtime build failed: {e}");
                return;
            }
        };
        let res = rt.block_on(vault_cli::run_serve(
            vault_store::default_socket_path(),
            vault_store::default_ctrl_path(),
            DEFAULT_IDLE_LOCK_SECS,
        ));
        if let Err(e) = res {
            tracing::error!("daemon serve error: {e}");
        }
        RUNNING.store(0, Ordering::SeqCst);
    });
    0
}

/// 1 while the daemon thread is alive.
#[no_mangle]
pub extern "C" fn vault_running() -> i32 {
    RUNNING.load(Ordering::SeqCst)
}
