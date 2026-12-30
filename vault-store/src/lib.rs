//! Local persistence for fusion-vault: encrypted vault file on disk.

pub mod file;

pub use file::{
    backup_vault, base_dir, default_ctrl_path, default_socket_path, default_vault_path, load_vault,
    save_vault, set_private_perms,
};
