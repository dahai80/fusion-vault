//! fusion-vault agent: SSH-Agent protocol server + JSON-RPC control channel.

pub mod agent;
pub mod ctrl;
pub mod state;
pub mod sync;

pub use state::{AgentState, LockState};
