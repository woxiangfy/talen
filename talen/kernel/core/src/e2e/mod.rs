//! `require_e2e` session negotiation layer (plan sections 4, 6, 7.7).

pub(crate) mod crypto;
pub(crate) mod manager;
pub(crate) mod rpc;
#[cfg(test)]
mod tests;
pub(crate) mod wire;

pub use manager::{E2ePeerAdvertisement, E2eSessionHost, E2eSessionManager};
pub use rpc::E2eSessionRpcHandler;
