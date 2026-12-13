pub use talen_proto::api;
#[cfg(feature = "web-client")]
pub use talen_proto::web;
pub use talen_proto::{
    ALL_DESCRIPTOR_BYTES, acl, common, core_config, core_peer, error, peer_rpc, rpc_types,
};

#[cfg(feature = "magic-dns")]
pub use talen_proto::magic_dns;

#[cfg(test)]
pub mod tests;

pub mod rpc;
pub mod utils;
