pub mod api;
#[cfg(feature = "management")]
pub mod logger;
#[cfg(feature = "management")]
pub use talen_core::management::remote_client;

#[cfg(feature = "management")]
pub type ApiRpcServer<T> = self::api::ApiRpcServer<T>;
pub type ReadOnlyApiRpcServer<T> = self::api::ReadOnlyApiRpcServer<T>;
