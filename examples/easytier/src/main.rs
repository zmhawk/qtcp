//! An external EasyTier node with direct, in-process qtcp peer transports.
//! The standalone example deliberately does not patch EasyTier's URL
//! registry or replace its other TCP sockets.
#![allow(dead_code)]

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("qtcp-easytier requires Linux (CAP_NET_RAW and CAP_NET_ADMIN)");
    std::process::exit(1);
}

// Reuse the existing hosted reactor and its configuration/firewall helpers.
// These modules remain example-local, so the library's dependencies and
// normal tunnel binary do not acquire EasyTier.
#[cfg(target_os = "linux")]
#[path = "../../tunnel/config.rs"]
mod config;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/firewall.rs"]
mod firewall;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/network_namespace.rs"]
mod network_namespace;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/http2.rs"]
mod http2;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/permissions.rs"]
mod permissions;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/qtcp_stream.rs"]
mod qtcp_stream;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/reverse.rs"]
mod reverse;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/services.rs"]
mod services;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/socks5.rs"]
mod socks5;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/tls_config.rs"]
mod tls_config;
#[cfg(target_os = "linux")]
#[path = "../../tunnel/tuning.rs"]
mod tuning;

#[cfg(target_os = "linux")]
mod node;
#[cfg(target_os = "linux")]
mod punch;

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    node::run().await
}
