pub mod create_config;
pub mod types;
pub mod validation;
use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufReader},
};

use crate::{
    error::{NetavarkError, NetavarkResult},
    wrap,
};
pub mod bridge;
pub mod constants;
pub mod core_utils;
#[cfg(target_os = "linux")]
mod dhcp;
#[cfg(not(target_os = "linux"))]
mod dhcp {
    use super::driver::DriverInfo;
    use crate::error::{NetavarkError, NetavarkResult};
    use crate::network::netlink::Socket;
    use crate::network::netlink_route::NetlinkRoute;
    use crate::network::types::NetAddress;
    use std::net::IpAddr;

    pub type DhcpLeaseInfo = (Vec<NetAddress>, Option<Vec<IpAddr>>, Option<Vec<String>>);

    #[allow(clippy::too_many_arguments)]
    pub fn get_dhcp_lease(
        _host_network_interface: &str,
        _container_network_interface: &str,
        _ns_path: &str,
        _container_macvlan_mac: &str,
        _container_hostname: &str,
        _container_id: &str,
        _no_default_route: bool,
    ) -> NetavarkResult<DhcpLeaseInfo> {
        Err(NetavarkError::msg(
            "dhcp ipam driver is only supported on Linux",
        ))
    }

    pub fn dhcp_teardown(
        _info: &DriverInfo,
        _sock: &mut Socket<NetlinkRoute>,
    ) -> NetavarkResult<()> {
        Ok(())
    }
}
pub mod driver;
pub mod internal_types;

pub mod netlink;
pub mod netlink_netfilter;
pub mod netlink_route;

pub mod plugin;
pub mod sysctl;
pub mod vlan;

impl types::NetworkOptions {
    pub fn load(path: Option<OsString>) -> NetavarkResult<types::NetworkOptions> {
        wrap!(Self::load_inner(path), "failed to load network options")
    }

    fn load_inner(path: Option<OsString>) -> Result<types::NetworkOptions, io::Error> {
        let opts = match path {
            Some(path) => serde_json::from_reader(BufReader::new(File::open(path)?)),
            None => serde_json::from_reader(io::stdin()),
        }?;
        Ok(opts)
    }
}
