use crate::error::{ErrorWrap, NetavarkError, NetavarkResult};
use crate::network::{constants, internal_types, types};
use crate::wrap;
use base16ct::HexDisplay;
use ipnet::IpNet;
use netlink_packet_route::link::{IpVlanMode, LinkMessage, MacVlanMode};
use netlink_packet_route::route::RouteType;
use nix::sched;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::env;
use std::fmt::Display;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::os::unix::prelude::*;
use std::path::Path;
use std::str::FromStr;

use super::netlink;
use crate::network::netlink::{ContainerNs, HostNs, Namespace, Socket};
use crate::network::netlink_route::{LinkID, NetlinkRoute, Route};

use netlink_packet_route::link::LinkAttribute;

pub struct CoreUtils {
    pub networkns: String,
}

pub fn get_netavark_dns_port() -> Result<u16, NetavarkError> {
    match env::var("NETAVARK_DNS_PORT") {
        Ok(port_string) => match port_string.parse() {
            Ok(port) => Ok(port),
            Err(e) => Err(NetavarkError::Message(format!(
                "Invalid NETAVARK_DNS_PORT {port_string}: {e}"
            ))),
        },
        Err(_) => Ok(53),
    }
}

pub fn parse_option<T>(
    opts: &Option<HashMap<String, String>>,
    name: &str,
) -> NetavarkResult<Option<T>>
where
    T: FromStr,
    <T as FromStr>::Err: Display,
{
    let val = match opts.as_ref().and_then(|map| map.get(name)) {
        Some(val) => match val.parse::<T>() {
            Ok(mtu) => mtu,
            Err(err) => {
                return Err(NetavarkError::Message(format!(
                    "unable to parse \"{name}\": {err}"
                )));
            }
        },
        // if no option is set return None
        None => return Ok(None),
    };
    Ok(Some(val))
}

pub fn validate_subnets(subnets: &Option<Vec<types::Subnet>>) -> NetavarkResult<()> {
    for (i, subnet1) in subnets.iter().flatten().enumerate() {
        for subnet2 in subnets.iter().flatten().skip(i + 1) {
            // Check for exact duplicate
            if subnet1.subnet == subnet2.subnet {
                return Err(NetavarkError::msg(format!(
                    "duplicate subnet defined: {}",
                    subnet1.subnet
                )));
            }
            // Check for overlap (one contains the other)
            if subnet1.subnet.contains(&subnet2.subnet.network())
                || subnet2.subnet.contains(&subnet1.subnet.network())
            {
                return Err(NetavarkError::msg(format!(
                    "overlapping subnets: {} and {}",
                    subnet1.subnet, subnet2.subnet
                )));
            }
        }
    }
    Ok(())
}

pub fn get_ipam_addresses<'a>(
    per_network_opts: &'a types::PerNetworkOptions,
    network: &'a types::Network,
) -> NetavarkResult<internal_types::IPAMAddresses> {
    let addresses = match network
        .ipam_options
        .as_ref()
        .and_then(|map| map.get("driver").cloned())
        .as_deref()
    {
        // when option is none default to host local
        Some(constants::IPAM_HOSTLOCAL) | None => {
            // static ip vector
            let mut container_addresses = Vec::new();
            // gateway ip vector
            let mut gateway_addresses = Vec::new();
            // network addresses for response
            let mut net_addresses: Vec<types::NetAddress> = Vec::new();
            // bool for ipv6
            let mut ipv6_enabled = false;

            // nameservers which can be configured for this container
            let mut nameservers: Vec<IpAddr> = Vec::new();

            let static_ips = match per_network_opts.static_ips.as_ref() {
                None => return Err(NetavarkError::msg("no static ips provided")),
                Some(i) => i,
            };

            // check for duplicates and overlaps subnets
            validate_subnets(&network.subnets)?;

            // prepare a vector of static ips with appropriate cidr
            for subnet in network.subnets.iter().flatten() {
                let subnet_mask_cidr = subnet.subnet.prefix_len();
                if let Some(gw) = subnet.gateway {
                    let gw_net = match ipnet::IpNet::new(gw, subnet_mask_cidr) {
                        Ok(dest) => dest,
                        Err(err) => {
                            return Err(NetavarkError::msg(format!(
                                "failed to parse address {gw}/{subnet_mask_cidr}: {err}"
                            )))
                        }
                    };
                    gateway_addresses.push(gw_net);
                    nameservers.push(gw);
                }

                // for dual-stack network.ipv6_enabled could be false do explicit check
                if subnet.subnet.addr().is_ipv6() {
                    ipv6_enabled = true;
                }

                // build up response information - add all static IPs that match this subnet
                for static_ip in static_ips {
                    // check if the static IP belongs to this subnet
                    if subnet.subnet.contains(static_ip) {
                        let container_address =
                            match ipnet::IpNet::new(*static_ip, subnet_mask_cidr) {
                                Ok(i) => i,
                                Err(err) => {
                                    return Err(NetavarkError::msg(format!(
                                    "failed to parse address {static_ip}/{subnet_mask_cidr}: {err}"
                                )))
                                }
                            };
                        // add the IP to the address_vector
                        container_addresses.push(container_address);
                        net_addresses.push(types::NetAddress {
                            gateway: subnet.gateway,
                            ipnet: container_address,
                        });
                    }
                }
            }

            if network.subnets.is_some() && container_addresses.len() != static_ips.len() {
                return Err(NetavarkError::msg(format!(
                    "not all static IPs matched a subnet: expected {}, got {}",
                    static_ips.len(),
                    container_addresses.len()
                )));
            }

            let routes: Vec<Route> = match create_route_list(&network.routes) {
                Ok(r) => r,
                Err(e) => {
                    return Err(e);
                }
            };

            internal_types::IPAMAddresses {
                container_addresses,
                dhcp_enabled: false,
                gateway_addresses,
                routes,
                net_addresses,
                nameservers,
                ipv6_enabled,
            }
        }
        Some(constants::IPAM_NONE) => {
            // no ipam just return empty vectors
            internal_types::IPAMAddresses {
                container_addresses: vec![],
                dhcp_enabled: false,
                gateway_addresses: vec![],
                routes: vec![],
                net_addresses: vec![],
                nameservers: vec![],
                ipv6_enabled: false,
            }
        }
        Some(constants::IPAM_DHCP) => internal_types::IPAMAddresses {
            container_addresses: vec![],
            dhcp_enabled: true,
            gateway_addresses: vec![],
            routes: vec![],
            ipv6_enabled: false,
            net_addresses: vec![],
            nameservers: vec![],
        },
        Some(driver) => {
            return Err(NetavarkError::msg(format!(
                "unsupported ipam driver {driver}"
            )));
        }
    };

    Ok(addresses)
}

impl CoreUtils {
    pub fn encode_address_to_hex(bytes: &[u8]) -> String {
        let address: String = bytes
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<String>>()
            .join(":");

        address
    }

    pub fn decode_address_from_hex(input: &str) -> NetavarkResult<Vec<u8>> {
        let bytes: Result<Vec<u8>, _> = input
            .split([':', '-'])
            .map(|b| u8::from_str_radix(b, 16))
            .collect();

        let result = match bytes {
            Ok(bytes) => {
                if bytes.len() != 6 {
                    return Err(NetavarkError::msg(format!(
                        "invalid mac length for address: {input}"
                    )));
                }
                bytes
            }
            Err(e) => {
                return Err(NetavarkError::msg(format!(
                    "unable to parse mac address {input}: {e}"
                )));
            }
        };

        Ok(result)
    }

    pub fn get_macvlan_mode_from_string(mode: Option<&str>) -> NetavarkResult<MacVlanMode> {
        match mode {
            // default to bridge when unset
            None | Some("") | Some("bridge") => Ok(MacVlanMode::Bridge),
            Some("private") => Ok(MacVlanMode::Private),
            Some("vepa") => Ok(MacVlanMode::Vepa),
            Some("passthru") => Ok(MacVlanMode::Passthrough),
            Some("source") => Ok(MacVlanMode::Source),
            // default to bridge
            Some(name) => Err(NetavarkError::msg(format!(
                "invalid macvlan mode \"{name}\""
            ))),
        }
    }

    pub fn get_ipvlan_mode_from_string(mode: Option<&str>) -> NetavarkResult<IpVlanMode> {
        match mode {
            // default to l2 when unset
            None | Some("") | Some("l2") => Ok(IpVlanMode::L2),
            Some("l3") => Ok(IpVlanMode::L3),
            Some("l3s") => Ok(IpVlanMode::L3S),
            Some(name) => Err(NetavarkError::msg(format!(
                "invalid ipvlan mode \"{name}\""
            ))),
        }
    }

    pub fn create_network_hash(network_name: &str, length: usize) -> String {
        let sha = Sha512::digest(network_name.as_bytes());
        let display = HexDisplay(&sha);
        let mut hash_string = format!("{display:X}");
        hash_string.truncate(length);
        hash_string
    }
}

pub fn join_netns<Fd: AsFd>(fd: Fd) -> NetavarkResult<()> {
    match sched::setns(fd, sched::CloneFlags::CLONE_NEWNET) {
        Ok(_) => Ok(()),
        Err(e) => Err(NetavarkError::wrap(
            "setns",
            NetavarkError::Io(io::Error::from(e)),
        )),
    }
}

/// safe way to join the namespace and join back to the host after the task is done
/// This first arg should be the hostns fd, the second is the container ns fd.
/// The third and last the closure that should be executed in the ns.
#[macro_export]
macro_rules! exec_netns {
    ($host:expr, $netns:expr, $exec:expr) => {{
        join_netns($netns)?;
        let result = $exec;
        join_netns($host)?;
        result
    }};
}

pub struct NamespaceOptions<N: Namespace> {
    /// Note we have to return the File object since the fd is only valid
    /// as long as the File object is valid
    pub file: File,
    pub netlink: Socket<NetlinkRoute, N>,
}

pub fn open_netlink_sockets(
    netns_path: &str,
) -> NetavarkResult<(NamespaceOptions<HostNs>, NamespaceOptions<ContainerNs>)> {
    let netns = open_netlink_socket(netns_path).wrap("open container netns")?;
    let hostns = open_netlink_socket("/proc/self/ns/net").wrap("open host netns")?;

    let host_socket = netlink::Socket::<NetlinkRoute>::new().wrap("host netlink socket")?;
    let netns_sock = exec_netns!(
        hostns.as_fd(),
        netns.as_fd(),
        netlink::Socket::<NetlinkRoute, ContainerNs>::new().wrap("netns netlink socket")
    )?;

    Ok((
        NamespaceOptions {
            file: hostns,
            netlink: host_socket,
        },
        NamespaceOptions {
            file: netns,
            netlink: netns_sock,
        },
    ))
}

/// Open the host netlink socket. Used during teardown when the
/// container network namespace is no longer available.
pub fn open_host_netlink_socket() -> NetavarkResult<NamespaceOptions<HostNs>> {
    let hostns = open_netlink_socket("/proc/self/ns/net").wrap("open host netns")?;
    let host_socket = netlink::Socket::<NetlinkRoute>::new().wrap("host netlink socket")?;
    Ok(NamespaceOptions {
        file: hostns,
        netlink: host_socket,
    })
}

/// Open the container netns netlink socket, given an already-opened host ns.
pub fn open_netns_netlink_socket(
    netns_path: &str,
    hostns: &NamespaceOptions<HostNs>,
) -> NetavarkResult<NamespaceOptions<ContainerNs>> {
    let netns = open_netlink_socket(netns_path).wrap("open container netns")?;
    let netns_sock = exec_netns!(
        hostns.file.as_fd(),
        netns.as_fd(),
        netlink::Socket::<NetlinkRoute, ContainerNs>::new().wrap("netns netlink socket")
    )?;
    Ok(NamespaceOptions {
        file: netns,
        netlink: netns_sock,
    })
}

fn open_netlink_socket(netns_path: &str) -> NetavarkResult<File> {
    wrap!(File::open(netns_path), format!("open {netns_path}"))
}

pub fn add_default_routes(
    sock: &mut Socket<NetlinkRoute, ContainerNs>,
    gws: &[ipnet::IpNet],
    metric: Option<u32>,
) -> NetavarkResult<()> {
    let mut ipv4 = false;
    let mut ipv6 = false;
    for addr in gws {
        let route = match addr {
            ipnet::IpNet::V4(v4) => {
                if ipv4 {
                    continue;
                }
                ipv4 = true;

                Route::Ipv4 {
                    dest: ipnet::Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 0)?,
                    gw: Some(v4.addr()),
                    metric,
                    route_type: RouteType::Unicast,
                }
            }
            ipnet::IpNet::V6(v6) => {
                if ipv6 {
                    continue;
                }
                ipv6 = true;

                Route::Ipv6 {
                    dest: ipnet::Ipv6Net::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 0)?,
                    gw: Some(v6.addr()),
                    metric,
                    route_type: RouteType::Unicast,
                }
            }
        };
        sock.add_route(&route)
            .wrap(format!("add default route {}", route))?;
    }
    Ok(())
}

fn parse_route_type(route_type: &Option<String>) -> NetavarkResult<RouteType> {
    match route_type.as_deref() {
        None | Some("") | Some("unicast") => Ok(RouteType::Unicast),
        Some("blackhole") => Ok(RouteType::BlackHole),
        Some("unreachable") => Ok(RouteType::Unreachable),
        Some("prohibit") => Ok(RouteType::Prohibit),
        Some(name) => Err(NetavarkError::msg(format!("invalid route type \"{name}\""))),
    }
}

fn route_type_requires_gateway(rt: RouteType) -> bool {
    matches!(rt, RouteType::Unicast)
}

pub fn create_route_list(routes: &Option<Vec<types::Route>>) -> NetavarkResult<Vec<Route>> {
    match routes {
        Some(rs) => rs
            .iter()
            .map(|r| {
                let gw = r.gateway;
                let dst = r.destination;
                let mtr = r.metric;
                let rt = parse_route_type(&r.route_type)?;

                if route_type_requires_gateway(rt) && gw.is_none() {
                    return Err(NetavarkError::msg(format!(
                        "route {dst} requires a gateway for type unicast"
                    )));
                }
                if !route_type_requires_gateway(rt) && gw.is_some() {
                    return Err(NetavarkError::msg(format!(
                        "route {dst} must not have a gateway for type {rt:?}"
                    )));
                }

                match (gw, dst) {
                    (Some(IpAddr::V4(gw4)), IpNet::V4(dst4)) => Ok(Route::Ipv4 {
                        dest: dst4,
                        gw: Some(gw4),
                        metric: mtr,
                        route_type: rt,
                    }),
                    (Some(IpAddr::V6(gw6)), IpNet::V6(dst6)) => Ok(Route::Ipv6 {
                        dest: dst6,
                        gw: Some(gw6),
                        metric: mtr,
                        route_type: rt,
                    }),
                    (Some(IpAddr::V4(gw4)), IpNet::V6(dst6)) => Err(NetavarkError::Message(
                        format!("route with ipv6 destination and ipv4 gateway ({dst6} via {gw4})"),
                    )),
                    (Some(IpAddr::V6(gw6)), IpNet::V4(dst4)) => Err(NetavarkError::Message(
                        format!("route with ipv4 destination and ipv6 gateway ({dst4} via {gw6})"),
                    )),
                    (None, IpNet::V4(dst4)) => Ok(Route::Ipv4 {
                        dest: dst4,
                        gw: None,
                        metric: mtr,
                        route_type: rt,
                    }),
                    (None, IpNet::V6(dst6)) => Ok(Route::Ipv6 {
                        dest: dst6,
                        gw: None,
                        metric: mtr,
                        route_type: rt,
                    }),
                }
            })
            .collect(),
        None => Ok(vec![]),
    }
}

pub fn get_mac_address(v: Vec<LinkAttribute>) -> NetavarkResult<String> {
    for nla in v.into_iter() {
        if let LinkAttribute::Address(ref addr) = nla {
            return Ok(CoreUtils::encode_address_to_hex(addr));
        }
    }
    Err(NetavarkError::msg(
        "failed to get the the container mac address",
    ))
}

/// check if systemd is booted, see sd_booted(3)
pub fn is_using_systemd() -> bool {
    Path::new("/run/systemd/system").exists()
}

/// Returns the *first* interface with a default route or an error if no default route interface exists.
/// If no table is given we lokup in the main routing table otherwise use the given table id.
pub fn get_default_route_interface(
    host: &mut Socket<NetlinkRoute>,
    table: Option<u32>,
) -> NetavarkResult<LinkMessage> {
    let routes = host.dump_routes(table).wrap("dump routes")?;

    for route in routes {
        let mut dest = false;
        let mut out_if = 0;
        for nla in route.attributes {
            if let netlink_packet_route::route::RouteAttribute::Destination(_) = nla {
                dest = true;
            }
            if let netlink_packet_route::route::RouteAttribute::Oif(oif) = nla {
                out_if = oif;
            }
        }

        // if there is no dest we have a default route
        // return the output interface for this route
        if !dest && out_if > 0 {
            return host.get_link(LinkID::ID(out_if));
        }
    }
    Err(NetavarkError::msg("failed to get default route interface"))
}

pub fn get_mtu_from_iface_attributes(attributes: &[LinkAttribute]) -> NetavarkResult<u32> {
    for nla in attributes.iter() {
        if let LinkAttribute::Mtu(mtu) = nla {
            return Ok(*mtu);
        }
    }
    // It should be impossible that the interface has no MTU set, so return an error in such case.
    Err(NetavarkError::msg(
        "no MTU attribute in netlink message, possible kernel issue",
    ))
}

/// Parse an interface name in the form `parent[.vlan_id]`, e.g. `eth0.50`. Returns the parent
/// name and the optional VLAN ID, validating that the ID is in the range 1..=4094.
pub fn parse_vlan_interface(iface_name: &str) -> NetavarkResult<(&str, Option<u16>)> {
    let Some((parent, vid)) = iface_name.split_once('.') else {
        return Ok((iface_name, None));
    };

    let err = || {
        NetavarkError::msg(format!(
            "VLAN ID must be a number between 1 and 4094, received: {vid}"
        ))
    };

    let vid = vid.parse::<u16>().map_err(|_| err())?;
    if !(1..=4094).contains(&vid) {
        return Err(err());
    }
    Ok((parent, Some(vid)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestCase {
        name: &'static str,
        subnets: Option<Vec<(&'static str, &'static str)>>,
        should_pass: bool,
        expected_error: Option<&'static str>,
    }

    #[test]
    fn test_validate_subnets() {
        let test_cases = vec![
            TestCase {
                name: "empty subnets",
                subnets: None,
                should_pass: true,
                expected_error: None,
            },
            TestCase {
                name: "single subnet",
                subnets: Some(vec![("10.0.0.0/24", "10.0.0.1")]),
                should_pass: true,
                expected_error: None,
            },
            TestCase {
                name: "two non-overlapping subnets",
                subnets: Some(vec![
                    ("10.0.0.0/24", "10.0.0.1"),
                    ("10.0.1.0/24", "10.0.1.1"),
                ]),
                should_pass: true,
                expected_error: None,
            },
            TestCase {
                name: "ipv4 and ipv6 subnets",
                subnets: Some(vec![("10.0.0.0/24", "10.0.0.1"), ("fd00::/64", "fd00::1")]),
                should_pass: true,
                expected_error: None,
            },
            TestCase {
                name: "duplicate subnets",
                subnets: Some(vec![
                    ("10.0.0.0/24", "10.0.0.1"),
                    ("10.0.0.0/24", "10.0.0.1"),
                ]),
                should_pass: false,
                expected_error: Some("duplicate subnet"),
            },
            TestCase {
                name: "overlapping subnets",
                subnets: Some(vec![
                    ("10.0.0.0/16", "10.0.0.1"),
                    ("10.0.1.0/24", "10.0.1.1"),
                ]),
                should_pass: false,
                expected_error: Some("overlapping subnets"),
            },
            TestCase {
                name: "ipv6 overlapping subnets",
                subnets: Some(vec![
                    ("fd00::/48", "fd00::1"),
                    ("fd00:0:0:1::/64", "fd00:0:0:1::1"),
                ]),
                should_pass: false,
                expected_error: Some("overlapping subnets"),
            },
            TestCase {
                name: "ipv6 duplicate subnets",
                subnets: Some(vec![("fd00::/48", "fd00::1"), ("fd00::/48", "fd00::1")]),
                should_pass: false,
                expected_error: Some("duplicate subnet"),
            },
            TestCase {
                name: "single ipv6 subnet",
                subnets: Some(vec![("fd00::/48", "fd00::1")]),
                should_pass: true,
                expected_error: None,
            },
            TestCase {
                name: "two non-overlapping ipv6 subnets",
                subnets: Some(vec![
                    ("fd00:0:0:1::/64", "fd00:0:0:1::1"),
                    ("fd00:0:0:2::/64", "fd00:0:0:2::1"),
                ]),
                should_pass: true,
                expected_error: None,
            },
        ];

        for tc in test_cases {
            let subnets: Option<Vec<_>> = tc.subnets.as_ref().map(|subnet_strs| {
                subnet_strs
                    .iter()
                    .map(|(subnet_str, gw_str)| types::Subnet {
                        subnet: subnet_str.parse().unwrap(),
                        gateway: Some(gw_str.parse().unwrap()),
                        lease_range: None,
                    })
                    .collect()
            });

            let result = validate_subnets(&subnets);

            if tc.should_pass {
                assert!(
                    result.is_ok(),
                    "Test case '{}' should pass but failed with: {:?}",
                    tc.name,
                    result.err()
                );
            } else {
                assert!(
                    result.is_err(),
                    "Test case '{}' should fail but passed",
                    tc.name
                );
                if let Some(expected_msg) = tc.expected_error {
                    assert!(
                        result.unwrap_err().to_string().contains(expected_msg),
                        "Test case '{}' error message doesn't contain '{}'",
                        tc.name,
                        expected_msg
                    );
                }
            }
        }
    }

    #[test]
    fn test_create_network_hash() {
        let hex = CoreUtils::create_network_hash("testnet", 13);
        assert_eq!(hex, "C5964C6794A11");
        let hex = CoreUtils::create_network_hash("net1", 20);
        assert_eq!(hex, "8E48F37D5DE60467E164");
    }

    #[test]
    fn test_parse_vlanif_simple() {
        let (parent, vid) = parse_vlan_interface("dummy0").unwrap();
        assert_eq!(parent, "dummy0");
        assert_eq!(vid, None);
    }

    #[test]
    fn test_parse_vlanif_with_id() {
        let (parent, vid) = parse_vlan_interface("dummy0.50").unwrap();
        assert_eq!(parent, "dummy0");
        assert_eq!(vid, Some(50));
    }

    #[test]
    fn test_parse_vlanif_invalid_id() {
        let result = parse_vlan_interface("dummy0.foo");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_vlanif_id_boundaries() {
        assert_eq!(
            parse_vlan_interface("dummy0.1").unwrap(),
            ("dummy0", Some(1))
        );
        assert_eq!(
            parse_vlan_interface("dummy0.4094").unwrap(),
            ("dummy0", Some(4094))
        );
        assert!(parse_vlan_interface("dummy0.0").is_err());
        assert!(parse_vlan_interface("dummy0.4095").is_err());
    }
}
