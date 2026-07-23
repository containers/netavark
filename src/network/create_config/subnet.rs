use crate::error::{NetavarkError, NetavarkResult};
use crate::network::types::{Subnet, SubnetPool};
use ipnet::{IpNet, Ipv6Net};
use rand::random;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Check if a network intersects with any of the used networks.
pub fn network_intersects_with_networks(network: &IpNet, used_networks: &[IpNet]) -> bool {
    used_networks
        .iter()
        .any(|used_net| match (network, used_net) {
            (IpNet::V4(net_v4), IpNet::V4(used_v4)) => {
                net_v4.contains(&used_v4.network()) || used_v4.contains(&net_v4.network())
            }
            (IpNet::V6(net_v6), IpNet::V6(used_v6)) => {
                net_v6.contains(&used_v6.network()) || used_v6.contains(&net_v6.network())
            }
            _ => false,
        })
}

/// Get the next subnet by incrementing the network address by the subnet size.
fn next_subnet(network: &IpNet) -> NetavarkResult<IpNet> {
    let overflow = || NetavarkError::msg("Subnet address overflow");
    let next_ip = match network {
        IpNet::V4(net) => {
            let subnet_size = 1u32
                .checked_shl(32 - u32::from(net.prefix_len()))
                .ok_or_else(overflow)?;
            let next_addr = u32::from(net.network())
                .checked_add(subnet_size)
                .ok_or_else(overflow)?;
            IpAddr::V4(Ipv4Addr::from(next_addr))
        }
        IpNet::V6(net) => {
            let subnet_size = 1u128
                .checked_shl(128 - u32::from(net.prefix_len()))
                .ok_or_else(overflow)?;
            let next_addr = u128::from(net.network())
                .checked_add(subnet_size)
                .ok_or_else(overflow)?;
            IpAddr::V6(Ipv6Addr::from(next_addr))
        }
    };

    // Create new network with same prefix length
    IpNet::new(next_ip, network.prefix_len())
        .map_err(|e| NetavarkError::msg(format!("Failed to create next subnet: {}", e)))
}

/// Upper bound of subnets checked per IPv6 pool: fd00::/8 split into /64
/// subnets has 2^56 candidates, a scan through used ones must end somewhere.
/// IPv4 pools are small enough to be scanned completely.
const MAX_IPV6_POOL_ITERATIONS: usize = 10000;

/// Get a free subnet of one address family (IPv6 if `ipv6`, else IPv4) from
/// the subnet pools of that family, allocated sequentially from the start of
/// each pool.
fn get_free_network_subnet_from_pools(
    used_networks: &[IpNet],
    subnet_pools: &[SubnetPool],
    check_used: bool,
    ipv6: bool,
) -> NetavarkResult<Subnet> {
    let family = if ipv6 { "IPv6 " } else { "" };
    let max_iterations = if ipv6 {
        MAX_IPV6_POOL_ITERATIONS
    } else {
        usize::MAX
    };
    let mut last_error: Option<NetavarkError> = None;

    for pool in subnet_pools {
        if matches!(pool.base, IpNet::V6(_)) != ipv6 {
            continue;
        }

        // Create initial network starting from pool base with pool.size as prefix length
        // Make sure to use the network address of the pool base to prevent overwriting
        let mut network = match IpNet::new(pool.base.network(), pool.size as u8) {
            Ok(net) => net,
            Err(e) => {
                last_error = Some(NetavarkError::msg(format!(
                    "Failed to create {family}network from pool: {e}"
                )));
                continue;
            }
        };

        for iteration in 0.. {
            if iteration >= max_iterations {
                last_error = Some(NetavarkError::msg(format!(
                    "exceeded maximum iterations searching for free {family}subnet in pool"
                )));
                break;
            }

            if !pool.base.contains(&network.network()) {
                break;
            }

            // If check_used is true, only return if the network doesn't intersect with used networks
            if !(check_used && network_intersects_with_networks(&network, used_networks)) {
                return Ok(Subnet {
                    gateway: None,
                    lease_range: None,
                    subnet: network,
                });
            }

            match next_subnet(&network) {
                Ok(next) => network = next,
                Err(e) => {
                    last_error = Some(e);
                    break;
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        NetavarkError::msg(format!(
            "could not find free {family}subnet from subnet pools"
        ))
    }))
}

/// Get a free IPv4 network subnet from subnet pools.
pub fn get_free_ipv4_network_subnet(
    used_networks: &[IpNet],
    subnet_pools: &[SubnetPool],
    check_used: bool,
) -> NetavarkResult<Subnet> {
    get_free_network_subnet_from_pools(used_networks, subnet_pools, check_used, false)
}

/// Get a free IPv6 network subnet from subnet pools.
pub fn get_free_ipv6_network_subnet_from_pools(
    used_networks: &[IpNet],
    subnet_pools: &[SubnetPool],
    check_used: bool,
) -> NetavarkResult<Subnet> {
    get_free_network_subnet_from_pools(used_networks, subnet_pools, check_used, true)
}

// returns a random internal ipv6 subnet as described in RFC3879.
fn get_random_ipv6_subnet() -> NetavarkResult<Ipv6Net> {
    // RFC4193: fd00::/8 prefix
    // Generate random bytes for Global ID (40 bits) and Subnet ID (16 bits)
    // For a /64 subnet, we randomize bytes 1-7 (56 bits total)
    let mut octets = [0u8; 16];
    octets[0] = 0xfd; // fd00::/8 prefix

    for octet in octets.iter_mut().take(8).skip(1) {
        *octet = random::<u8>(); // Use * to assign the value directly to the reference
    }

    let addr = Ipv6Addr::from(octets);
    Ipv6Net::new(addr, 64)
        .map_err(|e| NetavarkError::msg(format!("Failed to create random IPv6 subnet: {}", e)))
}

// generates random IPv6 subnets and finds the first available subnet
pub fn get_free_ipv6_network_subnet(used_networks: &[IpNet]) -> NetavarkResult<Subnet> {
    const MAX_ATTEMPTS: usize = 10000;

    for _ in 0..MAX_ATTEMPTS {
        // RFC4193: Choose the ipv6 subnet random and NOT sequentially.
        let network = get_random_ipv6_subnet()?;

        if !network_intersects_with_networks(&IpNet::V6(network), used_networks) {
            return Ok(Subnet {
                gateway: None,
                lease_range: None,
                subnet: IpNet::V6(network),
            });
        }
    }

    Err(NetavarkError::msg("failed to get random ipv6 subnet"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv4Net;

    fn pool(base: &str, size: u32) -> SubnetPool {
        SubnetPool {
            base: base.parse().unwrap(),
            size,
        }
    }

    #[test]
    fn test_next_subnet() {
        let net: IpNet = "10.89.0.0/24".parse().unwrap();
        assert_eq!(
            next_subnet(&net).unwrap(),
            "10.89.1.0/24".parse::<IpNet>().unwrap()
        );
        let net: IpNet = "fd00::/64".parse().unwrap();
        assert_eq!(
            next_subnet(&net).unwrap(),
            "fd00:0:0:1::/64".parse::<IpNet>().unwrap()
        );
    }

    #[test]
    fn test_next_subnet_overflow() {
        assert!(next_subnet(&"255.255.255.0/24".parse().unwrap()).is_err());
        assert!(next_subnet(&"ffff:ffff:ffff:ffff::/64".parse().unwrap()).is_err());
    }

    #[test]
    fn test_ipv4_pool_skip_used_subnets() {
        let used: Vec<IpNet> = vec!["10.89.0.0/24".parse().unwrap()];
        let pools = vec![pool("fd00::/8", 64), pool("10.89.0.0/16", 24)];
        let result = get_free_ipv4_network_subnet(&used, &pools, true).unwrap();
        assert_eq!(result.subnet, "10.89.1.0/24".parse::<IpNet>().unwrap());
    }

    #[test]
    fn test_ipv4_pool_has_no_iteration_limit() {
        // more used subnets than the IPv6 limit: an IPv4 pool is scanned completely
        let used: Vec<IpNet> = (0u32..MAX_IPV6_POOL_ITERATIONS as u32)
            .map(|i| IpNet::V4(Ipv4Net::new(Ipv4Addr::from(0x0a00_0000 + (i << 8)), 24).unwrap()))
            .collect();
        let pools = vec![pool("10.0.0.0/8", 24)];
        let result = get_free_ipv4_network_subnet(&used, &pools, true).unwrap();
        assert_eq!(result.subnet, "10.39.16.0/24".parse::<IpNet>().unwrap());
    }

    #[test]
    fn test_ipv6_pool_allocate_from_single_pool() {
        let pools = vec![pool("fd00::/8", 64)];
        let result = get_free_ipv6_network_subnet_from_pools(&[], &pools, true).unwrap();
        assert_eq!(result.subnet, "fd00::/64".parse::<IpNet>().unwrap());
    }

    #[test]
    fn test_ipv6_pool_skip_used_subnets() {
        let used: Vec<IpNet> = vec!["fd00::/64".parse().unwrap()];
        let pools = vec![pool("fd00::/8", 64)];
        let result = get_free_ipv6_network_subnet_from_pools(&used, &pools, true).unwrap();
        assert_eq!(result.subnet, "fd00:0:0:1::/64".parse::<IpNet>().unwrap());
    }

    #[test]
    fn test_ipv6_pool_fall_through_to_second_pool() {
        let used: Vec<IpNet> = vec!["fd10::/48".parse().unwrap()];
        let pools = vec![pool("fd10::/48", 64), pool("fd20::/48", 64)];
        let result = get_free_ipv6_network_subnet_from_pools(&used, &pools, true).unwrap();
        assert_eq!(result.subnet, "fd20::/64".parse::<IpNet>().unwrap());
    }

    #[test]
    fn test_ipv6_pool_skips_ipv4_entries() {
        let pools = vec![pool("10.89.0.0/16", 24), pool("fd00::/8", 64)];
        let result = get_free_ipv6_network_subnet_from_pools(&[], &pools, true).unwrap();
        assert_eq!(result.subnet, "fd00::/64".parse::<IpNet>().unwrap());
    }

    #[test]
    fn test_ipv6_pool_no_pools_returns_error() {
        let result = get_free_ipv6_network_subnet_from_pools(&[], &[], true);
        assert!(result.is_err());
    }

    #[test]
    fn test_ipv6_pool_max_iterations() {
        // Use a huge pool (fd00::/8 with /64 subnets = 2^56 candidates) with all
        // first 10000 subnets marked as used, forcing the iteration limit to trigger.
        let used: Vec<IpNet> = (0u64..10000)
            .map(|i| {
                let addr =
                    0xfd00_0000_0000_0000_0000_0000_0000_0000u128 + (i as u128 * (1u128 << 64));
                let ip = Ipv6Addr::from(addr);
                IpNet::V6(Ipv6Net::new(ip, 64).unwrap())
            })
            .collect();
        let pools = vec![pool("fd00::/8", 64)];
        let result = get_free_ipv6_network_subnet_from_pools(&used, &pools, true);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("maximum iterations"),);
    }

    #[test]
    fn test_network_intersects() {
        let net: IpNet = "10.89.0.0/24".parse().unwrap();
        let used: Vec<IpNet> = vec!["10.89.0.0/16".parse().unwrap()];
        assert!(network_intersects_with_networks(&net, &used));
    }

    #[test]
    fn test_network_does_not_intersect() {
        let net: IpNet = "10.90.0.0/24".parse().unwrap();
        let used: Vec<IpNet> = vec!["10.89.0.0/24".parse().unwrap()];
        assert!(!network_intersects_with_networks(&net, &used));
    }

    #[test]
    fn test_ipv6_random_subnet_is_ula() {
        let result = get_free_ipv6_network_subnet(&[]).unwrap();
        if let IpNet::V6(v6) = result.subnet {
            assert_eq!(v6.addr().octets()[0], 0xfd);
            assert_eq!(v6.prefix_len(), 64);
        } else {
            panic!("expected IPv6 subnet");
        }
    }
}
