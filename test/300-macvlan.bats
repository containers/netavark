#!/usr/bin/env bats   -*- bats -*-
#
# macvlan driver test
#

load helpers

function setup() {
    basic_setup

    # create a extra interface which we can use to connect the macvlan to
    run_in_host_netns ip link add dummy0 type dummy
}

@test "simple macvlan setup" {
    run_netavark --file ${TESTSDIR}/testfiles/macvlan.json setup $(get_container_netns_path)
    result="$output"

    mac=$(jq -r '.podman.interfaces.eth0.mac_address' <<< "$result" )
    # check that interface exists
    run_in_container_netns ip -j --details link show eth0
    link_info="$output"
    assert_json "$link_info" ".[].address" "=="  "$mac" "MAC matches container mac"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "Container interface is up"
    assert_json "$link_info" ".[].linkinfo.info_kind" "==" "macvlan" "Container interface is a macvlan device"

    ipaddr="10.88.0.2/16"
    run_in_container_netns ip addr show eth0
    assert "$output" "=~" "$ipaddr" "IP address matches container address"
    assert_json "$result" ".podman.interfaces.eth0.subnets[0].ipnet" "==" "$ipaddr" "Result contains correct IP address"

    # check gateway assignment
    run_in_container_netns ip r
    assert "$output" "=~" "default via 10.88.0.1" "gateway must be there in default route"
    assert_json "$result" ".podman.interfaces.eth0.subnets[0].gateway" == "10.88.0.1" "Result contains gateway address"

    run_in_container_netns ip -j route list match 0.0.0.0
    default_route="$output"
    assert_json "$default_route" '.[0].dst' == "default" "Default route was selected"
    assert_json "$default_route" '.[0].metric' == "99" "Default macvlan metric was chosen"

    run_in_container_netns cat /proc/sys/net/ipv6/conf/eth0/autoconf
    assert "0" "autoconf is disabled"

    run_netavark --file ${TESTSDIR}/testfiles/macvlan.json teardown $(get_container_netns_path)
    assert "" "no errors"
}

@test "macvlan setup with static routes" {
    # add second interface and routes through that interface to test proper teardown
    run_in_container_netns ip link add type dummy
    run_in_container_netns ip a add 10.91.0.10/24 dev dummy0
    run_in_container_netns ip link set dummy0 up

    run_netavark --file ${TESTSDIR}/testfiles/macvlan-staticroutes.json setup $(get_container_netns_path)

    # check static routes
    run_in_container_netns ip r
    assert "$output" "=~" "10.89.0.0/24 via 10.88.0.2" "static route not set"
    assert "$output" "=~" "10.90.0.0/24 via 10.88.0.3" "static route not set"
    assert "$output" "=~" "10.92.0.0/24 via 10.91.0.1" "static route not set"
    run_in_container_netns ip -6 r
    assert "$output" "=~" "fd:2f2f::/64 via fd:1f1f::20" "static route not set"

    run_netavark --file ${TESTSDIR}/testfiles/macvlan-staticroutes.json teardown $(get_container_netns_path)
    assert "" "no errors"

    # check static routes get removed
    run_in_container_netns ip r
    assert "$output" "!~" "10.89.0.0/24 via 10.88.0.2" "static route not removed"
    assert "$output" "!~" "10.90.0.0/24 via 10.88.0.3" "static route not removed"
    assert "$output" "!~" "10.92.0.0/24 via 10.91.0.1" "static route not removed"
    run_in_container_netns ip -6 r
    assert "$output" "!~" "fd:2f2f::/64 via fd:1f1f::20" "static route not removed"

    run_in_container_netns ip link delete dummy0
}

@test "macvlan setup no default route" {
    run_netavark --file ${TESTSDIR}/testfiles/macvlan-nodefaultroute.json setup $(get_container_netns_path)

    run_in_container_netns ip r
    assert "$output" "!~" "default" "default route exists"

    run_in_container_netns ip -6 r
    assert "$output" "!~" "default" "default route exists"

    run_netavark --file ${TESTSDIR}/testfiles/macvlan-nodefaultroute.json teardown $(get_container_netns_path)
    assert "" "no errors"
}

@test "macvlan setup internal" {
    run_netavark --file ${TESTSDIR}/testfiles/macvlan-internal.json setup $(get_container_netns_path)
    result="$output"

    mac=$(jq -r '.podman.interfaces.eth0.mac_address' <<< "$result" )
    # check that interface exists
    run_in_container_netns ip -j --details link show eth0
    link_info="$output"
    assert_json "$link_info" ".[].address" "=="  "$mac" "MAC matches container mac"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "Container interface is up"
    assert_json "$link_info" ".[].linkinfo.info_kind" "==" "macvlan" "Container interface is a macvlan device"

    ipaddr="10.88.0.2/16"
    run_in_container_netns ip addr show eth0
    assert "$output" "=~" "$ipaddr" "IP address matches container address"
    assert_json "$result" ".podman.interfaces.eth0.subnets[0].ipnet" "==" "$ipaddr" "Result contains correct IP address"

    # internal macvlan must not contain
    run_in_container_netns ip r
    assert "$output" !~ 'default' "macvlan must not contain default gateway in route at all"
}

@test "macvlan setup with mtu" {
    run_netavark --file ${TESTSDIR}/testfiles/macvlan-mtu.json setup $(get_container_netns_path)
    result="$output"

    mac=$(jq -r '.podman.interfaces.eth0.mac_address' <<< "$result" )
    # check that interface exists
    run_in_container_netns ip -j --details link show eth0
    link_info="$output"
    assert_json "$link_info" ".[].mtu" "=="  "1400" "MTU matches configured MTU"
    assert_json "$link_info" ".[].address" "=="  "$mac" "MAC matches container mac"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "Container interface is up"
    assert_json "$link_info" ".[].linkinfo.info_kind" "==" "macvlan" "Container interface is a macvlan device"

    ipaddr="10.88.0.2"
    run_in_container_netns ip -j addr show eth0
    link_info="$output"
    assert_json "$link_info" ".[].addr_info[0].local" "==" "$ipaddr" "IP address matches container address"
    assert_json "$link_info" ".[].addr_info[0].prefixlen" "==" "16" "IP prefix matches container subnet"
    assert_json "$result" ".podman.interfaces.eth0.subnets[0].ipnet" "==" "$ipaddr/16" "Result contains correct IP address"
}

@test "macvlan setup sub-interface" {
    # parent interface must be up before we can create sub-interface on it
    run_in_host_netns ip link set dummy0 up

    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" setup "$(get_container_netns_path)"
    result="$output"

    # check that sub-interface exists on host and has VLAN ID
    run_in_host_netns ip -j --details link show dummy0.50
    addr_info="$output"
    assert_json "$addr_info" ".[].link" "==" "dummy0" "parent interface matches"
    assert_json "$addr_info" ".[].linkinfo.info_kind" "==" "vlan" "sub-interface is a VLAN device"
    assert_json "$addr_info" ".[].linkinfo.info_data.protocol" "==" "802.1Q" "sub-interface is tagged VLAN device"
    assert_json "$addr_info" ".[].linkinfo.info_data.id" "==" "50" "sub-interface created with correct VLAN ID"
    assert_json "$addr_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "sub-interface is up"

    mac=$(jq -r '.macvlansubinterface.interfaces.eth0.mac_address' <<< "$result" )

    # check that interface exists
    run_in_container_netns ip -j --details link show eth0
    addr_info="$output"
    assert_json "$addr_info" ".[].address" "=="  "$mac" "sub-interface MAC matches container mac"
    assert_json "$addr_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "Container interface is up"
    assert_json "$addr_info" ".[].linkinfo.info_kind" "==" "macvlan" "Container interface is a macvlan device"

    ipaddr="10.0.50.2"
    run_in_container_netns ip -j addr show eth0
    addr_info="$output"
    assert_json "$addr_info" ".[].addr_info[0].local" "==" "$ipaddr" "IP address matches container address"
    assert_json "$addr_info" ".[].addr_info[0].prefixlen" "==" "24" "IP prefix matches container subnet"
    assert_json "$result" ".macvlansubinterface.interfaces.eth0.subnets[0].ipnet" "==" "$ipaddr/24" "Result contains correct IP address"

    # check that the sub-interface and container are tracked
    run test -f "$NETAVARK_TMPDIR/config/vlan/dummy0.50/someID"
    assert "$status" -eq 0 "container is tracked"

    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" teardown "$(get_container_netns_path)"
    assert "" "no errors"

    # check that sub-interface has been removed
    expected_rc=1 run_in_host_netns ip link show dummy0.50
    assert "$output" "==" 'Device "dummy0.50" does not exist.'

    # tracking dir/file cleaned up
    run test -e "$NETAVARK_TMPDIR/config/vlan/dummy0.50"
    assert "$status" -eq 1 "state dir removed with the interface"
}

@test "macvlan sub-interface with two containers" {
    config1=$(cat "${TESTSDIR}/testfiles/macvlan-subinterface.json")
    config2=$(jq '.networks.podman.static_ips = ["10.0.50.3"] | .container_id = "otherID" | .container_name = "otherName"' \
        "${TESTSDIR}/testfiles/macvlan-subinterface.json")

    # parent interface must be up before we can create sub-interface on it
    run_in_host_netns ip link set dummy0 up

    run_netavark setup "$(get_container_netns_path)" <<<"$config1"

    # check that sub-interface exists on host
    run_in_host_netns ip -j --details link show dummy0.50
    assert_json "$output" ".[].linkinfo.info_kind" "==" "vlan" "sub-interface is a VLAN device"

    # create second container
    create_container_ns

    run_netavark setup "$(get_container_netns_path 1)" <<<"$config2"

    run_netavark teardown "$(get_container_netns_path)" <<<"$config1"
    assert "" "no errors"

    # check sub-interface still exists. there is one more container using it
    run_in_host_netns ip -j --details link show dummy0.50
    assert_json "$output" ".[].linkinfo.info_kind" "==" "vlan" "sub-interface is a VLAN device"
    # check also that the interface still exists in the second container
    run_in_container_netns 1 ip -j --details link show eth0
    assert_json "$output" ".[].linkinfo.info_kind" "==" "macvlan" "second container interface still exists"

    run_netavark teardown "$(get_container_netns_path 1)" <<<"$config2"
    assert "" "no errors"

    # now the sub-interface should be removed
    expected_rc=1 run_in_host_netns ip link show dummy0.50
    assert "$output" "==" 'Device "dummy0.50" does not exist.'
}

@test "macvlan pre-created sub-interface is not removed" {
    # parent interface must be up before we can create sub-interface on it
    run_in_host_netns ip link set dummy0 up

    # pre-create vlan sub-interface
    run_in_host_netns ip link add link dummy0 name dummy0.50 type vlan id 50

    # no tracking dir/file exists, so we don't own the interface
    run test -e "$NETAVARK_TMPDIR/config/vlan/dummy0.50"
    assert "$status" -eq 1 "no state dir created for user-managed interface"

    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" setup "$(get_container_netns_path)"
    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" teardown "$(get_container_netns_path)"
    assert "" "no errors"

    # check that sub-interface still exists
    run_in_host_netns ip link show dummy0.50
}

@test "macvlan stale state files" {
    # parent interface must be up before we can create sub-interface on it
    run_in_host_netns ip link set dummy0 up

    # simulate stale state from a previous boot: the tracking dir and a container file exist, but
    # the sub-interface itself is gone (interfaces are cleared on reboot)
    mkdir -p "$NETAVARK_TMPDIR/config/vlan/dummy0.50"
    touch "$NETAVARK_TMPDIR/config/vlan/dummy0.50/staleID"

    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" setup "$(get_container_netns_path)"

    # setup created the interface. stale state must have been wiped. only the real container is
    # tracked now.
    run_in_host_netns ip link show dummy0.50
    run test -f "$NETAVARK_TMPDIR/config/vlan/dummy0.50/staleID"
    assert "$status" -eq 1 "stale container file was removed"
    run test -f "$NETAVARK_TMPDIR/config/vlan/dummy0.50/someID"
    assert "$status" -eq 0 "real container is tracked"

    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" teardown "$(get_container_netns_path)"
    assert "" "no errors"

    # interface removed even when there was a stale file
    expected_rc=1 run_in_host_netns ip link show dummy0.50
    assert "$output" "==" 'Device "dummy0.50" does not exist.'
}

@test "macvlan sub-interface teardown with missing netns" {
    # parent interface must be up before we can create sub-interface on it
    run_in_host_netns ip link set dummy0 up

    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" setup "$(get_container_netns_path)"

    run_in_host_netns ip link show dummy0.50
    run test -f "$NETAVARK_TMPDIR/config/vlan/dummy0.50/someID"
    assert "$status" -eq 0 "container is tracked"

    # Destroy the container to simulate scenario when the container is gone, the kernel already
    # removed the container's macvlan, leaving only the sub-interface and state dir/files
    kill -9 "${CONTAINER_NS_PIDS[0]}"
    wait "${CONTAINER_NS_PIDS[0]}" 2>/dev/null || true
    unset 'CONTAINER_NS_PIDS[0]'
    sleep 1

    # The netns path is now invalid. Teardown still runs the host-side cleanup (remove the tracking
    # state and delete the sub-interface) instead of returning early.
    run_netavark --file "${TESTSDIR}/testfiles/macvlan-subinterface.json" \
        teardown "/proc/does-not-exist/ns/net"
    assert "" "no errors"

    # sub-interface removed even though the netns was gone
    expected_rc=1 run_in_host_netns ip link show dummy0.50
    assert "$output" "==" 'Device "dummy0.50" does not exist.'

    # tracking dir/file cleaned up too
    run test -e "$NETAVARK_TMPDIR/config/vlan/dummy0.50"
    assert "$status" -eq 1 "state dir removed with the interface"
}

@test "macvlan modes" {
    for mode in bridge private vepa passthru source; do
        # echo here so we know which test failed
        echo "mode $mode"

        read -r -d '\0' config <<EOF
{
   "container_id": "someID",
   "container_name": "someName",
   "networks": {
      "podman": {
         "static_ips": [
            "10.88.0.2"
         ],
         "interface_name": "eth0"
      }
   },
   "network_info": {
      "podman": {
         "name": "podman",
         "id": "2f259bab93aaaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9",
         "driver": "macvlan",
         "network_interface": "dummy0",
         "subnets": [
            {
               "subnet": "10.88.0.0/16",
               "gateway": "10.88.0.1"
            }
         ],
         "ipv6_enabled": false,
         "internal": false,
         "dns_enabled": false,
         "ipam_options": {
            "driver": "host-local"
         },
         "options": {
            "mode": "$mode"
         }
      }
   }
}\0
EOF

    run_netavark setup $(get_container_netns_path) <<<"$config"
    run_in_container_netns ip -j --details link show eth0
    link_info="$output"
    assert_json "$link_info" ".[].mtu" "=="  "1500" "MTU matches expected MTU"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "Container interface is up"
    assert_json "$link_info" ".[].linkinfo.info_kind" "==" "macvlan" "Container interface is a macvlan device"
    assert_json "$link_info" ".[].linkinfo.info_data.mode" "==" "$mode" "Container interface has correct macvlan mode"

    run_netavark teardown $(get_container_netns_path) <<<"$config"
    done
}

@test "macvlan ipam none" {
           read -r -d '\0' config <<EOF
{
   "container_id": "someID",
   "container_name": "someName",
   "networks": {
      "podman": {
         "interface_name": "eth0"
      }
   },
   "network_info": {
      "podman": {
         "name": "podman",
         "id": "2f259bab93aaaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9",
         "driver": "macvlan",
         "network_interface": "dummy0",
         "subnets": [],
         "ipv6_enabled": false,
         "internal": false,
         "dns_enabled": false,
         "ipam_options": {
            "driver": "none"
         }
      }
   }
}\0
EOF

    run_netavark setup $(get_container_netns_path) <<<"$config"
    result="$output"

    mac=$(jq -r '.podman.interfaces.eth0.mac_address' <<< "$result" )
    # check that interface exists
    run_in_container_netns ip -j link show eth0
    link_info="$output"
    assert_json "$link_info" ".[].address" "=="  "$mac" "MAC matches container mac"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "Container interface is up"

    run_in_container_netns ip -j --details addr show eth0
    assert_json "$link_info" ".[].addr_info" "==" "null" "No ip addresses configured"

    # check gateway assignment
    run_in_container_netns ip r
    assert "$output" "==" "" "No routes configured"
}


@test "macvlan static mac" {
   mac="aa:bb:cc:dd:ee:ff"

           read -r -d '\0' config <<EOF
{
   "container_id": "someID",
   "container_name": "someName",
   "networks": {
      "podman": {
         "static_ips": [
            "10.88.0.2"
         ],
         "static_mac": "$mac",
         "interface_name": "eth0"
      }
   },
   "network_info": {
      "podman": {
         "name": "podman",
         "id": "2f259bab93aaaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9",
         "driver": "macvlan",
         "network_interface": "dummy0",
         "subnets": [
            {
               "subnet": "10.88.0.0/16",
               "gateway": "10.88.0.1"
            }
         ],
         "ipv6_enabled": false,
         "internal": false,
         "dns_enabled": false,
         "ipam_options": {
            "driver": "host-local"
         }
      }
   }
}\0
EOF

   run_netavark setup $(get_container_netns_path) <<<"$config"
   result="$output"


   assert_json "$result" ".podman.interfaces.eth0.mac_address" == "$mac" "MAC matches input mac"
   # check that interface exists
   run_in_container_netns ip -j link show eth0
   link_info="$output"
   assert_json "$link_info" ".[].address" "=="  "$mac" "MAC matches container mac"
   assert_json "$link_info" '.[].flags[] | select(.=="UP")' "=="  "UP" "Container interface is up"
}


@test "macvlan same interface name on host" {

           read -r -d '\0' config <<EOF
{
   "container_id": "someID",
   "container_name": "someName",
   "networks": {
      "podman": {
         "static_ips": [
            "10.88.0.2"
         ],
         "interface_name": "eth0"
      }
   },
   "network_info": {
      "podman": {
         "name": "podman",
         "id": "2f259bab93aaaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9",
         "driver": "macvlan",
         "network_interface": "eth0",
         "subnets": [
            {
               "subnet": "10.88.0.0/16",
               "gateway": "10.88.0.1"
            }
         ],
         "ipv6_enabled": false,
         "internal": false,
         "dns_enabled": false,
         "ipam_options": {
            "driver": "host-local"
         }
      }
   }
}\0
EOF

   run_in_host_netns ip link add eth0 type dummy

   run_netavark setup $(get_container_netns_path) <<<"$config"

   run_in_container_netns ip link show eth0

   run_netavark teardown $(get_container_netns_path) <<<"$config"
}

@test "macvlan same interface name on container" {

   read -r -d '\0' config <<EOF
{
   "container_id": "someID",
   "container_name": "someName",
   "networks": {
      "podman": {
         "static_ips": [
            "10.88.0.2"
         ],
         "interface_name": "eth0"
      }
   },
   "network_info": {
      "podman": {
         "name": "podman",
         "id": "2f259bab93aaaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9",
         "driver": "macvlan",
         "network_interface": "dummy0",
         "subnets": [
            {
               "subnet": "10.88.0.0/16",
               "gateway": "10.88.0.1"
            }
         ],
         "ipv6_enabled": false,
         "internal": false,
         "dns_enabled": false,
         "ipam_options": {
            "driver": "host-local"
         }
      }
   }
}\0
EOF

   run_in_container_netns ip link add eth0 type dummy

   expected_rc=1 run_netavark setup $(get_container_netns_path) <<<"$config"

   # make sure the tmp interface is not leaked on the host or netns
   run_in_host_netns ip -o link show
   assert "${#lines[@]}" == 2 "only two interfaces (lo, dummy0) on the host, the tmp macvlan interface should be gone"

   run_in_container_netns ip -o link show
   assert "${#lines[@]}" == 2 "only two interfaces (lo, eth0) in the netns, the tmp macvlan interface should be gone"
}

@test "macvlan route metric from config" {
    run_netavark --file ${TESTSDIR}/testfiles/metric-macvlan.json setup $(get_container_netns_path)

    run_in_container_netns ip -j route list match 0.0.0.0
    default_route="$output"
    assert_json "$default_route" '.[0].dst' == "default" "Default route was selected"
    assert_json "$default_route" '.[0].metric' == "200" "Route metric set from config"

    run_in_container_netns ip -j -6 route list match ::0
    default_route_v6="$output"
    assert_json "$default_route_v6" '.[0].dst' == "default" "Default route was selected"
    assert_json "$default_route_v6" '.[0].metric' == "200" "v6 route metric matches v4"
}



@test "macvlan multiple static ips single subnet" {
   test_macvlan_ipvlan_subnets driver=macvlan \
      static_ips='"10.88.0.5", "10.88.0.10", "10.88.0.15"' \
      subnets='{"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}'
}

@test "macvlan multiple static ips multiple subnets" {
   test_macvlan_ipvlan_subnets driver=macvlan \
      static_ips='"10.88.0.5", "10.89.0.10", "10.88.0.15"' \
      subnets='{"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}, {"subnet":"10.89.0.0/16","gateway":"10.89.0.1"}'
}

@test "macvlan overlapping subnets error" {
   test_macvlan_ipvlan_subnets driver=macvlan \
      static_ips='"10.1.2.5", "10.1.3.249", "10.1.2.100"' \
      subnets='{"subnet":"10.1.2.0/23","gateway":"10.1.2.1"}, {"subnet":"10.1.3.248/30","gateway":"10.1.3.249"}' \
      expected_rc=1 \
      error_match="overlapping subnets"
}

@test "macvlan duplicate subnet definition error" {
   test_macvlan_ipvlan_subnets driver=macvlan \
      static_ips='"10.88.0.5", "10.88.0.10", "10.88.0.15"' \
      subnets='{"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}, {"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}' \
      expected_rc=1 \
      error_match="duplicate subnet"
}

@test "macvlan not all static ips match a subnet error" {
   test_macvlan_ipvlan_subnets driver=macvlan \
      static_ips='"10.88.0.5", "10.89.0.10", "10.90.0.15"' \
      subnets='{"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}, {"subnet":"10.89.0.0/16","gateway":"10.89.0.1"}' \
      expected_rc=1 \
      error_match="not all static IPs matched a subnet"
}

@test "macvlan static ip outside configured subnet error" {
   test_macvlan_ipvlan_subnets driver=macvlan \
      static_ips='"10.88.0.5", "10.88.0.10", "10.89.0.15"' \
      subnets='{"subnet":"10.88.0.0/16","gateway":"10.88.0.1"}' \
      expected_rc=1 \
      error_match="not all static IPs matched a subnet"
}
