#!/usr/bin/env bats   -*- bats -*-
#
# bridge driver tests with explicit modes
#

load helpers

VLAN_DHCP_PIDS=()

function teardown() {
    for pid in "${VLAN_DHCP_PIDS[@]}"; do
        kill -9 "$pid"
    done
    basic_teardown
}

# network config using dhcp on the unmanaged bridge brtest0, accepts the vlan id as first arg
function create_vlan_dhcp_config() {
    jq --arg vlan "$1" \
        '.network_info.podman.options.vlan = $vlan | .network_info.podman.ipam_options.driver = "dhcp" |
        del(.network_info.podman.subnets) | .networks.podman.static_ips = []' \
        ${TESTSDIR}/testfiles/bridge-unmanaged.json
}

# Create the bridge brtest0 with the untagged vlan 20 and the tagged vlan 40 and connect it to
# a second namespace which runs a dhcp server on both vlans, then start the dhcp proxy.
# The trunk port carries many vlans to make sure netavark can handle the large netlink message.
function setup_vlan_dhcp() {
    create_container_ns
    local server_pid="${CONTAINER_NS_PIDS[1]}"

    run_in_host_netns ip link add brtest0 up type bridge vlan_filtering 1 vlan_default_pvid 20
    run_in_host_netns ip link add trunk0 type veth peer name srv0 netns "$server_pid"
    run_in_host_netns ip link set trunk0 up master brtest0
    run_in_host_netns bridge vlan add dev trunk0 vid 21-4094
    run_in_host_netns bridge vlan add dev brtest0 vid 40 self

    run_in_container_netns 1 ip addr add 10.10.20.1/24 dev srv0
    run_in_container_netns 1 ip link set srv0 up
    run_in_container_netns 1 ip link add link srv0 name srv0.40 type vlan id 40
    run_in_container_netns 1 ip addr add 10.10.40.1/24 dev srv0.40
    run_in_container_netns 1 ip link set srv0.40 up

    nsenter -n -m -w -t "$server_pid" dnsmasq --no-daemon --conf-file=/dev/null --port=0 \
        --log-dhcp --leasefile-ro --bind-interfaces --interface=srv0 --interface=srv0.40 \
        --dhcp-authoritative \
        --dhcp-range=10.10.20.50,10.10.20.59,255.255.255.0,2m \
        --dhcp-range=10.10.40.50,10.10.40.59,255.255.255.0,2m \
        &>"$NETAVARK_TMPDIR/dnsmasq.log" &
    VLAN_DHCP_PIDS+=($!)

    # use a private /run/podman so we do not conflict with a proxy running on the host
    mkdir -p /run/podman
    run_in_host_netns mount -t tmpfs none /run/podman
    nsenter -n -m -w -t "$HOST_NS_PID" "$NETAVARK" dhcp-proxy --timeout 5 \
        &>"$NETAVARK_TMPDIR/proxy.log" &
    VLAN_DHCP_PIDS+=($!)

    for _ in $(seq 50); do
        if nsenter -m -t "$HOST_NS_PID" test -S /run/podman/nv-proxy.sock &&
            grep -q "DHCP, IP range" "$NETAVARK_TMPDIR/dnsmasq.log"; then
            return
        fi
        sleep 0.1
    done
    cat "$NETAVARK_TMPDIR/dnsmasq.log" "$NETAVARK_TMPDIR/proxy.log"
    die "dhcp server or proxy did not start"
}

@test bridge - managed mode {
    run_netavark --file ${TESTSDIR}/testfiles/bridge-managed.json setup $(get_container_netns_path)

    run_in_host_netns ip -j --details link show podman0
    link_info="$output"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' == "UP" "Host bridge interface is up"

    run_netavark --file ${TESTSDIR}/testfiles/bridge-managed.json teardown $(get_container_netns_path)

    # make sure, that the bridge was removed
    expected_rc=1 run_in_host_netns ip -j --details link show podman0
    assert "$output" "==" 'Device "podman0" does not exist.'
}

@test bridge - unmanaged mode {
    expected_rc=1 run_netavark --file ${TESTSDIR}/testfiles/bridge-unmanaged.json setup $(get_container_netns_path)
    assert_json ".error" "in unmanaged mode, the bridge must already exist on the host: Netlink error: No such device (os error 19)"

    run_in_host_netns ip link add brtest0 type bridge
    run_in_host_netns ip link set brtest0 up

    run_netavark --file ${TESTSDIR}/testfiles/bridge-unmanaged.json setup $(get_container_netns_path)

    run_in_host_netns ip -j --details link show brtest0
    link_info="$output"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' == "UP" "Host bridge interface is up"

    run_netavark --file ${TESTSDIR}/testfiles/bridge-unmanaged.json teardown $(get_container_netns_path)

    # make sure, that the bridge was NOT removed
    run_in_host_netns ip -j --details link show brtest0
    link_info="$output"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' == "UP" "Host bridge interface is up"
}

@test "bridge - managed mode with dhcp" {
    expected_rc=1 run_netavark --file ${TESTSDIR}/testfiles/bridge-managed-dhcp.json setup $(get_container_netns_path)
    assert_json ".error" "cannot use dhcp ipam driver without using the option mode=unmanaged" "dhcp error"
}

@test "bridge - unmanaged mode with dhcp on tagged vlan" {
    setup_vlan_dhcp
    # any name must work, not only <bridge>.<vlan>
    run_in_host_netns ip link add link brtest0 name dhcp40 up type vlan id 40
    config=$(create_vlan_dhcp_config 40)

    # two containers must be able to share the interface
    create_container_ns
    for ns in 0 2; do
        run_netavark setup $(get_container_netns_path $ns) <<<"$config"
        result="$output"
        assert_json "$result" ".podman.interfaces.eth0.subnets[0].ipnet" "=~" "^10\\.10\\.40\\." "lease from vlan 40"
        assert_json "$result" ".podman.interfaces.eth0.subnets[0].gateway" "==" "10.10.40.1" "gateway from vlan 40"
        run_in_container_netns $ns ping -c 1 -W 2 10.10.40.1
    done

    run_netavark teardown $(get_container_netns_path 0) <<<"$config"
    run_in_container_netns 2 ping -c 1 -W 2 10.10.40.1
    run_netavark teardown $(get_container_netns_path 2) <<<"$config"

    # created by the user so it must not be removed
    run_in_host_netns ip link show dhcp40
}

@test "bridge - unmanaged mode with dhcp on bridge pvid" {
    setup_vlan_dhcp
    config=$(create_vlan_dhcp_config 20)

    # vlan 20 is the PVID of the bridge so no vlan interface is needed,
    # regardless if the bridge interface itself is an untagged or tagged member
    create_container_ns
    for ns in 0 2; do
        run_netavark setup $(get_container_netns_path $ns) <<<"$config"
        result="$output"
        assert_json "$result" ".podman.interfaces.eth0.subnets[0].ipnet" "=~" "^10\\.10\\.20\\." "lease from vlan 20"
        run_in_container_netns $ns ping -c 1 -W 2 10.10.20.1
        run_netavark teardown $(get_container_netns_path $ns) <<<"$config"

        run_in_host_netns bridge vlan add dev brtest0 vid 20 pvid self
    done
}

@test "bridge - unmanaged mode with dhcp and incomplete vlan config" {
    config=$(create_vlan_dhcp_config 40)
    run_in_host_netns ip link add brtest0 up type bridge vlan_filtering 1

    create_container_ns
    create_container_ns
    create_container_ns

    expected_rc=1 run_netavark setup $(get_container_netns_path 0) <<<"$config"
    assert_json ".error" 'dhcp on vlan 40 requires the vlan to be tagged on the unmanaged bridge brtest0 itself, add it with "bridge vlan add dev brtest0 vid 40 self"' "vlan missing on bridge"

    run_in_host_netns bridge vlan add dev brtest0 vid 40 self
    no_interface='dhcp on vlan 40 requires an 802.1Q vlan interface on the unmanaged bridge brtest0, create it with "ip link add link brtest0 name brtest0.40 up type vlan protocol 802.1Q id 40"'
    expected_rc=1 run_netavark setup $(get_container_netns_path 1) <<<"$config"
    assert_json ".error" "$no_interface" "vlan interface missing"

    run_in_host_netns ip link add link brtest0 name brtest0.40 up type vlan protocol 802.1ad id 40
    expected_rc=1 run_netavark setup $(get_container_netns_path 2) <<<"$config"
    assert_json ".error" "$no_interface" "vlan interface with wrong protocol"

    run_in_host_netns ip link del brtest0.40
    run_in_host_netns ip link add link brtest0 name brtest0.40 type vlan id 40
    expected_rc=1 run_netavark setup $(get_container_netns_path 3) <<<"$config"
    assert_json ".error" "vlan interface brtest0.40 is required for dhcp on vlan 40 but it is down" "vlan interface down"
}

@test bridge - unmanaged mode with aardvark-dns no bridge ip {
    run_in_host_netns ip link add brtest0 type bridge
    run_in_host_netns ip link set brtest0 up
    run_in_host_netns ip -j --details link show brtest0
    link_info="$output"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' == "UP" "Host bridge interface is up"

    expected_rc=1 run_netavark --file ${TESTSDIR}/testfiles/bridge-unmanaged-dns.json setup $(get_container_netns_path)
    assert_json ".error" "bridge 'brtest0' in unmanaged mode has no usable IP addresses. Aardvark-dns requires at least one address (should not be an IPv6 link-local address) to bind to. Please add an IP address or disable DNS for this network (--disable-dns)."
}

@test bridge - unmanaged mode with aardvark-dns bridge ip {
    run_in_host_netns ip link add brtest0 type bridge
    run_in_host_netns sysctl -w net.ipv6.conf.brtest0.accept_dad=0
    run_in_host_netns ip link set brtest0 up
    run_in_host_netns ip -j --details link show brtest0
    link_info="$output"
    assert_json "$link_info" '.[].flags[] | select(.=="UP")' == "UP" "Host bridge interface is up"

    run_in_host_netns ip addr add 10.88.0.100/16 dev brtest0
    run_in_host_netns ip addr add 2001:db8:abcd:000a:50a6:6bff:fe84:255a dev brtest0
    run_netavark --file ${TESTSDIR}/testfiles/bridge-unmanaged-dns.json setup $(get_container_netns_path)

    run_helper cat "$NETAVARK_TMPDIR/config/aardvark-dns/podman"
    assert "${lines[0]}" == "10.88.0.100,2001:db8:abcd:a:50a6:6bff:fe84:255a" "aardvark-dns should bind to the unmanaged bridge IP"
}
