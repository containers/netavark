% netavark-dhcp-proxy(1)

## NAME
netavark-dhcp-proxy - a proxy for DHCP interactions with containers

## SYNOPSIS
**netavark-dhcp-proxy** [*options*] *command* <config>

## DESCRIPTION
When using DHCP with MacVLAN and containers, you need the container to either have
an init system with DHCP clients or some sort of proxy server that can act on behalf
of the container.  The netavark-dhcp-proxy is the latter and should be used in
combination with Podman and Netavark when setting up containers that wish to use
DHCP and MacVLAN networking.

The proxy is also used for bridge networks with the option *mode=unmanaged*.  If such a
network also sets the *vlan* option, DHCP must be sent on that VLAN.  When it is not the
default VLAN (PVID) of the bridge interface itself, a VLAN interface on top of the bridge
is required.  Netavark finds it by its parent and VLAN ID, so any name can be used, but does
not create it.  For example, for the bridge *br0* and VLAN *40*:

```
bridge vlan add dev br0 vid 40 self
ip link add link br0 name br0.40 up type vlan id 40
```

These commands do not persist across reboots, use the network configuration tool of the host
to make them permanent.

**netavark-dhcp-proxy [GLOBAL OPTIONS]**

## GLOBAL OPTIONS

#### **--activity-timeout, -a**
Time in seconds when the proxy should exit if it has no leases.  The default time
is *300* seconds. A value of *0* disables the activity timeout.

#### **--dir**=*path*

The directory option is a path to store the lease backup files. The default is
*/run/podman/*.  The lease name is *nv-proxy.leases*.

#### **--uds**
Set the unix domain socket directory instead of using the default.  The default is
*/run/podman*.  The socket name is *nv-proxy.sock*.

#### **--help**, **-h**

Print usage statement

#### **--version**, **-v**

Print the version


## HISTORY
Sep 2022, Originally compiled by Brent Baude<baude@redhat.com>
