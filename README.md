# networkviz

A live dashboard of network traffic on this machine, broken down **by application** and **by
network interface** (physical uplink, VLAN, each macvlan, the tun device). It only reads what
the kernel already exposes. It needs no root, no packet capture, and no Python dependencies.

## Run

```
./run.sh                    # then open http://127.0.0.1:8787/
./run.sh --port 9000        # different port
./run.sh --no-rdns          # no reverse-DNS lookups
./run.sh --interval 2       # sample every 2 s (default 1 s)
python3 networkviz.py --once   # take two samples, print a JSON summary, exit
```

Requires: Python 3.8+, `iproute2` (`ss`, `ip`). The page has no external assets, so nothing loads from the internet.

## What you see

The page opens on **Overview**, the plain-language view:

* A one-line summary: how much is being downloaded and uploaded, and which app is busiest, going to which destination.
* **How traffic leaves this computer**: your apps → proxy tunnel (`rawtun0`, sing-box) → the 11
  exits (rawtest1–11, lit up when busy; hover to see who uses one) → VLAN 20 → network card → internet,
  with a live speed at each step. Anything that skips the proxy is listed underneath.
* **What's using the network right now**: one card per active app, with a 60 s activity strip and
  its destinations, shown as friendly names (Google, Cloudflare, Meta…) where possible, plus which
  exit each one leaves through. The proxy hops are joined, so a download shows once, under the app that made it.
  Idle apps are listed as chips underneath.
* "What am I looking at?" explains the terms.

How proxy hops are joined: the app's connection on the tun device is paired with sing-box's
outbound connection to the same protocol, IP and port. When several are open at once, they're
paired by closest byte totals, because the proxy passes the encrypted stream through unchanged.
This is a best-effort match, not proof.

**Details** is the full engineering view:

| Panel | Contents |
|---|---|
| Header | Uplink in/out rate (physical NIC counters), connection and app counts |
| Flow | App → interface → remote host. Band width is the current TCP throughput. Idle and UDP flows are hairlines. Hover a band for details. |
| Per-application throughput | Stacked TCP in+out per app over the last 5 minutes, with a hover crosshair |
| Applications | Sortable table: rate, totals since start, connections, process names and PIDs. Hover a row for command lines and the cgroup. |
| Interface lanes | One lane per interface, grouped by kind, with rx/tx sparklines from `/sys/class/net/*/statistics`. "% per-app" is the share of that interface's bytes attributed to an app through TCP socket counters. It's left out on parent interfaces (physical, VLAN), whose sockets sit on the child interfaces. |
| Connections | Sortable, filterable table of every connected socket |

**Host-internal** legs are hidden by default and shown when you tick the box. These are sockets
where both ends are on this machine: loopback, connections to your own addresses, and sockets
to the peer of a tun point-to-point subnet such as `172.19.0.2` on `rawtun0`.

## How it works (data sources, all read-only)

* `ss -HtuniepO state connected`: every connected TCP/UDP socket, read through netlink sock_diag.
  For TCP it includes the kernel's `tcp_info` counters (`bytes_sent`, `bytes_received`), even for
  other users' sockets. Per-connection rates are the deltas between samples.
* **App attribution**, in this order:
  1. the socket's owning process, shown by `ss -p` (only for your own processes without root);
  2. otherwise the socket's **systemd cgroup** (always visible), for example
     `raw-pool-singbox.service`, with PIDs and names from `/sys/fs/cgroup/<cg>/cgroup.procs`;
  3. otherwise the owning uid.
* **Interface attribution**: the socket's bound device (`10.201.4.176%rawtest6`), or else
  the interface that owns its local IP (`ip -j -d addr`, refreshed every 15 s). That is how
  traffic lands in the rawtest macvlan lanes and the `rawtun0` lane.
* Process command lines come from `/proc/<pid>/cmdline`, truncated to 300 characters.
* Reverse DNS uses the system resolver with a 4-thread pool, and results are cached for the
  process lifetime. Loopback, link-local and multicast addresses are skipped. Turn it off with `--no-rdns`.

The HTTP server binds to **127.0.0.1 only** and rejects requests whose `Host` header isn't local,
which guards against DNS rebinding.

## Limits

* **UDP / QUIC bytes aren't attributed per app.** The kernel keeps no per-socket byte counters
  for UDP, so UDP connections are listed (app, interface, remote) but their rate shows `n/a`.
  Their bytes still appear in the interface lanes, which is why "% per-app" can be below 100%
  (for example, browser QUIC). Per-app UDP byte accounting would need root, through eBPF
  (cgroup/skb or kprobe on `udp_sendmsg`/`udp_recvmsg`) or packet capture (nethogs style).
  That isn't enabled. Ask for it as an opt-in mode if you want it.
* **Local proxies count twice by design.** On this machine, app traffic enters `rawtun0`,
  sing-box relays it, and it leaves on a rawtest macvlan. The bytes show once for the app (on
  `rawtun0`) and once for `raw-pool-singbox.service` (on the macvlan), because both really move
  them. The proxy's internal legs (loopback, tun peer) are treated as host-internal and kept
  out of app totals.
* Connections that open and close between two samples are missed, and the last
  interval of a closing connection is dropped.
* Interface lanes include traffic that isn't socket traffic (ARP, DHCP, forwarded or bridged
  frames), so they can be higher than the sum of the apps.
* Only the main network namespace is inspected (containers and VMs in other namespaces aren't).
* Without root, PIDs for other users' processes come from the cgroup, not from the socket
  itself, so per-PID attribution inside a multi-process service is approximate.

## What it deliberately does not touch

* No interface, route, firewall, VLAN, macvlan, tun, DNS or libvirt configuration is created,
  changed, or brought up or down. Interfaces aren't put into promiscuous mode, and no payloads are captured.
* **Skipped on purpose:** the configuration of the sing-box / balancer / supervisor
  services (`raw-pool-*`, `raw-lb-*`) behind `rawtun0` and the macvlans. They're shown only as
  traffic owners. Their config files, keys and credentials are never read.
* No data leaves the machine apart from the reverse-DNS queries your system resolver makes.
* Testing note: on this machine all ordinary outbound traffic goes through `rawtun0` → sing-box →
  a rawtest macvlan. Any "generate some traffic" test therefore goes out through the
  macvlans. To verify the dashboard without doing that, watch existing traffic or use traffic
  that stays on the host (loopback), and turn on "show host-internal".
