#!/usr/bin/env python3
"""networkviz - live, read-only per-application / per-interface traffic dashboard.

Data sources (all read-only, no root required):
  * `ss -HtuniepO state connected`   -> sockets, tcp_info byte counters, uid, cgroup,
                                        owning process (own processes only)
  * `ip -j -d addr`                  -> interface list, kind (vlan/macvlan/tun...), addresses
  * /sys/class/net/<if>/statistics    -> per-interface rx/tx byte counters
  * /sys/fs/cgroup/<cg>/cgroup.procs  -> pids in a socket's cgroup (for sockets whose
                                        owner we can't see directly)
  * /proc/<pid>/comm, cmdline         -> process names / command lines

Nothing is ever written to the network configuration; no packets are captured.
"""
import argparse
import collections
import ipaddress
import json
import os
import pwd
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
HISTORY = 300  # samples kept (1 per interval)

SKIP_STATES = {"TIME-WAIT", "CLOSED", "LISTEN", "UNCONN"}

# ---------------------------------------------------------------- helpers

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout


def split_addr(s):
    """'10.1.2.3%eth0:443' / '[fe80::1%eth0]:22' / '*:68' -> (ip, iface, port)."""
    host, _, port = s.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    iface = None
    if "%" in host:
        host, iface = host.split("%", 1)
    if host.startswith("::ffff:") and "." in host:
        host = host[7:]
    return host, iface, port


def read_int(path):
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


def read_text(path, limit=4096):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode(errors="replace")
    except OSError:
        return None


_user_cache = {}


def username(uid):
    if uid is None:
        return None
    if uid not in _user_cache:
        try:
            _user_cache[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _user_cache[uid] = str(uid)
    return _user_cache[uid]


def app_from_cgroup(cg):
    """Derive a readable app name from a cgroup path."""
    if not cg:
        return None
    leaf = cg.rstrip("/").rsplit("/", 1)[-1]
    m = re.match(r"app-(?:gnome-|flatpak-)?(.+?)(?:@[^.]*)?(?:-\d+)?\.(?:scope|service)$", leaf)
    if m:
        name = m.group(1)
        # org.chromium.Chromium -> chromium
        if "." in name:
            name = name.rsplit(".", 1)[-1]
        return name.lower()
    if leaf.endswith(".service") or leaf.endswith(".scope"):
        return leaf
    return leaf or None


# ---------------------------------------------------------------- interfaces

KIND_ORDER = ["physical", "wifi", "vlan", "macvlan", "tun", "bridge", "virtual", "loopback"]


class Interfaces:
    def __init__(self):
        self.ifaces = {}        # name -> {kind, parent, addrs, state}
        self.addr_map = {}      # ip -> ifname
        self.internal_nets = [] # tun point-to-point subnets (peer is a userspace stack on this host)
        self.loaded = 0

    def refresh(self):
        try:
            data = json.loads(run(["ip", "-j", "-d", "addr"]) or "[]")
        except json.JSONDecodeError:
            return
        ifaces, amap, inets = {}, {}, []
        for it in data:
            name = it.get("ifname")
            info_kind = (it.get("linkinfo") or {}).get("info_kind")
            if name == "lo":
                kind = "loopback"
            elif info_kind in ("vlan", "macvlan", "tun", "bridge"):
                kind = info_kind
            elif info_kind:
                kind = "virtual"
            elif os.path.isdir(f"/sys/class/net/{name}/wireless"):
                kind = "wifi"
            elif os.path.exists(f"/sys/class/net/{name}/device"):
                kind = "physical"
            else:
                kind = "virtual"
            mode = ((it.get("linkinfo") or {}).get("info_data") or {}).get("mode")
            addrs = [a["local"] for a in it.get("addr_info", []) if "local" in a]
            ifaces[name] = {
                "name": name, "kind": kind, "mode": mode,
                "parent": it.get("link"), "addrs": addrs,
                "state": it.get("operstate"),
            }
            for a in addrs:
                amap[a] = name
            if kind == "tun":
                for a in it.get("addr_info", []):
                    try:
                        inets.append(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network)
                    except (KeyError, ValueError):
                        pass
        self.ifaces, self.addr_map, self.internal_nets = ifaces, amap, inets
        self.loaded = time.time()

    def is_internal(self, local_ip, remote_ip, iface):
        """True when both ends of a socket live on this host: loopback, a connection to one of
        our own addresses, or a tun peer (e.g. a proxy's userspace network stack)."""
        if iface == "lo" or remote_ip in self.addr_map:
            return True
        try:
            r = ipaddress.ip_address(remote_ip)
        except ValueError:
            return False
        return r.is_loopback or any(r in n for n in self.internal_nets)

    def counters(self):
        out = {}
        for name in self.ifaces:
            base = f"/sys/class/net/{name}/statistics/"
            out[name] = (read_int(base + "rx_bytes"), read_int(base + "tx_bytes"))
        return out

    def for_local(self, ip, scoped):
        if scoped:
            return scoped
        if ip in self.addr_map:
            return self.addr_map[ip]
        try:
            a = ipaddress.ip_address(ip)
            if a.is_loopback:
                return "lo"
        except ValueError:
            pass
        return "?"


# ---------------------------------------------------------------- reverse DNS

class RDNS:
    def __init__(self, enabled):
        self.enabled = enabled
        self.cache = {}
        self.pool = ThreadPoolExecutor(max_workers=4)
        self.lock = threading.Lock()

    def lookup(self, ip):
        if not self.enabled:
            return None
        with self.lock:
            if ip in self.cache:
                return self.cache[ip]
            self.cache[ip] = None  # pending
        try:
            a = ipaddress.ip_address(ip)
            if a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast:
                return None
        except ValueError:
            return None
        self.pool.submit(self._resolve, ip)
        return None

    def _resolve(self, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            name = ""
        with self.lock:
            self.cache[ip] = name



# ---------------------------------------------------------------- friendly names & journeys

ORG_SUFFIXES = [
    (("1e100.net", "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
      "googlevideo.com", "youtube.com", "ytimg.com"), "Google"),
    (("fbcdn.net", "facebook.com", "whatsapp.net", "whatsapp.com", "instagram.com"), "Meta"),
    (("cloudflare.com", "cloudflare.net"), "Cloudflare"),
    (("amazonaws.com",), "Amazon AWS"), (("cloudfront.net",), "Amazon CloudFront"),
    (("akamaitechnologies.com", "akamaiedge.net", "akamai.net"), "Akamai"),
    (("fastly.net", "fastlylb.net"), "Fastly"),
    (("github.com", "githubusercontent.com"), "GitHub"),
    (("microsoft.com", "azure.com", "msedge.net", "windows.net", "live.com"), "Microsoft"),
    (("apple.com", "icloud.com", "aaplimg.com"), "Apple"),
    (("anthropic.com", "claude.ai"), "Anthropic"),
]
# a few well-known address blocks for hosts without reverse DNS
ORG_NETS = [(ipaddress.ip_network(n), o) for n, o in [
    ("104.16.0.0/13", "Cloudflare"), ("172.64.0.0/13", "Cloudflare"), ("162.158.0.0/15", "Cloudflare"),
    ("173.245.48.0/20", "Cloudflare"), ("188.114.96.0/20", "Cloudflare"), ("141.101.64.0/18", "Cloudflare"),
    ("160.79.104.0/23", "Anthropic"),
    ("142.250.0.0/15", "Google"), ("172.217.0.0/16", "Google"), ("216.58.192.0/19", "Google"),
    ("157.240.0.0/16", "Meta"), ("31.13.24.0/21", "Meta"),
    ("140.82.112.0/20", "GitHub"), ("185.199.108.0/22", "GitHub"),
    ("17.0.0.0/8", "Apple"), ("151.101.0.0/16", "Fastly"), ("199.232.0.0/16", "Fastly"),
]]


def org_name(ip, host):
    """Best-effort friendly name for a remote endpoint."""
    if host:
        h = host.lower().rstrip(".")
        if h in ("_gateway",):
            return "your router"
        for sufs, org in ORG_SUFFIXES:
            if any(h == s or h.endswith("." + s) for s in sufs):
                return org
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return host or ip
    for net, org in ORG_NETS:
        if a.version == net.version and a in net:
            return org
    if a.is_private or a.is_link_local:
        return "local network"
    if host and not re.match(r"^[\d.:-]+$", host):
        parts = host.rstrip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host
    return ip


def build_journeys(conns, ifaces_by_name):
    """Fold proxy hops into one journey per (app, destination).

    An app's socket on a tun device is matched to the proxy's outbound socket (on a real
    interface) to the same remote ip:port; that outbound interface is the journey's exit.
    The proxy app is whoever owns host-internal sockets on the tun device."""
    tun = {n for n, i in ifaces_by_name.items() if i["kind"] == "tun"}
    proxies = {c["app"] for c in conns if c["internal"] and c["iface"] in tun}
    outbound = collections.defaultdict(list)
    for c in conns:
        if c["app"] in proxies and not c["internal"] and c["iface"] not in tun:
            outbound[(c["proto"], c["remote_ip"], c["remote_port"])].append(c)
    relayed = set()
    journeys = {}

    # Pair each app-side tun socket with one proxy outbound socket to the same ip:port.
    # The proxy passes the (encrypted) stream through, so byte totals of the two legs are
    # close: pair greedily by smallest byte-count distance. UDP has no counters -> any match.
    inbound = collections.defaultdict(list)
    for c in conns:
        if not c["internal"] and c["app"] not in proxies and c["iface"] in tun:
            inbound[(c["proto"], c["remote_ip"], c["remote_port"])].append(c)
    pair = {}
    for key, apps_side in inbound.items():
        cands = outbound.get(key, [])
        if not cands:
            continue
        def size(x):
            return (x["sent"] or 0) + (x["recv"] or 0)
        dist = sorted(((abs(size(a) - size(b)) / (max(size(a), size(b)) + 1), i, k)
                       for i, a in enumerate(apps_side) for k, b in enumerate(cands)))
        used_a, used_b = set(), set()
        for _d, i, k in dist:
            if i in used_a or k in used_b:
                continue
            used_a.add(i); used_b.add(k)
            pair[apps_side[i]["id"]] = [cands[k]]
        for i, a in enumerate(apps_side):  # more app sockets than proxy sockets: share
            pair.setdefault(a["id"], cands)

    def j_for(app, org):
        return journeys.setdefault((app, org), {
            "app": app, "dest": org, "in_rate": 0.0, "out_rate": 0.0, "conns": 0,
            "udp": 0, "exits": collections.Counter(), "via": set(), "hosts": set()})

    for c in conns:
        if c["internal"] or c["app"] in proxies:
            continue
        j = j_for(c["app"], c["org"])
        if c["iface"] in tun:
            m = pair.get(c["id"], [])
            for p in m:
                relayed.add(p["id"])
                j["exits"][p["iface"]] += 1
                j["via"].add(p["app"])
            if not m:
                j["exits"]["(proxy, exit not seen)"] += 1
                j["via"].update(proxies)
            c["exit"] = ",".join(sorted({p["iface"] for p in m})) or None
            c["via"] = ",".join(sorted({p["app"] for p in m})) or None
        else:
            j["exits"][c["iface"]] += 1
        j["in_rate"] += c["in_rate"] or 0
        j["out_rate"] += c["out_rate"] or 0
        j["conns"] += 1
        j["udp"] += c["proto"] == "udp"
        j["hosts"].add(c["host"] or c["remote_ip"])
    # the proxy's own traffic that isn't relaying a visible app connection
    for c in conns:
        if c["app"] in proxies and not c["internal"] and c["iface"] not in tun and c["id"] not in relayed:
            j = j_for(c["app"], c["org"])
            j["exits"][c["iface"]] += 1
            j["in_rate"] += c["in_rate"] or 0
            j["out_rate"] += c["out_rate"] or 0
            j["conns"] += 1
            j["udp"] += c["proto"] == "udp"
            j["hosts"].add(c["host"] or c["remote_ip"])
            j["own"] = True
    out = []
    for j in journeys.values():
        j["exits"] = dict(j["exits"])
        j["via"] = sorted(j["via"])
        j["hosts"] = sorted(j["hosts"])[:8]
        out.append(j)
    return out, sorted(proxies)


# ---------------------------------------------------------------- collector

SS_LINE = re.compile(r"^(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s*(.*)$")
USERS_RE = re.compile(r'\("([^"]*)",pid=(\d+),fd=\d+\)')


class Collector:
    def __init__(self, interval, rdns):
        self.interval = interval
        self.ifs = Interfaces()
        self.rdns = rdns
        self.lock = threading.Lock()
        self.prev_sock = {}     # key -> (sent, recv)
        self.prev_if = {}
        self.totals_app = collections.Counter()   # app -> bytes (in+out) seen
        self.totals_app_io = collections.defaultdict(lambda: [0, 0])
        self.hist_t = collections.deque(maxlen=HISTORY)
        self.hist_app = collections.defaultdict(lambda: collections.deque(maxlen=HISTORY))
        self.hist_if = collections.defaultdict(lambda: collections.deque(maxlen=HISTORY))
        self.snapshot = {"ready": False}
        self.cg_cache = {}      # cgroup -> (time, [(pid, comm)])
        self.cmd_cache = {}

    # -- process info
    def cg_procs(self, cg):
        now = time.time()
        hit = self.cg_cache.get(cg)
        if hit and now - hit[0] < 10:
            return hit[1]
        procs = []
        txt = read_text(f"/sys/fs/cgroup{cg}/cgroup.procs", 65536)
        if txt:
            for p in txt.split()[:20]:
                comm = (read_text(f"/proc/{p}/comm") or "").strip()
                procs.append((int(p), comm))
        self.cg_cache[cg] = (now, procs)
        return procs

    def cmdline(self, pid):
        if pid in self.cmd_cache:
            return self.cmd_cache[pid]
        raw = read_text(f"/proc/{pid}/cmdline", 2048)
        cmd = raw.replace("\0", " ").strip()[:300] if raw else None
        if len(self.cmd_cache) > 5000:
            self.cmd_cache.clear()
        self.cmd_cache[pid] = cmd
        return cmd

    # -- socket parsing
    def parse_ss(self):
        out = run(["ss", "-HtuniepO", "state", "connected"])
        socks = []
        for line in out.splitlines():
            m = SS_LINE.match(line.strip())
            if not m:
                continue
            proto, state, _rq, _sq, local, peer, rest = m.groups()
            if state in SKIP_STATES:
                continue
            lip, lif, lport = split_addr(local)
            rip, _rif, rport = split_addr(peer)
            users = USERS_RE.findall(rest)
            uid = re.search(r"\buid:(\d+)", rest)
            cg = re.search(r"\bcgroup:(\S+)", rest)
            sk = re.search(r"\bsk:([0-9a-f]+)", rest)
            sent = re.search(r"\bbytes_sent:(\d+)", rest)
            recv = re.search(r"\bbytes_received:(\d+)", rest)
            rtt = re.search(r"\brtt:([\d.]+)", rest)
            # ss omits zero-valued counters; any TCP socket with tcp_info gets 0 defaults
            has_info = proto == "tcp" and (sent or recv or rtt or " cwnd:" in rest)
            socks.append({
                "proto": proto, "state": state,
                "lip": lip, "lif": lif, "lport": lport,
                "rip": rip, "rport": rport,
                "users": [(n, int(p)) for n, p in users],
                "uid": int(uid.group(1)) if uid else None,
                "cgroup": cg.group(1) if cg else None,
                "sk": sk.group(1) if sk else f"{local}-{peer}",
                "sent": int(sent.group(1)) if sent else (0 if has_info else None),
                "recv": int(recv.group(1)) if recv else (0 if has_info else None),
                "rtt": float(rtt.group(1)) if rtt else None,
            })
        return socks

    def identify(self, s):
        """Return (app, pids, owner_source)."""
        if s["users"]:
            name = s["users"][0][0]
            pids = sorted({p for _, p in s["users"]})
            return name, [(p, name) for p in pids], "socket"
        cg_app = app_from_cgroup(s["cgroup"])
        if cg_app:
            return cg_app, self.cg_procs(s["cgroup"]), "cgroup"
        if s["uid"] is not None:
            return f"user:{username(s['uid'])}", [], "uid"
        return "kernel", [], "none"

    # -- one sample
    def tick(self, dt):
        now = time.time()
        if now - self.ifs.loaded > 15:
            self.ifs.refresh()

        socks = self.parse_ss()
        new_prev = {}
        conns = []
        app_rate = collections.defaultdict(lambda: [0.0, 0.0])
        app_conns = collections.Counter()
        app_lo = collections.Counter()
        if_tcp = collections.defaultdict(lambda: [0.0, 0.0])   # iface -> [in, out] measured via tcp_info
        app_meta = {}
        flows = collections.defaultdict(float)   # (app, iface, remote) -> rate
        flow_conns = collections.Counter()

        for s in socks:
            key = (s["proto"], s["sk"])
            app, procs, src = self.identify(s)
            iface = self.ifs.for_local(s["lip"], s["lif"])
            if s["lif"] is None and iface == "?":
                iface = self.ifs.for_local(s["rip"], None)
            internal = self.ifs.is_internal(s["lip"], s["rip"], iface)
            out_r = in_r = None
            if s["sent"] is not None:
                new_prev[key] = (s["sent"], s["recv"])
                p = self.prev_sock.get(key)
                if p is not None:
                    out_r = max(0, s["sent"] - p[0]) / dt
                    in_r = max(0, s["recv"] - p[1]) / dt
                else:
                    out_r = in_r = 0.0
                # host-internal sockets (loopback, tun peer) have both ends on this
                # host: keep them out of the app rates so local IPC (e.g. app ->
                # local proxy) is not counted as network traffic; report separately.
                if internal:
                    app_lo[app] += out_r + in_r
                else:
                    self.totals_app_io[app][0] += out_r * dt
                    self.totals_app_io[app][1] += in_r * dt
                    app_rate[app][0] += out_r
                    app_rate[app][1] += in_r
            if out_r is not None:
                if_tcp[iface][0] += in_r
                if_tcp[iface][1] += out_r
            app_conns[app] += 1
            if app not in app_meta:
                app_meta[app] = {
                    "source": src,
                    "user": username(s["uid"]),
                    "cgroup": s["cgroup"],
                    "procs": [{"pid": p, "comm": c, "cmd": self.cmdline(p)} for p, c in procs[:8]],
                }
            host = self.rdns.lookup(s["rip"])
            remote = host or s["rip"]
            rate = (out_r or 0) + (in_r or 0)
            flows[(app, iface, remote, internal)] += rate
            flow_conns[(app, iface, remote, internal)] += 1
            conns.append({
                "id": f"{s['proto']}:{s['sk']}",
                "proto": s["proto"], "state": s["state"], "app": app,
                "pids": [p for p, _ in procs][:4], "user": username(s["uid"]),
                "iface": iface,
                "local": f"{s['lip']}:{s['lport']}",
                "remote_ip": s["rip"], "remote_port": s["rport"], "host": host,
                "internal": internal, "org": org_name(s["rip"], host),
                "out_rate": out_r, "in_rate": in_r,
                "sent": s["sent"], "recv": s["recv"], "rtt": s["rtt"],
            })
        self.prev_sock = new_prev

        # interfaces
        counters = self.ifs.counters()
        if_rates = {}
        for name, (rx, tx) in counters.items():
            p = self.prev_if.get(name)
            if p:
                if_rates[name] = (max(0, rx - p[0]) / dt, max(0, tx - p[1]) / dt)
            else:
                if_rates[name] = (0.0, 0.0)
        self.prev_if = counters
        if_conns = collections.Counter(c["iface"] for c in conns)

        # history
        t = round(now, 1)
        self.hist_t.append(t)
        seen_apps = set(app_rate) | set(self.hist_app)
        for a in seen_apps:
            r = app_rate.get(a, (0, 0))
            h = self.hist_app[a]
            while len(h) < len(self.hist_t) - 1:
                h.append((0, 0))
            h.append((round(r[0]), round(r[1])))
        for name, r in if_rates.items():
            h = self.hist_if[name]
            while len(h) < len(self.hist_t) - 1:
                h.append((0, 0))
            h.append((round(r[0]), round(r[1])))
        # drop apps that are long gone and idle
        for a in list(self.hist_app):
            if a not in app_conns and not any(sum(x) for x in self.hist_app[a]):
                del self.hist_app[a]

        apps = []
        for a in set(app_conns) | set(self.totals_app_io):
            r = app_rate.get(a, (0, 0))
            tot = self.totals_app_io.get(a, [0, 0])
            meta = app_meta.get(a, {})
            apps.append({
                "app": a, "out_rate": r[0], "in_rate": r[1],
                "out_total": tot[0], "in_total": tot[1],
                "conns": app_conns.get(a, 0), "internal_rate": app_lo.get(a, 0), **meta,
            })
        apps.sort(key=lambda x: (-(x["out_rate"] + x["in_rate"]), -x["conns"]))

        ifaces = []
        for name, info in self.ifs.ifaces.items():
            rx, tx = counters.get(name, (0, 0))
            r = if_rates.get(name, (0, 0))
            ifaces.append({**info, "rx_rate": r[0], "tx_rate": r[1],
                           "rx_total": rx, "tx_total": tx,
                           "conns": if_conns.get(name, 0),
                           "tcp_in_rate": if_tcp[name][0] if name in if_tcp else 0.0,
                           "tcp_out_rate": if_tcp[name][1] if name in if_tcp else 0.0})
        ifaces.sort(key=lambda x: (KIND_ORDER.index(x["kind"]) if x["kind"] in KIND_ORDER else 99,
                                   int(m.group(1)) if (m := re.search(r"(\d+)$", x["name"])) else 0,
                                   x["name"]))

        flow_list = [{"app": a, "iface": i, "remote": r, "internal": x, "rate": v,
                      "conns": flow_conns[(a, i, r, x)]}
                     for (a, i, r, x), v in flows.items()]

        journeys, proxies = build_journeys(conns, self.ifs.ifaces)

        snap = {
            "ready": True, "time": now, "interval": self.interval,
            "journeys": journeys, "proxies": proxies,
            "apps": apps, "ifaces": ifaces, "conns": conns, "flows": flow_list,
            "history": {
                "t": list(self.hist_t),
                "apps": {a: list(h) for a, h in self.hist_app.items()},
                "ifaces": {i: list(h) for i, h in self.hist_if.items()},
            },
        }
        with self.lock:
            self.snapshot = snap

    def loop(self):
        self.ifs.refresh()
        self.prev_if = self.ifs.counters()
        last = time.monotonic()
        while True:
            time.sleep(self.interval)
            now = time.monotonic()
            dt, last = now - last, now
            try:
                self.tick(dt)
            except Exception as e:  # keep the collector alive
                print("collector error:", repr(e), flush=True)

    def get(self):
        with self.lock:
            return self.snapshot


# ---------------------------------------------------------------- HTTP

def make_handler(collector):
    index_path = os.path.join(HERE, "static", "index.html")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # refuse requests carrying a foreign Host header (DNS-rebinding guard)
            host = (self.headers.get("Host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost", "[::1]"):
                return self.send(403, b"forbidden", "text/plain")
            if self.path in ("/", "/index.html"):
                with open(index_path, "rb") as f:
                    return self.send(200, f.read(), "text/html; charset=utf-8")
            if self.path.startswith("/api/snapshot"):
                body = json.dumps(collector.get(), separators=(",", ":")).encode()
                return self.send(200, body, "application/json")
            self.send(404, b"not found", "text/plain")

    return H


def main():
    ap = argparse.ArgumentParser(description="Live per-app / per-interface traffic dashboard")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--interval", type=float, default=1.0, help="sampling interval, seconds")
    ap.add_argument("--no-rdns", action="store_true", help="disable reverse-DNS lookups")
    ap.add_argument("--once", action="store_true", help="take two samples, print JSON summary, exit")
    args = ap.parse_args()

    c = Collector(args.interval, RDNS(not args.no_rdns))
    if args.once:
        c.ifs.refresh()
        c.prev_if = c.ifs.counters()
        c.tick(args.interval)
        time.sleep(args.interval)
        c.tick(args.interval)
        s = c.get()
        print(json.dumps({"apps": s["apps"][:10], "ifaces": s["ifaces"],
                          "n_conns": len(s["conns"])}, indent=1, default=str))
        return

    threading.Thread(target=c.loop, daemon=True).start()
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(c))
    except OSError as e:
        if e.errno == 98:
            raise SystemExit(f"networkviz: port {args.port} is already in use. Another copy may be "
                             f"running (http://127.0.0.1:{args.port}/), or pick one with --port N.")
        raise
    print(f"networkviz: http://127.0.0.1:{args.port}/  (Ctrl-C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
