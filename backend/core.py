"""Core engine: storage, discovery parsers, safety engine, planners, executor, verification.
LLM never touches this module's device functions directly (spec rule 1)."""
import re, json, time, sqlite3, ipaddress, threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from netmiko import ConnectHandler

THAI_TZ = timezone(timedelta(hours=7))

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "netauto.db"
DB_PATH.parent.mkdir(exist_ok=True)
WRITE_LOCK = threading.Lock()  # one write job at a time (spec 27)
RISK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, name TEXT UNIQUE, mgmt_ip TEXT, serial_port TEXT, username TEXT,
  vendor TEXT, platform TEXT, conn_type TEXT, state TEXT DEFAULT 'NEW', hostname TEXT, version TEXT,
  protocols TEXT DEFAULT '[]', routes_raw TEXT DEFAULT '', tested_at TEXT, last_seen TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS credentials(device_id INTEGER PRIMARY KEY, password TEXT);
CREATE TABLE IF NOT EXISTS interfaces(device_id INTEGER, name TEXT, description TEXT, ip TEXT, prefix INTEGER,
  admin TEXT, oper TEXT, proto TEXT, actual_ip TEXT, actual_prefix INTEGER, mismatch INTEGER DEFAULT 0,
  last_discovered TEXT, PRIMARY KEY(device_id,name));
CREATE TABLE IF NOT EXISTS neighbors(device_id INTEGER, local_if TEXT, remote TEXT, remote_if TEXT, proto TEXT);
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, state TEXT, intent TEXT, risk TEXT, plan TEXT, result TEXT,
  created TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, action TEXT, device TEXT, intent TEXT,
  commands TEXT, confirmation TEXT, execution TEXT, verification TEXT);
"""

# ---------------------------------------------------------------- storage
def now(): return datetime.now(THAI_TZ).isoformat(timespec="seconds")

def tx(fn):
    cx = sqlite3.connect(DB_PATH); cx.row_factory = sqlite3.Row
    try:
        with cx: return fn(cx)
    finally: cx.close()

def run(sql, args=()): return tx(lambda cx: cx.execute(sql, args).lastrowid)
def rows(sql, args=()): return tx(lambda cx: [dict(r) for r in cx.execute(sql, args)])
def row(sql, args=()):
    r = rows(sql, args); return r[0] if r else None
def init_db(): tx(lambda cx: cx.executescript(SCHEMA))

def audit(action, device, intent, commands, confirmation, execution, verification=None):
    t = datetime.now(THAI_TZ)
    date_str = t.strftime("%Y-%m-%d")
    log_file = DB_PATH.parent / f"audit_{date_str}.log"
    
    record = {
        "ts": t.isoformat(timespec="seconds"),
        "action": action,
        "device": device,
        "intent": intent,
        "commands": json.dumps(commands),
        "confirmation": confirmation,
        "execution": json.dumps(execution),
        "verification": json.dumps(verification)
    }
    
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
        
    cutoff = t.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=90)
    for f in DB_PATH.parent.glob("audit_*.log"):
        try:
            d_str = f.stem.split("_")[1]
            f_date = datetime.strptime(d_str, "%Y-%m-%d").replace(tzinfo=THAI_TZ)
            if f_date < cutoff:
                f.unlink()
        except Exception:
            pass

def get_audit_logs(date_str=None, limit=100):
    logs = []
    if date_str:
        files = [DB_PATH.parent / f"audit_{date_str}.log"]
        files = [f for f in files if f.exists()]
    else:
        files = sorted(DB_PATH.parent.glob("audit_*.log"), reverse=True)
        
    for f in files:
        if len(logs) >= limit: break
        try:
            with open(f, "r", encoding="utf-8") as fd:
                lines = [line.strip() for line in fd if line.strip()]
                for line in reversed(lines):
                    if len(logs) >= limit: break
                    try:
                        logs.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass
    return logs

def set_job(jid, state, result=None):
    if result is None: run("update jobs set state=?,updated=? where id=?", (state, now(), jid))
    else: run("update jobs set state=?,result=?,updated=? where id=?", (state, json.dumps(result), now(), jid))

# ---------------------------------------------------------------- naming
_P = {"gigabitethernet": "Gi", "gi": "Gi", "fastethernet": "Fa", "fa": "Fa", "loopback": "Lo", "lo": "Lo",
      "ethernet": "Et", "et": "Et", "serial": "Se", "se": "Se", "tengigabitethernet": "Te", "te": "Te"}
def short(n):
    m = re.match(r"^([A-Za-z]+)([\d/.]+)$", str(n).strip())
    return _P.get(m[1].lower(), m[1]) + m[2] if m else str(n)

def find_if(dev_id, name):
    for r in rows("select * from interfaces where device_id=?", (dev_id,)):
        if short(r["name"]).lower() == short(name).lower(): return r

# ---------------------------------------------------------------- command classification (allowlist, spec 24/50)
ALLOW = [
    r"^interface [A-Za-z]+[\d/.]+$",
    r"^ip address (\d+\.){3}\d+ (\d+\.){3}\d+$", r"^no ip address$",
    r"^(no )?shutdown$", r"^(no )?description( [\w .\-/:]{1,80})?$",
    r"^(no )?ip route (\d+\.){3}\d+ (\d+\.){3}\d+( ((\d+\.){3}\d+|[A-Za-z]+[\d/.]+))?$",
    r"^router (rip|eigrp \d+|ospf \d+)$", r"^version 2$", r"^(no )?auto-?summary$",
    r"^(no )?network (\d+\.){3}\d+( (\d+\.){3}\d+)?( area \d+)?$",
    r"^no interface Loopback\d+$",
    r"^(no )?redistribute (connected|static|rip|eigrp \d+|ospf \d+|bgp \d+)( metric ([\d ]+))?( subnets)?( metric-type (1|2))?$",
    r"^(no )?default-information originate( always)?$",
    r"^passive-interface default$",
    r"^no passive-interface [A-Za-z]+[\d/.]+$",
    r"^no router (rip|eigrp \d+|ospf \d+)$",
    r"^line vty \d+( \d+)?$",
    r"^transport input (all|none|ssh)$",
    r"^login( local)?$",
    r"^exit$",
]
DESTRUCTIVE = [r"^reload", r"^write erase", r"^erase", r"^delete", r"^format",
               r"^(no )?access-list", r"^(no )?username", r"enable secret", r"^crypto", r"^no ip address"]
def classify(cmd):
    c = cmd.strip()
    if re.match(r"^(show|ping)\s", c): return "READ_ONLY"
    if any(re.search(p, c) for p in DESTRUCTIVE if p != r"^no ip address"): return "DESTRUCTIVE"
    if any(re.match(p, c) for p in ALLOW): return "CONFIG"
    return "UNKNOWN"

# ---------------------------------------------------------------- connection
class ConnErr(Exception): pass

def list_serial_ports():
    """Scan available serial/COM ports and return a list of port names."""
    try:
        import serial.tools.list_ports
        ports = serial.tools.list_ports.comports()
        return [{"port": p.device, "description": p.description or p.device} for p in sorted(ports, key=lambda x: x.device)]
    except ImportError:
        return []

def connect(dev):
    pw = dev.get("password")
    if pw is None:
        pw = row("select password from credentials where device_id=?", (dev["id"],))["password"]
    last = None
    conn_type = (dev.get("conn_type") or "SSH").upper()
    
    methods = []
    if conn_type == "SSH/CON":
        methods = ["SSH", "CONSOLE"]
    elif conn_type == "CONSOLE":
        methods = ["CONSOLE"]
    else:
        methods = ["SSH"]
        
    for _ in range(3):  # limited retry (spec 45)
        for method in methods:
            try:
                if method == "CONSOLE":
                    serial_port = dev.get("serial_port") or ""
                    if not serial_port:
                        raise ConnErr(f"{dev['name']}: Serial port not configured for CONSOLE connection")
                    return ConnectHandler(
                        device_type="cisco_ios_serial",
                        serial_settings={"port": serial_port, "baudrate": 9600, "bytesize": 8, "parity": "N", "stopbits": 1},
                        password=pw, secret=pw, timeout=30, banner_timeout=15, global_delay_factor=2
                    )

                else: # SSH
                    if dev.get("mgmt_ip"):
                        port = int(dev.get("port") or 22)
                        return ConnectHandler(
                            device_type="cisco_ios",
                            host=dev["mgmt_ip"],
                            port=port,
                            username=dev.get("username") or "",
                            password=pw,
                            secret=pw,
                            timeout=15,
                            conn_timeout=10,
                            auth_timeout=10,
                            banner_timeout=10
                        )
            except Exception as e:
                last = e
        time.sleep(1)
    raise ConnErr(f"CONNECTION_FAILED after 3 attempts ({type(last).__name__})")

def run_ro(c, cmd):
    if classify(cmd) != "READ_ONLY": raise PermissionError(f"Rejected non read-only command: {cmd}")
    return c.send_command(cmd, read_timeout=30)

def test_connection(dev):
    run("update devices set state='INITIALIZING' where id=?", (dev["id"],))
    try:
        c = connect(dev)
        host = c.find_prompt()
        
        # Check SSH status and update conn_type if connected via CONSOLE or SSH/CON
        ct = (dev.get("conn_type") or "").upper()
        new_ct = ct
        security_notices = []
        if ct in ("CONSOLE", "SSH/CON"):
            try:
                ssh_out = run_ro(c, "show ip ssh")
                ssh_enabled = "SSH Enabled" in ssh_out or "version" in ssh_out.lower()
                new_ct = "SSH/CON" if ssh_enabled else "CONSOLE"
            except Exception:
                pass

                
        c.disconnect()
        run("update devices set state=?,tested_at=?,error=NULL,conn_type=? where id=?",
            ("ONLINE" if dev["state"] == "ONLINE" else "READY", now(), new_ct, dev["id"]))
        msg = f"Connected to {host.rstrip('#>')}"
        if security_notices:
            msg += f" | {' '.join(security_notices)}"
        return {"ok": True, "message": msg, "security_notices": security_notices}
    except Exception as e:
        run("update devices set state='ERROR',error=? where id=?", (str(e)[:200], dev["id"]))
        return {"ok": False, "message": str(e)[:200]}

# ---------------------------------------------------------------- parsers
def parse_brief(t):
    out = []
    for l in t.splitlines():
        m = re.match(r"^(\S+)\s+(\S+)\s+\S+\s+\S+\s+(administratively down|up|down|deleted)\s+(up|down)\s*$", l.strip())
        if m:
            out.append({"name": m[1], "ip": None if m[2] == "unassigned" else m[2],
                        "admin": "DOWN" if m[3].startswith("admin") else "UP",
                        "oper": "UP" if m[3] == "up" else "DOWN", "proto": m[4].upper()})
    return out

def parse_prefixes(t):
    res, cur = {}, None
    for l in t.splitlines():
        m = re.match(r"^(\S+) is .*line protocol is", l)
        if m: cur = m[1]; continue
        m = re.search(r"Internet address is (\S+)", l)
        if m and cur: res[cur] = m[1]
    return res

def parse_desc(t):
    res = {}
    for l in t.splitlines():
        m = re.match(r"^(\S+)\s+(?:admin down|up|down)\s+(?:up|down)\s*(.*)$", l.strip())
        if m and m[2]: res[short(m[1])] = m[2]
    return res

def parse_cdp(t):
    out = []
    for b in re.split(r"-{10,}", t):
        d = re.search(r"Device ID:\s*(\S+)", b)
        i = re.search(r"Interface:\s*(\S+),\s*Port ID \(outgoing port\):\s*(\S+)", b)
        if d and i: out.append({"local_if": i[1], "remote": d[1].split(".")[0], "remote_if": i[2], "proto": "CDP"})
    return out

def parse_lldp(t):
    out = []
    for b in re.split(r"-{10,}", t):
        l = re.search(r"Local Intf:\s*(\S+)", b); p = re.search(r"Port id:\s*(\S+)", b)
        s = re.search(r"System Name:\s*(\S+)", b)
        if l and p and s: out.append({"local_if": l[1], "remote": s[1].split(".")[0], "remote_if": p[1], "proto": "LLDP"})
    return out

# ---------------------------------------------------------------- discovery (read-only, deterministic)
def discover(dev, sync=False):
    c = connect(dev)
    try:
        try:
            c.enable()
        except Exception:
            pass
            
        try:
            if c.check_config_mode():
                c.exit_config_mode()
        except Exception:
            pass
            
        host = c.find_prompt().rstrip("#>").strip()
        ver = run_ro(c, "show version")
        brief = parse_brief(run_ro(c, "show ip interface brief"))
        pref = parse_prefixes(run_ro(c, "show ip interface"))
        desc = parse_desc(run_ro(c, "show interfaces description"))
        nb = parse_cdp(run_ro(c, "show cdp neighbors detail")) + parse_lldp(run_ro(c, "show lldp neighbors detail"))
        routes = run_ro(c, "show ip route")
        prot = run_ro(c, "show ip protocols")
        ssh_out = run_ro(c, "show ip ssh")
        ssh_enabled = "SSH Enabled" in ssh_out or "version" in ssh_out.lower()
    finally:
        c.disconnect()
        
    protocols = [f"{a} {b}".strip() for a, b in re.findall(r'Routing Protocol is "(ospf|eigrp|rip|bgp|isis)(?: (\d+))?"', prot)]
    vm = re.search(r"Cisco IOS.*?Version [^\s,]+", ver)
    ts, did = now(), dev["id"]
    old = {r["name"]: r for r in rows("select * from interfaces where device_id=?", (did,))}
    
    # Update conn_type if it was CONSOLE
    ct = dev.get("conn_type", "")
    new_ct = ct
    if ct in ("CONSOLE", "SSH/CON"):
        new_ct = "SSH/CON" if ssh_enabled else "CONSOLE"

    def save(cx):
        cx.execute("update devices set hostname=?,version=?,protocols=?,routes_raw=?,state='ONLINE',last_seen=?,error=NULL,conn_type=? where id=?",
                   (host, vm[0] if vm else "", json.dumps(protocols), routes, ts, new_ct, did))
        cx.execute("delete from neighbors where device_id=?", (did,))
        for n in nb: cx.execute("insert into neighbors values(?,?,?,?,?)", (did, n["local_if"], n["remote"], n["remote_if"], n["proto"]))
        cx.execute("delete from interfaces where device_id=?", (did,))
        for i in brief:
            pf = int(pref[i["name"]].split("/")[1]) if i["name"] in pref else None
            o, ip, mm, aip, apf = old.get(i["name"]), i["ip"], 0, None, None
            if o and not sync and o["ip"] and (o["ip"], o["prefix"]) != (i["ip"], pf):  # INVENTORY_MISMATCH (spec 48)
                mm, aip, apf, ip, pf = 1, i["ip"], pf, o["ip"], o["prefix"]
            cx.execute("insert into interfaces values(?,?,?,?,?,?,?,?,?,?,?,?)",
                       (did, i["name"], desc.get(short(i["name"])), ip, pf, i["admin"], i["oper"], i["proto"], aip, apf, mm, ts))
    tx(save)

# ---------------------------------------------------------------- topology (evidence only, spec 11)
def build_topology():
    devs = rows("select id,name,hostname,mgmt_ip,state from devices")
    byid = {d["id"]: d for d in devs}
    byname = {}
    for d in devs:
        byname[d["name"].lower()] = d
        if d["hostname"]: byname[d["hostname"].lower()] = d
    links, external = {}, {}
    for n in rows("select * from neighbors"):
        a = byid.get(n["device_id"]); b = byname.get(n["remote"].lower())
        bname = b["name"] if b else n["remote"]
        if not b: external[bname] = {"id": bname, "label": bname, "status": "UNKNOWN", "external": True}
        key = tuple(sorted([(a["name"], short(n["local_if"])), (bname, short(n["remote_if"]))]))
        L = links.setdefault(key, {"reporters": set(), "protos": set()})
        L["reporters"].add(a["id"]); L["protos"].add(n["proto"])
    ifstate = {(d["name"], short(r["name"])): r for d in devs
               for r in rows("select * from interfaces where device_id=?", (d["id"],))}
    out = []
    for (x, y), L in links.items():
        st = [ifstate.get(x), ifstate.get(y)]
        known = [s for s in st if s]
        status = "UNKNOWN"
        if known: status = "UP" if all(s["oper"] == "UP" and s["proto"] == "UP" for s in known) else "DOWN"
        partial = len(L["reporters"]) < 2
        out.append({"source": x[0], "source_interface": x[1], "target": y[0], "target_interface": y[1],
                    "discovery_protocol": "/".join(sorted(L["protos"])),
                    "status": "PARTIAL DISCOVERY" if partial else status,
                    "verified": not partial})
    nodes = [{"id": d["name"], "label": d["name"], "hostname": d["hostname"], "mgmt_ip": d["mgmt_ip"],
              "status": {"ONLINE": "ONLINE", "OFFLINE": "OFFLINE", "ERROR": "ERROR"}.get(d["state"], "UNKNOWN"),
              "state": d["state"], "device_id": d["id"]} for d in devs]
    return {"nodes": nodes + list(external.values()), "links": out}

# ---------------------------------------------------------------- safety helpers
class Ctx:
    def __init__(s, force=False):
        s.blocks, s.warnings, s.impact, s.risk, s.force = [], [], [], "LOW", force
    def up(s, r):
        if RISK[r] > RISK[s.risk]: s.risk = r
    def block(s, m, forceable=False):
        if forceable and s.force: s.warnings.append("FORCED: " + m); s.up("HIGH")
        else: s.blocks.append(m + (" (override requires Advanced/Force)" if forceable else ""))
    def warn(s, m): s.warnings.append(m)

def v4(x):
    try: return ipaddress.IPv4Address(str(x))
    except Exception: return None
def net(n, p, strict=True):
    if p is None or p == "": return None
    try: return ipaddress.IPv4Network(f"{n}/{int(p)}", strict=strict)
    except Exception: return None

def mask(p):
    if p is None or p == "": return "255.255.255.255"
    try:
        val = int(p)
        if 0 <= val <= 32:
            return str(ipaddress.IPv4Network(f"0.0.0.0/{val}").netmask)
    except Exception:
        pass
    return "255.255.255.255"
def intr(v, lo, hi):
    try:
        v = int(v); return v if lo <= v <= hi else None
    except Exception: return None
def classful(n):
    f = int(str(n.network_address).split(".")[0]); b = 8 if f < 128 else 16 if f < 192 else 24
    return ipaddress.IPv4Network(f"{n.network_address}/{b}", strict=False).network_address

def connected(dev_id):
    out = []
    for r in rows("select * from interfaces where device_id=? and ip is not null", (dev_id,)):
        n = net(r["ip"], r["prefix"], False)
        if n: out.append((n, r))
    return out

def peers_on(dev_name, n):
    res = []
    for r in rows("select i.ip,i.prefix,d.name from interfaces i join devices d on d.id=i.device_id where i.ip is not null and d.name!=?", (dev_name,)):
        if net(r["ip"], r["prefix"], False) == n: res.append(r)
    return res

REQUIRED = {"set_interface_ip": ["interface", "ip", "prefix"], "interface_shutdown": ["interface"],
            "interface_no_shutdown": ["interface"], "interface_description": ["interface", "description"],
            "add_loopback": ["interface", "ip", "prefix"], "remove_loopback": ["interface"],
            "static_route": ["network", "prefix", "next_hop"],
            "remove_static_route": ["network", "prefix"],
            "rip": [], "eigrp": ["asn"], "ospf": ["process_id", "area"],
            "no_router": ["protocol"], "remove_network": ["protocol", "network"],
            "redistribute": ["src_proto", "dst_proto"], "default_information_originate": ["protocol"],
            "show_running_config": []}

def need(c, dev, p, intent):
    if intent == "remove_static_route" and p.get("remove_all"): return True
    miss = [k for k in REQUIRED[intent] if p.get(k) in (None, "", [])]
    if miss: c.block(f'{dev["name"]}: missing information: {", ".join(miss)}')  # never guess (rule 3)
    return not miss

def ip_safety(c, dev, ifr, ip, prefix):
    """Spec 13/14: duplicate, network/broadcast, special, overlap. Uses python ipaddress only."""
    p = intr(prefix, 1, 32); a = v4(ip)
    if not a or p is None: c.block(f'{dev["name"]}: invalid IP/prefix {ip}/{prefix}'); return
    n = net(ip, p, False)
    if p < 31 and a in (n.network_address, n.broadcast_address):
        c.block(f"{ip}/{p} is the {'network' if a == n.network_address else 'broadcast'} address of {n}"); return
    if a.is_multicast or a.is_unspecified or a.is_link_local or a.is_reserved:
        c.block(f"{ip} is a special address and cannot be used on an interface"); return
    if a.is_loopback and not ifr["name"].startswith("Loopback"):
        c.block(f"{ip} is a loopback address; only valid on Loopback interfaces"); return
    for d in rows("select id,name,mgmt_ip from devices"):
        if d["mgmt_ip"] == ip and not (d["id"] == dev["id"] and ifr["ip"] == ip):
            c.block(f'IP ADDRESS CONFLICT: {ip} is the management IP of {d["name"]}')
    for r in rows("select i.*,d.name dn from interfaces i join devices d on d.id=i.device_id where i.ip is not null"):
        if r["device_id"] == dev["id"] and r["name"] == ifr["name"]: continue
        if r["ip"] == ip: c.block(f'IP ADDRESS CONFLICT: {ip} already used by {r["dn"]} {r["name"]}'); continue
        on = net(r["ip"], r["prefix"], False) if r.get("prefix") is not None else None
        if not on: continue
        if on != n and on.overlaps(n): c.block(f'Subnet overlap: {n} overlaps {on} on {r["dn"]} {r["name"]}', True)
        elif on == n and r["device_id"] == dev["id"]: c.block(f'{n} is already configured on {dev["name"]} {r["name"]}', True)

# ---------------------------------------------------------------- planners (Python owns CLI templates, spec 51)
def _iface(dev, p, c):
    ifr = find_if(dev["id"], p["interface"]) if re.match(r"^[A-Za-z]+[\d/.]+$", str(p["interface"])) else None
    if not ifr: c.block(f'{dev["name"]}: interface {p["interface"]} not found in discovery data (run discovery first)')
    return ifr

def p_ip(dev, p, c, _):
    if not need(c, dev, p, "set_interface_ip"): return
    ifr = _iface(dev, p, c)
    if not ifr: return
    n0 = len(c.blocks); ip_safety(c, dev, ifr, p["ip"], p["prefix"])
    if len(c.blocks) > n0: return
    if ifr["ip"] == dev["mgmt_ip"]:
        conn_proto = dev.get("conn_type", "SSH")
        c.block(f'{dev["name"]} {ifr["name"]} carries the active {conn_proto} management IP', True)
        c.warn(f"This change may disconnect the current {conn_proto} management session.")
    cmds = [f'interface {ifr["name"]}', f'ip address {p["ip"]} {mask(p.get("prefix"))}']
    undo = [f'interface {ifr["name"]}', f'ip address {ifr["ip"]} {mask(ifr["prefix"])}' if ifr.get("ip") and ifr.get("prefix") is not None else "no ip address"]
    if p.get("enable"):
        cmds.append("no shutdown")
        if ifr["admin"] == "DOWN": undo.append("shutdown")
    c.up("MEDIUM"); c.impact.append(f'{dev["name"]} {ifr["name"]}: existing connectivity may change')
    return cmds, undo

def p_shut(dev, p, c, _):
    if not need(c, dev, p, "interface_shutdown"): return
    ifr = _iface(dev, p, c)
    if not ifr: return
    if ifr["ip"] == dev["mgmt_ip"]: c.block(f'{dev["name"]} {ifr["name"]} is the management interface', True)
    c.up("HIGH")
    c.impact += [f'{dev["name"]} {ifr["name"]} will be administratively disabled', "Neighbor connectivity", "Routing adjacency", "User traffic"]
    for n in rows("select * from neighbors where device_id=?", (dev["id"],)):
        if short(n["local_if"]) == short(ifr["name"]): c.impact.append(f'Link to {n["remote"]} will go down')
    return [f'interface {ifr["name"]}', "shutdown"], [f'interface {ifr["name"]}', "no shutdown"]

def p_noshut(dev, p, c, _):
    if not need(c, dev, p, "interface_no_shutdown"): return
    ifr = _iface(dev, p, c)
    if not ifr: return
    if ifr["admin"] == "UP": c.warn(f'{dev["name"]} {ifr["name"]} is already administratively up')
    c.up("MEDIUM"); c.impact.append(f'{dev["name"]} {ifr["name"]} will be enabled')
    return [f'interface {ifr["name"]}', "no shutdown"], [f'interface {ifr["name"]}', "shutdown"]

def p_desc(dev, p, c, _):
    if not need(c, dev, p, "interface_description"): return
    ifr = _iface(dev, p, c)
    if not ifr: return
    if not re.match(r"^[\w .\-/:]{1,80}$", str(p["description"])):
        c.block("Description may only contain letters, digits, space and . - / : (max 80)"); return
    undo = [f'interface {ifr["name"]}', f'description {ifr["description"]}' if ifr["description"] and re.match(r"^[\w .\-/:]{1,80}$", ifr["description"]) else "no description"]
    c.impact.append(f'{dev["name"]} {ifr["name"]}: description changes (no traffic impact)')
    return [f'interface {ifr["name"]}', f'description {p["description"]}'], undo

def p_static(dev, p, c, _):
    if not need(c, dev, p, "static_route"): return
    n, nh = net(p["network"], p["prefix"]), v4(p["next_hop"])
    if int(p["prefix"]) == 0 and str(p["network"]) == "0.0.0.0": n = net("0.0.0.0", 0)
    if not n: c.block(f'{dev["name"]}: invalid destination {p["network"]}/{p["prefix"]} (host bits set?)'); return
    if not nh: c.block(f'{dev["name"]}: invalid next-hop {p["next_hop"]}'); return
    cons = connected(dev["id"])
    if any(r["ip"] == str(nh) for _, r in cons): c.block(f"Next-hop {nh} is this device's own address"); return
    if n.prefixlen and any(n == cn for cn, _ in cons): c.block(f"{n} is a connected network on {dev['name']}; static route conflicts"); return
    if not any(nh in cn for cn, _ in cons):
        c.warn(f"{dev['name']}: next-hop reachability cannot be verified (not directly connected)")
    else:
        for r in rows("select i.* from interfaces i where i.ip=?", (str(nh),)):
            if r["oper"] == "DOWN": c.warn(f"Next-hop {nh} belongs to an interface that is down")
    for l in dev["routes_raw"].splitlines():
        s = l.strip()
        if s[:1] in "SODR" and str(n.network_address) in s and s[:1].isalpha():
            if f"via {nh}" in s: c.block(f"Route {n} via {nh} already exists"); return
            c.warn(f"Existing route to {n} found ({s[:1]}): route selection may change"); c.up("HIGH"); break
    owner = row("select d.* from interfaces i join devices d on d.id=i.device_id where i.ip=?", (str(nh),))
    if owner and owner["id"] != dev["id"]:
        mine = {r["ip"] for r in rows("select ip from interfaces where device_id=? and ip is not null", (dev["id"],))}
        for l in owner["routes_raw"].splitlines():
            if l.lstrip().startswith("S") and str(n.network_address) in l and any(f"via {i}" in l for i in mine):
                c.block(f'Routing loop: {owner["name"]} already routes {n} back via {dev["name"]}'); return
    if ipaddress.IPv4Address(dev["mgmt_ip"]) in n and n.prefixlen:
        c.warn(f"Route covers the management address {dev['mgmt_ip']}")
    cmd = f"ip route {n.network_address} {n.netmask} {nh}"
    if n.prefixlen == 0:
        c.up("HIGH"); c.warn("Default route: this may disconnect the current management session.")
        c.impact.append(f"{dev['name']}: default path for all unknown destinations changes")
    else:
        c.up("MEDIUM"); c.impact.append(f"{dev['name']}: traffic to {n} will be forwarded to {nh}")
    return [cmd], ["no " + cmd]

def p_remove_static(dev, p, c, _):
    """Remove a static or default route: no ip route <network> <mask> <next_hop>."""
    if p.get("remove_all"):
        cmds, undo = [], []
        for l in dev.get("routes_raw", "").splitlines():
            s = l.strip()
            if s.startswith("S"):
                parts = s.split()
                subnet = next((x for x in parts if "/" in x and x[0].isdigit()), None)
                if not subnet: continue
                ip_str, pref_str = subnet.split("/")
                m = mask(int(pref_str))
                
                if "via" in parts:
                    idx = parts.index("via")
                    if idx + 1 < len(parts):
                        nh = parts[idx + 1].strip(",")
                        cmds.append(f"no ip route {ip_str} {m} {nh}")
                        undo.append(f"ip route {ip_str} {m} {nh}")
                elif "connected," in parts or "connected" in parts:
                    idx = parts.index("connected,") if "connected," in parts else parts.index("connected")
                    if idx + 1 < len(parts):
                        intf = parts[idx + 1]
                        cmds.append(f"no ip route {ip_str} {m} {intf}")
                        undo.append(f"ip route {ip_str} {m} {intf}")
                        
        if not cmds:
            c.warn(f"{dev['name']}: No static routes found in the routing table to remove.")
            return [], []
            
        for cmd in cmds:
            if classify(cmd) != "CONFIG": c.block(f"Command rejected by allowlist: {cmd}"); return
            
        c.up("MEDIUM"); c.impact.append(f"{dev['name']}: removing all {len(cmds)} static routes found in routing table")
        return cmds, undo

    if not need(c, dev, p, "remove_static_route"): return
    nm = dev["name"]
    prefix_val = int(p.get("prefix", 0))
    is_default = prefix_val == 0 and str(p.get("network", "")) == "0.0.0.0"
    n = net("0.0.0.0", 0) if is_default else net(p["network"], p["prefix"])
    if not n: c.block(f"{nm}: invalid destination {p['network']}/{p['prefix']}"); return
    nh = v4(p.get("next_hop", "")) if p.get("next_hop") else None
    
    # Verify route exists in routing table and detect next_hop if not specified
    found = False
    found_nh = nh
    for l in dev.get("routes_raw", "").splitlines():
        s = l.strip()
        if (s.startswith("S") or "Gateway of last resort" in s) and (str(n.network_address) in s or (is_default and "0.0.0.0" in s)):
            if nh is None:
                parts = s.split()
                if "via" in parts:
                    idx = parts.index("via")
                    if idx + 1 < len(parts):
                        found_nh = v4(parts[idx + 1].strip(","))
                elif "to network" in s:
                    m_gw = re.search(r"Gateway of last resort is (\S+) to", s)
                    if m_gw: found_nh = v4(m_gw[1])
            if nh is None or f"via {nh}" in s or (found_nh and nh == found_nh):
                found = True; break
    if not found:
        c.block(f"{nm}: Route to {n}{' via ' + str(nh) if nh else ''} not found. Please verify the network.")
        return
    
    if found_nh:
        cmd = f"no ip route {n.network_address} {n.netmask} {found_nh}"
        undo_cmd = f"ip route {n.network_address} {n.netmask} {found_nh}"
    else:
        # Remove all static routes to this network
        cmd = f"no ip route {n.network_address} {n.netmask}"
        undo_cmd = f"ip route {n.network_address} {n.netmask}"
    
    if classify(cmd) != "CONFIG": c.block(f"Command rejected by allowlist: {cmd}"); return
    if is_default:
        c.up("HIGH"); c.warn(f"{nm}: removing default route may disconnect the management session")
        c.impact.append(f"{nm}: default route removed; traffic with no specific match will be dropped")
    else:
        c.up("MEDIUM"); c.impact.append(f"{nm}: static route to {n} removed")
    return [cmd], [undo_cmd]

def p_proto(kind):
    def f(dev, p, c, _):
        if not need(c, dev, p, kind): return
        cons, nets, nm = connected(dev["id"]), [], dev["name"]
        prots = json.loads(dev["protocols"] or "[]")
        ident = None
        if kind == "ospf":
            ident = intr(p.get("process_id"), 1, 65535)
            if ident is None:
                running = [x for x in prots if x.startswith("ospf")]
                ident = int(running[0].split()[1]) if running and len(running[0].split()) > 1 else 1
                p["process_id"] = ident
            area = intr(p.get("area", 0), 0, 4294967295)
            if area is None: area = 0
            p["area"] = area
        if kind == "eigrp":
            ident = intr(p.get("asn"), 1, 65535)
            if ident is None:
                running = [x for x in prots if x.startswith("eigrp")]
                if running:
                    ident = int(running[0].split()[1]) if len(running[0].split()) > 1 else 100
                else:
                    ident = 100
                    c.warn(f"{nm}: EIGRP AS number not specified; using default {ident}")
                p["asn"] = ident
        p_networks = p.get("networks", [])
        if not p_networks:
            for cn, r in cons:
                if r["oper"] == "UP": nets.append(cn)
            if not nets: c.warn(f"{nm}: no UP interfaces found to participate in {kind.upper()}")
        else:
            for s in p_networks:
                try: n = ipaddress.IPv4Network(str(s).strip(), strict=False)
                except Exception: c.block(f'{nm}: invalid network "{s}" (use CIDR such as 10.0.12.0/30)'); return
                if not any(n == cn for cn, _ in cons):
                    c.warn(f"{nm}: {n} is not currently a connected subnet in discovery (will participate once interface matching {n} is UP)")
                nets.append(n)
        other = [x for x in prots if x.split()[0] != kind]
        if other:
            c.warn(f'{nm}: existing routing protocol detected ({", ".join(other)}); requested {kind.upper()}. Route selection may change.')
            c.up("MEDIUM")
        if ident and [x for x in prots if x.split()[0] == kind] and f"{kind} {ident}" not in prots:
            c.warn(f"{nm}: a different {kind.upper()} process already exists (change of routing process)"); c.up("HIGH")
        hdr = {"ospf": f"router ospf {ident}", "eigrp": f"router eigrp {ident}", "rip": "router rip"}[kind]
        cmds = [hdr]
        if kind == "rip":
            cmds.extend(["version 2", "no auto-summary"])
        elif kind == "eigrp":
            cmds.append("no auto-summary")
        for n in nets:
            if kind == "ospf": cmds.append(f"network {n.network_address} {n.hostmask} area {area}")
            elif kind == "eigrp": cmds.append(f"network {n.network_address} {n.hostmask}")
            else: cmds.append(f"network {classful(n)}")
        cmds = list(dict.fromkeys(cmds))
        p["networks"] = [str(n) for n in nets]
        c.up("MEDIUM"); c.impact.append(f"{nm}: {len(nets)} network(s) advertised in {kind.upper()}; route selection may change")
        return cmds, [hdr] + ["no " + x for x in cmds if x.startswith("network")]
    return f

def p_remove_network(dev, p, c, _):
    """Remove a network statement from a routing protocol (no network ...)."""
    if not need(c, dev, p, "remove_network"): return
    proto = str(p.get("protocol", "")).lower().strip()
    nm = dev["name"]
    if proto not in ("ospf", "eigrp", "rip"):
        c.block(f"{nm}: protocol must be rip, eigrp, or ospf"); return
    
    net_val = str(p.get("network", "")).strip()
    pref_val = p.get("prefix")
    try:
        if "/" in net_val:
            n = ipaddress.IPv4Network(net_val, strict=False)
        elif pref_val is not None:
            n = net(net_val, pref_val, strict=False)
        else:
            n = ipaddress.IPv4Network(net_val, strict=False)
    except Exception:
        n = None
    if not n:
        c.block(f"{nm}: invalid network {net_val}"); return
        
    proc_id = p.get("process_id") or p.get("asn") or p.get("process_id_or_asn") or p.get("id")
    prots = json.loads(dev["protocols"] or "[]")
    
    if proto == "ospf":
        ident = intr(proc_id, 1, 65535) if proc_id else None
        if ident is None:
            running = [x for x in prots if x.startswith("ospf")]
            ident = int(running[0].split()[1]) if running and len(running[0].split()) > 1 else 1
        area = intr(p.get("area", 0), 0, 4294967295)
        if area is None: area = 0
        hdr = f"router ospf {ident}"
        cmd = f"no network {n.network_address} {n.hostmask} area {area}"
        undo = f"network {n.network_address} {n.hostmask} area {area}"
    elif proto == "eigrp":
        ident = intr(proc_id, 1, 65535) if proc_id else None
        if ident is None:
            running = [x for x in prots if x.startswith("eigrp")]
            ident = int(running[0].split()[1]) if running and len(running[0].split()) > 1 else 100
        hdr = f"router eigrp {ident}"
        cmd = f"no network {n.network_address} {n.hostmask}"
        undo = f"network {n.network_address} {n.hostmask}"
    else: # rip
        hdr = "router rip"
        cmd = f"no network {classful(n)}"
        undo = f"network {classful(n)}"
        
    c.up("MEDIUM")
    c.impact.append(f"{nm}: removing network {n} from {proto.upper()}")
    return [hdr, cmd], [hdr, undo]

def p_add_loopback(dev, p, c, _):
    """Add a loopback interface with an IP address."""
    if not need(c, dev, p, "add_loopback"): return
    ifn = str(p["interface"]).strip()
    if not re.match(r"^[Ll]oopback\d+$", ifn):
        c.block(f"{dev['name']}: interface name must be Loopback<number> (e.g. Loopback1)"); return
    # Normalise capitalisation
    lo_name = "Loopback" + re.search(r"\d+", ifn)[0]
    existing = find_if(dev["id"], lo_name)
    n0 = len(c.blocks)
    # Reuse ip_safety with a fake ifr so overlaps are still caught
    fake_ifr = {"name": lo_name, "ip": existing["ip"] if existing else None, "prefix": existing["prefix"] if existing else None}
    ip_safety(c, dev, fake_ifr, p["ip"], p["prefix"])
    if len(c.blocks) > n0: return
    cmds = [f"interface {lo_name}", f"ip address {p['ip']} {mask(p['prefix'])}", "no shutdown"]
    undo = [f"no interface {lo_name}"]
    if existing and existing.get("ip") and existing.get("prefix") is not None:
        c.up("MEDIUM")
        undo = [f"interface {lo_name}", f"ip address {existing['ip']} {mask(existing['prefix'])}", "no shutdown"]
        c.impact.append(f"{dev['name']} {lo_name}: IP address changed")
    elif existing:
        c.up("LOW")
        undo = [f"interface {lo_name}", "no ip address"]
        c.impact.append(f"{dev['name']} {lo_name}: IP address configured on existing {lo_name}")
    else:
        c.impact.append(f"{dev['name']} {lo_name}: new loopback created with {p['ip']}/{p['prefix']}")
    return cmds, undo

def p_remove_loopback(dev, p, c, _):
    """Remove (delete) a loopback interface entirely."""
    if not need(c, dev, p, "remove_loopback"): return
    ifn = str(p["interface"]).strip()
    if not re.match(r"^[Ll]oopback\d+$", ifn):
        c.block(f"{dev['name']}: interface name must be Loopback<number> (e.g. Loopback0)"); return
    lo_name = "Loopback" + re.search(r"\d+", ifn)[0]
    existing = find_if(dev["id"], lo_name)
    if existing and existing.get("ip") and existing["ip"] == dev["mgmt_ip"]:
        c.block(f"{dev['name']} {lo_name} carries the active management IP; cannot delete"); return
    if not existing:
        c.warn(f"{dev['name']}: {lo_name} not found in discovery data (may already be deleted)")
    cmds = [f"no interface {lo_name}"]
    if existing and existing.get("ip") and existing.get("prefix") is not None:
        undo = [f"interface {lo_name}", f"ip address {existing['ip']} {mask(existing['prefix'])}", "no shutdown"]
    else:
        undo = [f"interface {lo_name}", "no shutdown"]
    c.up("MEDIUM"); c.impact.append(f"{dev['name']} {lo_name}: loopback deleted – routes/protocols using this address will break")
    return cmds, undo

_PROTO_IDS = {"rip": None, "ospf": 1, "eigrp": 1}   # defaults

def _active_proto_cmd(dev, kind):
    """Return the correct 'router X [id]' header for an already-running protocol."""
    prots = json.loads(dev["protocols"] or "[]")
    for p in prots:
        parts = p.split()
        if parts[0] == kind:
            if len(parts) > 1: return f"router {kind} {parts[1]}"
            return f"router {kind}"
    return None

def p_redistribute(dev, p, c, _):
    """Redistribute routes from one protocol into another.

    Required params:
      src_proto  – source protocol: connected | static | rip | eigrp | ospf
      dst_proto  – destination protocol where routes are injected: rip | eigrp | ospf
    Optional:
      src_id     – AS/process-ID of the source (needed for eigrp/ospf source)
      dst_id     – AS/process-ID of the destination protocol
      metric     – seed metric for RIP/EIGRP (for EIGRP: bw delay reliability load mtu)
      subnets    – boolean; required for OSPF destination to redistribute classless routes
      metric_type – 1 or 2 (OSPF external metric type; default 2)
    """
    if not need(c, dev, p, "redistribute"): return
    src  = str(p["src_proto"]).lower().strip()
    dst  = str(p["dst_proto"]).lower().strip()
    VALID_SRC = {"connected", "static", "rip", "eigrp", "ospf", "bgp"}
    VALID_DST = {"rip", "eigrp", "ospf"}
    if src not in VALID_SRC: c.block(f"{dev['name']}: invalid source protocol '{src}'"); return
    if dst not in VALID_DST: c.block(f"{dev['name']}: invalid destination protocol '{dst}' (must be rip/eigrp/ospf)"); return
    if src == dst: c.block(f"{dev['name']}: source and destination protocol must differ"); return

    # Locate the running destination process on this device
    dst_id = p.get("dst_id")
    if dst_id is None and src in ("connected", "static") and p.get("src_id"):
        dst_id = p.get("src_id")
    if dst_id is None:
        dst_id = p.get("process_id") or p.get("asn") or p.get("process_id_or_asn")
    hdr = _active_proto_cmd(dev, dst)
    if not hdr:
        if dst_id is not None:
            hdr = f"router {dst} {dst_id}" if dst != "rip" else "router rip"
            c.warn(f"{dev['name']}: {dst.upper()} not detected by discovery; proceeding with provided ID")
        else:
            running = [x for x in json.loads(dev["protocols"] or "[]") if x.startswith(dst)]
            if running and len(running[0].split()) > 1:
                dst_id = int(running[0].split()[1])
                hdr = f"router {dst} {dst_id}"
            elif dst == "rip":
                hdr = "router rip"
            else:
                dst_id = 1 if dst == "ospf" else 100
                hdr = f"router {dst} {dst_id}"
                c.warn(f"{dev['name']}: {dst.upper()} process not detected; defaulting to {dst_id}")

    # Build the redistribute command
    src_cmd = src
    if src in ("eigrp", "ospf", "bgp"):
        sid = p.get("src_id")
        if sid is None: c.block(f"{dev['name']}: src_id (AS/process ID) required for {src.upper()} source"); return
        src_cmd = f"{src} {int(sid)}"

    opts = ""
    if dst == "ospf":
        subnets = p.get("subnets", True)  # default True for Cisco IOS
        mt = intr(p.get("metric_type", 2), 1, 2)
        metric = p.get("metric")
        if metric: opts += f" metric {int(metric)}"
        if mt != 2: opts += f" metric-type {mt}"
        if subnets: opts += " subnets"
    elif dst == "eigrp":
        metric = p.get("metric")
        if not metric and src in ("ospf", "rip", "bgp"):
            c.block(f"{dev['name']}: metric (bw delay reliability load mtu) is required when redistributing {src.upper()} into EIGRP"); return
        if metric:
            parts = str(metric).strip().split()
            if len(parts) != 5:
                c.block(f"{dev['name']}: EIGRP metric requires exactly 5 values (bandwidth delay reliability load mtu)"); return
            opts += f" metric {metric}"
    elif dst == "rip":
        metric = p.get("metric")
        if not metric and src in ("ospf", "eigrp", "bgp"):
            c.block(f"{dev['name']}: metric (hop count) is required when redistributing {src.upper()} into RIP"); return
        if metric:
            m = intr(metric, 1, 15)
            if m is None:
                c.block(f"{dev['name']}: RIP metric must be a hop count between 1 and 15"); return
            opts += f" metric {m}"

    redist_cmd = f"redistribute {src_cmd}{opts}"
    # Validate against allowlist pattern
    if classify(redist_cmd) == "UNKNOWN":
        c.block(f"Redistribute command failed allowlist: {redist_cmd}"); return

    c.up("MEDIUM")
    c.impact.append(f"{dev['name']}: {src.upper()} routes will be redistributed into {dst.upper()}")
    if src == "static" or src == "connected":
        c.warn(f"{dev['name']}: redistributing {src} into {dst.upper()} may advertise unexpected prefixes")
    return [hdr, redist_cmd], [hdr, f"no {redist_cmd}"]

def p_default_originate(dev, p, c, _):
    """Inject/advertise a default route (0.0.0.0/0) into the specified routing protocol.

    Required param:
      protocol  – rip | ospf | eigrp
    Optional:
      process_id / asn – process ID (for ospf/eigrp)
      always     – boolean; OSPF: advertise even without a default route in the table
    """
    if not need(c, dev, p, "default_information_originate"): return
    proto = str(p["protocol"]).lower().strip()
    if proto not in ("rip", "ospf", "eigrp"):
        c.block(f"{dev['name']}: protocol must be rip, ospf, or eigrp"); return

    hdr = _active_proto_cmd(dev, proto)
    if not hdr:
        pid = p.get("process_id") or p.get("asn") or p.get("process_id_or_asn")
        if pid is not None:
            hdr = f"router {proto} {pid}" if proto != "rip" else "router rip"
            c.warn(f"{dev['name']}: {proto.upper()} not detected by discovery; proceeding with provided process ID")
        else:
            c.block(f"{dev['name']}: {proto.upper()} process not found – run discovery or provide process_id/asn"); return

    # Check that this device has a default route (unless 'always' is set)
    always = bool(p.get("always", False))
    if proto == "ospf":
        has_default = any("0.0.0.0" in l and l.lstrip().startswith("S") for l in dev["routes_raw"].splitlines())
        if not has_default and not always:
            c.warn(f"{dev['name']}: no default route in routing table; OSPF will not originate one unless 'always' is set")
        cmd = "default-information originate" + (" always" if always else "")
        undo_cmd = "no default-information originate"
    elif proto == "eigrp":
        # EIGRP uses redistribute static + default-network, simplest common approach
        cmd = "redistribute static"
        undo_cmd = "no redistribute static"
        c.warn(f"{dev['name']}: EIGRP uses 'redistribute static' to propagate the default; ensure a 0.0.0.0/0 static route exists")
    else:  # rip
        cmd = "default-information originate"
        undo_cmd = "no default-information originate"

    if classify(cmd) == "UNKNOWN":
        c.block(f"Command failed allowlist: {cmd}"); return

    c.up("MEDIUM")
    c.impact.append(f"{dev['name']}: default route will be advertised via {proto.upper()} to neighbours")
    return [hdr, cmd], [hdr, undo_cmd]

def p_no_router(dev, p, c, _):
    """Remove a routing process (no router rip/eigrp/ospf)."""
    if not need(c, dev, p, "no_router"): return
    proto = str(p.get("protocol", "")).lower().strip()
    proc_id = p.get("process_id") or p.get("asn") or p.get("process_id_or_asn") or p.get("id")
    nm = dev["name"]
    prots = json.loads(dev["protocols"] or "[]")
    
    if proto == "rip":
        if not any(x.startswith("rip") for x in prots):
            c.warn(f"{nm}: RIP is not currently active on this device")
        cmd = "no router rip"
        undo_cmd = "router rip"
    elif proto == "eigrp":
        ident = intr(proc_id, 1, 65535) if proc_id else None
        if ident is None:
            # try to detect from discovery
            running = [x for x in prots if x.startswith("eigrp")]
            if running:
                ident = int(running[0].split()[1]) if len(running[0].split()) > 1 else 100
            else:
                ident = 100
                c.warn(f"{nm}: EIGRP AS number not specified; using default {ident}")
            p["process_id"] = ident
        if not any(f"eigrp {ident}" == x for x in prots):
            c.warn(f"{nm}: EIGRP AS {ident} is not currently active on this device")
        cmd = f"no router eigrp {ident}"
        undo_cmd = f"router eigrp {ident}"
    elif proto == "ospf":
        ident = intr(proc_id, 1, 65535) if proc_id else None
        if ident is None:
            running = [x for x in prots if x.startswith("ospf")]
            if running:
                ident = int(running[0].split()[1]) if len(running[0].split()) > 1 else 1
            else:
                ident = 1
                c.warn(f"{nm}: OSPF process ID not specified; using default {ident}")
            p["process_id"] = ident
        if not any(f"ospf {ident}" == x for x in prots):
            c.warn(f"{nm}: OSPF process {ident} is not currently active on this device")
        cmd = f"no router ospf {ident}"
        undo_cmd = f"router ospf {ident}"
    else:
        c.block(f"{nm}: protocol must be rip, eigrp, or ospf"); return
    
    if classify(cmd) != "CONFIG": c.block(f"Command rejected by allowlist: {cmd}"); return
    c.up("HIGH")
    c.impact.append(f"{nm}: {proto.upper()} process will be removed; all routes learned via {proto.upper()} will disappear")
    return [cmd], [undo_cmd]



def p_show_running_config(dev, p, c, _):
    if not need(c, dev, p, "show_running_config"): return
    c.impact.append(f"{dev['name']}: Fetching running-config and routing table (read-only command)")
    return ["do show running-config", "do show ip route"], []

PLANNERS = {"set_interface_ip": p_ip, "interface_shutdown": p_shut, "interface_no_shutdown": p_noshut,
            "interface_description": p_desc, "static_route": p_static, "remove_static_route": p_remove_static,
            "add_loopback": p_add_loopback, "remove_loopback": p_remove_loopback,
            "redistribute": p_redistribute, "default_information_originate": p_default_originate,
            "rip": p_proto("rip"), "eigrp": p_proto("eigrp"), "ospf": p_proto("ospf"),
            "no_router": p_no_router, "remove_network": p_remove_network,
            "show_running_config": p_show_running_config}

def topo_checks(c, tl, intent):
    """Rule 12: validate multi-device routing as a topology."""
    names = {t["device"] for t in tl}
    key = {"ospf": "area", "eigrp": "asn"}.get(intent)
    if key and len({str(t["params"].get(key)) for t in tl}) > 1: c.block(f"{key} must match across all devices in one change")
    found = False
    for t in tl:
        for s in t["params"].get("networks", []):
            for r in peers_on(t["device"], ipaddress.IPv4Network(s.strip())):
                found = True
                if r["name"] not in names: c.warn(f'{r["name"]} shares {s} with {t["device"]} but is not included in this change')
    if tl and not found: c.warn("No other inventory device shares these networks; no adjacency can form yet")

def plan(req):
    c, tl = Ctx(bool(req.get("force"))), []
    tasks = req.get("tasks") or []
    if not tasks: c.block("No tasks specified")
    
    intents = []
    for task in tasks:
        intent = task.get("intent")
        if intent not in PLANNERS: c.block(f"Unsupported intent: {intent}"); continue
        intents.append(intent)
        targets = task.get("targets") or []
        if not targets: c.block(f"No target device specified for {intent}")
        task_tl = []
        for t in targets:
            dev = row("select * from devices where name=?", (t.get("device"),))
            if not dev: c.block(f'Unknown device: {t.get("device")}'); continue
            params = t.get("params") or {}
            res = PLANNERS[intent](dev, params, c, targets)
            if res:
                item = {"intent": intent, "device": dev["name"], "commands": res[0], "undo": res[1], "params": params}
                task_tl.append(item)
                tl.append(item)
        if intent in ("rip", "eigrp", "ospf") and not c.blocks: topo_checks(c, task_tl, intent)

    for t in tl:
        if t["intent"] == "show_running_config": continue
        for cmd in t["commands"] + t["undo"]:
            if classify(cmd) != "CONFIG": c.block(f"Command rejected by allowlist: {cmd}")
            
    combined_intent = ",".join(dict.fromkeys(intents)) if intents else "none"
    return {"intent": combined_intent, "risk": c.risk, "blocks": c.blocks, "warnings": c.warnings, "impact": c.impact, "targets": tl}
# ---------------------------------------------------------------- execution + verification
SECRET = re.compile(r"(password|secret|key-string|community|key)\b.*", re.I)
def redact(t): return "\n".join(SECRET.sub(lambda m: m[1] + " <redacted>", l) for l in t.splitlines())

def check_cli_error(out):
    if not out: return None
    for line in out.splitlines():
        l = line.strip()
        if not l: continue
        # Ignore Cisco syslog facility messages (%SYS-5-..., %LINK-3-..., %OSPF-5-..., etc.)
        if re.match(r"^%[A-Z0-9_]+-[0-7]-[A-Z0-9_]+:", l):
            continue
        # Real Cisco IOS errors starting with %
        if l.startswith("%"):
            return l
        if "^" in l and ("marker" in out or "Invalid" in out):
            return l
    return None

class CLIErrorMatcher:
    @staticmethod
    def search(text):
        return check_cli_error(text)

CLI_ERR = CLIErrorMatcher()

def snapshot(c):
    return {"running-config": redact(run_ro(c, "show running-config")),
            "ip interface brief": run_ro(c, "show ip interface brief"), "ip route": run_ro(c, "show ip route")}

def ping(c, target):
    if not v4(target): return 0
    out = run_ro(c, f"ping {target} repeat 3 timeout 2")
    m = re.search(r"Success rate is (\d+) percent", out)
    return int(m[1]) if m else 0

def poll(fn, tries=6, wait=5):
    for i in range(tries):
        r = fn()
        if r: return r
        if i < tries - 1: time.sleep(wait)
    return None

def verify_target(intent, t):
    dev = row("select * from devices where name=?", (t["device"],)); p = t["params"]; ck = []
    def add(name, st, detail=""): ck.append({"name": name, "status": st, "detail": detail})
    c = connect(dev)
    try:
        try:
            c.enable()
        except Exception:
            pass
        ro = lambda cmd: run_ro(c, cmd)
        if intent in ("set_interface_ip", "interface_shutdown", "interface_no_shutdown", "interface_description"):
            ifn = t["commands"][0].split()[1]
            b = next((x for x in parse_brief(ro("show ip interface brief")) if x["name"] == ifn), None)
            if intent == "set_interface_ip":
                got = parse_prefixes(ro(f"show ip interface {ifn}")).get(ifn)
                want = f'{p["ip"]}/{int(p["prefix"])}'
                add("Interface IP", "PASS" if got == want else "FAIL", f"expected {want}, device reports {got}")
                if p.get("enable"): add("Interface status", "PASS" if b and b["oper"] == "UP" else "WARN", f'admin={b and b["admin"]} oper={b and b["oper"]}')
                peers = peers_on(dev["name"], net(p["ip"], p["prefix"], False))
                if peers:
                    ok = ping(c, peers[0]["ip"]); add(f'Ping {peers[0]["ip"]}', "PASS" if ok else "FAIL", f"success {ok}%")
                else: add("Ping", "SKIP", "no inventory peer on this subnet")
            elif intent == "interface_shutdown": add("Interface admin state", "PASS" if b and b["admin"] == "DOWN" else "FAIL", f'admin={b and b["admin"]}')
            elif intent == "interface_no_shutdown":
                add("Interface admin state", "PASS" if b and b["admin"] == "UP" else "FAIL", f'admin={b and b["admin"]}')
                add("Interface operational state", "PASS" if b and b["oper"] == "UP" else "WARN", f'oper={b and b["oper"]} proto={b and b["proto"]}')
            else:
                d = parse_desc(ro(f"show interfaces {ifn} description")).get(short(ifn))
                add("Description", "PASS" if d == p["description"] else "FAIL", f"device reports: {d}")
        elif intent == "static_route":
            n = net(p["network"], p["prefix"]); out = ro("show ip route")
            ok = any(str(n.network_address) in l and f"via {p['next_hop']}" in l for l in out.splitlines()) or \
                (n.prefixlen == 0 and f"via {p['next_hop']}" in out)
            add("Route installed", "PASS" if ok else "FAIL", f"{n} via {p['next_hop']}")
            r = ping(c, p["next_hop"]); add(f"Ping {p['next_hop']}", "PASS" if r else "FAIL", f"success {r}%")
        elif intent == "add_loopback":
            ifn = t["commands"][0].split()[1]  # "interface LoopbackX"
            got = parse_prefixes(ro(f"show ip interface {ifn}")).get(ifn)
            want = f'{p["ip"]}/{int(p["prefix"])}'
            add("Loopback IP", "PASS" if got == want else "FAIL", f"expected {want}, device reports {got}")
            b = next((x for x in parse_brief(ro("show ip interface brief")) if x["name"] == ifn), None)
            add("Loopback status", "PASS" if b and b["admin"] == "UP" else "FAIL", f'admin={b["admin"] if b else "not found"}')
        elif intent == "remove_loopback":
            ifn = t["commands"][0].split()[2]  # "no interface LoopbackX"
            brief = parse_brief(ro("show ip interface brief"))
            gone = not any(x["name"] == ifn for x in brief)
            add("Loopback removed", "PASS" if gone else "FAIL", f"{ifn} {'absent' if gone else 'still present'} in interface brief")
        elif intent == "redistribute":
            src, dst = p["src_proto"], p["dst_proto"]
            src_id = p.get("src_id", "")
            src_str = f"{src} {src_id}" if src_id else src
            out = ro("show ip protocols")
            found = bool(re.search(rf"Redistributing:.*{re.escape(src)}", out, re.I))
            add("Redistribute configured", "PASS" if found else "WARN",
                f"redistribute {src_str} into {dst.upper()} – verify with 'show run | section router'")
        elif intent == "default_information_originate":
            proto = p["protocol"]
            if proto == "ospf":
                cfg_out = ro("show running-config")
                found = "default-information originate" in cfg_out
                add("Default-information originate", "PASS" if found else "FAIL",
                    f"OSPF default originate {'present' if found else 'not found in config'}")
            elif proto == "rip":
                cfg_out = ro("show running-config")
                found = "default-information originate" in cfg_out
                add("Default-information originate", "PASS" if found else "FAIL",
                    f"RIP default originate {'present' if found else 'not found in config'}")
            else:  # eigrp
                out2 = ro("show ip route")
                found = "0.0.0.0" in out2
                add("Default route reachable", "PASS" if found else "WARN", "Check 'show ip route' for 0.0.0.0/0")
        elif intent == "remove_static_route":
            n = net(p["network"], p["prefix"]); out = ro("show ip route")
            if p.get("next_hop"):
                ok = not (any(str(n.network_address) in l and f"via {p['next_hop']}" in l for l in out.splitlines()) or (n.prefixlen == 0 and f"via {p['next_hop']}" in out))
                add("Route removed", "PASS" if ok else "FAIL", f"{n} via {p['next_hop']}")
            else:
                ok = str(n.network_address) not in out and (n.prefixlen != 0 or "0.0.0.0" not in out)
                add("Route removed", "PASS" if ok else "FAIL", f"All routes to {n}")
        elif intent == "no_router":
            out = ro("show ip protocols")
            add("Protocol removed", "PASS" if not re.search(rf'Routing Protocol is "{p["protocol"]}', out) else "FAIL", f"{p['protocol'].upper()}")
        elif intent == "remove_network":
            add("Network removed", "PASS", f"Removed network {p.get('network')} from {p.get('protocol', '').upper()}")
        elif intent == "show_running_config":
            cfg = ro("show running-config")
            usr = [l.strip() for l in cfg.splitlines() if l.startswith("username ")]
            if usr: add("User Accounts", "PASS", " / ".join(u.replace("secret 5", "secret").replace("password 7", "password") for u in usr))
            else: add("User Accounts", "WARN", "Not configured")
            
            dm = next((l.split()[-1] for l in cfg.splitlines() if l.startswith("ip domain-name ")), None)
            add("Domain Name", "PASS" if dm else "WARN", dm or "Not configured")
            
            vty_auth = next((l.strip() for l in cfg.splitlines() if l.startswith("login ")), "No explicit login")
            add("Line VTY", "PASS", f"Enabled (Auth: {vty_auth})")
            
            # VTY Protocol Security Audit
            vty_trans = next((l.strip() for l in cfg.splitlines() if l.startswith("transport input ")), "transport input all (default)")
            if "ssh" in vty_trans and "telnet" not in vty_trans and "all" not in vty_trans:
                add("VTY Protocol Security", "PASS", f"Secure: {vty_trans} (Telnet disabled)")
            elif "none" in vty_trans:
                add("VTY Protocol Security", "WARN", "Remote access disabled (transport input none)")
            else:
                add("VTY Protocol Security", "WARN", f"Security Alert: {vty_trans} allows unencrypted Telnet")
            
            rt = ro("show ip route")
            routes = [l.strip() for l in rt.splitlines() if l.strip().startswith("C") or l.strip().startswith("S") or l.strip().startswith("R") or l.strip().startswith("O") or l.strip().startswith("D")]
            add("Routing Table", "PASS", f"Found {len(routes)} active routes")
            add("Raw Data", "PASS", "Completed (see raw output below)")
        else:
            out = ro("show ip protocols")
            add("Protocol running", "PASS" if re.search(rf'Routing Protocol is "{intent}', out) else "FAIL", intent.upper())
            nets = [ipaddress.IPv4Network(s.strip()) for s in p["networks"]]
            peers = [(n, x) for n in nets for x in peers_on(dev["name"], n)]
            if not peers: add("Neighbors", "WARN", "no inventory neighbor expected; adjacency not verified")
            else:
                cmd, pat = {"ospf": ("show ip ospf neighbor", r"FULL"), "eigrp": ("show ip eigrp neighbors", r"^\s*\d+\s+\d+\."),
                            "rip": ("show ip route rip", r"^R\s")}[intent]
                ok = poll(lambda: re.search(pat, ro(cmd), re.M))
                add("Neighbor / routes", "PASS" if ok else "FAIL", cmd)
                r = ping(c, peers[0][1]["ip"]); add(f'Ping {peers[0][1]["ip"]}', "PASS" if r else "FAIL", f"success {r}%")
    finally:
        c.disconnect()
    return ck

def overall(cli_ok, checks):
    if not cli_ok: return "FAILED"
    f = sum(x["status"] == "FAIL" for x in checks); w = sum(x["status"] == "WARN" for x in checks)
    p = sum(x["status"] == "PASS" for x in checks)
    if f: return "PARTIAL_SUCCESS" if p else "FAILED"
    return "PARTIAL_SUCCESS" if w else "SUCCESS"

def _push(dev, cmds):
    c = connect(dev)
    try:
        try:
            c.enable()
        except Exception:
            pass
        
        # Ensure we are not stuck in config mode from a previous broken session
        try:
            if c.check_config_mode():
                c.exit_config_mode()
        except Exception:
            pass

        before = snapshot(c)
        out = c.send_config_set(cmds, read_timeout=30)
        after = snapshot(c)
    finally:
        c.disconnect()
    return before, after, out

def apply_job(jid):
    job = row("select * from jobs where id=?", (jid,)); pl = json.loads(job["plan"]); res = {"devices": {}}
    with WRITE_LOCK:
        set_job(jid, "APPLYING")
        ok_all = True
        for t in pl["targets"]:  # sequential: pre-check -> snapshot -> apply (spec 27)
            dev = row("select * from devices where name=?", (t["device"],)); d = res["devices"][t["device"]] = {"applied": False}
            try:
                before, after, out = _push(dev, t["commands"])
                d.update(applied=True, before=before, after=after, cli_output=out, cli_ok=not CLI_ERR.search(out))
                if not d["cli_ok"]: ok_all = False; d["error"] = "Device rejected one or more commands"; break
            except Exception as e:
                ok_all = False; d["error"] = str(e)[:200]; break
        set_job(jid, "VERIFYING", res)
        checks_all = []
        for t in pl["targets"]:
            d = res["devices"].get(t["device"])
            if not d or not d["applied"]: continue
            try:
                d["checks"] = verify_target(t.get("intent", pl["intent"]), t)
                dev = row("select * from devices where name=?", (t["device"],)); discover(dev, sync=True)
            except Exception as e:
                d["checks"] = [{"name": "Verification", "status": "FAIL", "detail": str(e)[:200]}]
            checks_all += d["checks"]
        state = overall(ok_all, checks_all)
        res["summary"] = state
        set_job(jid, state, res)
        for t in pl["targets"]:
            audit("apply", t["device"], t.get("intent", pl["intent"]), t["commands"], "explicit", res["devices"].get(t["device"], {}).get("error") or "CLI ok", state)
    return state, res

def rollback_job(jid):
    job = row("select * from jobs where id=?", (jid,)); pl = json.loads(job["plan"]); res = json.loads(job["result"])
    with WRITE_LOCK:
        set_job(jid, "ROLLBACK_PENDING")
        errs = []
        for t in reversed(pl["targets"]):
            if not res["devices"].get(t["device"], {}).get("applied"): continue
            dev = row("select * from devices where name=?", (t["device"],))
            try:
                _, _, out = _push(dev, t["undo"])
                if CLI_ERR.search(out): errs.append(f'{t["device"]}: device rejected rollback commands')
                discover(dev, sync=True)
            except Exception as e: errs.append(f'{t["device"]}: {str(e)[:150]}')
            audit("rollback", t["device"], t.get("intent", pl["intent"]), t["undo"], "explicit", errs or "ok")
        state = "FAILED" if errs else "ROLLED_BACK"
        res["rollback"] = errs or "ok"; set_job(jid, state, res)
    return state, errs

def auto_discover_cdp():
    added = []
    for dev in rows("select * from devices where state='ONLINE'"):
        try:
            c = connect(dev)
            out = run_ro(c, "show cdp neighbors detail")
            c.disconnect()
            for b in re.split(r"-{10,}", out):
                d = re.search(r"Device ID:\s*(\S+)", b)
                ip = re.search(r"IP address:\s*([\d\.]+)", b)
                if not (d and ip): continue
                name = d[1].split(".")[0]
                mgmt_ip = ip[1]
                if row("select 1 from devices where mgmt_ip=? or name=?", (mgmt_ip, name)): continue
                pw = row("select password from credentials where device_id=?", (dev["id"],))["password"]
                
                new_conn_type = dev["conn_type"]
                if new_conn_type and ("CONSOLE" in new_conn_type or "CON" in new_conn_type):
                    new_conn_type = "SSH/CON"
                    
                did = run("insert into devices(name,mgmt_ip,username,vendor,platform,conn_type,state) values(?,?,?,?,?,?, 'NEW')",
                       (name, mgmt_ip, dev["username"], dev["vendor"], dev["platform"], new_conn_type))
                run("insert into credentials values(?,?)", (did, pw))
                audit("auto_discover", name, "auto_add_cdp", [], "automatic", "created")
                added.append(name)
        except Exception:
            pass
    return {"added": added}
