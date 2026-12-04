import json, re, ipaddress
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional
from . import core, ai

@asynccontextmanager
async def lifespan(_):
    core.init_db(); yield

app = FastAPI(title="Network Automation V1", lifespan=lifespan)
PUBLIC = "id,name,mgmt_ip,serial_port,username,vendor,platform,conn_type,state,hostname,version,protocols,tested_at,last_seen,error"

def dev_or_404(did):
    d = core.row("select * from devices where id=?", (did,))
    if not d: raise HTTPException(404, "Device not found")
    return d

# ------------------------------------------------------------ devices
class DeviceIn(BaseModel):
    mgmt_ip: Optional[str] = None
    serial_port: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    conn_type: str = "SSH"; vendor: str = "Cisco"; platform: str = "IOS"; confirmed: bool = False

@app.get("/devices")
def devices(): return core.rows(f"select {PUBLIC} from devices order by name")

@app.post("/devices")
def add_device(d: DeviceIn):
    if not d.confirmed: raise HTTPException(400, "Adding a device requires explicit confirmation")
    d.conn_type = d.conn_type.upper()
    if d.conn_type not in ("SSH", "CONSOLE"): raise HTTPException(400, "conn_type must be SSH or CONSOLE")
    if d.vendor != "Cisco" or d.platform != "IOS": raise HTTPException(400, "V1 supports Cisco IOS only")
    
    if d.conn_type == "SSH":
        if not d.mgmt_ip or not core.v4(d.mgmt_ip): raise HTTPException(400, "Invalid management IP")
        if not d.username: raise HTTPException(400, "Username is required for SSH")
        if not d.password: raise HTTPException(400, "Password is required for SSH")
        if core.row("select 1 from devices where mgmt_ip=?", (d.mgmt_ip,)):
            raise HTTPException(409, f"BLOCK: device with management IP {d.mgmt_ip} already exists")
    else:  # CONSOLE
        if not d.serial_port: raise HTTPException(400, "Serial port is required for Console connection")
        
    temp_dev = {
        "id": -1,
        "mgmt_ip": d.mgmt_ip or "",
        "serial_port": d.serial_port or "",
        "username": d.username or "",
        "password": d.password or "",
        "conn_type": d.conn_type
    }
    
    try:
        c = core.connect(temp_dev)
        host = c.find_prompt().rstrip("#>")
        
        # Auto-detect Management IP and SSH for Console connections
        if d.conn_type == "CONSOLE":
            try:
                ssh_out = core.run_ro(c, "show ip ssh")
                if "SSH Enabled" in ssh_out or "version" in ssh_out.lower():
                    d.conn_type = "SSH/CON"
            except Exception:
                pass
                
            if not d.mgmt_ip:
                try:
                    out = core.run_ro(c, "show ip interface brief")
                    ifs = core.parse_brief(out)
                    
                    # Prioritize interfaces that are UP
                    up_ifs = [i for i in ifs if i["ip"] and i["oper"] == "UP"]
                    if up_ifs:
                        d.mgmt_ip = up_ifs[0]["ip"]
                    else:
                        # Fallback to any interface with an IP
                        any_ifs = [i for i in ifs if i["ip"]]
                        if any_ifs:
                            d.mgmt_ip = any_ifs[0]["ip"]
                except Exception:
                    pass # Ignore if we can't get IP, it just remains blank
                
        c.disconnect()
    except Exception as e:
        raise HTTPException(502, f"Failed to connect to device: {str(e)[:200]}")
        
    if d.mgmt_ip and d.conn_type in ("CONSOLE", "SSH/CON"):
        if core.row("select 1 from devices where mgmt_ip=?", (d.mgmt_ip,)):
            d.mgmt_ip = None
        
    name = host
    if not name:
        raise HTTPException(502, "Could not determine device hostname")
        
    if not re.match(r"^[A-Za-z0-9_\-]{1,32}$", name): raise HTTPException(400, f"Router hostname '{name}' is invalid (letters, digits, _ and - only)")
    if core.row("select 1 from devices where lower(name)=lower(?) or lower(hostname)=lower(?)", (name, name)):
        raise HTTPException(409, f"BLOCK: device named {name} already exists")
        
    did = core.run("insert into devices(name,mgmt_ip,serial_port,username,vendor,platform,conn_type,state,hostname) values(?,?,?,?,?,?,?, 'NEW',?)",
                   (name, d.mgmt_ip or None, d.serial_port or "", d.username or "", d.vendor, d.platform, d.conn_type, name))
    core.run("insert into credentials values(?,?)", (did, d.password or ""))
    core.audit("add_device", name, "add_device", [], "explicit", "created")
    return core.row(f"select {PUBLIC} from devices where id=?", (did,))

@app.get("/serial-ports")
def serial_ports():
    """Scan available serial/COM ports on the server."""
    return core.list_serial_ports()

@app.get("/devices/{did}")
def device(did: int): dev_or_404(did); return core.row(f"select {PUBLIC} from devices where id=?", (did,))

class DeviceUpdate(BaseModel):
    auth_conn_type: str = "SSH"
    auth_mgmt_ip: str | None = None
    auth_serial_port: str | None = None
    auth_username: str | None = None
    auth_password: str | None = None
    
    new_hostname: str | None = None
    new_username: str | None = None
    new_password: str | None = None
    
    new_mgmt_interface: str | None = None
    new_mgmt_ip: str | None = None
    new_mgmt_prefix: int | None = None

@app.put("/devices/{did}")
def update_device(did: int, d: DeviceUpdate):
    dev = dev_or_404(did)
    if d.new_hostname and not re.match(r"^[A-Za-z0-9_\-]{1,32}$", d.new_hostname): raise HTTPException(400, "Hostname: letters, digits, _ and - only")
    
    if d.new_hostname and d.new_hostname.lower() != dev["name"].lower():
        if core.row("select 1 from devices where lower(name)=lower(?) or lower(hostname)=lower(?)", (d.new_hostname, d.new_hostname)):
            raise HTTPException(409, f"BLOCK: device named {d.new_hostname} already exists")
            
    # Connect and configure router
    temp_dev = {
        "id": did,
        "mgmt_ip": d.auth_mgmt_ip or dev["mgmt_ip"],
        "serial_port": d.auth_serial_port or dev.get("serial_port", ""),
        "username": d.auth_username or dev["username"],
        "password": d.auth_password,
        "conn_type": d.auth_conn_type
    }
    
    cmds = []
    if d.new_hostname: cmds.append(f"hostname {d.new_hostname}")
    if d.new_username and d.new_password:
        cmds.append(f"username {d.new_username} privilege 15 secret {d.new_password}")
        
    if d.new_mgmt_interface and d.new_mgmt_ip:
        prefix = d.new_mgmt_prefix if d.new_mgmt_prefix is not None else 24
        cmds.extend([
            f"interface {d.new_mgmt_interface}",
            f"ip address {d.new_mgmt_ip} {core.mask(prefix)}",
            "no shutdown",
            "exit"
        ])
        
    # We will also configure SSH if auth_conn_type == "CONSOLE" and they set username/password
    setup_ssh = False
    if d.auth_conn_type == "CONSOLE" and d.new_username and d.new_password:
        setup_ssh = True
        cmds.extend([
            "ip domain-name local.lab",
            "line vty 0 4",
            "login local",
            "transport input ssh",
            "exit"
        ])
        
    if cmds:
        try:
            c = core.connect(temp_dev)
            
            # Must enter enable mode before config mode
            try:
                c.enable()
            except Exception:
                pass # If it fails, maybe we are already in enable mode or it's not supported
                
            try:
                if c.check_config_mode():
                    c.exit_config_mode()
            except Exception:
                pass
                
            c.config_mode()
            
            # Send all config commands first, including hostname and ip domain-name
            c.send_config_set(cmds)
                
            # If we need to set up SSH, generate keys AFTER hostname and domain-name are set
            if setup_ssh:
                c.config_mode()
                out = c.send_command_timing("crypto key generate rsa modulus 2048", delay_factor=2)
                if "replace" in out.lower() or "yes/no" in out.lower():
                    out += c.send_command_timing("yes", delay_factor=2)
                
                # Wait for the prompt to return by sending a blank line
                import time
                for _ in range(30):
                    prompt = c.find_prompt()
                    if "#" in prompt or ">" in prompt:
                        break
                    time.sleep(1)

                c.exit_config_mode()
                
            c.save_config()
            c.disconnect()
        except Exception as e:
            raise HTTPException(502, f"Configuration failed: {str(e)[:200]}")
            
    # Update Database
    fields = []
    values = []
    if d.new_hostname:
        fields.append("name=?"); values.append(d.new_hostname)
        fields.append("hostname=?"); values.append(d.new_hostname)
    if d.new_username:
        fields.append("username=?"); values.append(d.new_username)
    
    if d.auth_conn_type:
        fields.append("conn_type=?"); values.append(d.auth_conn_type)
        
    if d.new_mgmt_ip:
        fields.append("mgmt_ip=?"); values.append(d.new_mgmt_ip)
    elif d.auth_mgmt_ip is not None:
        fields.append("mgmt_ip=?"); values.append(d.auth_mgmt_ip)
        
    if d.auth_serial_port is not None:
        fields.append("serial_port=?"); values.append(d.auth_serial_port)
    
    if fields:
        values.append(did)
        core.run(f"update devices set {','.join(fields)} where id=?", tuple(values))
    if d.new_password:
        if core.row("select 1 from credentials where device_id=?", (did,)):
            core.run("update credentials set password=? where device_id=?", (d.new_password, did))
        else:
            core.run("insert into credentials values(?,?)", (did, d.new_password))
        
    core.audit("update_device", d.new_hostname or dev["name"], "update_device", cmds, "explicit", "updated")
    return core.row(f"select {PUBLIC} from devices where id=?", (did,))

@app.delete("/devices/{did}")
def delete_device(did: int):
    d = dev_or_404(did)
    for t in ("credentials", "neighbors", "interfaces"): core.run(f"delete from {t} where device_id=?", (did,))
    core.run("delete from devices where id=?", (did,)); core.audit("delete_device", d["name"], "delete_device", [], "explicit", "deleted")
    return {"ok": True}

@app.post("/devices/{did}/test-connection")
def test_connection(did: int): return core.test_connection(dev_or_404(did))

@app.get("/devices/{did}/interfaces")
def interfaces(did: int): dev_or_404(did); return core.rows("select * from interfaces where device_id=? order by name", (did,))

@app.get("/devices/{did}/neighbors")
def neighbors(did: int): dev_or_404(did); return core.rows("select * from neighbors where device_id=?", (did,))

@app.post("/devices/{did}/sync-inventory")
def sync_inventory(did: int):
    """User-approved resolution of INVENTORY_MISMATCH (spec 48)."""
    dev_or_404(did)
    core.run("update interfaces set ip=actual_ip,prefix=actual_prefix,actual_ip=NULL,actual_prefix=NULL,mismatch=0 where device_id=? and mismatch=1", (did,))
    return {"ok": True}

class PingReq(BaseModel): target: str

@app.post("/devices/{did}/ping")
def ping_device(did: int, body: PingReq):
    dev = dev_or_404(did)
    if dev["state"] not in ("ONLINE", "READY"):
        raise HTTPException(400, "Device is not online")
    if not core.v4(body.target):
        raise HTTPException(400, "Invalid target IP address")
    try:
        c = core.connect(dev)
        out = core.run_ro(c, f"ping {body.target} repeat 5 timeout 2")
        c.disconnect()
        m = __import__("re").search(r"Success rate is (\d+) percent \((\d+)/(\d+)\)", out)
        success_rate = int(m[1]) if m else 0
        sent = int(m[3]) if m else 0
        received = int(m[2]) if m else 0
        return {"success_rate": success_rate, "sent": sent, "received": received, "raw": out}
    except core.ConnErr as e:
        raise HTTPException(503, str(e))
    except Exception as e:
        raise HTTPException(500, str(e)[:200])

# ------------------------------------------------------------ discovery / topology
class DiscoveryIn(BaseModel): device_ids: list[int] | None = None

@app.post("/devices/auto-discover")
def auto_discover(): return core.auto_discover_cdp()

@app.post("/discovery")
def discovery(body: DiscoveryIn):
    out = []
    for d in core.rows("select * from devices order by name"):
        if body.device_ids and d["id"] not in body.device_ids: continue
        core.run("update devices set state='DISCOVERING' where id=?", (d["id"],))
        try: core.discover(d); out.append({"device": d["name"], "ok": True})
        except core.ConnErr as e:
            core.run("update devices set state='OFFLINE',error=? where id=?", (str(e), d["id"])); out.append({"device": d["name"], "ok": False, "error": str(e)})
        except Exception as e:
            core.run("update devices set state='ERROR',error=? where id=?", (str(e)[:200], d["id"])); out.append({"device": d["name"], "ok": False, "error": str(e)[:200]})
    return out

@app.get("/topology")
def topology(): return core.build_topology()

# ------------------------------------------------------------ AI
class IntentIn(BaseModel): text: str

@app.get("/ai/status")
def ai_status(): return {"available": ai.status(), "model": ai.MODEL}

@app.post("/ai/intent")
def ai_intent(b: IntentIn):
    try: return ai.parse_intent(b.text)
    except ai.AIUnavailable as e: raise HTTPException(503, str(e))

# ------------------------------------------------------------ configuration
class Target(BaseModel): device: str; params: dict = {}
class Task(BaseModel): intent: str; targets: list[Target]
class ConfigReq(BaseModel): 
    intent: Optional[str] = None
    targets: Optional[list[Target]] = None
    tasks: Optional[list[Task]] = None
    force: bool = False
class Confirm(BaseModel): confirmed: bool = False; typed: str = ""
class ApplyIn(Confirm): job_id: int

@app.post("/configuration/validate")
def validate(r: ConfigReq): return core.plan(r.model_dump())

@app.post("/configuration/preview")
def preview(r: ConfigReq):
    req_dict = r.model_dump(exclude_none=True)
    if not req_dict.get("tasks"):
        if req_dict.get("intent"):
            req_dict["tasks"] = [{"intent": req_dict.get("intent"), "targets": req_dict.get("targets", [])}]
        else:
            req_dict["tasks"] = []
    
    p = core.plan(req_dict)
    if p["blocks"]: return {"job_id": None, "plan": p}
    jid = core.run("insert into jobs(state,intent,risk,plan,created,updated) values('WAITING_CONFIRMATION',?,?,?,?,?)",
                   (p["intent"], p["risk"], json.dumps(p), core.now(), core.now()))
    return {"job_id": jid, "plan": p}

def job_or_404(jid):
    j = core.row("select * from jobs where id=?", (jid,))
    if not j: raise HTTPException(404, "Job not found")
    return j

def require_confirm(risk, b):
    if not b.confirmed: raise HTTPException(400, "Explicit confirmation required")
    if risk == "HIGH" and b.typed != "CONFIRM": raise HTTPException(400, "HIGH risk: type CONFIRM to proceed")

@app.post("/configuration/apply")
def apply(b: ApplyIn):
    j = job_or_404(b.job_id)
    if j["state"] != "WAITING_CONFIRMATION": raise HTTPException(409, f"Job is {j['state']}, not waiting for confirmation")
    require_confirm(j["risk"], b)
    core.set_job(b.job_id, "APPROVED")
    state, res = core.apply_job(b.job_id)
    return {"job_id": b.job_id, "state": state, "result": res}

@app.post("/configuration/{jid}/rollback")
def rollback(jid: int, b: Confirm):
    j = job_or_404(jid)
    if j["state"] not in ("FAILED", "PARTIAL_SUCCESS", "SUCCESS"): raise HTTPException(409, f"Cannot roll back a job in state {j['state']}")
    require_confirm("HIGH", b)
    state, errs = core.rollback_job(jid)
    return {"job_id": jid, "state": state, "errors": errs}

@app.post("/configuration/{jid}/cancel")
def cancel(jid: int):
    j = job_or_404(jid)
    if j["state"] == "WAITING_CONFIRMATION":
        core.set_job(jid, "CANCELLED"); core.audit("cancel", "-", j["intent"], [], "declined", "cancelled")
    return {"ok": True}

@app.get("/jobs")
def jobs(): return core.rows("select id,state,intent,risk,created,updated from jobs order by id desc limit 50")

@app.get("/audit")
def audit(date: str = None): return core.get_audit_logs(date_str=date, limit=100)

# ------------------------------------------------------------ verification
class PingIn(BaseModel): device_id: int; target: str

@app.post("/verification/ping")
def verify_ping(b: PingIn):
    d = dev_or_404(b.device_id)
    if not core.v4(b.target): raise HTTPException(400, "Invalid target IP")
    try:
        c = core.connect(d)
        try: out = core.run_ro(c, f"ping {b.target} repeat 3 timeout 2")
        finally: c.disconnect()
    except core.ConnErr as e: raise HTTPException(502, str(e))
    m = re.search(r"Success rate is (\d+) percent", out)
    return {"success_percent": int(m[1]) if m else 0, "output": out}

class DeviceRef(BaseModel): device_id: int

@app.post("/verification/device")
def verify_device(b: DeviceRef):
    d = dev_or_404(b.device_id)
    try:
        c = core.connect(d)
        try:
            return {cmd: core.run_ro(c, cmd) for cmd in ("show ip interface brief", "show ip route", "show ip protocols", "show ip ospf neighbor")}
        finally: c.disconnect()
    except core.ConnErr as e: raise HTTPException(502, str(e))

app.mount("/", StaticFiles(directory=Path(__file__).resolve().parent.parent / "frontend", html=True), name="ui")
