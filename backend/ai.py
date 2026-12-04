"""Local LLM service (Ollama + qwen3:8b). Produces structured intent only.
It has no access to credentials or devices; Python validates every field (spec 2, 8, 35)."""
import json, re, urllib.request
from .core import rows, find_if, REQUIRED, PLANNERS

OLLAMA = "http://localhost:11434"
MODEL = "qwen3:8b"

class AIUnavailable(Exception): pass

SYSTEM = """You convert a network engineer's request (Thai or English) into a JSON intent. Output JSON only.
Schema: {"tasks": [{"intent": string, "targets": [{"device": string, "params": object}]}], "confidence": number, "missing_information": [string]}
Allowed intents and params:
- set_interface_ip: interface, ip, prefix (integer 1-32), enable (optional boolean)
- interface_shutdown: interface
- interface_no_shutdown: interface
- interface_description: interface, description
- add_loopback: interface (e.g. Loopback1), ip, prefix (integer 1-32)
- remove_loopback: interface (e.g. Loopback0)
- static_route: network, prefix (integer 0-32), next_hop (default route = 0.0.0.0 prefix 0)
- remove_static_route: network, prefix (integer 0-32), next_hop (optional; default route = 0.0.0.0 prefix 0), remove_all (optional boolean, set to true if user asks to remove ALL static routes or ALL ip routes)
- rip: networks (optional list of CIDR strings; omit to auto-use all UP interfaces)
- eigrp: asn (integer), networks (optional list of CIDR; omit to auto-use all UP interfaces)
- ospf: process_id (integer), area (integer), networks (optional list of CIDR; omit to auto-use all UP interfaces)
- no_router: protocol (rip|eigrp|ospf), process_id (integer for ospf), asn (integer for eigrp)
- remove_network: protocol (rip|eigrp|ospf), network (CIDR string e.g. 10.0.1.0/24), process_id (optional integer for ospf), asn (optional integer for eigrp), area (optional integer for ospf)
- redistribute: src_proto (connected|static|rip|eigrp|ospf), dst_proto (rip|eigrp|ospf), dst_id (integer, AS/process ID of destination protocol like ospf/eigrp), src_id (integer, optional, required only if source is eigrp/ospf), metric (optional integer or string of 5 values for eigrp), subnets (optional boolean, default true for ospf), metric_type (1 or 2, ospf only)
- default_information_originate: protocol (rip|ospf|eigrp), process_id (optional integer for ospf), asn (optional integer for eigrp), always (optional boolean, ospf only)
- show_running_config: no parameters required
- unknown: use when the request matches none of the above

Protocol keyword rules (CRITICAL):
- "เปิด rip", "เปิดใช้งาน rip", "เปิดใช้งาน RIP v2", "ตั้งค่า rip", "ทำ rip", "rip", "rip v2", "no auto-summary rip", "no autosummary rip", "ปิด auto-summary ใน rip" -> intent=rip
- "เปิด ospf", "เปิดใช้งาน ospf", "ตั้งค่า ospf", "ทำ ospf 1 area 0", "ospf 1" -> intent=ospf, process_id=1, area=0
- "เปิด eigrp", "เปิดใช้งาน eigrp", "ตั้งค่า eigrp", "ทำ eigrp 100", "eigrp 100", "no auto-summary eigrp", "no autosummary eigrp", "ปิด auto-summary ใน eigrp" -> intent=eigrp (default asn=100 if omitted)
- "no auto-summary ให้กับ rip และ eigrp", "no autosummary ให้กับ protocol rip และ eigrp", "เพิ่มคำสั่ง no autosummary ให้กับ protocol rip และ eigrp", "no auto-summary rip และ eigrp" -> Create two tasks for the target device:
  1. {"intent": "rip", "targets": [{"device": dev, "params": {}}]}
  2. {"intent": "eigrp", "targets": [{"device": dev, "params": {"asn": 100}}]}
- "ปิด rip", "ลบ rip", "no rip", "ลบ rip route" -> intent=no_router, protocol=rip
- "ปิด ospf", "ลบ ospf", "ลบ ospf 1", "no ospf", "ลบ ospf route ทั้งหมด" -> intent=no_router, protocol=ospf (include process_id if stated)
- "ปิด eigrp", "ลบ eigrp", "ลบ eigrp 100", "no eigrp", "ลบ eigrp route ทั้งหมด" -> intent=no_router, protocol=eigrp (include asn if stated)
- "เพิ่ม network <X> ใน ospf", "ประกาศ network <X> ใน ospf", "ใส่ network <X> ใน ospf" -> intent=ospf, networks=[<X>] (include process_id/area if stated)
- "เพิ่ม network <X> ใน eigrp", "ประกาศ network <X> ใน eigrp", "ใส่ network <X> ใน eigrp" -> intent=eigrp, networks=[<X>] (include asn if stated)
- "เพิ่ม network <X> ใน rip", "ประกาศ network <X> ใน rip", "ใส่ network <X> ใน rip" -> intent=rip, networks=[<X>]
- "ลบ network <X> ใน ospf", "เอา network <X> ออกจาก ospf" -> intent=remove_network, protocol=ospf, network=<X>
- "ลบ network <X> ใน eigrp", "เอา network <X> ออกจาก eigrp" -> intent=remove_network, protocol=eigrp, network=<X>
- "ลบ network <X> ใน rip", "เอา network <X> ออกจาก rip" -> intent=remove_network, protocol=rip, network=<X>
- "redistribute connected เข้า ospf 1" -> intent=redistribute, src_proto=connected, dst_proto=ospf, dst_id=1
- "redistribute static เข้า ospf 1" -> intent=redistribute, src_proto=static, dst_proto=ospf, dst_id=1

Route removal & clearing rules:
- "ลบ static route ทั้งหมด", "ลบ ip route ทั้งหมด", "เอา ip route ออกให้หมด", "clear static route", "clear ip route" -> intent=remove_static_route, remove_all=true
- "ลบ default route", "ลบ default router", "no default route", "no default router", "ลบ 0.0.0.0" -> intent=remove_static_route, network=0.0.0.0, prefix=0
- "ลบ static route", "no ip route", "ลบ route ไป X" -> intent=remove_static_route (trigger missing_information if network/prefix not given)
- "ลบ rip ospf eigrp route ทั้งหมด", "ลบ route ทั้งหมด", "clear all routes" -> Create multiple tasks for the target device:
  1. {"intent": "remove_static_route", "targets": [{"device": dev, "params": {"remove_all": true}}]}
  2. {"intent": "no_router", "targets": [{"device": dev, "params": {"protocol": "rip"}}]}
  3. {"intent": "no_router", "targets": [{"device": dev, "params": {"protocol": "ospf"}}]}
  4. {"intent": "no_router", "targets": [{"device": dev, "params": {"protocol": "eigrp"}}]}

Rules: never invent values not stated by the user. If a critical value is missing, add it to missing_information.
Use only device names and interface names that appear in the provided context. Never output CLI commands."""

ASK = {"interface": "ต้องการใช้ interface ไหน?", "ip": "ต้องการตั้ง IP address อะไร?", "prefix": "ต้องการ prefix/mask เท่าไร?",
       "description": "ต้องการ description ว่าอะไร?", "network": "ต้องการระบุ destination network อะไร?",
       "next_hop": "ต้องการระบุ next-hop IP อะไร?", "networks": "ต้องการให้ network ใดเข้าร่วม?",
       "asn": "ต้องการ EIGRP AS number เท่าไร?", "process_id": "ต้องการ OSPF process ID เท่าไร?", "area": "ต้องการ area ไหน?",
       "src_proto": "ต้องการ redistribute จาก protocol อะไร? (connected/static/rip/eigrp/ospf)",
       "dst_proto": "ต้องการ redistribute เข้าสู่ protocol อะไร? (rip/eigrp/ospf)",
       "protocol": "ต้องการระบุ routing protocol อะไร? (rip/ospf/eigrp)"}

def _post(path, body=None, timeout=180):
    req = urllib.request.Request(OLLAMA + path, json.dumps(body).encode() if body else None, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r: return json.loads(r.read())
    except Exception as e:
        raise AIUnavailable(f"AI Assistant unavailable ({type(e).__name__})")

def status():
    try: _post("/api/tags", None, 3); return True
    except AIUnavailable: return False

def context():
    """Minimum required context. No credentials, no raw logs."""
    devs = []
    for d in rows("select id,name,hostname,state,protocols from devices"):
        devs.append({"name": d["name"], "state": d["state"], "protocols": d["protocols"],
                     "interfaces": [{k: i[k] for k in ("name", "ip", "prefix", "admin", "oper")} for i in rows("select * from interfaces where device_id=?", (d["id"],))],
                     "neighbors": [{"local": n["local_if"], "remote": n["remote"], "remote_if": n["remote_if"]} for n in rows("select * from neighbors where device_id=?", (d["id"],))]})
    return devs

def parse_intent(text):
    data = _post("/api/chat", {"model": MODEL, "stream": False, "format": "json", "think": False, "options": {"temperature": 0},
                               "messages": [{"role": "system", "content": SYSTEM},
                                            {"role": "user", "content": json.dumps({"devices": context(), "user_request": text}, ensure_ascii=False)}]})
    raw = re.sub(r"<think>.*?</think>", "", data["message"]["content"], flags=re.S).strip()
    try: d = json.loads(raw)
    except Exception: raise AIUnavailable("AI returned an unreadable answer; try rephrasing")
    tasks = d.get("tasks", [])
    if not tasks: tasks = [{"intent": d.get("intent"), "targets": d.get("targets", [])}]
    missing, problems = [str(m) for m in d.get("missing_information") or []], []
    
    parsed_tasks = []
    for task in tasks:
        intent = task.get("intent") if task.get("intent") in PLANNERS else "unknown"
        targets = [{"device": str(t.get("device", "")), "params": t.get("params") or {}} for t in task.get("targets") or [] if isinstance(t, dict)]
        if intent == "unknown":
            problems.append(f'ไม่เข้าใจคำสั่ง หรือคำสั่งอยู่นอกขอบเขต: {task.get("intent")}')
            continue
        if not targets: missing.append(f'{intent}: ต้องการตั้งค่าที่อุปกรณ์ตัวไหน?')
        known = {x["name"] for x in rows("select name from devices")}
        for t in targets:
            if t["device"] not in known: problems.append(f'Device "{t["device"]}" is not in inventory'); continue
            dev = rows("select id from devices where name=?", (t["device"],))[0]
            
            # Normalize common param aliases from LLM
            p = t["params"]
            if "process_id_or_asn" in p:
                val = p.pop("process_id_or_asn")
                if p.get("protocol") == "eigrp" or intent == "eigrp":
                    p["asn"] = val
                else:
                    p["process_id"] = val
            if intent == "redistribute":
                if p.get("src_proto") in ("connected", "static") and p.get("src_id") and not p.get("dst_id"):
                    p["dst_id"] = p.pop("src_id")
                if p.get("dst_proto") == "rip" and "dst_id" in p:
                    val = p.pop("dst_id")
                    if not p.get("src_id") and p.get("src_proto") in ("eigrp", "ospf", "bgp"):
                        p["src_id"] = val
            
            required_keys = REQUIRED.get(intent, [])
            if intent == "remove_static_route" and p.get("remove_all"):
                required_keys = []
            for k in required_keys:
                if p.get(k) in (None, "", []): missing.append(f'{t["device"]} ({intent}): {ASK.get(k, k)}')
            ifn = p.get("interface")
            # Only validate existing interface for physical/sub interfaces, not when creating loopbacks
            if ifn and intent not in ("add_loopback", "remove_loopback") and not find_if(dev["id"], ifn):
                problems.append(f'BLOCK: {t["device"]} has no interface {ifn} (LLM proposed a non-existent interface)')
        parsed_tasks.append({"intent": intent, "targets": targets})
                
    return {"tasks": parsed_tasks, "confidence": d.get("confidence"),
            "missing_information": list(dict.fromkeys(missing)), "problems": problems}
