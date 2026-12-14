"""Parse raw log lines into the normalized event schema.

Event types and the `extra` keys follow rules/detection_rules.yaml (Rex's contract):
  web:        http_request            extra: http_status, user_agent, url_decoded, method, path
  linux_auth: auth_success, auth_failure, invalid_user, sudo_command,
              user_created, group_member_added   extra: group, actor
  windows:    auth_success, auth_failure, process_created, user_created,
              group_member_added, service_installed, log_cleared
              extra: group, actor, service_name
"""
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import unquote_plus

INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
)]

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# Nginx/Apache "combined" format: ... "referer" "user agent"
WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "[^"]*" "(?P<ua>[^"]*)")?'
)
SYSLOG_RE = re.compile(
    r'^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) '
    r'(?P<host>\S+) (?P<proc>[^:\[]+)(?:\[\d+\])?: (?P<msg>.*)$'
)
ATTACK_RE = re.compile(
    r"(union(\s|\+)+(all\s+)?select|'\s*or\s|\bor\s+1\s*=\s*1|\.\./|/etc/passwd|"
    r"[;|`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b|cmd=|<script)", re.I)


class ParseError(ValueError):
    pass


def is_external(ip):
    if not ip:
        return 0
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return 0
    return 0 if any(addr in net for net in INTERNAL_NETWORKS) else 1


def _event(source_type, timestamp, event_type, severity, raw, message, **kw):
    ip = kw.pop("source_ip", None)
    return {
        "timestamp": timestamp,
        "source_type": source_type,
        "event_type": event_type,
        "severity": severity,
        "source_ip": ip,
        "is_external_ip": is_external(ip),
        "username": kw.pop("username", None),
        "hostname": kw.pop("hostname", None),
        "message": message,
        "raw_log": raw,
        "process": kw.pop("process", None),
        "command_line": kw.pop("command_line", None),
        "event_code": kw.pop("event_code", None),
        "extra": kw.pop("extra", {}) or {},
    }


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _decode(path):
    """Undo URL encoding (twice, to catch double-encoded payloads)."""
    text = path
    for _ in range(2):
        new = unquote_plus(text)
        if new == text:
            break
        text = new
    return text


def parse_web(line, default_host="web01"):
    m = WEB_RE.match(line)
    if not m:
        raise ParseError("not an Nginx/Apache access log line")
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError as exc:
        raise ParseError(f"bad web timestamp: {exc}")
    status = int(m["status"])
    path = m["path"]
    decoded = _decode(path)
    attack = bool(ATTACK_RE.search(decoded))
    if attack:
        sev, msg = "high", f"Attack-like request {m['method']} {decoded[:120]} -> {status}"
    elif status >= 500:
        sev, msg = "low", f"Server error {status} on {path}"
    else:
        sev, msg = "info", f"{m['method']} {path} -> {status}"
    return _event("web", _iso(ts), "http_request", sev, line, msg,
                  source_ip=m["ip"], hostname=default_host,
                  extra={"http_status": status, "user_agent": m["ua"] or "",
                         "url_decoded": decoded, "method": m["method"], "path": path,
                         "bytes": m["size"]})


def parse_linux_auth(line, default_host="web01", year=None):
    m = SYSLOG_RE.match(line)
    if not m:
        raise ParseError("not a syslog/auth.log line")
    year = year or datetime.now(timezone.utc).year
    hh, mm, ss = (int(x) for x in m["time"].split(":"))
    ts = datetime(year, MONTHS[m["mon"]], int(m["day"]), hh, mm, ss, tzinfo=timezone.utc)
    msg = m["msg"]
    host = m["host"] or default_host
    proc = m["proc"].strip()

    if (mm_ := re.match(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)", msg)):
        return _event("linux_auth", _iso(ts), "auth_success", "info", line,
                      f"Successful SSH login for {mm_['user']}",
                      source_ip=mm_["ip"], username=mm_["user"], hostname=host, process=proc)
    if (mm_ := re.match(r"Failed \S+ for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)", msg)):
        return _event("linux_auth", _iso(ts), "auth_failure", "low", line,
                      f"Failed SSH login for {mm_['user']}",
                      source_ip=mm_["ip"], username=mm_["user"], hostname=host, process=proc)
    if (mm_ := re.match(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)", msg)):
        return _event("linux_auth", _iso(ts), "invalid_user", "low", line,
                      f"Login attempt for unknown user {mm_['user']}",
                      source_ip=mm_["ip"], username=mm_["user"], hostname=host, process=proc)
    if (mm_ := re.match(r"\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$", msg)) and proc == "sudo":
        return _event("linux_auth", _iso(ts), "sudo_command", "info", line,
                      f"sudo by {mm_['user']}: {mm_['cmd'].strip()}",
                      username=mm_["user"], hostname=host, process="sudo",
                      command_line=mm_["cmd"].strip())
    if (mm_ := re.match(r"new user: name=(?P<user>[^,]+)", msg)):
        # The useradd line does not record who ran it, so the actor is unknown here.
        return _event("linux_auth", _iso(ts), "user_created", "medium", line,
                      f"New local user {mm_['user']} created",
                      username=mm_["user"], hostname=host, process=proc,
                      extra={"actor": "unknown"})
    if (mm_ := re.match(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'", msg)):
        sev = "high" if mm_["group"] in ("sudo", "admin", "wheel", "root") else "medium"
        return _event("linux_auth", _iso(ts), "group_member_added", sev, line,
                      f"{mm_['user']} added to group {mm_['group']}",
                      username=mm_["user"], hostname=host, process=proc,
                      extra={"group": mm_["group"], "actor": "unknown"})
    return _event("linux_auth", _iso(ts), "other", "info", line, msg[:200],
                  hostname=host, process=proc)


def _win_time(value):
    if not value:
        return _iso(datetime.now(timezone.utc))
    # Windows writes 7 fractional digits; Python accepts at most 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(value).replace("Z", "+00:00"))
    try:
        return _iso(datetime.fromisoformat(text))
    except ValueError:
        raise ParseError(f"bad TimeCreated: {value}")


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _windows_xml_to_dict(text):
    """Turn one Windows Event XML line (wevtutil / Event Viewer 'XML View') into the JSON shape."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParseError(f"bad Event XML: {exc}")
    if _local(root.tag) != "Event":
        raise ParseError("XML root is not <Event>")
    rec = {}
    for section in root:
        name = _local(section.tag)
        if name == "System":
            for node in section:
                key = _local(node.tag)
                if key == "EventID":
                    rec["EventID"] = (node.text or "").strip()
                elif key == "TimeCreated":
                    rec["TimeCreated"] = node.get("SystemTime")
                elif key == "Computer":
                    rec["Computer"] = (node.text or "").strip()
        elif name == "EventData":
            for node in section:
                if node.get("Name"):
                    rec[node.get("Name")] = (node.text or "").strip()
        elif name == "UserData":
            # Some events (e.g. 1102 log cleared) keep their fields one level down:
            # <UserData><LogFileCleared><SubjectUserName>...</SubjectUserName></LogFileCleared></UserData>
            for container in section:
                for leaf in container:
                    rec.setdefault(_local(leaf.tag), (leaf.text or "").strip())
    if "EventID" not in rec:
        raise ParseError("Event XML has no EventID")
    return rec


def _clean(value):
    """Windows writes "-" or an empty string when a field has no value."""
    return None if value in (None, "", "-") else value


def _short_name(value):
    """'DOMAIN\\user' -> 'user'; 'CN=user,OU=...' -> 'user'."""
    if not isinstance(value, str):
        return value
    if value.upper().startswith("CN="):
        return value[3:].split(",")[0]
    return value.split("\\")[-1]


WIN_CODES = {
    "4624": ("auth_success", "info", "Successful logon"),
    "4625": ("auth_failure", "low", "Failed logon"),
    "4688": ("process_created", "info", "Process created"),
    "4720": ("user_created", "medium", "User account created"),
    "4728": ("group_member_added", "high", "Member added to security-enabled global group"),
    "4732": ("group_member_added", "high", "Member added to security-enabled local group"),
    "4756": ("group_member_added", "high", "Member added to security-enabled universal group"),
    "4104": ("powershell_script", "info", "PowerShell script block logged"),
    "7045": ("service_installed", "medium", "New service installed"),
    "1102": ("log_cleared", "high", "Security audit log was cleared"),
}


def parse_windows(line, default_host="WS-FIN-07"):
    """Accepts one event per line, as JSON or as single-line Event XML."""
    stripped = line.strip()
    if stripped.startswith("<"):
        rec = _windows_xml_to_dict(stripped)
    else:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            raise ParseError("Windows lines must be JSON objects or single-line Event XML")
    if not isinstance(rec, dict):
        raise ParseError("Windows line is not a JSON object")
    code = str(rec.get("EventID", rec.get("event_code", "")))
    ts = _win_time(rec.get("TimeCreated"))
    etype, sev, label = WIN_CODES.get(code, ("other", "info", f"Windows event {code}"))
    # 4688 names the process in NewProcessName; "-" means "no value" in Windows logs.
    process = _clean(rec.get("NewProcessName") or rec.get("ProcessName") or rec.get("Process"))
    cmd = rec.get("CommandLine")
    actor = _short_name(_clean(rec.get("SubjectUserName")))
    user = _short_name(_clean(rec.get("TargetUserName")))
    extra = {}

    if code in ("4728", "4732", "4756"):
        # TargetUserName is the group here; the account added is in MemberName.
        group = rec.get("GroupName") or rec.get("TargetUserName")
        user = _short_name(rec.get("MemberName") or rec.get("TargetUserName"))
        extra["group"] = group
        extra["actor"] = actor or "unknown"
    elif code == "7045":
        extra["service_name"] = rec.get("ServiceName")
        cmd = rec.get("ImagePath") or cmd
        extra["actor"] = actor or "unknown"
        user = user or actor
    elif code == "4104":
        # The PowerShell script text is the command line for detection purposes.
        cmd = rec.get("ScriptBlockText") or cmd
        user = user or actor
    elif code == "4720":
        extra["actor"] = actor or "unknown"
    elif code == "1102":
        user = user or actor
        extra["actor"] = actor or user
    else:
        user = user or actor

    ip = rec.get("IpAddress")
    if ip in ("-", "::1", ""):
        ip = None
    message = rec.get("Message") or label
    return _event("windows", ts, etype, sev, line, str(message)[:300],
                  source_ip=ip, username=user,
                  hostname=rec.get("Computer") or default_host,
                  process=process, command_line=cmd, event_code=code,
                  extra=extra)


PARSERS = {"web": parse_web, "linux_auth": parse_linux_auth, "windows": parse_windows}
