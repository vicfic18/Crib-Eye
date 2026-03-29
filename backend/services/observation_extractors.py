"""
Deterministic Observation Extractors
=====================================
Each detector is a pure function: (events: list[dict]) → list[Observation]

All detectors operate on ECS-normalized events as they come from Elasticsearch.
After ECS normalisation the field layout is:

  Azure AD / Office365 sources:
    user.email              ← UserPrincipalName / UserId
    source.ip               ← IpAddress
    event.action            ← OperationName
    event.provider          ← source
    labels.location         ← Location
    labels.risk_state       ← RiskState
    labels.Operation        ← Operation  (Office365 ops like "New-InboxRule")
    labels.UserId           ← UserId
    labels.ClientIP         ← ClientIP
    labels.Parameters       ← Parameters  (__JSON__:… string when the value is dict/list)
    labels.log_id           ← log_id

  Sysmon / Windows Security sources:
    event.provider          ← source
    event.code              ← EventID  (int, used when LLM maps EventID to event.code)
    labels.EventID          ← EventID  (int, used when EventID stays in labels)
    labels.user             ← user     (lowercase)
    labels.User             ← User     (DOMAIN\\user from sysmon)
    labels.src_ip           ← src_ip
    labels.Image            ← Image
    labels.CommandLine      ← CommandLine
    labels.ParentImage      ← ParentImage
    labels.TargetImage      ← TargetImage
    labels.SourceImage      ← SourceImage
    labels.GrantedAccess    ← GrantedAccess
    labels.log_id           ← log_id

  Zeek sources:
    labels.src_ip           ← src_ip
    labels.dest_ip          ← dest_ip
    labels.dest_port        ← dest_port
    labels.orig_bytes       ← orig_bytes
    labels.resp_bytes       ← resp_bytes
    labels.log_id           ← log_id

  WAF sources:
    labels.src_ip           ← src_ip
    labels.http_uri         ← http_uri
    labels.http_method      ← http_method
    labels.action           ← action
    labels.log_source       ← log_source
"""

import uuid
import json
import re
from typing import Callable
from datetime import datetime, timezone, timedelta
from services.small_corpus_models import Observation, CandidateCase


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _gen_id(prefix: str = "obs") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _deep_get(d: dict, dotted_path: str, default=None):
    """Navigate nested dicts with a dotted key path."""
    parts = dotted_path.split(".")
    current = d
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return default
    return current


def _get(event: dict, *paths: str, default=None):
    """Try multiple dotted paths to retrieve a field value from an ECS event."""
    for path in paths:
        val = _deep_get(event, path)
        if val is not None:
            return val
    return default


def extract_event_id(event: dict) -> str:
    """Extract a unique identifier for an event."""
    eid = _get(event, "labels.log_id", "event.id", "log_id", "_id")
    return str(eid) if eid is not None else _gen_id("evt")


def _ts(event: dict) -> datetime | None:
    """Parse @timestamp from an event."""
    ts_str = _get(event, "@timestamp")
    if not ts_str:
        return None
    try:
        return datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _ts_iso(event: dict) -> str:
    """Get @timestamp as ISO string, fallback to now."""
    ts_str = _get(event, "@timestamp")
    return str(ts_str) if ts_str else datetime.now(timezone.utc).isoformat()


def _get_user(event: dict) -> str | None:
    """
    Extract normalised username.
    Strips DOMAIN\\ prefix and @domain suffix for comparison.
    """
    raw = _get(event, "user.email", "user.name", "labels.UserId", "labels.user", "labels.User")
    if raw is None:
        return None
    raw = str(raw)
    # Strip DOMAIN\\ prefix  (handles both real \ and escaped \\)
    if "\\" in raw:
        raw = raw.split("\\")[-1]
    # Strip @domain for email addresses
    if "@" in raw:
        raw = raw.split("@")[0]
    return raw.lower().strip()


def _get_user_raw(event: dict) -> str:
    """Get the full, unstripped user identifier for display."""
    return str(_get(event, "user.email", "user.name", "labels.UserId", "labels.user", "labels.User", default="unknown"))


def _get_ip(event: dict) -> str | None:
    """Extract source IP address."""
    return _get(event, "source.ip", "labels.src_ip", "labels.ClientIP", "labels.IpAddress")


def _get_action(event: dict) -> str:
    """Get the action/operation name."""
    return str(_get(event, "event.action", "labels.Operation", default="")).strip()


def _get_event_id_num(event: dict) -> int | None:
    """Get EventID as integer (Windows Security / Sysmon)."""
    val = _get(event, "labels.EventID", "event.code")
    if val is not None:
        try:
            return int(val)
        except (ValueError, TypeError):
            pass
    return None


def _parse_json_label(val) -> dict | list | None:
    """Parse a __JSON__: prefixed string from labels."""
    if val is None:
        return None
    s = str(val)
    if s.startswith("__JSON__:"):
        try:
            return json.loads(s[9:])
        except json.JSONDecodeError:
            pass
    # Maybe it's already a dict/list
    if isinstance(val, (dict, list)):
        return val
    return None


# ─── Detector: Impossible Travel ─────────────────────────────────────────────

def detect_impossible_travel(events: list[dict]) -> list[Observation]:
    """
    Fires when the same user signs in from two different IPs within 1 hour,
    especially if one is flagged as risky.
    """
    observations = []
    user_signins: dict[str, list] = {}

    for evt in events:
        action = _get_action(evt).lower()
        event_id = _get_event_id_num(evt)

        # Match sign-in events: Azure AD "Sign-in activity" OR EventID 4624
        is_signin = ("sign-in" in action or "signin" in action or
                     "login" in action or event_id == 4624)
        if not is_signin:
            continue

        user = _get_user(evt)
        ip = _get_ip(evt)
        ts = _ts(evt)
        if not user or not ip or not ts:
            continue

        location = str(_get(evt, "labels.location", default="Unknown"))
        risk = str(_get(evt, "labels.risk_state", default="")).lower()

        user_signins.setdefault(user, []).append(
            (ts, ip, location, extract_event_id(evt), risk)
        )

    for user, signins in user_signins.items():
        signins.sort(key=lambda x: x[0])
        for i in range(len(signins) - 1):
            ts1, ip1, loc1, id1, risk1 = signins[i]
            ts2, ip2, loc2, id2, risk2 = signins[i + 1]
            diff_seconds = abs((ts2 - ts1).total_seconds())

            if ip1 != ip2 and diff_seconds < 3600:
                sev = "critical" if "atrisk" in risk2 or "high" in risk2 else "high"
                conf = 0.95 if "atrisk" in risk2 else 0.80
                observations.append(Observation(
                    observation_id=_gen_id(),
                    type="impossible_travel",
                    severity=sev,
                    confidence=conf,
                    summary=f"User '{user}' signed in from {ip1} ({loc1}) then {ip2} ({loc2}) within {int(diff_seconds)}s",
                    event_ids=[id1, id2],
                    entities=[f"user::{user}", f"source.ip::{ip1}", f"source.ip::{ip2}"],
                    time_from=ts1.isoformat(),
                    time_to=ts2.isoformat(),
                    mitre_hint="T1078",
                    detector="detect_impossible_travel",
                ))
    return observations


# ─── Detector: Inbox Rule External Forwarding ────────────────────────────────

def detect_inbox_rule_external_forwarding(events: list[dict]) -> list[Observation]:
    """
    Fires when an inbox-rule operation (New-InboxRule) creates a forwarding rule
    to an external email domain.
    """
    observations = []
    # Known internal domains (extend as needed)
    internal_domains = {"bank.local", "banklocal.com"}

    for evt in events:
        action = _get_action(evt).lower()
        # Office365 inbox rule operations land in labels.Operation
        if "inboxrule" not in action.replace("-", "").replace("_", ""):
            continue

        evt_id = extract_event_id(evt)
        ts = _ts_iso(evt)
        user_raw = _get_user_raw(evt)
        user = _get_user(evt) or "unknown"

        # Parameters is often __JSON__:{ ... }
        params_raw = _get(evt, "labels.Parameters")
        params = _parse_json_label(params_raw)

        forward_to = None
        if isinstance(params, dict):
            forward_to = params.get("ForwardTo") or params.get("ForwardAsAttachmentTo")
        elif isinstance(params_raw, str):
            # Try to find ForwardTo in the string
            match = re.search(r"ForwardTo[\"']?\s*[:=]\s*[\"']?([^\"',}\]]+)", str(params_raw))
            if match:
                forward_to = match.group(1).strip()

        if not forward_to:
            continue

        # Check if the forwarding address is external
        forward_to_lower = forward_to.lower()
        is_external = not any(forward_to_lower.endswith(f"@{d}") for d in internal_domains)

        if is_external:
            observations.append(Observation(
                observation_id=_gen_id(),
                type="inbox_rule_external_forward",
                severity="critical",
                confidence=0.95,
                summary=f"Inbox rule by {user_raw} forwards email to external address: {forward_to}",
                event_ids=[evt_id],
                entities=[f"user::{user}"],
                time_from=ts,
                time_to=ts,
                mitre_hint="T1114.003",
                detector="detect_inbox_rule_external_forwarding",
            ))
    return observations


# ─── Detector: Mailbox Access After Risky Sign-In ────────────────────────────

def detect_mailbox_access_after_risky_signin(events: list[dict]) -> list[Observation]:
    """
    Fires when a user accesses mailbox items from the same IP used in a risky
    sign-in, or from a different IP than their normal sign-in.
    """
    observations = []

    # Collect risky sign-in IPs per user
    risky_signins: dict[str, set[str]] = {}
    normal_ips: dict[str, set[str]] = {}

    for evt in events:
        action = _get_action(evt).lower()
        if "sign-in" not in action and "signin" not in action:
            continue
        user = _get_user(evt)
        ip = _get_ip(evt)
        risk = str(_get(evt, "labels.risk_state", default="")).lower()
        if not user or not ip:
            continue

        if "atrisk" in risk or "high" in risk:
            risky_signins.setdefault(user, set()).add(ip)
        else:
            normal_ips.setdefault(user, set()).add(ip)

    # Now find MailItemsAccessed from a risky IP
    for evt in events:
        action = _get_action(evt).lower()
        if action != "mailitemsaccessed":
            continue

        user = _get_user(evt)
        ip = _get(evt, "labels.ClientIP", "source.ip")
        if not user or not ip:
            continue

        user_risky_ips = risky_signins.get(user, set())
        user_normal_ips = normal_ips.get(user, set())

        # Suspicious if the ClientIP matches a risky sign-in IP
        # OR if it doesn't match any known normal IP
        is_suspicious = (ip in user_risky_ips) or (user_normal_ips and ip not in user_normal_ips)

        if is_suspicious:
            evt_id = extract_event_id(evt)
            ts = _ts_iso(evt)
            observations.append(Observation(
                observation_id=_gen_id(),
                type="mailbox_access_after_risky_signin",
                severity="high",
                confidence=0.85,
                summary=f"Mailbox accessed by {user} from suspicious IP {ip}",
                event_ids=[evt_id],
                entities=[f"user::{user}", f"source.ip::{ip}"],
                time_from=ts,
                time_to=ts,
                mitre_hint="T1114.002",
                detector="detect_mailbox_access_after_risky_signin",
            ))
    return observations


# ─── Detector: Suspicious SharePoint Download ────────────────────────────────

def detect_suspicious_sharepoint_download(events: list[dict]) -> list[Observation]:
    """
    Fires when files are downloaded from SharePoint by an IP that was used in a
    risky sign-in for the same user, or from an IP different than the user's
    normal sign-in IP.
    """
    observations = []

    # Collect risky IPs per user (same logic as above)
    risky_ips: dict[str, set[str]] = {}
    normal_ips: dict[str, set[str]] = {}

    for evt in events:
        action = _get_action(evt).lower()
        if "sign-in" not in action and "signin" not in action:
            continue
        user = _get_user(evt)
        ip = _get_ip(evt)
        risk = str(_get(evt, "labels.risk_state", default="")).lower()
        if not user or not ip:
            continue
        if "atrisk" in risk or "high" in risk:
            risky_ips.setdefault(user, set()).add(ip)
        else:
            normal_ips.setdefault(user, set()).add(ip)

    for evt in events:
        action = _get_action(evt).lower()
        if action != "filedownloaded":
            continue

        user = _get_user(evt)
        ip = _get(evt, "labels.ClientIP", "source.ip")
        if not user or not ip:
            continue

        user_risky = risky_ips.get(user, set())
        user_normal = normal_ips.get(user, set())

        is_suspicious = (ip in user_risky) or (user_normal and ip not in user_normal)
        if is_suspicious:
            url = _get(evt, "labels.SourceRelativeUrl", default="")
            evt_id = extract_event_id(evt)
            ts = _ts_iso(evt)
            observations.append(Observation(
                observation_id=_gen_id(),
                type="suspicious_sharepoint_download",
                severity="high",
                confidence=0.85,
                summary=f"File downloaded by {user} from suspicious IP {ip}: {url}",
                event_ids=[evt_id],
                entities=[f"user::{user}", f"source.ip::{ip}"],
                time_from=ts,
                time_to=ts,
                mitre_hint="T1213.002",
                detector="detect_suspicious_sharepoint_download",
            ))
    return observations


# ─── Detector: Repeated Failed Logons ────────────────────────────────────────

def detect_repeated_failed_logons(events: list[dict]) -> list[Observation]:
    """
    Fires when 5+ failed logons occur from the same source IP (EventID 4625).
    """
    observations = []
    failures_by_ip: dict[str, list] = {}

    for evt in events:
        event_id = _get_event_id_num(evt)
        action = _get_action(evt).lower()

        is_fail = (event_id == 4625 or "fail" in action)
        if not is_fail:
            continue

        ip = _get_ip(evt)
        ts = _ts(evt)
        if not ip or not ts:
            continue
        failures_by_ip.setdefault(ip, []).append((ts, extract_event_id(evt)))

    for ip, fails in failures_by_ip.items():
        if len(fails) >= 5:
            fails.sort(key=lambda x: x[0])
            observations.append(Observation(
                observation_id=_gen_id(),
                type="repeated_failed_logons",
                severity="high",
                confidence=0.90,
                summary=f"{len(fails)} failed logon attempts from {ip}",
                event_ids=[f[1] for f in fails],
                entities=[f"source.ip::{ip}"],
                time_from=fails[0][0].isoformat(),
                time_to=fails[-1][0].isoformat(),
                mitre_hint="T1110",
                detector="detect_repeated_failed_logons",
            ))
    return observations


# ─── Detector: Successful Login After Spray ──────────────────────────────────

def detect_success_after_spray(events: list[dict]) -> list[Observation]:
    """
    Fires when a successful logon (4624) from an IP that had 3+ prior failures (4625).
    """
    observations = []

    ip_events: dict[str, list] = {}
    for evt in events:
        event_id = _get_event_id_num(evt)
        action = _get_action(evt).lower()
        ip = _get_ip(evt)
        ts = _ts(evt)

        if not ip or not ts:
            continue

        is_success = (event_id == 4624 or "success" in action)
        is_fail = (event_id == 4625 or "fail" in action)

        if is_success or is_fail:
            user = _get_user(evt) or "unknown"
            ip_events.setdefault(ip, []).append(
                (ts, "success" if is_success else "fail", extract_event_id(evt), user)
            )

    for ip, evts in ip_events.items():
        evts.sort(key=lambda x: x[0])
        fail_count = 0
        fail_ids = []
        for ts, status, evt_id, user in evts:
            if status == "fail":
                fail_count += 1
                fail_ids.append(evt_id)
            elif status == "success" and fail_count >= 3:
                observations.append(Observation(
                    observation_id=_gen_id(),
                    type="success_after_spray",
                    severity="critical",
                    confidence=0.95,
                    summary=f"Successful logon by '{user}' from {ip} after {fail_count} failures",
                    event_ids=fail_ids + [evt_id],
                    entities=[f"source.ip::{ip}", f"user::{user}"],
                    time_from=evts[0][0].isoformat(),
                    time_to=ts.isoformat(),
                    mitre_hint="T1110.003",
                    detector="detect_success_after_spray",
                ))
                fail_count = 0
                fail_ids = []
    return observations


# ─── Detector: Suspicious Process Execution ──────────────────────────────────

def detect_suspicious_process_execution(events: list[dict]) -> list[Observation]:
    """
    Fires on EventID 1 (Process Create) with suspicious command-line patterns.
    """
    observations = []

    suspicious_patterns = [
        (r"invoke-webrequest.*outfile", "Download cradle via Invoke-WebRequest", "T1105"),
        (r"certutil.*-urlcache.*-split.*-f", "Download cradle via certutil", "T1105"),
        (r"bitsadmin.*transfer", "Download via bitsadmin", "T1105"),
        (r"-windowstyle\s+hidden", "Hidden window execution", "T1564.003"),
        (r"-executionpolicy\s+bypass", "Execution policy bypass", "T1059.001"),
        (r"invoke-mimikatz", "Mimikatz invocation", "T1003"),
        (r"net\s+use\s+\\\\", "Network share mapping", "T1021.002"),
        (r"vssadmin.*delete.*shadows", "Shadow copy deletion", "T1490"),
        (r"curl.*\|\s*bash", "Remote script execution via curl", "T1059.004"),
        (r"env\s*\|\s*grep.*secret", "Credential harvesting via env dump", "T1552.001"),
        (r"whoami\s*&\s*ipconfig", "System reconnaissance", "T1033"),
        (r"sp_configure.*xp_cmdshell", "SQL Server xp_cmdshell enable", "T1505.001"),
    ]

    for evt in events:
        event_id = _get_event_id_num(evt)
        # Only process-create events (sysmon EventID 1), or events with a CommandLine
        cmdline = str(_get(evt, "labels.CommandLine", "process.command_line", default=""))
        if not cmdline or cmdline == "None":
            continue

        cmdline_lower = cmdline.lower()

        for pattern, desc, mitre in suspicious_patterns:
            if re.search(pattern, cmdline_lower):
                user = _get_user_raw(evt)
                evt_id = extract_event_id(evt)
                ts = _ts_iso(evt)
                observations.append(Observation(
                    observation_id=_gen_id(),
                    type="suspicious_process_execution",
                    severity="high",
                    confidence=0.85,
                    summary=f"{desc} by {user}: {cmdline[:120]}",
                    event_ids=[evt_id],
                    entities=[f"user::{_get_user(evt) or 'unknown'}"],
                    time_from=ts,
                    time_to=ts,
                    mitre_hint=mitre,
                    detector="detect_suspicious_process_execution",
                ))
                break  # One observation per event, take the first match
    return observations


# ─── Detector: Archive Sensitive Paths ───────────────────────────────────────

def detect_archive_sensitive_paths(events: list[dict]) -> list[Observation]:
    observations = []
    sensitive_keywords = ["confidential", "finance", "hr", "secret", "payroll",
                          "client_data", "personal"]

    for evt in events:
        cmdline = str(_get(evt, "labels.CommandLine", "process.command_line", default="")).lower()
        if not cmdline or cmdline == "none":
            continue

        has_archive = any(k in cmdline for k in ["compress-archive", "7z", "tar ", "rar ", "zip "])
        has_sensitive = any(k in cmdline for k in sensitive_keywords)

        if has_archive and has_sensitive:
            user = _get_user_raw(evt)
            evt_id = extract_event_id(evt)
            ts = _ts_iso(evt)
            observations.append(Observation(
                observation_id=_gen_id(),
                type="archive_sensitive_paths",
                severity="high",
                confidence=0.85,
                summary=f"Sensitive path archived by {user}: {cmdline[:120]}",
                event_ids=[evt_id],
                entities=[f"user::{_get_user(evt) or 'unknown'}"],
                time_from=ts,
                time_to=ts,
                mitre_hint="T1560",
                detector="detect_archive_sensitive_paths",
            ))
    return observations


# ─── Detector: Large Outbound Transfer ───────────────────────────────────────

def detect_large_outbound_transfer(events: list[dict]) -> list[Observation]:
    """
    Fires when orig_bytes or source.bytes exceeds 100 MB.
    """
    observations = []
    THRESHOLD = 100_000_000  # 100 MB

    for evt in events:
        orig_bytes = _get(evt, "source.bytes", "labels.orig_bytes")
        if orig_bytes is None:
            continue
        try:
            b = int(orig_bytes)
        except (ValueError, TypeError):
            continue

        if b > THRESHOLD:
            src_ip = _get(evt, "labels.src_ip", "source.ip", default="unknown")
            dst_ip = _get(evt, "labels.dest_ip", "destination.ip", default="unknown")
            evt_id = extract_event_id(evt)
            ts = _ts_iso(evt)
            size_mb = b / 1_000_000
            observations.append(Observation(
                observation_id=_gen_id(),
                type="large_outbound_transfer",
                severity="high",
                confidence=0.80,
                summary=f"Large transfer ({size_mb:.0f} MB) from {src_ip} to {dst_ip}",
                event_ids=[evt_id],
                entities=[f"source.ip::{src_ip}", f"destination.ip::{dst_ip}"],
                time_from=ts,
                time_to=ts,
                mitre_hint="T1048",
                detector="detect_large_outbound_transfer",
            ))
    return observations


# ─── Detector: Office App Spawning Shell ─────────────────────────────────────

def detect_office_spawning_shell(events: list[dict]) -> list[Observation]:
    """
    Fires when an Office application (WINWORD, EXCEL, etc.) is the parent
    of a shell process (powershell, cmd, bash).
    Also catches sqlservr.exe spawning cmd/powershell (SQL injection post-exploit).
    """
    observations = []
    office_parents = {"winword", "excel", "powerpnt", "outlook", "msaccess", "onenote",
                      "sqlservr"}
    shell_children = {"powershell", "cmd", "bash", "wscript", "cscript", "mshta"}

    for evt in events:
        parent = str(_get(evt, "labels.ParentImage", "process.parent.name", default="")).lower()
        child_image = str(_get(evt, "labels.Image", "process.name", default="")).lower()

        parent_base = parent.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].replace(".exe", "")
        child_base = child_image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].replace(".exe", "")

        if parent_base in office_parents and child_base in shell_children:
            user = _get_user_raw(evt)
            evt_id = extract_event_id(evt)
            ts = _ts_iso(evt)
            observations.append(Observation(
                observation_id=_gen_id(),
                type="office_spawning_shell",
                severity="critical",
                confidence=0.90,
                summary=f"{parent_base}.exe spawned {child_base}.exe (user: {user})",
                event_ids=[evt_id],
                entities=[f"user::{_get_user(evt) or 'unknown'}"],
                time_from=ts,
                time_to=ts,
                mitre_hint="T1566.001",
                detector="detect_office_spawning_shell",
            ))
    return observations


# ─── Detector: LSASS Memory Access ──────────────────────────────────────────

def detect_lsass_access(events: list[dict]) -> list[Observation]:
    """
    Fires on Sysmon EventID 10 (ProcessAccess) targeting lsass.exe with
    suspicious GrantedAccess bitmasks (0x1010, 0x1FFFFF, etc.).
    """
    observations = []
    suspicious_access = {"0x1010", "0x1fffff", "0x1410", "0x01410", "0x143a"}

    for evt in events:
        target = str(_get(evt, "labels.TargetImage", "process.target.name", default="")).lower()
        access = str(_get(evt, "labels.GrantedAccess", default="")).lower().strip()
        event_id = _get_event_id_num(evt)

        if "lsass" in target and access in suspicious_access:
            source_img = str(_get(evt, "labels.SourceImage", "labels.Image", default="unknown"))
            evt_id = extract_event_id(evt)
            ts = _ts_iso(evt)
            observations.append(Observation(
                observation_id=_gen_id(),
                type="lsass_access",
                severity="critical",
                confidence=0.95,
                summary=f"LSASS memory accessed by {source_img} with permissions {access}",
                event_ids=[evt_id],
                entities=[],
                time_from=ts,
                time_to=ts,
                mitre_hint="T1003.001",
                detector="detect_lsass_access",
            ))
    return observations


# ─── Detector: SQL Injection via WAF Logs ────────────────────────────────────

def detect_sql_injection_waf(events: list[dict]) -> list[Observation]:
    """
    Fires when HTTP URI contains common SQL injection patterns and the request
    was ALLOWED by the WAF.
    """
    observations = []
    sqli_patterns = [
        r"['\"];\s*(exec|execute|drop|union|select|insert|update|delete|alter|create)",
        r"sp_configure",
        r"xp_cmdshell",
        r"--\s*$",
        r"union\s+(all\s+)?select",
        r"or\s+1\s*=\s*1",
        r"'\s+or\s+'",
    ]

    for evt in events:
        uri = str(_get(evt, "labels.http_uri", default="")).lower()
        action_val = str(_get(evt, "labels.action", default="")).upper()

        if not uri:
            continue

        for pattern in sqli_patterns:
            if re.search(pattern, uri, re.IGNORECASE):
                src_ip = _get(evt, "labels.src_ip", "source.ip", default="unknown")
                evt_id = extract_event_id(evt)
                ts = _ts_iso(evt)
                severity = "critical" if action_val == "ALLOWED" else "high"
                observations.append(Observation(
                    observation_id=_gen_id(),
                    type="sql_injection_attempt",
                    severity=severity,
                    confidence=0.90,
                    summary=f"SQL injection {'allowed' if action_val == 'ALLOWED' else 'detected'} from {src_ip}: {uri[:100]}",
                    event_ids=[evt_id],
                    entities=[f"source.ip::{src_ip}"],
                    time_from=ts,
                    time_to=ts,
                    mitre_hint="T1190",
                    detector="detect_sql_injection_waf",
                ))
                break
    return observations


# ─── Detector: CI/CD Pipeline Poisoning ──────────────────────────────────────

def detect_cicd_poisoning(events: list[dict]) -> list[Observation]:
    """
    Fires when a CI/CD runner (GitHub Actions, Jenkins) process spawns
    suspicious child commands — curl piped to shell, env dumping secrets, etc.
    """
    observations = []
    runner_parents = {"runner.worker", "actions-runner", "jenkins", "gitlab-runner"}

    for evt in events:
        parent = str(_get(evt, "labels.ParentImage", default="")).lower()
        parent_base = parent.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].replace(".exe", "")
        cmdline = str(_get(evt, "labels.CommandLine", default="")).lower()

        is_runner_child = any(r in parent_base for r in runner_parents)
        if not is_runner_child or not cmdline:
            continue

        suspicious = False
        desc = ""
        mitre = "T1059"
        if "curl" in cmdline and ("bash" in cmdline or "sh" in cmdline):
            suspicious = True
            desc = "Remote script download and execution in CI/CD pipeline"
            mitre = "T1059.004"
        elif re.search(r"env\s*\|.*grep.*(?:secret|aws|azure|token)", cmdline):
            suspicious = True
            desc = "Credential harvesting from CI/CD environment variables"
            mitre = "T1552.001"

        if suspicious:
            user = _get_user_raw(evt)
            evt_id = extract_event_id(evt)
            ts = _ts_iso(evt)
            observations.append(Observation(
                observation_id=_gen_id(),
                type="cicd_poisoning",
                severity="critical",
                confidence=0.90,
                summary=f"{desc} by {user}: {cmdline[:120]}",
                event_ids=[evt_id],
                entities=[f"user::{_get_user(evt) or 'unknown'}"],
                time_from=ts,
                time_to=ts,
                mitre_hint=mitre,
                detector="detect_cicd_poisoning",
            ))
    return observations


# ─── Registry ────────────────────────────────────────────────────────────────

DETECTORS: list[Callable] = [
    detect_impossible_travel,
    detect_inbox_rule_external_forwarding,
    detect_mailbox_access_after_risky_signin,
    detect_suspicious_sharepoint_download,
    detect_repeated_failed_logons,
    detect_success_after_spray,
    detect_suspicious_process_execution,
    detect_archive_sensitive_paths,
    detect_large_outbound_transfer,
    detect_office_spawning_shell,
    detect_lsass_access,
    detect_sql_injection_waf,
    detect_cicd_poisoning,
]


def run_all_detectors(events: list[dict]) -> list[Observation]:
    """Run every registered detector against the event set."""
    observations: list[Observation] = []
    for detector in DETECTORS:
        try:
            obs = detector(events)
            observations.extend(obs)
        except Exception as e:
            print(f"  [observation_extractors] Error in {detector.__name__}: {e}")
    return observations


def identify_benign_events(events: list[dict]) -> set[str]:
    """
    Identify event IDs that are clearly benign/routine and should NOT
    count as 'uncovered gaps' in the coverage calculation.

    This prevents the LLM fallback from being triggered by normal enterprise
    noise like routine logins, explorer.exe starting, or security tools
    querying LSASS with benign access rights.
    """
    benign_ids: set[str] = set()

    # Benign process names — standard OS processes that fire constantly
    benign_processes = {
        "explorer.exe", "explorer", "taskhostw.exe", "svchost.exe",
        "services.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "dwm.exe", "sihost.exe", "fontdrvhost.exe", "lsaiso.exe",
        "runtimebroker.exe", "searchindexer.exe", "spoolsv.exe",
    }

    # Benign command-line patterns (exact or startswith)
    benign_cmdline_prefixes = [
        "explorer.exe", "get-process", "powershell get-process",
        "powershell get-service", "powershell get-eventlog",
        "tasklist", "systeminfo",
    ]

    # Benign LSASS access rights (security tools, not credential dumping)
    benign_lsass_access = {"0x1000", "0x0400", "0x0010", "0x100000"}

    for evt in events:
        eid = extract_event_id(evt)
        event_code = _get_event_id_num(evt)

        # ── Benign logins (4624) from internal IPs ──
        # A normal successful login is not suspicious on its own.
        # Only flag logins if they're part of a pattern (spray, impossible travel, etc.)
        if event_code == 4624:
            ip = _get_ip(evt)
            # Internal IPs (10.x, 172.16-31.x, 192.168.x) are almost always benign
            if ip and _is_internal_ip(ip):
                benign_ids.add(eid)
                continue

        # ── Single failed logins (4625) — not brute force ──
        # We DON'T mark 4625 as benign here because the repeated_failed_logons
        # detector needs 5+ to fire. The LLM prompt fix handles single failures.

        # ── Benign process starts ──
        cmdline = str(_get(evt, "labels.CommandLine", "process.command_line", default="")).lower().strip()
        image = str(_get(evt, "labels.Image", "process.name", default="")).lower().strip()
        image_base = image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]

        if image_base in benign_processes and not cmdline:
            benign_ids.add(eid)
            continue

        if any(cmdline.startswith(p) for p in benign_cmdline_prefixes):
            # Benign admin commands — not malicious even if they look "security-ish"
            benign_ids.add(eid)
            continue

        # ── Benign LSASS access (security tools with low-privilege access) ──
        target = str(_get(evt, "labels.TargetImage", default="")).lower()
        access = str(_get(evt, "labels.GrantedAccess", default="")).lower().strip()
        if "lsass" in target and access in benign_lsass_access:
            benign_ids.add(eid)
            continue

    return benign_ids


def _is_internal_ip(ip: str) -> bool:
    """Check if an IP address is RFC1918 private."""
    if not ip:
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        first, second = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    # 10.0.0.0/8
    if first == 10:
        return True
    # 172.16.0.0/12
    if first == 172 and 16 <= second <= 31:
        return True
    # 192.168.0.0/16
    if first == 192 and second == 168:
        return True
    # 127.0.0.0/8 (loopback)
    if first == 127:
        return True
    return False


def compute_coverage(
    observations: list[Observation],
    events: list[dict],
    benign_ids: set[str] | None = None,
) -> float:
    """
    What fraction of non-benign events are explained by at least one observation?

    If benign_ids is provided, those events are excluded from both the numerator
    and denominator — they don't need to be 'explained' by a detector.
    """
    if not events:
        return 0.0
    covered_ids = set()
    for obs in observations:
        covered_ids.update(obs.event_ids)
    all_ids = {extract_event_id(e) for e in events}
    if benign_ids:
        all_ids -= benign_ids
    missing = all_ids - covered_ids
    if missing:
        print(f"  [observation_extractors] {len(missing)} uncovered events: {missing}")
    return len(covered_ids & all_ids) / max(len(all_ids), 1)


# ─── Case Segmentation ──────────────────────────────────────────────────────

def segment_cases(
    observations: list[Observation],
    events: list[dict],
    temporal_gap_minutes: int = 120,
) -> list[CandidateCase]:
    """Group observations into cases by entity overlap + temporal proximity."""
    if not observations:
        return []

    def _parse_time(o: Observation) -> datetime:
        try:
            return datetime.fromisoformat(o.time_from.replace("Z", "+00:00"))
        except Exception:
            return datetime.now(timezone.utc)

    observations.sort(key=_parse_time)
    cases: list[CandidateCase] = []

    for obs in observations:
        obs_dt = _parse_time(obs)
        obs_entities = set(obs.entities)
        merged = False

        for case in cases:
            case_start = datetime.fromisoformat(case.time_from.replace("Z", "+00:00"))
            case_end = datetime.fromisoformat(case.time_to.replace("Z", "+00:00"))
            case_entities = set(case.entity_ids)

            temp_close = obs_dt <= case_end + timedelta(minutes=temporal_gap_minutes)
            ent_overlap = bool(obs_entities & case_entities)

            if temp_close and (ent_overlap or not obs_entities or not case_entities):
                case.observation_ids.append(obs.observation_id)
                case.observations.append(obs)
                case.event_ids = list(set(case.event_ids) | set(obs.event_ids))
                case.entity_ids = list(set(case.entity_ids) | set(obs.entities))
                try:
                    obs_end = datetime.fromisoformat(obs.time_to.replace("Z", "+00:00"))
                    new_end = max(case_end, obs_end)
                    case.time_to = new_end.isoformat()
                except Exception:
                    pass
                merged = True
                break

        if not merged:
            cases.append(CandidateCase(
                case_id=_gen_id("case"),
                title_hint="Suspicious Activity Detected",
                observation_ids=[obs.observation_id],
                event_ids=list(obs.event_ids),
                entity_ids=list(obs.entities),
                time_from=obs.time_from,
                time_to=obs.time_to,
                observations=[obs],
                severity=obs.severity,
            ))

    # Recalculate severity per case
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    rank_sev = {v: k for k, v in sev_rank.items()}
    for case in cases:
        max_rank = max((sev_rank.get(o.severity, 0) for o in case.observations), default=0)
        case.severity = rank_sev.get(max_rank, "info")

    return cases
