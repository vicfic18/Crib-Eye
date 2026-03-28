"""
Generate Mock Data
==================
Generates synthetic ECS events, feature vectors, and anomaly clusters
for testing the threat classification pipeline.

Each scenario maps to a known MITRE ATT&CK technique so the classifier
can be validated end-to-end.

Usage (from backend/):
    uv run python scripts/generate_mock_data.py [--es]

    Without --es: prints JSON to stdout (for /classify/direct endpoint)
    With --es:    inserts into Elasticsearch indices
"""

import argparse
import json
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any


# ── Helpers ──────────────────────────────────────────────────────────────────

def _ts(base: datetime, offset_minutes: float = 0) -> str:
    return (base + timedelta(minutes=offset_minutes)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _uuid() -> str:
    return str(uuid.uuid4())[:8]


# ── Scenario generators ─────────────────────────────────────────────────────
# Each returns (cluster_doc, events_list)


def scenario_brute_force(
    base_time: datetime | None = None,
) -> tuple[dict, list[dict]]:
    """
    T1110 — Brute Force
    50 failed logins from a single IP against multiple users in 5 minutes,
    followed by 1 successful login.
    """
    base = base_time or datetime(2026, 3, 28, 9, 50, 0, tzinfo=timezone.utc)
    cluster_id = f"cl_bf_{_uuid()}"
    attacker_ip = "198.51.100.42"
    target_users = [f"user_{i}" for i in range(10)]

    events = []
    for i in range(50):
        target = random.choice(target_users)
        events.append({
            "@timestamp": _ts(base, i * 0.1),
            "event": {
                "action": "UserLoginFailed",
                "provider": "AzureActiveDirectory",
                "category": ["authentication"],
                "type": ["start"],
                "outcome": "failure",
            },
            "user": {"name": target, "email": f"{target}@corp.example.com"},
            "source": {"ip": attacker_ip, "port": 44000 + i},
            "cloud": {"region": "us-east-1", "account": {"id": "123456789"}},
            "error": {"code": "50126", "message": "InvalidPasswordOrUsername"},
        })

    # Successful login at the end
    events.append({
        "@timestamp": _ts(base, 5.5),
        "event": {
            "action": "UserLoggedIn",
            "provider": "AzureActiveDirectory",
            "category": ["authentication"],
            "type": ["start"],
            "outcome": "success",
        },
        "user": {"name": "user_3", "email": "user_3@corp.example.com"},
        "source": {"ip": attacker_ip, "port": 44100},
        "cloud": {"region": "us-east-1", "account": {"id": "123456789"}},
    })

    cluster = {
        "cluster_id": cluster_id,
        "created_at": _ts(base, 6),
        "entity_ids": [
            f"source.ip::{attacker_ip}",
            *[f"user.name::{u}" for u in target_users[:3]],
        ],
        "time_from": _ts(base),
        "time_to": _ts(base, 6),
        "anomaly_score": 0.94,
        "coherence_score": 0.82,
        "temporal_score": 0.95,
        "entity_overlap_score": 0.70,
        "features": {
            "event_count__sum_values": 51.0,
            "event_count__maximum": 51.0,
            "unique_actions__maximum": 2.0,
            "unique_source_ips__maximum": 1.0,
            "write_ratio__maximum": 0.0,
            "write_ratio__mean": 0.0,
        },
    }

    return cluster, events


def scenario_credential_abuse_cloud(
    base_time: datetime | None = None,
) -> tuple[dict, list[dict]]:
    """
    T1078 + T1562.008 — Valid Accounts + Disable Cloud Logs
    Attacker uses compromised credentials to create access keys,
    then disables security monitoring.
    """
    base = base_time or datetime(2026, 3, 28, 10, 0, 0, tzinfo=timezone.utc)
    cluster_id = f"cl_ca_{_uuid()}"
    attacker_user = "compromised_admin"
    attacker_ip = "203.0.113.55"

    events = [
        {
            "@timestamp": _ts(base, 0),
            "event": {"action": "CreateAccessKey", "provider": "cloudtrail"},
            "user": {"name": attacker_user, "target": {"name": "backdoor_user"}},
            "source": {"ip": attacker_ip},
            "cloud": {"region": "us-east-1", "account": {"id": "121521347698"}},
            "aws": {"cloudtrail": {"read_only": False}},
        },
        {
            "@timestamp": _ts(base, 1),
            "event": {"action": "CreateUser", "provider": "cloudtrail"},
            "user": {"name": attacker_user, "target": {"name": "persistence_user"}},
            "source": {"ip": attacker_ip},
            "cloud": {"region": "us-east-1", "account": {"id": "121521347698"}},
            "aws": {"cloudtrail": {"read_only": False}},
        },
        {
            "@timestamp": _ts(base, 2),
            "event": {"action": "DeleteTrail", "provider": "cloudtrail"},
            "user": {"name": attacker_user},
            "source": {"ip": attacker_ip},
            "cloud": {"region": "us-east-1", "account": {"id": "121521347698"}},
            "aws": {"cloudtrail": {"read_only": False}},
        },
        {
            "@timestamp": _ts(base, 2.5),
            "event": {"action": "StopLogging", "provider": "cloudtrail"},
            "user": {"name": attacker_user},
            "source": {"ip": attacker_ip},
            "cloud": {"region": "us-east-1", "account": {"id": "121521347698"}},
            "aws": {"cloudtrail": {"read_only": False}},
        },
        {
            "@timestamp": _ts(base, 3),
            "event": {"action": "DeleteFlowLogs", "provider": "cloudtrail"},
            "user": {"name": attacker_user},
            "source": {"ip": attacker_ip},
            "cloud": {"region": "us-west-2", "account": {"id": "121521347698"}},
            "aws": {"cloudtrail": {"read_only": False}},
        },
    ]

    cluster = {
        "cluster_id": cluster_id,
        "created_at": _ts(base, 4),
        "entity_ids": [
            f"user.name::{attacker_user}",
            f"source.ip::{attacker_ip}",
        ],
        "time_from": _ts(base),
        "time_to": _ts(base, 4),
        "anomaly_score": 0.97,
        "coherence_score": 0.91,
        "temporal_score": 0.96,
        "entity_overlap_score": 0.95,
        "features": {
            "event_count__sum_values": 5.0,
            "event_count__maximum": 5.0,
            "unique_actions__maximum": 5.0,
            "unique_source_ips__maximum": 1.0,
            "write_ratio__maximum": 1.0,
            "write_ratio__mean": 1.0,
        },
    }

    return cluster, events


def scenario_powershell_c2(
    base_time: datetime | None = None,
) -> tuple[dict, list[dict]]:
    """
    T1059.001 + T1105 + T1543.003 — PowerShell Execution → Tool Transfer → Service Persistence
    Attacker runs encoded PowerShell, downloads payload, installs service.
    """
    base = base_time or datetime(2026, 3, 28, 10, 30, 0, tzinfo=timezone.utc)
    cluster_id = f"cl_ps_{_uuid()}"
    victim_host = "wkstn-224"
    victim_user = "john.doe"
    c2_ip = "185.234.72.19"

    events = [
        {
            "@timestamp": _ts(base, 0),
            "event": {"action": "ProcessCreate", "provider": "Sysmon"},
            "process": {
                "name": "powershell.exe",
                "command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0A...",
                "parent": {"name": "winword.exe"},
                "pid": 4821,
            },
            "user": {"name": victim_user},
            "host": {"name": victim_host},
            "source": {"ip": "10.10.2.44"},
        },
        {
            "@timestamp": _ts(base, 0.5),
            "event": {"action": "NetworkConnection", "provider": "Sysmon"},
            "process": {"name": "powershell.exe", "pid": 4821},
            "destination": {"ip": c2_ip, "port": 443, "bytes": 2048576},
            "source": {"ip": "10.10.2.44", "port": 52100},
            "network": {"transport": "tcp", "protocol": "https"},
            "user": {"name": victim_user},
            "host": {"name": victim_host},
        },
        {
            "@timestamp": _ts(base, 1),
            "event": {"action": "FileCreate", "provider": "Sysmon"},
            "file": {"path": "C:\\Users\\john.doe\\AppData\\Local\\Temp\\svc_update.exe"},
            "process": {"name": "powershell.exe", "pid": 4821},
            "user": {"name": victim_user},
            "host": {"name": victim_host},
        },
        {
            "@timestamp": _ts(base, 1.5),
            "event": {"action": "ProcessCreate", "provider": "Sysmon"},
            "process": {
                "name": "svc_update.exe",
                "command_line": "svc_update.exe --install",
                "parent": {"name": "powershell.exe"},
                "pid": 5102,
            },
            "user": {"name": victim_user},
            "host": {"name": victim_host},
        },
        {
            "@timestamp": _ts(base, 2),
            "event": {"action": "ServiceInstalled", "provider": "System"},
            "process": {"name": "svc_update.exe", "pid": 5102},
            "user": {"name": "SYSTEM"},
            "host": {"name": victim_host},
        },
        {
            "@timestamp": _ts(base, 3),
            "event": {"action": "NetworkConnection", "provider": "Sysmon"},
            "process": {"name": "svc_update.exe", "pid": 5102},
            "destination": {"ip": c2_ip, "port": 443, "bytes": 512},
            "source": {"ip": "10.10.2.44", "port": 52200},
            "network": {"transport": "tcp", "protocol": "https"},
            "user": {"name": "SYSTEM"},
            "host": {"name": victim_host},
        },
    ]

    cluster = {
        "cluster_id": cluster_id,
        "created_at": _ts(base, 4),
        "entity_ids": [
            f"user.name::{victim_user}",
            f"source.ip::10.10.2.44",
        ],
        "time_from": _ts(base),
        "time_to": _ts(base, 4),
        "anomaly_score": 0.96,
        "coherence_score": 0.93,
        "temporal_score": 0.98,
        "entity_overlap_score": 0.90,
        "detected_tactics": ["Execution", "Command and Control"],
        "features": {
            "event_count__sum_values": 6.0,
            "event_count__maximum": 6.0,
            "unique_actions__maximum": 4.0,
            "unique_source_ips__maximum": 1.0,
            "write_ratio__maximum": 0.0,
            "write_ratio__mean": 0.0,
        },
    }

    return cluster, events


def scenario_lateral_movement(
    base_time: datetime | None = None,
) -> tuple[dict, list[dict]]:
    """
    T1021 — Remote Services (Lateral Movement)
    Attacker uses PsExec to move across multiple hosts.
    """
    base = base_time or datetime(2026, 3, 28, 11, 0, 0, tzinfo=timezone.utc)
    cluster_id = f"cl_lm_{_uuid()}"
    attacker_host = "dc-01"
    attacker_user = "admin_svc"
    targets = ["wkstn-101", "wkstn-102", "wkstn-103", "srv-db-01"]
    target_ips = ["10.10.1.101", "10.10.1.102", "10.10.1.103", "10.10.2.50"]

    events = []
    for i, (host, ip) in enumerate(zip(targets, target_ips)):
        events.append({
            "@timestamp": _ts(base, i * 2),
            "event": {"action": "ProcessCreate", "provider": "Sysmon"},
            "process": {
                "name": "psexec.exe",
                "command_line": f"psexec.exe \\\\{host} -s cmd.exe",
                "parent": {"name": "cmd.exe"},
            },
            "user": {"name": attacker_user},
            "host": {"name": attacker_host},
            "destination": {"ip": ip, "port": 445},
            "source": {"ip": "10.10.1.1"},
        })
        events.append({
            "@timestamp": _ts(base, i * 2 + 0.5),
            "event": {"action": "NetworkConnection", "provider": "Sysmon"},
            "destination": {"ip": ip, "port": 445},
            "source": {"ip": "10.10.1.1", "port": 49000 + i},
            "network": {"transport": "tcp"},
            "user": {"name": attacker_user},
            "host": {"name": attacker_host},
        })

    cluster = {
        "cluster_id": cluster_id,
        "created_at": _ts(base, 10),
        "entity_ids": [
            f"user.name::{attacker_user}",
            f"source.ip::10.10.1.1",
        ],
        "time_from": _ts(base),
        "time_to": _ts(base, 10),
        "anomaly_score": 0.91,
        "coherence_score": 0.87,
        "temporal_score": 0.92,
        "entity_overlap_score": 0.85,
        "features": {
            "event_count__sum_values": 8.0,
            "event_count__maximum": 8.0,
            "unique_actions__maximum": 2.0,
            "unique_source_ips__maximum": 1.0,
            "write_ratio__maximum": 0.0,
            "write_ratio__mean": 0.0,
        },
    }

    return cluster, events


def scenario_dns_tunneling(
    base_time: datetime | None = None,
) -> tuple[dict, list[dict]]:
    """
    T1071.004 — Application Layer Protocol: DNS
    DNS tunneling / C2 beaconing via long DNS queries.
    """
    base = base_time or datetime(2026, 3, 28, 11, 30, 0, tzinfo=timezone.utc)
    cluster_id = f"cl_dns_{_uuid()}"
    victim_host = "wkstn-330"
    victim_ip = "10.10.3.30"
    c2_domain = "data.evil-c2.example.com"

    events = []
    for i in range(25):
        # Generate a long subdomain (simulating data exfil via DNS)
        payload = "".join(random.choices("abcdef0123456789", k=60))
        query = f"{payload}.{c2_domain}"
        events.append({
            "@timestamp": _ts(base, i * 0.2),
            "event": {"action": "DnsQuery", "provider": "Sysmon"},
            "dns": {"question": {"name": query, "type": "TXT"}},
            "process": {"name": "svchost.exe", "pid": 1200 + i},
            "source": {"ip": victim_ip},
            "destination": {"ip": "10.10.0.1", "port": 53},
            "host": {"name": victim_host},
            "network": {"transport": "udp", "protocol": "dns"},
        })

    cluster = {
        "cluster_id": cluster_id,
        "created_at": _ts(base, 6),
        "entity_ids": [f"source.ip::{victim_ip}"],
        "time_from": _ts(base),
        "time_to": _ts(base, 6),
        "anomaly_score": 0.88,
        "coherence_score": 0.75,
        "temporal_score": 0.90,
        "entity_overlap_score": 0.60,
        "features": {
            "event_count__sum_values": 25.0,
            "event_count__maximum": 25.0,
            "unique_actions__maximum": 1.0,
            "unique_source_ips__maximum": 1.0,
            "write_ratio__maximum": 0.0,
            "write_ratio__mean": 0.0,
        },
    }

    return cluster, events


def scenario_data_exfiltration(
    base_time: datetime | None = None,
) -> tuple[dict, list[dict]]:
    """
    T1041 — Exfiltration Over C2 Channel
    Large data transfer to external IP after archive creation.
    """
    base = base_time or datetime(2026, 3, 28, 12, 0, 0, tzinfo=timezone.utc)
    cluster_id = f"cl_exf_{_uuid()}"
    victim_user = "finance_analyst"
    victim_ip = "10.10.5.20"
    exfil_ip = "104.248.55.99"

    events = [
        {
            "@timestamp": _ts(base, 0),
            "event": {"action": "ProcessCreate", "provider": "Sysmon"},
            "process": {
                "name": "7z.exe",
                "command_line": "7z.exe a -p C:\\temp\\data.7z C:\\Users\\finance_analyst\\Documents\\*",
            },
            "user": {"name": victim_user},
            "host": {"name": "wkstn-finance-01"},
            "source": {"ip": victim_ip},
        },
        {
            "@timestamp": _ts(base, 2),
            "event": {"action": "FileCreate", "provider": "Sysmon"},
            "file": {"path": "C:\\temp\\data.7z", "size": 52428800},
            "user": {"name": victim_user},
            "host": {"name": "wkstn-finance-01"},
        },
        {
            "@timestamp": _ts(base, 3),
            "event": {"action": "NetworkConnection", "provider": "Sysmon"},
            "destination": {"ip": exfil_ip, "port": 443, "bytes": 52428800},
            "source": {"ip": victim_ip, "port": 55100},
            "network": {"transport": "tcp", "protocol": "https"},
            "user": {"name": victim_user},
            "host": {"name": "wkstn-finance-01"},
        },
        {
            "@timestamp": _ts(base, 5),
            "event": {"action": "NetworkConnection", "provider": "Sysmon"},
            "destination": {"ip": exfil_ip, "port": 443, "bytes": 31457280},
            "source": {"ip": victim_ip, "port": 55200},
            "network": {"transport": "tcp", "protocol": "https"},
            "user": {"name": victim_user},
            "host": {"name": "wkstn-finance-01"},
        },
    ]

    cluster = {
        "cluster_id": cluster_id,
        "created_at": _ts(base, 6),
        "entity_ids": [
            f"user.name::{victim_user}",
            f"source.ip::{victim_ip}",
        ],
        "time_from": _ts(base),
        "time_to": _ts(base, 6),
        "anomaly_score": 0.93,
        "coherence_score": 0.88,
        "temporal_score": 0.94,
        "entity_overlap_score": 0.92,
        "features": {
            "event_count__sum_values": 4.0,
            "event_count__maximum": 4.0,
            "unique_actions__maximum": 3.0,
            "unique_source_ips__maximum": 1.0,
            "write_ratio__maximum": 0.0,
            "write_ratio__mean": 0.0,
        },
    }

    return cluster, events


def scenario_cloud_discovery(
    base_time: datetime | None = None,
) -> tuple[dict, list[dict]]:
    """
    T1526 — Cloud Service Discovery
    Enumeration of cloud resources after initial access.
    """
    base = base_time or datetime(2026, 3, 28, 12, 30, 0, tzinfo=timezone.utc)
    cluster_id = f"cl_disc_{_uuid()}"
    attacker_user = "recon_user"
    attacker_ip = "203.0.113.100"

    discovery_actions = [
        "DescribeInstances", "DescribeVpcs", "ListBuckets",
        "GetBucketAcl", "ListUsers", "ListRoles",
        "DescribeSecurityGroups", "DescribeSubnets",
        "GetAccountSummary", "DescribeRegions",
        "ListAccessKeys", "GetUser", "ListPolicies",
    ]

    events = []
    for i, action in enumerate(discovery_actions):
        events.append({
            "@timestamp": _ts(base, i * 0.3),
            "event": {"action": action, "provider": "cloudtrail"},
            "user": {"name": attacker_user},
            "source": {"ip": attacker_ip},
            "cloud": {"region": "us-east-1", "account": {"id": "987654321"}},
            "aws": {"cloudtrail": {"read_only": True}},
        })

    cluster = {
        "cluster_id": cluster_id,
        "created_at": _ts(base, 5),
        "entity_ids": [
            f"user.name::{attacker_user}",
            f"source.ip::{attacker_ip}",
        ],
        "time_from": _ts(base),
        "time_to": _ts(base, 5),
        "anomaly_score": 0.85,
        "coherence_score": 0.70,
        "temporal_score": 0.88,
        "entity_overlap_score": 0.95,
        "features": {
            "event_count__sum_values": 13.0,
            "event_count__maximum": 13.0,
            "unique_actions__maximum": 13.0,
            "unique_source_ips__maximum": 1.0,
            "write_ratio__maximum": 0.0,
            "write_ratio__mean": 0.0,
        },
    }

    return cluster, events


# ── All scenarios ────────────────────────────────────────────────────────────

ALL_SCENARIOS = {
    "brute_force": scenario_brute_force,
    "credential_abuse_cloud": scenario_credential_abuse_cloud,
    "powershell_c2": scenario_powershell_c2,
    "lateral_movement": scenario_lateral_movement,
    "dns_tunneling": scenario_dns_tunneling,
    "data_exfiltration": scenario_data_exfiltration,
    "cloud_discovery": scenario_cloud_discovery,
}


# ── ES insertion ─────────────────────────────────────────────────────────────

def seed_elasticsearch(scenarios: dict | None = None):
    """Insert all scenario data into Elasticsearch."""
    from elasticsearch import Elasticsearch, helpers

    es_host = "http://localhost:9200"
    es = Elasticsearch(es_host)

    if not es.ping():
        print("  [mock] Cannot connect to Elasticsearch, skipping ES seed")
        return

    scenarios = scenarios or ALL_SCENARIOS

    for name, gen_fn in scenarios.items():
        cluster, events = gen_fn()
        cluster_id = cluster["cluster_id"]

        # Insert events into ecs-logs
        actions = [
            {"_index": "ecs-logs", "_source": evt} for evt in events
        ]
        success, _ = helpers.bulk(es, actions, raise_on_error=False)
        print(f"  [mock] {name}: inserted {success} events into ecs-logs")

        # Insert cluster into ecs-clusters
        es.index(index="ecs-clusters", id=cluster_id, document=cluster)
        print(f"  [mock] {name}: inserted cluster {cluster_id} into ecs-clusters")


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Generate mock data for threat classifier testing")
    parser.add_argument("--es", action="store_true", help="Insert into Elasticsearch")
    parser.add_argument("--scenario", choices=list(ALL_SCENARIOS.keys()),
                        help="Generate a single scenario (default: all)")
    args = parser.parse_args()

    if args.scenario:
        scenarios = {args.scenario: ALL_SCENARIOS[args.scenario]}
    else:
        scenarios = ALL_SCENARIOS

    if args.es:
        seed_elasticsearch(scenarios)
    else:
        # Print JSON for use with /classify/direct
        all_data = {}
        for name, gen_fn in scenarios.items():
            cluster, events = gen_fn()
            all_data[name] = {
                "cluster": cluster,
                "events": events,
                "expected_techniques": _expected_techniques(name),
            }

        print(json.dumps(all_data, indent=2, default=str))


def _expected_techniques(scenario_name: str) -> list[str]:
    """Return expected MITRE technique IDs for validation."""
    return {
        "brute_force": ["T1110"],
        "credential_abuse_cloud": ["T1078", "T1562.008"],
        "powershell_c2": ["T1059.001", "T1105", "T1543"],
        "lateral_movement": ["T1021"],
        "dns_tunneling": ["T1071.004"],
        "data_exfiltration": ["T1041"],
        "cloud_discovery": ["T1526"],
    }.get(scenario_name, [])


if __name__ == "__main__":
    main()
