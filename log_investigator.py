#!/usr/bin/env python3
"""
COMP H2702 - Scripting for Cybersecurity
Scenario A - Security Log Investigation

A small SOC style tool that:
- reads firewall and authentication logs,
- skips malformed lines safely,
- detects suspicious patterns, and
- produces a ranked investigation summary in the console and in TXT, CSV and JSON files.

Usage
    python log_investigator.py
    python log_investigator.py --firewall data/firewall.log --auth data/authentication.log
    python log_investigator.py --help
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime

# Configuration
THRESHOLDS = {
    "brute_force_failures": 10,     # failed logins from one IP -> brute force
    "spray_distinct_users": 3,      # one IP failing against >= N users ...
    "spray_min_failures": 10,       # ... with at least N failures -> spraying
    "blocked_connections": 15,      # blocked firewall events from one IP -> scanning
    "fail_before_success": 5,       # consecutive failures then success -> compromise
}

# Points added to an IP's risk score for each kind of evidence
RISK_POINTS = {
    "compromise": 50,
    "brute_force": 25,
    "spraying": 25,
    "scanning": 20,
    "account_lock": 15,
    "suspicious_list": 10,
    "cross_log": 10,
    "suspicious_success": 20,
}

# Score boundaries to calculate a final risk level
RISK_LEVELS = [(50, "HIGH"), (25, "MEDIUM"), (1, "LOW")]

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
FIREWALL_ACTIONS = {"ALLOWED", "BLOCKED"}
AUTH_EVENTS = {"LOGIN_SUCCESS", "LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGOUT"}

# Well-known ports, used only to make the report easier to read.
PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 123: "NTP", 135: "MS-RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 587: "SMTP-Submission", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Alt",
}


# 1. Loading and parsing
def load_lines(filename):
    """Read a text file and return its lines.

    Returns None (instead of crashing) if the file is missing,
    unreadable or not valid text, and prints a clear message.
    """
    try:
        with open(filename, "r", encoding="utf-8") as file:
            return file.read().splitlines()
    except FileNotFoundError:
        print(f"[ERROR] File not found: {filename}")
    except PermissionError:
        print(f"[ERROR] No permission to read: {filename}")
    except UnicodeDecodeError:
        print(f"[ERROR] File is not valid UTF-8 text: {filename}")
    except OSError as error:
        print(f"[ERROR] Could not read {filename}: {error}")
    return None



# Named groups (?P<name>...) let us read fields by name, like csv.DictReader.
# \S* (not a strict IP pattern) is used for addresses on purpose: the regex
# only extracts the value, and ipaddress then validates it properly, because
# a pattern such as \d{1,3}(\.\d{1,3}){3} would also accept 999.999.1.1
FIREWALL_PATTERN = re.compile(
    r"^(?P<timestamp>\S+ \S+) (?P<action>\S+) "
    r"src=(?P<src>\S*) dst=(?P<dst>\S*) proto=(?P<proto>\S*) "
    r"port=(?P<port>\S*) bytes=(?P<bytes>\S*)$"
)
AUTH_PATTERN = re.compile(
    r"^(?P<timestamp>\S+ \S+) (?P<event>\S+) "
    r"user=(?P<user>\S*) src=(?P<src>\S*) host=(?P<host>\S*) method=(?P<method>\S*)$"
)


def parse_timestamp(text):
    """Validate and convert 'YYYY-MM-DD HH:MM:SS' into a datetime object."""
    try:
        return datetime.strptime(text, TIMESTAMP_FORMAT)
    except ValueError:
        raise ValueError(f"invalid timestamp '{text}'") from None


def validate_ip(value, field_name):
    """Raise ValueError if value is empty or not a valid IPv4/IPv6 address."""
    if not value:
        raise ValueError(f"empty {field_name}")
    ipaddress.ip_address(value)  # raises ValueError for invalid addresses
    return value


def parse_firewall_line(line):
    """Parse one firewall line into a dictionary.

    Expected format:
    2026-10-12 08:00:00 BLOCKED src=IP dst=IP proto=TCP port=22 bytes=0
    Step 1: the regex checks the overall layout and extracts the fields.
    Step 2: each field is validated, so the error message says exactly
            what is wrong. Raises ValueError if the line is malformed.
    """
    match = FIREWALL_PATTERN.match(line.strip())
    if not match:
        raise ValueError("line does not match firewall log format (missing fields?)")
    fields = match.groupdict()

    timestamp = parse_timestamp(fields["timestamp"])
    if fields["action"] not in FIREWALL_ACTIONS:
        raise ValueError(f"unknown action '{fields['action']}'")

    if not fields["port"].isdigit():
        raise ValueError(f"invalid port '{fields['port']}'")
    port = int(fields["port"])
    if not 0 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")

    return {
        "timestamp": timestamp,
        "action": fields["action"],
        "src": validate_ip(fields["src"], "src"),
        "dst": validate_ip(fields["dst"], "dst"),
        "proto": fields["proto"].upper(),
        "port": port,
        "bytes": int(fields["bytes"]) if fields["bytes"].isdigit() else 0,
    }


def parse_auth_line(line):
    """Parse one authentication line into a dictionary.

    Expected format:
    2026-10-12 08:10:37 LOGIN_SUCCESS user=carol src=IP host=vpn01 method=ssh_key
    Raises ValueError with a reason if the line is malformed.
    """
    match = AUTH_PATTERN.match(line.strip())
    if not match:
        raise ValueError("line does not match authentication log format (missing fields?)")
    fields = match.groupdict()

    timestamp = parse_timestamp(fields["timestamp"])
    if fields["event"] not in AUTH_EVENTS:
        raise ValueError(f"unknown event '{fields['event']}'")
    for key in ("user", "host", "method"):
        if not fields[key]:
            raise ValueError(f"empty field '{key}'")

    return {
        "timestamp": timestamp,
        "event": fields["event"],
        "user": fields["user"],
        "src": validate_ip(fields["src"], "src"),
        "host": fields["host"],
        "method": fields["method"],
    }


def parse_log(lines, parser, log_name):
    """Apply a line parser to every line 
    
    Valid records and malformed lines are collected separately, so one
    bad line never stops the whole analysis
    """
    records = []
    malformed = []
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue  # blank lines carry no data, so they are not counted as errors
        try:
            records.append(parser(line))
        except ValueError as error:
            malformed.append({"log": log_name, "line": line_number,
                              "reason": str(error), "content": line.strip()})
    # Sort by time so sequence based detections work even if the log is unordered
    records.sort(key=lambda record: record["timestamp"])
    return records, malformed


def load_ip_list(filename):
    """Load a set of IP addresses (one per line), skipping invalid entries."""
    lines = load_lines(filename)
    if lines is None:
        return set()
    ips = set()
    for line in lines:
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        try:
            ipaddress.ip_address(value)
            ips.add(value)
        except ValueError:
            print(f"[WARNING] Ignoring invalid IP in {filename}: '{value}'")
    return ips


# 2. Analysis
def count_by(records, field):
    """Count how often each value of a field appears.

    Same dictionary-counting pattern as Lab 3 Task B2:
    new value -> start at 0, then add 1.
    """
    counts = {}
    for record in records:
        value = record[field]
        counts[value] = counts.get(value, 0) + 1
    return counts


def top_items(counts, n):
    """Return the n (key, count) pairs with the highest counts."""
    # Each item is a pair; sort by the count (item[1]), highest
    # first, then keep only the first n with a slice
    return sorted(counts.items(), key=lambda item: item[1], reverse=True)[:n]


def most_frequent(counts):
    """Return (key, count) for the highest count, like Lab 3 Task B3.

    Returns (None, 0) for an empty dictionary instead of raising an error.
    """
    if not counts:
        return None, 0
    key = max(counts, key=counts.get)
    return key, counts[key]


def analyse_firewall(records, top_n=5):
    """Summarise firewall events: counts, top blocked IPs and ports."""
    actions = count_by(records, "action")
    blocked = [record for record in records if record["action"] == "BLOCKED"]
    blocked_by_ip = count_by(blocked, "src")

    # Which ports each source tried; a set keeps every port only once
    blocked_ports_by_ip = defaultdict(set)
    for record in blocked:
        blocked_ports_by_ip[record["src"]].add(record["port"])

    # Internal vs external sources, BLOCKED vs ALLOWED
    by_origin = {"internal": {"ALLOWED": 0, "BLOCKED": 0},
                 "external": {"ALLOWED": 0, "BLOCKED": 0}}
    for record in records:
        origin = "internal" if is_internal(record["src"]) else "external"
        by_origin[origin][record["action"]] += 1

    return {
        "valid_events": len(records),
        "allowed": actions.get("ALLOWED", 0),
        "blocked": actions.get("BLOCKED", 0),
        "unique_source_ips": len({record["src"] for record in records}),
        "by_origin": by_origin,
        "most_blocked_source": most_frequent(blocked_by_ip),
        "top_blocked_sources": top_items(blocked_by_ip, top_n),
        "top_blocked_ports": top_items(count_by(blocked, "port"), top_n),
        "top_destination_ports": top_items(count_by(records, "port"), top_n),
        "blocked_count_by_ip": blocked_by_ip,
        "blocked_ports_by_ip": blocked_ports_by_ip,
    }


def analyse_auth(records, top_n=5):
    """Summarise authentication events: outcomes, top failing IPs and users."""
    events = count_by(records, "event")
    failed = [record for record in records if record["event"] == "LOGIN_FAILED"]
    locked = [record for record in records if record["event"] == "ACCOUNT_LOCKED"]
    failed_by_ip = count_by(failed, "src")
    failed_by_user = count_by(failed, "user")

    # Which accounts each source tried; many accounts = password spraying
    users_targeted_by_ip = defaultdict(set)
    for record in failed:
        users_targeted_by_ip[record["src"]].add(record["user"])

    return {
        "valid_events": len(records),
        "login_success": events.get("LOGIN_SUCCESS", 0),
        "login_failed": events.get("LOGIN_FAILED", 0),
        "account_locked": events.get("ACCOUNT_LOCKED", 0),
        "logout": events.get("LOGOUT", 0),
        "most_failed_source": most_frequent(failed_by_ip),
        "most_targeted_user": most_frequent(failed_by_user),
        "top_failed_sources": top_items(failed_by_ip, top_n),
        "top_failed_users": top_items(failed_by_user, top_n),
        "locked_accounts": count_by(locked, "user"),
        "locks_by_ip": count_by(locked, "src"),
        "failed_count_by_ip": failed_by_ip,
        "users_targeted_by_ip": users_targeted_by_ip,
    }


def detect_compromise(auth_records, threshold):
    """Find IP/user pairs with many consecutive failures followed by a success
    
    This is the strongest signal in the data: it suggests a password
    guessing attack that eventually worked.
    """
    consecutive_fails = defaultdict(int)
    detections = []
    for record in auth_records:
        key = (record["src"], record["user"])
        if record["event"] == "LOGIN_FAILED":
            consecutive_fails[key] += 1
        elif record["event"] == "LOGIN_SUCCESS":
            if consecutive_fails[key] >= threshold:
                detections.append({
                    "src": record["src"],
                    "user": record["user"],
                    "host": record["host"],
                    "failures_before_success": consecutive_fails[key],
                    "success_time": record["timestamp"].strftime(TIMESTAMP_FORMAT),
                })
            consecutive_fails[key] = 0
    return detections


def successful_logins_from(auth_records, ip_set):
    """Return successful logins whose source IP is in the given set."""
    return [record for record in auth_records
            if record["event"] == "LOGIN_SUCCESS" and record["src"] in ip_set]


def is_internal(ip):
    """True for private (internal) addresses such as 10.x or 192.168.x."""
    return ipaddress.ip_address(ip).is_private and not is_documentation(ip)


def is_documentation(ip):
    """True for the documentation ranges used as 'external' IPs in this dataset."""
    networks = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    address = ipaddress.ip_address(ip)
    return any(address in ipaddress.ip_network(net) for net in networks)


# 3. Risk calculation and findings
def risk_level(score):
    """Convert a numeric score to HIGH / MEDIUM / LOW / NONE."""
    for minimum, level in RISK_LEVELS:
        if score >= minimum:
            return level
    return "NONE"


def add_evidence(profiles, ip, points, text):
    """Add risk points and one line of evidence to an IP's profile.

    profiles is a normal dictionary: {ip: {"score": int, "evidence": [str]}}.
    """
    if ip not in profiles:
        profiles[ip] = {"score": 0, "evidence": []}
    profiles[ip]["score"] += points
    profiles[ip]["evidence"].append(text)


def make_finding(severity, title, ip, evidence, explanation):
    """Create one finding dictionary (same keys every time)."""
    return {"severity": severity, "title": title, "ip": ip,
            "evidence": evidence, "explanation": explanation}


def report_compromises(compromises, profiles):
    """HIGH findings: many failed logins followed by a successful login."""
    findings = []
    for item in compromises:
        text = (f"{item['failures_before_success']} failed logins for "
                f"'{item['user']}' then SUCCESS on {item['host']} "
                f"at {item['success_time']}")
        add_evidence(profiles, item["src"], RISK_POINTS["compromise"],
                     "possible compromise: " + text)
        findings.append(make_finding(
            "HIGH", "Possible account compromise", item["src"], text,
            "A password-guessing run ended in a successful login. "
            "Treat the account as compromised: reset credentials, "
            "review the session and check activity on the host."))
    return findings


def detect_login_attacks(auth_summary, compromised_ips, profiles):
    """Brute force (one/few accounts) or password spraying (many accounts)."""
    findings = []
    for ip, fail_count in auth_summary["failed_count_by_ip"].items():
        users = sorted(auth_summary["users_targeted_by_ip"][ip])

        if (len(users) >= THRESHOLDS["spray_distinct_users"]
                and fail_count >= THRESHOLDS["spray_min_failures"]):
            text = f"{fail_count} failed logins across {len(users)} accounts ({', '.join(users)})"
            add_evidence(profiles, ip, RISK_POINTS["spraying"], "password spraying: " + text)
            findings.append(make_finding(
                "MEDIUM", "Password spraying / multi-account attack", ip, text,
                "One source trying many accounts, including privileged "
                "and service accounts, suggests automated credential attacks."))

        elif fail_count >= THRESHOLDS["brute_force_failures"]:
            text = f"{fail_count} failed logins against {', '.join(users)}"
            add_evidence(profiles, ip, RISK_POINTS["brute_force"], "brute force: " + text)
            if ip not in compromised_ips:  # already reported as a compromise
                findings.append(make_finding(
                    "MEDIUM", "Brute-force login attempts", ip, text,
                    "Repeated failures from one source against the same "
                    "account(s) indicate password guessing."))
    return findings


def detect_lockouts(auth_summary, profiles):
    """Accounts that were locked, and the IPs that caused the lockouts."""
    findings = []
    for ip, lock_count in auth_summary["locks_by_ip"].items():
        add_evidence(profiles, ip, RISK_POINTS["account_lock"],
                     f"caused {lock_count} account lockout(s)")

    source_ips = ", ".join(auth_summary["locks_by_ip"])
    for user, lock_count in auth_summary["locked_accounts"].items():
        findings.append(make_finding(
            "MEDIUM", "Repeated account lockouts", source_ips,
            f"account '{user}' locked {lock_count} time(s)",
            "Lockouts show the protection is working, but repeated "
            "lockouts of the same account mean the attack is ongoing "
            "and can also deny access to the real user."))
    return findings


def detect_scanning(fw_summary, profiles):
    """Sources with many blocked connections: one port = probing, many = scan."""
    findings = []
    for ip, blocked_count in fw_summary["blocked_count_by_ip"].items():
        if blocked_count < THRESHOLDS["blocked_connections"]:
            continue

        ports = sorted(fw_summary["blocked_ports_by_ip"][ip])
        port_text = ", ".join(f"{p}/{PORT_NAMES.get(p, '?')}" for p in ports)
        text = f"{blocked_count} blocked connections to port(s) {port_text}"
        add_evidence(profiles, ip, RISK_POINTS["scanning"], "repeated blocked traffic: " + text)

        if len(ports) == 1:
            title = f"Targeted probing of port {ports[0]} ({PORT_NAMES.get(ports[0], 'unknown')})"
        else:
            title = "Multi-port probing (possible port scan)"
        findings.append(make_finding(
            "MEDIUM", title, ip, text,
            "The firewall stopped this traffic, but repeated attempts "
            "show reconnaissance; consider blocking the source upstream."))
    return findings


def correlate_ips(fw_summary, auth_summary, suspicious_ips, suspicious_successes,
                  compromises, profiles):
    """Link evidence across sources: both logs, the watch list, and
    successful logins from watch-listed IPs."""
    findings = []
    blocked_ips = set(fw_summary["blocked_count_by_ip"])
    failed_ips = set(auth_summary["failed_count_by_ip"])

    # Same external IP blocked by the firewall AND failing logins (& = intersection)
    for ip in sorted(blocked_ips & failed_ips):
        if is_internal(ip):
            continue  # internal hosts with occasional failures are normal noise
        add_evidence(profiles, ip, RISK_POINTS["cross_log"],
                     f"seen in both logs ({fw_summary['blocked_count_by_ip'][ip]} blocked, "
                     f"{auth_summary['failed_count_by_ip'][ip]} failed logins)")

    # Watch list IPs that actually appear in suspicious activity (| = union)
    success_ips = {record["src"] for record in suspicious_successes}
    active_ips = blocked_ips | failed_ips | success_ips
    for ip in suspicious_ips:
        if ip in active_ips:
            add_evidence(profiles, ip, RISK_POINTS["suspicious_list"],
                         "listed in suspicious_ips.txt")

    # Successful logins from watch listed IPs (skip ones already reported as compromise)
    compromised_pairs = {(c["src"], c["user"]) for c in compromises}
    for record in suspicious_successes:
        if (record["src"], record["user"]) in compromised_pairs:
            continue
        text = (f"successful login as '{record['user']}' on {record['host']} "
                f"via {record['method']} at {record['timestamp'].strftime(TIMESTAMP_FORMAT)}")
        add_evidence(profiles, record["src"], RISK_POINTS["suspicious_success"],
                     "success from listed IP: " + text)
        findings.append(make_finding(
            "MEDIUM", "Successful login from a suspicious IP", record["src"], text,
            "No failures preceded it, so it may be legitimate, but the "
            "source is on the watch list. Verify with the account owner."))
    return findings


def build_ip_risk_table(profiles, suspicious_ips):
    """Turn the profiles into a list of rows, highest score first."""
    ip_risks = []
    for ip, profile in profiles.items():
        ip_risks.append({
            "ip": ip,
            "score": profile["score"],
            "level": risk_level(profile["score"]),
            "internal": is_internal(ip),
            "in_suspicious_list": ip in suspicious_ips,
            "evidence": profile["evidence"],
        })
    ip_risks.sort(key=lambda row: row["score"], reverse=True)  # sort by score, high -> low
    return ip_risks


def rank_findings(findings, profiles):
    """Order findings by severity, then by the source IP's total score.

    Python's sort keeps the previous order for equal keys, so sorting by
    score first and by severity second gives: HIGH before MEDIUM, and inside
    each severity the riskiest IP first.
    """
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: profiles.get(f["ip"], {"score": 0})["score"], reverse=True)
    findings.sort(key=lambda f: severity_order[f["severity"]])
    for rank, finding in enumerate(findings, start=1):
        finding["rank"] = rank
    return findings


def calculate_risk(fw_summary, auth_summary, compromises, suspicious_ips,
                   suspicious_successes):
    """Run every detection, score each IP and return (ip_risks, findings).

    Each detection adds points to the IPs involved (RISK_POINTS), so an IP
    seen in several detections gets a higher total and a higher level.
    """
    profiles = {}
    compromised_ips = {c["src"] for c in compromises}

    findings = []
    findings += report_compromises(compromises, profiles)
    findings += detect_login_attacks(auth_summary, compromised_ips, profiles)
    findings += detect_lockouts(auth_summary, profiles)
    findings += detect_scanning(fw_summary, profiles)
    findings += correlate_ips(fw_summary, auth_summary, suspicious_ips,
                              suspicious_successes, compromises, profiles)

    ip_risks = build_ip_risk_table(profiles, suspicious_ips)
    return ip_risks, rank_findings(findings, profiles)

# 4. Reporting
def format_pairs(pairs, label_func=str):
    """Format (key, count) pairs from top_items() as indented report lines."""
    if not pairs:
        return ["    (none)"]
    return [f"    {label_func(key):<28} {count:>5}" for key, count in pairs]


def port_label(port):
    return f"{port} ({PORT_NAMES.get(port, 'unknown')})"


def build_text_report(results):
    """Create the human-readable investigation summary as a list of lines."""
    fw, auth = results["firewall"], results["auth"]
    line = "=" * 70
    out = [line, "SECURITY LOG INVESTIGATION SUMMARY", line,
           f"Generated: {results['generated']}",
           f"Firewall log: {results['inputs']['firewall']}",
           f"Auth log:     {results['inputs']['auth']}", ""]

    out += ["[1] DATA QUALITY",
            f"    Malformed firewall lines skipped: {results['malformed_counts']['firewall']}",
            f"    Malformed auth lines skipped:     {results['malformed_counts']['auth']}", ""]

    if fw:
        out += ["[2] FIREWALL SUMMARY",
                f"    Valid events:      {fw['valid_events']}",
                f"    ALLOWED:           {fw['allowed']}",
                f"    BLOCKED:           {fw['blocked']} "
                f"({fw['blocked'] / max(fw['valid_events'], 1):.1%})",
                f"    Unique source IPs: {fw['unique_source_ips']}",
                f"    Internal sources:  {fw['by_origin']['internal']['ALLOWED']} allowed / "
                f"{fw['by_origin']['internal']['BLOCKED']} blocked",
                f"    External sources:  {fw['by_origin']['external']['ALLOWED']} allowed / "
                f"{fw['by_origin']['external']['BLOCKED']} blocked",
                f"    Most blocked source: {fw['most_blocked_source'][0]} "
                f"({fw['most_blocked_source'][1]} events)",
                "  Top blocked source IPs:"]
        out += format_pairs(fw["top_blocked_sources"])
        out += ["  Most targeted ports (blocked traffic):"]
        out += format_pairs(fw["top_blocked_ports"], port_label)
        out += ["  Most common destination ports (all traffic):"]
        out += format_pairs(fw["top_destination_ports"], port_label)
        out.append("")

    else:
        out += ["[2] FIREWALL SUMMARY", "    Firewall log could not be loaded - section skipped.", ""]

    if auth:
        out += ["[3] AUTHENTICATION SUMMARY",
                f"    Valid events:    {auth['valid_events']}",
                f"    LOGIN_SUCCESS:   {auth['login_success']}",
                f"    LOGIN_FAILED:    {auth['login_failed']}",
                f"    ACCOUNT_LOCKED:  {auth['account_locked']}",
                f"    LOGOUT:          {auth['logout']}",
                f"    Most failed-login source: {auth['most_failed_source'][0]} "
                f"({auth['most_failed_source'][1]} failures)",
                f"    Most targeted account:    {auth['most_targeted_user'][0]} "
                f"({auth['most_targeted_user'][1]} failures)",
                "  Top failed-login source IPs:"]
        out += format_pairs(auth["top_failed_sources"])
        out += ["  Most targeted usernames:"]
        out += format_pairs(auth["top_failed_users"])
        out.append("")
    else:
        out += ["[3] AUTHENTICATION SUMMARY", "    Auth log could not be loaded - section skipped.", ""]

    out += ["[4] RANKED FINDINGS"]
    if not results["findings"]:
        out.append("    No findings above the configured thresholds.")
    for f in results["findings"]:
        out += [f"  #{f['rank']} [{f['severity']}] {f['title']}",
                f"      Source:   {f['ip']}",
                f"      Evidence: {f['evidence']}",
                f"      Analyst note: {f['explanation']}", ""]

    out += ["[5] IP RISK TABLE (score -> level)"]
    out.append(f"    {'IP':<18}{'Score':>6}  {'Level':<7}{'Listed':<8}Type")
    for r in results["ip_risks"]:
        out.append(f"    {r['ip']:<18}{r['score']:>6}  {r['level']:<7}"
                   f"{'yes' if r['in_suspicious_list'] else 'no':<8}"
                   f"{'internal' if r['internal'] else 'external'}")
    out.append("")

    out += ["[6] THRESHOLDS USED"]
    out += [f"    {key}: {value}" for key, value in THRESHOLDS.items()]
    out.append(line)
    return out


def to_json_safe(results):
    """Prepare results for JSON (datetime/sets/tuples -> strings/lists/dicts)."""
    fw, auth = results["firewall"], results["auth"]
    clean = {
        "generated": results["generated"],
        "inputs": results["inputs"],
        "thresholds": THRESHOLDS,
        "malformed_counts": results["malformed_counts"],
        "malformed_lines": results["malformed_lines"],
        "findings": results["findings"],
        "ip_risks": results["ip_risks"],
    }
    if fw:
        clean["firewall_summary"] = {
            "valid_events": fw["valid_events"], "allowed": fw["allowed"],
            "blocked": fw["blocked"], "unique_source_ips": fw["unique_source_ips"],
            "by_origin": fw["by_origin"],
            "top_blocked_sources": [{"ip": k, "count": v} for k, v in fw["top_blocked_sources"]],
            "top_blocked_ports": [{"port": k, "count": v} for k, v in fw["top_blocked_ports"]],
        }
    if auth:
        clean["auth_summary"] = {
            "valid_events": auth["valid_events"], "login_success": auth["login_success"],
            "login_failed": auth["login_failed"], "account_locked": auth["account_locked"],
            "logout": auth["logout"],
            "top_failed_sources": [{"ip": k, "count": v} for k, v in auth["top_failed_sources"]],
            "top_failed_users": [{"user": k, "count": v} for k, v in auth["top_failed_users"]],
        }
    return clean


def generate_report(results, output_dir):
    """Print the summary and save it as TXT, JSON and two CSV files."""
    text_lines = build_text_report(results)
    print("\n".join(text_lines))

    try:
        os.makedirs(output_dir, exist_ok=True)

        txt_path = os.path.join(output_dir, "investigation_report.txt")
        with open(txt_path, "w", encoding="utf-8") as file:
            file.write("\n".join(text_lines) + "\n")

        json_path = os.path.join(output_dir, "investigation_report.json")
        with open(json_path, "w", encoding="utf-8") as file:
            json.dump(to_json_safe(results), file, indent=2)

        findings_path = os.path.join(output_dir, "findings.csv")
        with open(findings_path, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=["rank", "severity", "title",
                                                      "ip", "evidence", "explanation"])
            writer.writeheader()
            writer.writerows(results["findings"])

        risk_path = os.path.join(output_dir, "ip_risk.csv")
        with open(risk_path, "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["ip", "score", "level", "internal",
                             "in_suspicious_list", "evidence"])
            for r in results["ip_risks"]:
                writer.writerow([r["ip"], r["score"], r["level"], r["internal"],
                                 r["in_suspicious_list"], " | ".join(r["evidence"])])
    except OSError as error:
        print(f"[ERROR] Could not save report files to '{output_dir}': {error}")
        return False

    print(f"\n[OK] Reports saved in '{output_dir}/': investigation_report.txt, "
          f"investigation_report.json, findings.csv, ip_risk.csv")
    return True

# 5. Main program
def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Analyse firewall and authentication logs and produce "
                    "a ranked security investigation summary.")
    parser.add_argument("--firewall", default="data/firewall.log",
                        help="path to firewall log (default: data/firewall.log)")
    parser.add_argument("--auth", default="data/authentication.log",
                        help="path to authentication log (default: data/authentication.log)")
    parser.add_argument("--suspicious", default="data/suspicious_ips.txt",
                        help="path to suspicious IP list (default: data/suspicious_ips.txt)")
    parser.add_argument("--output", default="output",
                        help="folder for saved reports (default: output)")
    parser.add_argument("--top", type=int, default=5,
                        help="how many items to show in top lists (default: 5)")
    return parser.parse_args()


def main():
    args = parse_arguments()

    fw_lines = load_lines(args.firewall)
    auth_lines = load_lines(args.auth)
    if fw_lines is None and auth_lines is None:
        print("[FATAL] No log files could be loaded. Check the paths and try again.")
        sys.exit(1)

    # Parse whatever loaded; a missing log only disables its own section
    fw_records, fw_bad = parse_log(fw_lines or [], parse_firewall_line, "firewall")
    auth_records, auth_bad = parse_log(auth_lines or [], parse_auth_line, "auth")

    suspicious_ips = load_ip_list(args.suspicious)
    if not suspicious_ips:
        print("[WARNING] No suspicious IP list loaded; correlation with it is skipped.")

    fw_summary = analyse_firewall(fw_records, args.top) if fw_lines is not None else None
    auth_summary = analyse_auth(auth_records, args.top) if auth_lines is not None else None

    # Empty placeholders let calculate_risk() run even if one log is missing
    empty_fw = {"blocked_count_by_ip": {}, "blocked_ports_by_ip": defaultdict(set)}
    empty_auth = {"failed_count_by_ip": {}, "users_targeted_by_ip": defaultdict(set),
                  "locks_by_ip": {}, "locked_accounts": {}}

    compromises = detect_compromise(auth_records, THRESHOLDS["fail_before_success"])
    suspicious_successes = successful_logins_from(auth_records, suspicious_ips)
    ip_risks, findings = calculate_risk(fw_summary or empty_fw, auth_summary or empty_auth,
                                        compromises, suspicious_ips, suspicious_successes)

    results = {
        "generated": datetime.now().strftime(TIMESTAMP_FORMAT),
        "inputs": {"firewall": args.firewall, "auth": args.auth,
                   "suspicious": args.suspicious},
        "firewall": fw_summary,
        "auth": auth_summary,
        "malformed_counts": {"firewall": len(fw_bad), "auth": len(auth_bad)},
        "malformed_lines": fw_bad + auth_bad,
        "findings": findings,
        "ip_risks": ip_risks,
    }
    generate_report(results, args.output)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] Interrupted by user.")
