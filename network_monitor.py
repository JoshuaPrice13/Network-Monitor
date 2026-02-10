#!/usr/bin/env python3
"""
Network Device Monitor
Scans the local network, detects connected devices, and tracks connection history.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path

# Paths
SCRIPT_DIR = Path(__file__).parent
DEVICES_FILE = SCRIPT_DIR / "devices.json"
IGNORED_FILE = SCRIPT_DIR / "ignored.json"
LOGS_DIR = SCRIPT_DIR / "logs"


def load_known_devices():
    """Load known device names from devices.json."""
    if DEVICES_FILE.exists():
        try:
            with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError:
            return {}
    return {}


def save_known_devices(devices):
    """Save known device names to devices.json."""
    with open(DEVICES_FILE, "w", encoding="utf-8") as f:
        json.dump(devices, f, indent=2, ensure_ascii=False)


def load_ignored_devices():
    """Load ignored MAC addresses from ignored.json."""
    if IGNORED_FILE.exists():
        try:
            with open(IGNORED_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError:
            return {}
    return {}


def save_ignored_devices(ignored):
    """Save ignored MAC addresses to ignored.json."""
    with open(IGNORED_FILE, "w", encoding="utf-8") as f:
        json.dump(ignored, f, indent=2, ensure_ascii=False)


def parse_arp_output(output):
    """Parse the output of 'arp -a' command to extract IP and MAC addresses."""
    devices = []

    # Windows ARP output pattern:
    # Internet Address      Physical Address      Type
    # 192.168.1.1           00-11-22-33-44-55     dynamic
    pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)"

    for line in output.split("\n"):
        match = re.search(pattern, line)
        if match:
            ip = match.group(1)
            # Convert MAC from Windows format (00-11-22-33-44-55) to standard (00:11:22:33:44:55)
            mac = match.group(2).replace("-", ":").upper()
            devices.append({"ip": ip, "mac": mac})

    return devices


def get_hostname(ip):
    """Attempt to resolve hostname for an IP address."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, socket.timeout):
        return "(unknown)"


def scan_network():
    """Scan the local network using ARP table."""
    try:
        # Run arp -a to get the ARP table
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            print(f"Error running arp command: {result.stderr}", file=sys.stderr)
            return []

        devices = parse_arp_output(result.stdout)

        # Resolve hostnames for each device
        for device in devices:
            device["hostname"] = get_hostname(device["ip"])

        return devices

    except subprocess.TimeoutExpired:
        print("Error: ARP command timed out", file=sys.stderr)
        return []
    except FileNotFoundError:
        print("Error: 'arp' command not found", file=sys.stderr)
        return []


def enrich_with_names(devices, known_devices):
    """Add friendly names to devices from the known devices list."""
    for device in devices:
        mac = device["mac"]
        if mac in known_devices:
            device["name"] = known_devices[mac].get("name", "")
            device["notes"] = known_devices[mac].get("notes", "")
            device["group"] = known_devices[mac].get("group", mac)
            # Get the group's primary name
            group_id = device["group"]
            if group_id in known_devices:
                device["group_name"] = known_devices[group_id].get("name", "")
            else:
                device["group_name"] = device["name"]
        else:
            device["name"] = ""
            device["notes"] = ""
            device["group"] = mac
            device["group_name"] = ""
    return devices


def group_devices(devices):
    """Group devices by their group ID. Returns dict of group -> list of devices."""
    groups = {}
    for device in devices:
        group_id = device.get("group", device["mac"])
        if group_id not in groups:
            groups[group_id] = []
        groups[group_id].append(device)
    return groups


def save_to_log(devices):
    """Save scan results to the daily log file."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    today = datetime.now().strftime("%Y-%m-%d")
    log_file = LOGS_DIR / f"{today}.json"

    # Load existing log entries for today
    log_entries = []
    if log_file.exists():
        try:
            with open(log_file, "r", encoding="utf-8") as f:
                log_entries = json.load(f)
        except json.JSONDecodeError:
            log_entries = []

    # Create new log entry
    entry = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "device_count": len(devices),
        "devices": devices
    }

    log_entries.append(entry)

    # Save updated log
    with open(log_file, "w", encoding="utf-8") as f:
        json.dump(log_entries, f, indent=2, ensure_ascii=False)

    return log_file


def get_previous_macs():
    """Get set of MAC addresses from the most recent scan in today's log."""
    today = datetime.now().strftime("%Y-%m-%d")
    log_file = LOGS_DIR / f"{today}.json"

    if not log_file.exists():
        return set()

    try:
        with open(log_file, "r", encoding="utf-8") as f:
            log_entries = json.load(f)

        if len(log_entries) < 1:
            return set()

        # Get the most recent entry (before current scan)
        last_entry = log_entries[-1]
        return {d["mac"] for d in last_entry.get("devices", [])}
    except (json.JSONDecodeError, KeyError):
        return set()


def display_scan_results(devices, previous_macs=None, quiet=False):
    """Display scan results in a formatted table."""
    if quiet:
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    groups = group_devices(devices)

    print(f"\nNetwork Scan - {timestamp}")
    print("=" * 100)
    print(f"Found {len(groups)} devices on network ({len(devices)} addresses)\n")

    # Table header
    print(f"{'IP Address':<16} {'MAC Address':<18} {'Hostname':<25} {'Name':<35}")
    print(f"{'-'*15:<16} {'-'*17:<18} {'-'*24:<25} {'-'*34:<35}")

    # Sort groups by first IP in each group
    sorted_groups = sorted(groups.items(),
        key=lambda g: tuple(map(int, min(d["ip"] for d in g[1]).split("."))))

    # Assign numbers to unnamed groups
    unknown_counter = 0
    group_labels = {}
    for group_id, group_devices_list in sorted_groups:
        first_device = group_devices_list[0]
        group_name = first_device.get("group_name", "") or first_device.get("name", "")
        if not group_name:
            unknown_counter += 1
            group_labels[group_id] = f"[UNKNOWN] ({unknown_counter})"
        else:
            group_labels[group_id] = group_name

    for group_id, group_devices_list in sorted_groups:
        # Sort devices within group by IP
        sorted_group = sorted(group_devices_list, key=lambda d: tuple(map(int, d["ip"].split("."))))
        group_label = group_labels[group_id]

        for i, device in enumerate(sorted_group):
            ip = device["ip"]
            mac = device["mac"]
            hostname = device["hostname"][:24] if len(device["hostname"]) > 24 else device["hostname"]

            # Show group label for all devices in the group
            if i == 0:
                name = group_label
                # Mark new devices
                if previous_macs is not None and mac not in previous_macs and group_label.startswith("[UNKNOWN]"):
                    name = group_label.replace("[UNKNOWN]", "[NEW]")
            else:
                name = f"  ^-- {group_label}"

            name = name[:34] if len(name) > 34 else name
            print(f"{ip:<16} {mac:<18} {hostname:<25} {name:<35}")

    print()


def cmd_scan(args):
    """Handle --scan command."""
    known_devices = load_known_devices()
    ignored_devices = load_ignored_devices()
    previous_macs = get_previous_macs()

    print("Scanning network..." if not args.quiet else "", end="", flush=True)
    devices = scan_network()

    if not devices:
        if not args.quiet:
            print("\nNo devices found. Make sure you have network access.")
        return

    # Filter out ignored devices
    ignored_macs = set(ignored_devices.keys())
    devices = [d for d in devices if d["mac"] not in ignored_macs]

    devices = enrich_with_names(devices, known_devices)

    # Save to log
    log_file = save_to_log(devices)

    # Display results
    display_scan_results(devices, previous_macs, args.quiet)

    if not args.quiet:
        print(f"Results saved to: {log_file}")


def cmd_name(args):
    """Handle --name command."""
    mac = args.mac.upper().replace("-", ":")
    name = args.device_name

    # Validate MAC format
    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        print(f"Error: Invalid MAC address format: {args.mac}", file=sys.stderr)
        print("Expected format: AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF")
        return

    known_devices = load_known_devices()

    if mac in known_devices:
        old_name = known_devices[mac].get("name", "")
        known_devices[mac]["name"] = name
        save_known_devices(known_devices)
        print(f"Updated device {mac}:")
        print(f"  Old name: {old_name}")
        print(f"  New name: {name}")
    else:
        known_devices[mac] = {"name": name, "notes": ""}
        save_known_devices(known_devices)
        print(f"Added new device:")
        print(f"  MAC: {mac}")
        print(f"  Name: {name}")


def cmd_list(args):
    """Handle --list command."""
    known_devices = load_known_devices()

    if not known_devices:
        print("No named devices. Use --name to add devices.")
        return

    print(f"\nNamed Devices ({len(known_devices)} total)")
    print("=" * 60)
    print(f"{'MAC Address':<18} {'Name':<35} {'Notes':<30}")
    print(f"{'-'*17:<18} {'-'*34:<35} {'-'*29:<30}")

    for mac, info in sorted(known_devices.items()):
        name = info.get("name", "")[:34]
        notes = info.get("notes", "")[:29]
        print(f"{mac:<18} {name:<35} {notes:<30}")

    print()


def cmd_notes(args):
    """Handle --notes command."""
    mac = args.mac.upper().replace("-", ":")
    notes = args.notes_text

    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        print(f"Error: Invalid MAC address format: {args.mac}", file=sys.stderr)
        return

    known_devices = load_known_devices()

    if mac not in known_devices:
        print(f"Device not found: {mac}")
        print("Use --name to add the device first.")
        return

    known_devices[mac]["notes"] = notes
    save_known_devices(known_devices)
    print(f"Updated notes for {mac} ({known_devices[mac].get('name', '')}):")
    print(f"  Notes: {notes}")


def cmd_remove(args):
    """Handle --remove command."""
    mac = args.mac.upper().replace("-", ":")

    known_devices = load_known_devices()

    if mac not in known_devices:
        print(f"Device not found: {mac}")
        return

    name = known_devices[mac].get("name", "")
    del known_devices[mac]
    save_known_devices(known_devices)
    print(f"Removed device: {mac} ({name})")


def cmd_link(args):
    """Handle --link command. Links MAC2 to the same device as MAC1."""
    mac1 = args.mac1.upper().replace("-", ":")
    mac2 = args.mac2.upper().replace("-", ":")

    for mac in [mac1, mac2]:
        if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
            print(f"Error: Invalid MAC address format: {mac}", file=sys.stderr)
            return

    known_devices = load_known_devices()

    # MAC1 must exist
    if mac1 not in known_devices:
        print(f"Device not found: {mac1}")
        print("Use --name to add the primary device first.")
        return

    # Get the group ID from MAC1 (or use MAC1 itself if no group set)
    group_id = known_devices[mac1].get("group", mac1)
    primary_name = known_devices[mac1].get("name", "")

    # Add MAC2 if it doesn't exist, or update its group
    if mac2 not in known_devices:
        known_devices[mac2] = {"name": "", "notes": "", "group": group_id}
    else:
        known_devices[mac2]["group"] = group_id

    # Ensure MAC1 also has the group set
    known_devices[mac1]["group"] = group_id

    save_known_devices(known_devices)
    print(f"Linked {mac2} to {mac1}")
    print(f"  Device: {primary_name}")
    print(f"  Group ID: {group_id}")


def cmd_unlink(args):
    """Handle --unlink command. Removes a MAC from its group."""
    mac = args.mac.upper().replace("-", ":")

    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        print(f"Error: Invalid MAC address format: {mac}", file=sys.stderr)
        return

    known_devices = load_known_devices()

    if mac not in known_devices:
        print(f"Device not found: {mac}")
        return

    old_group = known_devices[mac].get("group", mac)
    known_devices[mac]["group"] = mac  # Reset to self

    save_known_devices(known_devices)
    print(f"Unlinked {mac} from group {old_group}")


def cmd_ignore(args):
    """Handle --ignore command."""
    mac = args.mac.upper().replace("-", ":")
    reason = getattr(args, 'reason', '') or ''

    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        print(f"Error: Invalid MAC address format: {args.mac}", file=sys.stderr)
        return

    ignored = load_ignored_devices()

    if mac in ignored:
        print(f"Device already ignored: {mac}")
        return

    ignored[mac] = {"reason": reason}
    save_ignored_devices(ignored)
    print(f"Ignoring device: {mac}")
    if reason:
        print(f"  Reason: {reason}")


def cmd_unignore(args):
    """Handle --unignore command."""
    mac = args.mac.upper().replace("-", ":")

    ignored = load_ignored_devices()

    if mac not in ignored:
        print(f"Device not in ignore list: {mac}")
        return

    del ignored[mac]
    save_ignored_devices(ignored)
    print(f"Removed from ignore list: {mac}")


def cmd_ignored(args):
    """Handle --ignored command."""
    ignored = load_ignored_devices()

    if not ignored:
        print("No ignored devices.")
        return

    print(f"\nIgnored Devices ({len(ignored)} total)")
    print("=" * 50)
    print(f"{'MAC Address':<18} {'Reason':<50}")
    print(f"{'-'*17:<18} {'-'*49:<50}")

    for mac, info in sorted(ignored.items()):
        reason = info.get("reason", "")[:49]
        print(f"{mac:<18} {reason:<50}")

    print()


def cmd_log(args):
    """Handle --log command."""
    if args.date:
        log_date = args.date
    else:
        log_date = datetime.now().strftime("%Y-%m-%d")

    log_file = LOGS_DIR / f"{log_date}.json"

    if not log_file.exists():
        print(f"No log file for {log_date}")
        return

    try:
        with open(log_file, "r", encoding="utf-8") as f:
            log_entries = json.load(f)
    except json.JSONDecodeError:
        print(f"Error reading log file: {log_file}")
        return

    print(f"\nLog for {log_date} ({len(log_entries)} scans)")
    print("=" * 60)

    for i, entry in enumerate(log_entries, 1):
        timestamp = entry.get("timestamp", "Unknown")
        device_count = entry.get("device_count", 0)
        print(f"\nScan #{i} - {timestamp} ({device_count} devices)")
        print("-" * 40)

        devices = entry.get("devices", [])
        for device in sorted(devices, key=lambda d: tuple(map(int, d["ip"].split(".")))):
            ip = device.get("ip", "")
            mac = device.get("mac", "")
            name = device.get("name", "") or device.get("hostname", "(unknown)")
            print(f"  {ip:<15} {mac:<18} {name}")


def main():
    parser = argparse.ArgumentParser(
        description="Network Device Monitor - Scan and track devices on your local network",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python network_monitor.py --scan              Scan network and display results
  python network_monitor.py --scan --quiet      Scan silently (for scheduled tasks)
  python network_monitor.py --name AA:BB:CC:DD:EE:FF "Dad's Laptop"
  python network_monitor.py --list              List all named devices
  python network_monitor.py --log               View today's scan log
  python network_monitor.py --log --date 2026-02-09   View specific date's log
        """
    )

    # Command arguments
    parser.add_argument("--scan", action="store_true", help="Scan the network for devices")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress output (for scheduled tasks)")
    parser.add_argument("--name", nargs=2, metavar=("MAC", "NAME"), dest="name_args", help="Name a device by MAC address")
    parser.add_argument("--notes", nargs=2, metavar=("MAC", "NOTES"), dest="notes_args", help="Add notes to a named device")
    parser.add_argument("--list", action="store_true", help="List all named devices")
    parser.add_argument("--remove", metavar="MAC", help="Remove a named device")
    parser.add_argument("--link", nargs=2, metavar=("MAC1", "MAC2"), dest="link_args", help="Link MAC2 to the same device as MAC1")
    parser.add_argument("--unlink", metavar="MAC", help="Remove a MAC from its device group")
    parser.add_argument("--ignore", nargs="+", metavar="MAC", dest="ignore_args", help="Ignore a device (MAC [reason])")
    parser.add_argument("--unignore", metavar="MAC", help="Remove a device from ignore list")
    parser.add_argument("--ignored", action="store_true", help="List all ignored devices")
    parser.add_argument("--log", action="store_true", help="View scan log")
    parser.add_argument("--date", metavar="YYYY-MM-DD", help="Date for log viewing (default: today)")

    args = parser.parse_args()

    # Ensure logs directory exists
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    # Handle commands
    if args.scan:
        cmd_scan(args)
    elif args.name_args:
        class NameArgs:
            pass
        name_args = NameArgs()
        name_args.mac = args.name_args[0]
        name_args.device_name = args.name_args[1]
        cmd_name(name_args)
    elif args.notes_args:
        class NotesArgs:
            pass
        notes_args = NotesArgs()
        notes_args.mac = args.notes_args[0]
        notes_args.notes_text = args.notes_args[1]
        cmd_notes(notes_args)
    elif args.list:
        cmd_list(args)
    elif args.remove:
        class RemoveArgs:
            pass
        remove_args = RemoveArgs()
        remove_args.mac = args.remove
        cmd_remove(remove_args)
    elif args.link_args:
        class LinkArgs:
            pass
        link_args = LinkArgs()
        link_args.mac1 = args.link_args[0]
        link_args.mac2 = args.link_args[1]
        cmd_link(link_args)
    elif args.unlink:
        class UnlinkArgs:
            pass
        unlink_args = UnlinkArgs()
        unlink_args.mac = args.unlink
        cmd_unlink(unlink_args)
    elif args.ignore_args:
        class IgnoreArgs:
            pass
        ignore_args = IgnoreArgs()
        ignore_args.mac = args.ignore_args[0]
        ignore_args.reason = " ".join(args.ignore_args[1:]) if len(args.ignore_args) > 1 else ""
        cmd_ignore(ignore_args)
    elif args.unignore:
        class UnignoreArgs:
            pass
        unignore_args = UnignoreArgs()
        unignore_args.mac = args.unignore
        cmd_unignore(unignore_args)
    elif args.ignored:
        cmd_ignored(args)
    elif args.log:
        cmd_log(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
