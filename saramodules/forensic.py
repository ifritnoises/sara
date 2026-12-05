# forensic.py

import re
from ipaddress import ip_address, ip_network
from saramodules.api import get, get_settings
from saramodules.audit import active_services
from saramodules.report import finding

# private, loopback, link-local, CGNAT, multicast and "any" addresses; everything else counts as external
local_networks = [ip_network(network) for network in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)]

# names under these suffixes stay inside the network
local_suffixes = (".lan", ".local", ".localdomain", ".home.arpa", ".internal", ".intranet")

# services an attacker forwards from WAN to an internal host
sensitive_ports = {22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 3389: "RDP", 5900: "VNC", 5985: "WinRM"}

# cleartext protocols a credential sniffer filters on
cleartext_ports = {20: "ftp-data", 21: "ftp", 23: "telnet", 25: "smtp", 80: "http", 110: "pop3", 143: "imap", 161: "snmp", 162: "snmp-trap"}

# account names attackers pick to look like service accounts
service_names = {"support", "monitor", "monitoring", "backup", "service", "sysadmin", "manager", "operator"}

# built-in user groups
builtin_groups = {"read", "write", "full"}

# menus a script touches to keep access; "/user add" also matches "/user/add" and "/user\nadd"
strong_patterns = {
    "/user add|set": r"/user[\s/]+(add|set)\b",
    "/user group": r"/user[\s/]+group\b",
    "/ip socks": r"/ip[\s/]+socks\b",
    "/ip proxy": r"/ip[\s/]+proxy\b",
    "/ip dns static": r"/ip[\s/]+dns[\s/]+static\b",
    "/ip service": r"/ip[\s/]+service\b",
    "/ip ssh": r"/ip[\s/]+ssh\b",
    "/tool sniffer": r"/tool[\s/]+sniffer\b",
}

# menus legitimate scripts also touch (blocklists, backups), suspicious in context
weak_patterns = {
    "/ip firewall": r"/ip[\s/]+firewall\b",
    "/system logging": r"/system[\s/]+logging\b",
}


# address from "host", "host:port", "[v6]:port" or a URL; a name that is not an IP stays a string
def host_of(value):
    value = re.sub(r"^\w+://", "", str(value).strip()).split("/")[0]
    if value.startswith("["):
        value = value[1:].split("]")[0]
    elif value.count(":") == 1:
        value = value.split(":")[0]
    try:
        return ip_address(value)
    except ValueError:
        return value


# True if the address or name points outside the local networks
def is_external(value):
    host = host_of(value)
    if not host:
        return False
    if isinstance(host, str):
        host = host.lower()
        # single-label names and local suffixes stay inside
        return "." in host and not host.endswith(local_suffixes)
    return not any(host in network for network in local_networks)


# ports from a RouterOS port list ("22,3389", "3000-4000") that are in the given set
def ports_in(spec, ports):
    found = set()
    if spec is None:
        return []
    for part in str(spec).split(","):
        part = part.strip()
        if "-" in part:
            low, high = part.split("-", 1)
            if low.isdigit() and high.isdigit():
                found.update(port for port in ports if int(low) <= port <= int(high))
        elif part.isdigit() and int(part) in ports:
            found.add(int(part))
    return sorted(found)


# " (disabled, dynamic)" marks and the comment, so camouflage comments show in the evidence
def marks(entry):
    text = ""
    if entry.get("comment"):
        text += f" comment=\"{entry.get('comment')}\""
    states = [state for state in ("disabled", "dynamic") if entry.get(state)]
    if states:
        text += f" ({', '.join(states)})"
    return text


# script or on-event text on one line, cut to a readable length
def short(text, length=80):
    text = " ".join(str(text or "").split())
    if len(text) > length:
        return text[:length - 3] + "..."
    return text


# granted policies of a group, "!ftp" means denied
def granted(policy):
    return [item for item in str(policy or "").split(",") if item and not item.startswith("!")]


# IOC-001: SSH port forwarding enabled
def check_ssh_forwarding(api):
    settings = get_settings(api, "ip/ssh")
    forwarding = settings.get("forwarding-enabled")

    # v7: no / local / remote / both, older v6: yes / no
    if not forwarding or forwarding == "no":
        return
    if forwarding is True:
        forwarding = "yes"

    evidence = [f"forwarding-enabled: {forwarding}"]
    severity = "medium"

    # forwarding matters most when anyone can reach SSH
    for service in active_services(api):
        if service.get("name") != "ssh":
            continue
        allowed = service.get("available-from", service.get("address"))
        evidence.append(f"ssh service: enabled, port {service.get('port')}, from {allowed or 'any address'}")
        if not allowed:
            severity = "high"

    finding(
        "IOC-001", severity, "SSH port forwarding enabled",
        evidence=evidence,
        impact="Any SSH login can tunnel into the internal network or relay traffic through the router (-L/-D/-R)",
        fix="If forwarding is not a documented requirement: /ip ssh set forwarding-enabled=no",
    )


# IOC-002: SOCKS proxy enabled
def check_socks(api):
    settings = get_settings(api, "ip/socks")

    if not settings.get("enabled"):
        return

    # auth-method exists since v7, v6 SOCKS has no authentication at all
    auth = settings.get("auth-method", "none")
    severity = "high" if auth != "password" else "medium"

    evidence = [
        f"enabled: yes, port {settings.get('port')}, version {settings.get('version', '-')}, auth-method {auth}",
        f"max-connections: {settings.get('max-connections')}, connection-idle-timeout: {settings.get('connection-idle-timeout')}",
    ]
    for rule in get(api, "ip/socks/access"):
        evidence.append(f"access: {rule.get('action')} src {rule.get('src-address') or 'any'} "
                        f"dst {rule.get('dst-address') or 'any'}{marks(rule)}")

    finding(
        "IOC-002", severity, "SOCKS proxy enabled",
        evidence=evidence,
        impact="The router relays attacker traffic, hiding its origin and giving a pivot into the internal network",
        fix="/ip socks set enabled=no, then check /ip firewall filter for rules that open its port",
    )


# IOC-003: web proxy enabled
def check_web_proxy(api):
    settings = get_settings(api, "ip/proxy")

    if not settings.get("enabled"):
        return

    severity = "medium"
    evidence = [f"enabled: yes, port {settings.get('port')}"]

    # a parent proxy outside the network sends every request through someone else
    parent = settings.get("parent-proxy")
    if parent and is_external(parent):
        severity = "high"
        evidence.append(f"parent-proxy: {parent}:{settings.get('parent-proxy-port')}")

    finding(
        "IOC-003", severity, "Web proxy enabled",
        evidence=evidence,
        impact="The router relays HTTP traffic for others and can rewrite or redirect the pages users open",
        fix="/ip proxy set enabled=no",
    )


# IOC-004: web proxy redirects to an external address
def check_proxy_redirect(api):
    found = []

    for rule in get(api, "ip/proxy/access"):
        redirect = rule.get("redirect-to")
        if not redirect or not is_external(redirect):
            continue
        # hits > 0 means the redirect has already fired on real users
        found.append(f"{rule.get('action')} dst-host {rule.get('dst-host') or 'any'} "
                     f"redirect-to=\"{redirect}\" hits={rule.get('hits', 0)}{marks(rule)}")

    if not found:
        return

    finding(
        "IOC-004", "critical", "Web proxy redirects users to an external address",
        evidence=found,
        impact="Users are sent to an attacker page, as in the 2018 campaign that injected a CoinHive miner",
        fix="/ip proxy access remove <id>, /ip proxy set enabled=no, then look for the scheduler that recreates it",
    )


# one NAT rule on a line: dstnat tcp dst-port 44339 -> 192.0.2.10:3389
def describe_nat(rule):
    target = rule.get("to-addresses", "")
    if rule.get("to-ports"):
        target += f":{rule.get('to-ports')}"
    source = rule.get("src-address") or rule.get("src-address-list") or "any"
    return (f"{rule.get('chain')} {rule.get('action')} {rule.get('protocol', 'all')} src {source} "
            f"dst-port {rule.get('dst-port', 'any')} -> {target}{marks(rule)}")


# dst-nat and netmap rules, disabled ones too: a scheduler can enable them later
def dstnat_rules(api):
    rules = []
    for rule in get(api, "ip/firewall/nat"):
        if rule.get("action") in ("dst-nat", "netmap") and rule.get("to-addresses"):
            rules.append(rule)
    return rules


# IOC-005: NAT forwards traffic to an external address
def check_nat_external(api):
    found = []

    for rule in dstnat_rules(api):
        if is_external(rule.get("to-addresses")):
            found.append(describe_nat(rule))

    if not found:
        return

    finding(
        "IOC-005", "high", "NAT forwards traffic to an external address",
        evidence=found,
        impact="Traffic that reaches the router is silently sent to a third-party host, hiding where it really goes",
        fix="/ip firewall nat remove <id> for every rule that is not in the change records",
    )


# IOC-006: sensitive service forwarded from any address
def check_nat_sensitive(api):
    found = []

    for rule in dstnat_rules(api):
        if rule.get("src-address") or rule.get("src-address-list"):
            continue
        # the service actually reached is to-ports, or dst-port when to-ports is empty
        ports = ports_in(rule.get("to-ports") or rule.get("dst-port"), sensitive_ports)
        if not ports:
            continue
        services = ",".join(sensitive_ports[port] for port in ports)
        found.append(f"{describe_nat(rule)} [{services}]")

    if not found:
        return

    finding(
        "IOC-006", "high", "Sensitive service forwarded from any address",
        evidence=found,
        impact="RDP, SMB or SSH of an internal host is reachable from the internet, often under an innocent comment",
        fix="Remove the rule, or set src-address=<trusted>; check /ip firewall filter chain=forward for a matching accept",
    )


# IOC-007: static DNS entry resolves to an external address
def check_dns_static(api):
    found = []

    for entry in get(api, "ip/dns/static"):
        address = entry.get("address")
        if not address or not is_external(address):
            continue
        # regexp catches subdomains and look-alike names
        name = entry.get("name") or f"regexp=\"{entry.get('regexp')}\""
        found.append(f"{name} -> {address}{marks(entry)}")

    if not found:
        return

    # with remote requests on, LAN clients use the router as their resolver
    if get_settings(api, "ip/dns").get("allow-remote-requests"):
        found.insert(0, "allow-remote-requests: yes")

    finding(
        "IOC-007", "high", "Static DNS entry resolves to an external address",
        evidence=found,
        impact="Clients that resolve through the router are sent to an attacker host for banking, update or login sites",
        fix="/ip dns static remove <id> for every entry that is not your own public server, then /ip dns cache flush",
    )


# what a script source does that is worth a look: (labels, strong)
def script_signals(source):
    labels = []
    strong = False

    for label, pattern in strong_patterns.items():
        if re.search(pattern, source, re.IGNORECASE):
            labels.append(label)
            strong = True

    for label, pattern in weak_patterns.items():
        if re.search(pattern, source, re.IGNORECASE):
            labels.append(label)

    # fetch delivers payloads and exfiltrates data; an external URL makes it strong
    if re.search(r"\bfetch\b", source, re.IGNORECASE):
        urls = [url for _, url in re.findall(r"url=(\"?)([^\s\";]+)", source)]
        external = [url for url in urls if is_external(url)]
        if external:
            labels.extend(f"fetch {url}" for url in external)
            strong = True
        else:
            labels.append("fetch")

    return labels, strong


# IOC-008: scripts and schedulers that change access or fetch remote content
def check_scripts(api):
    found = []
    strong = False
    schedulers = get(api, "system/scheduler")

    for script in get(api, "system/script"):
        labels, script_strong = script_signals(script.get("source", ""))
        if not labels:
            continue
        strong = strong or script_strong

        name = script.get("name")
        found.append(f"script {name}: {', '.join(labels)} "
                     f"(owner {script.get('owner')}, policy {script.get('policy')}, run-count {script.get('run-count', 0)})")

        # on-event runs a script by its name: "check-support" or "/system script run check-support"
        for scheduler in schedulers:
            if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", scheduler.get("on-event", "")):
                found.append(f"  run by scheduler {scheduler.get('name')}: interval {scheduler.get('interval')}, "
                             f"start-time {scheduler.get('start-time')}{marks(scheduler)}")

    # schedulers can carry the commands in on-event directly
    for scheduler in schedulers:
        labels, scheduler_strong = script_signals(scheduler.get("on-event", ""))
        if not labels:
            continue
        strong = strong or scheduler_strong
        found.append(f"scheduler {scheduler.get('name')}: {', '.join(labels)} "
                     f"(interval {scheduler.get('interval')}, start-time {scheduler.get('start-time')}, "
                     f"owner {scheduler.get('owner')}){marks(scheduler)}")

    if not found:
        return

    finding(
        "IOC-008", "high" if strong else "medium", "Scripts change access settings or fetch remote content",
        evidence=found,
        impact="A scheduled script restores attacker users, proxies or rules after cleanup and survives reboots",
        fix="Read the full source: /system script print detail where name=<name>; remove the script and its scheduler",
    )


# IOC-009: scheduler runs at every boot
def check_startup_schedulers(api):
    found = []

    for scheduler in get(api, "system/scheduler"):
        if scheduler.get("start-time") != "startup":
            continue
        found.append(f"{scheduler.get('name')}: on-event \"{short(scheduler.get('on-event'))}\", "
                     f"owner {scheduler.get('owner')}{marks(scheduler)}")

    if not found:
        return

    finding(
        "IOC-009", "medium", "Scheduler runs at every boot",
        evidence=found,
        impact="Whatever it runs, such as a sniffer or a user re-creation, comes back after every reboot",
        fix="/system scheduler remove [find name=<name>] if it is not in the change records",
    )


# IOC-010: custom group can change other accounts
def check_custom_groups(api):
    found = []
    users = get(api, "user")

    for group in get(api, "user/group"):
        name = group.get("name")
        if name in builtin_groups:
            continue
        policies = granted(group.get("policy"))
        if "policy" not in policies:
            continue
        # a group made for a single account is a typical sign
        members = [user.get("name") for user in users if user.get("group") == name]
        found.append(f"group {name}: policy {','.join(policies)}, members {', '.join(members) or 'none'}")

    if not found:
        return

    finding(
        "IOC-010", "high", "Custom user group can change other accounts",
        evidence=found,
        impact="Members can create users and raise their own rights, which hides full access behind a harmless name",
        fix="/user group set <name> policy=<only-needed>, or remove the group and its members",
    )


# IOC-011: SSH public keys imported for users
def check_ssh_keys(api):
    found = []

    for key in get(api, "user/ssh-keys"):
        # field names differ between v6 and v7, print whatever is there
        details = [str(key.get(field)) for field in ("key-type", "bits", "key-owner", "info") if key.get(field)]
        found.append(f"{key.get('user')}: {' '.join(details) or 'key'}")

    if not found:
        return

    finding(
        "IOC-011", "medium", "SSH public keys imported for users",
        evidence=found,
        impact="A planted key keeps SSH access after every password change",
        fix="/user ssh-keys remove [find user=<name>] for every key you cannot attribute",
    )


# IOC-012: account named like a service account
def check_service_accounts(api):
    found = []

    for user in get(api, "user"):
        if user.get("name", "").lower() not in service_names:
            continue
        found.append(f"{user.get('name')}: group {user.get('group')}, address {user.get('address') or 'any'}, "
                     f"last-logged-in {user.get('last-logged-in') or 'never'}{marks(user)}")

    if not found:
        return

    finding(
        "IOC-012", "medium", "Account named like a service account",
        evidence=found,
        impact="Attackers name backdoor accounts support, monitor or backup so they blend in",
        fix="Confirm the owner of each account; /user remove [find name=<name>] if nobody does",
    )


# IOC-013: sniffer streams traffic out
def check_sniffer(api):
    settings = get_settings(api, "tool/sniffer")

    if not settings.get("streaming-enabled"):
        return

    server = settings.get("streaming-server")
    severity = "critical" if is_external(server) else "medium"

    evidence = [f"streaming-enabled: yes, streaming-server: {server}"]
    if settings.get("running"):
        evidence.append("running: yes")

    # filters on cleartext protocols mean credential collection
    filter_port = settings.get("filter-port")
    if filter_port:
        named = ports_in(filter_port, cleartext_ports)
        line = f"filter-port: {filter_port}"
        if named:
            line += f" [{','.join(cleartext_ports[port] for port in named)}]"
        evidence.append(line)
    if settings.get("filter-ip-protocol"):
        evidence.append(f"filter-ip-protocol: {settings.get('filter-ip-protocol')}")

    finding(
        "IOC-013", severity, "Traffic sniffer streams packets to a remote host",
        evidence=evidence,
        impact="Copies of user traffic, including cleartext logins, go to the streaming server over TZSP",
        fix="/tool sniffer stop; /tool sniffer set streaming-enabled=no streaming-server=0.0.0.0",
    )


# run all forensic checks
def run(api):
    # tunnels and proxies: 001-004
    check_ssh_forwarding(api)
    check_socks(api)
    check_web_proxy(api)
    check_proxy_redirect(api)
    # NAT, DNS: 005-007
    check_nat_external(api)
    check_nat_sensitive(api)
    check_dns_static(api)
    # persistence: 008-012
    check_scripts(api)
    check_startup_schedulers(api)
    check_custom_groups(api)
    check_ssh_keys(api)
    check_service_accounts(api)
    # sniffing: 013
    check_sniffer(api)
