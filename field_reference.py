"""Field reference tables for Log Search (shared popover, display only).

Eight tables explain common Windows and FortiGate field values. They are
rendered once per page (templates/includes/field_reference.html) and opened
from value cells by static/field_reference.js. Nothing here changes stored
events, detection or search.

Each table lists the stored field names it explains, as the field extractor
stores them (lower-case raw keys; ``event.id`` for normalised events), and a
context. A table applies only when the event looks like that source, because
names such as ``status`` (HTTP) and ``action`` (any firewall) are ambiguous:

- ``windows``: the event has a Windows channel or provider field;
- ``fortigate``: the event has a FortiGate device field;
- ``numeric``: the value is a number (IANA protocol numbers in any source).

A table may also list ``events`` (Windows event IDs). When two tables explain
the same field, a table whose events include this event's ID wins; tables
without events are the fallback (``status`` is Kerberos in 4768/4771 and
NTSTATUS elsewhere).

Row values are canonical (``canonical()``): trimmed, lower-case, and hex
without leading zeros, so "0xC000006A" and "0x0000006a"-style variants match.
static/field_reference.js applies the same rule.
"""
import re

HEX = re.compile(r"^0x([0-9a-f]+)$")


def canonical(value):
    text = str(value if value is not None else "").strip().lower()
    match = HEX.match(text)
    if match:
        return "0x" + format(int(match.group(1), 16), "x")
    return text


WINDOWS_CONTEXT_FIELDS = ("channel", "event.channel", "sourcename", "event.provider", "providername", "provider")
FORTIGATE_CONTEXT_FIELDS = ("devname", "devid", "logid")

TABLES = [
    {
        "id": "logon_type", "title": "Windows logon type", "context": "windows",
        "fields": ["logontype", "logon_type"],
        "columns": ["Type", "Name", "Meaning"],
        "rows": [
            ("2", "Interactive", "Local sign-in at the console"),
            ("3", "Network", "SMB or other network access (shared folders, remote tools)"),
            ("4", "Batch", "Scheduled task"),
            ("5", "Service", "Service startup"),
            ("7", "Unlock", "Workstation unlock"),
            ("8", "NetworkCleartext", "Unhashed password passed to the authentication package (for example IIS basic auth)"),
            ("9", "NewCredentials", "RunAs /netonly: new credentials for outbound connections only"),
            ("10", "RemoteInteractive", "Remote Desktop (RDP)"),
            ("11", "CachedInteractive", "Local sign-in with cached credentials (no domain controller reached)"),
            ("12", "CachedRemoteInteractive", "Remote interactive sign-in with cached credentials"),
            ("13", "CachedUnlock", "Workstation unlock with cached credentials"),
        ],
    },
    {
        "id": "ntstatus", "title": "Windows NTSTATUS (event 4625 Status / SubStatus)", "context": "windows",
        "fields": ["status", "substatus", "failurereason"],
        "columns": ["Code", "Meaning"],
        "rows": [
            ("0x0", "Success (SubStatus is 0x0 when Status already says why)"),
            ("0xc0000064", "The account name does not exist"),
            ("0xc000006a", "The account exists but the password is wrong"),
            ("0xc000006d", "Bad user name or password: see SubStatus for which"),
            ("0xc000006e", "Account restriction: see SubStatus"),
            ("0xc000006f", "Sign-in outside the account's allowed hours"),
            ("0xc0000070", "Sign-in from a workstation the account may not use"),
            ("0xc0000071", "Password expired"),
            ("0xc0000072", "Account disabled"),
            ("0xc000005e", "No sign-in server was available"),
            ("0xc0000133", "Clock out of sync with the domain controller"),
            ("0xc000015b", "The account is not granted this logon type on this computer"),
            ("0xc0000193", "Account expired"),
            ("0xc0000224", "Password must be changed at next sign-in"),
            ("0xc0000234", "Account locked out"),
        ],
    },
    {
        "id": "kerberos_failure", "title": "Kerberos failure code (events 4768 / 4771)", "context": "windows",
        # Raw 4768/4771 XML names this field Status, like 4625's NTSTATUS.
        "fields": ["failurecode", "failure_code", "status"], "events": ["4768", "4769", "4771", "4772"],
        "columns": ["Code", "Name", "Meaning"],
        "rows": [
            ("0x0", "KDC_ERR_NONE", "Success"),
            ("0x6", "KDC_ERR_C_PRINCIPAL_UNKNOWN", "The account name does not exist"),
            ("0x7", "KDC_ERR_S_PRINCIPAL_UNKNOWN", "The requested service does not exist"),
            ("0xc", "KDC_ERR_POLICY", "Refused by policy (for example workstation or hours restriction)"),
            ("0xe", "KDC_ERR_ETYPE_NOSUPP", "No supported encryption type"),
            ("0x12", "KDC_ERR_CLIENT_REVOKED", "Account disabled, expired or locked out"),
            ("0x17", "KDC_ERR_KEY_EXPIRED", "Password expired"),
            ("0x18", "KDC_ERR_PREAUTH_FAILED", "Wrong password"),
            ("0x19", "KDC_ERR_PREAUTH_REQUIRED", "Pre-authentication required (often normal first step)"),
            ("0x20", "KRB_AP_ERR_TKT_EXPIRED", "Ticket expired"),
            ("0x25", "KRB_AP_ERR_SKEW", "Clock difference too large"),
        ],
    },
    {
        "id": "ticket_encryption", "title": "Kerberos ticket encryption type (event 4769)", "context": "windows",
        "fields": ["ticketencryptiontype", "ticket_encryption_type"],
        "columns": ["Code", "Encryption", "Risk"],
        "rows": [
            ("0x1", "DES-CBC-CRC", "HIGH: DES is broken; should be disabled"),
            ("0x3", "DES-CBC-MD5", "HIGH: DES is broken; should be disabled"),
            ("0x11", "AES128-CTS-HMAC-SHA1-96", "Normal"),
            ("0x12", "AES256-CTS-HMAC-SHA1-96", "Normal"),
            ("0x17", "RC4-HMAC", "WATCH: weak; a burst of RC4 service tickets suggests Kerberoasting"),
            ("0x18", "RC4-HMAC-EXP", "WATCH: weak export-grade RC4"),
            ("0xffffffff", "(failure)", "The request failed; see the failure code"),
        ],
    },
    {
        "id": "logon_process", "title": "Impersonation level, logon process and authentication package",
        "context": "windows",
        "fields": ["impersonationlevel", "logonprocessname", "authenticationpackagename", "packagename"],
        "columns": ["Value", "Field", "Meaning"],
        "rows": [
            ("%%1832", "Impersonation level", "Identification: the server can identify the client but not act as it"),
            ("%%1833", "Impersonation level", "Impersonation: the server can act as the client on this computer"),
            ("%%1840", "Impersonation level", "Delegation: the server can act as the client on other computers"),
            ("%%1841", "Impersonation level", "Denied by a process trust label"),
            ("ntlmssp", "Logon process", "NTLM over the network"),
            ("kerberos", "Logon process / package", "Kerberos"),
            ("advapi", "Logon process", "LogonUser API: services, RunAs, IIS and other applications"),
            ("user32", "Logon process", "Interactive sign-in through Winlogon (console or RDP)"),
            ("seclogo", "Logon process", "Secondary logon (RunAs)"),
            ("negotiate", "Logon process / package", "Negotiate: Kerberos when possible, else NTLM"),
            ("ntlm", "Authentication package", "NTLM"),
            ("microsoft_authentication_package_v1_0", "Authentication package", "NTLM validation (event 4776)"),
        ],
    },
    {
        "id": "event_id", "title": "Windows event ID", "context": "windows",
        "fields": ["eventid", "event_id", "event.id"],
        "columns": ["ID", "Log", "Meaning"],
        "rows": [
            ("1", "Sysmon", "Process created"),
            ("3", "Sysmon", "Network connection"),
            ("7", "Sysmon", "Image (DLL) loaded"),
            ("8", "Sysmon", "CreateRemoteThread: a thread started in another process"),
            ("10", "Sysmon", "Process accessed (for example LSASS memory reads)"),
            ("11", "Sysmon", "File created"),
            ("12", "Sysmon", "Registry key or value created or deleted"),
            ("13", "Sysmon", "Registry value set"),
            ("22", "Sysmon", "DNS query"),
            ("4104", "PowerShell", "Script block logged"),
            ("4624", "Security", "Successful sign-in"),
            ("4625", "Security", "Failed sign-in"),
            ("4648", "Security", "Sign-in with explicit credentials (RunAs, mapped drive with other credentials)"),
            ("4672", "Security", "Special privileges assigned at sign-in (administrator-level)"),
            ("4688", "Security", "Process created"),
            ("4768", "Security", "Kerberos ticket-granting ticket requested"),
            ("4769", "Security", "Kerberos service ticket requested"),
            ("4771", "Security", "Kerberos pre-authentication failed"),
            ("4776", "Security", "NTLM credential validation"),
        ],
    },
    {
        "id": "ip_protocol", "title": "IANA IP protocol number", "context": "numeric",
        "fields": ["proto", "protocol", "network.iana_number"],
        "columns": ["Number", "Protocol"],
        "rows": [
            ("1", "ICMP"), ("6", "TCP"), ("17", "UDP"), ("47", "GRE (tunnels)"),
            ("50", "ESP (IPsec encrypted payload)"), ("51", "AH (IPsec authentication header)"), ("58", "ICMPv6"),
        ],
    },
    {
        "id": "fortigate_action", "title": "FortiGate action and reason", "context": "fortigate",
        "fields": ["action", "reason"],
        "columns": ["Value", "Field", "Meaning"],
        "rows": [
            ("accept", "action", "Session allowed by policy (logged when it starts or with UTM)"),
            ("deny", "action", "Session blocked by policy"),
            ("close", "action", "Session ended normally (TCP FIN)"),
            ("timeout", "action", "Session ended after being idle"),
            ("client-rst", "action", "The client reset the connection"),
            ("server-rst", "action", "The server reset the connection"),
            ("ip-conn", "action", "Connection attempt failed (IP-level)"),
            ("ssl-login-fail", "action", "SSL-VPN sign-in failed: see reason"),
            ("tunnel-up", "action", "VPN tunnel established"),
            ("tunnel-down", "action", "VPN tunnel closed"),
            ("sslvpn_login_unknown_user", "reason", "SSL-VPN: the user name is not known"),
            ("sslvpn_login_permission_denied", "reason", "SSL-VPN: the user is not in an allowed group"),
            ("sslvpn_login_cert_check_failed", "reason", "SSL-VPN: client certificate check failed"),
            ("sslvpn_login_disabled_user", "reason", "SSL-VPN: the user is disabled"),
        ],
    },
]


EVENT_ID_FIELDS = ("eventid", "event_id", "event.id")
# Fields a results row needs so a reference table can be chosen for one of
# its extra columns (context and event ID).
CONTEXT_FIELDS = WINDOWS_CONTEXT_FIELDS + FORTIGATE_CONTEXT_FIELDS + EVENT_ID_FIELDS


def reference_fields():
    """Every stored field name some table explains."""
    return {f for t in TABLES for f in t["fields"]}


def tables():
    """The tables for the template (Jinja global ``field_reference_tables``)."""
    return TABLES
