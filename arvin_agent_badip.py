#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
arvin-agent-badip: find out whether the IPv4 addresses ArvanCloud hands out
are "good" (reachable from Iran AND from outside Iran) or "bad" (one side only).

It runs on your Mac, not on the server. It uses two separate credentials:

  * ArvanCloud API key   -> panel access: add and remove public IPs.
  * SSH user "hani" with the key in your macOS ssh-agent (or any key file / key
    value) -> access to the VM itself, through the saved MANAGEMENT IP, to bring
    each test IP up on the NIC. Several servers: comma-separated management IPs.

One test run does ROUNDS rounds (default 5). Each round:

  1. ALLOCATE  one extra public IPv4 on the server (add-public-ip).
  2. CONFIGURE it inside the VM over SSH: address + source-policy routing on
     the hot-plugged NIC. The management IP and its routing are never touched.
  3. TEST      it from Iranian check-host.net nodes, CHECKS_PER_IP times,
               with control nodes outside Iran to rule out "server down".
  4. RELEASE   it: remove it from the OS, delete its port with the API, and
               wait until the panel no longer lists it.
  5. SAVE      the result to results.jsonl and results.csv.

Safety rules:
  * The management IP/port is never released, and no port that existed
    before a round is ever released. Only the port the round created is.
  * The pending allocation is written to state.json before the billable
    POST, so a crash or Ctrl-C can be cleaned up with `cleanup --yes`.
  * Before the first allocation, a policy route pins the management IP's
    replies to its own NIC (with a 90 s auto-revert watchdog in the VM), so a
    hot-plugged NIC with its own default route cannot cut off your SSH session.

Single file, Python 3.8+ standard library only. Needs the system `ssh`
client (macOS ships one) and a loaded ssh-agent.

!!! Not yet run against the real ArvanCloud API. Run `preflight`, then
    `test --dry-run`, then `test --rounds 1 --yes` before a full run.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import csv
import datetime as _dt
import getpass
import html
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid as _uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

__version__ = "1.0.0"
PROJECT = "arvin-agent-badip"

# =============================================================================
# CONFIG defaults. `init` writes the per-server values to <HOME>/config.json,
# which overrides these. CLI flags override both for one run.
# =============================================================================
DEFAULTS: Dict[str, Any] = {
    # ---- ArvanCloud panel (API key) ---------------------------------------
    "ARVAN_API_BASE": "https://napi.arvancloud.ir/ecc/v1",
    "CDN_API_BASE": "https://napi.arvancloud.ir/cdn/4.0",
    # DNS rotation: when a server has a dns_record (e.g. bamdad.r-one.ir), every round's new IP
    # is KEPT, the record's A value is pointed at it, and the IP kept by the round before is
    # removed. The last IP of a run stays attached and in the record. Empty = test and release.
    "DNS_RECORD": "",
    "DNS_TTL": 120,
    # VM agent (`vm-agent install`): pings these from each test IP on the server itself
    "VM_PING_TARGETS": ["1.1.1.1", "8.8.8.8"],
    "VM_PING_EVERY_SEC": 30,
    "VM_SHOW_LAST": 10,                   # used only when the A record has to be created
    # true: only a GOOD IP goes into the record and is kept; any other IP is released and the
    # record keeps pointing at the IP it had. false: every new IP goes into the record.
    "DNS_ONLY_GOOD": True,
    "API_KEY_PREFIX": "Apikey ",
    "API_KEY": "",                    # the key itself OR the path of a file holding it
    "API_KEY_FILE": "",               # old name of API_KEY (value or path accepted)
    "REGION": "ir-thr-ba1",           # one region, or one per management IP: "ir-thr-ba1, ir-tbz-dc1"
    # Regions searched when a server is not in its configured region. The current list is
    # asked from the API (GET /ecc/v1/details); this list is the fallback.
    # One line per server: "<datacenter name or region code>, <management IP>, <server ID>".
    # Overrides management_ip / region / server_id. The server ID is optional (init finds it).
    "SERVERS": [],
    "REGION_REQUESTED": "",           # saved by init: the region the YAML asked for (see server_config)
    "KNOWN_REGIONS": ["ir-thr-ba1", "ir-thr-fr1", "ir-thr-si1", "ir-tbz-sh1", "ir-southwest1-a",
                      "eu-west1-a", "ir-thr-w1", "ir-thr-c1", "ir-thr-c2", "ir-thr-at1",
                      "ir-tbz-dc1", "ir-tbz-sh1", "nl-ams-su1"],
    "SERVER_ID": "",                  # found by `init` from the management IP
    "SERVER_NAME": "",
    "IP_TYPE": "ipv4",
    # Firewall (ArvanCloud "security group") given to every NEW public IP. ArvanCloud refuses
    # the request without one ("At least one firewall should be selected").
    # FIREWALL_NAME: the name shown in the panel's Firewall list. FIREWALL_ID overrides it.
    # Both empty -> reuse the firewalls the management IP already has.
    "FIREWALL_NAME": "Default",
    "FIREWALL_ID": "",

    # ---- Management access (never released) -------------------------------
    "MANAGEMENT_IP": "",              # one IP, or several servers: "1.2.3.4, 5.6.7.8"
    "MANAGEMENT_PORT_ID": "",         # filled by `init`
    "MANAGEMENT_IFACE": "",           # filled by `init` (from the VM)
    "MANAGEMENT_GATEWAY": "",         # filled by `init` (from the VM)
    "MANAGEMENT_CIDR": "",            # filled by `init` (from the VM)
    "PROTECT_MGMT_ROUTE": True,       # pin replies from the mgmt IP to its NIC
    "MGMT_TABLE": 2099,
    "MGMT_PRIORITY": 20999,
    "MGMT_WATCHDOG_SEC": 90,
    # How a new IP gets configured inside the VM:
    #   panel -> ArvanCloud does it: it writes the netplan config and the route when an IP
    #            is added, and removes them when it is deleted. While a test IP is attached
    #            the management IP is unusable, so NO ssh is used during a test.
    #   ssh   -> this script configures the NIC over ssh (images where nothing does it).
    "VM_CONFIG_MODE": "panel",
    "NEW_IP_SETTLE_SEC": 20,          # panel mode: wait before the first check of a new IP
    "DOWN_RETRY_WAIT_SEC": 60,        # panel mode: wait before re-checking an IP that looked DOWN
    # panel mode: the panel needs a variable time to configure a new IP. The first check of
    # an IP (from Iran and outside Iran at once) is repeated every CHECK_SPACING_SEC until some
    # node answers; that check then counts as check 1. An IP nobody answers within
    # READY_WAIT_SEC is recorded as DOWN (0 = no waiting: the checks run once).
    # In real runs a working IP answered the first check (about 45 s after it was added) and a
    # dead one never answered in 5+ minutes, so 120 s is enough.
    "READY_WAIT_SEC": 120,
    # wait for Enter when an IP comes out DOWN, so it can be inspected in the panel's console
    # before it is released (--pause-on-down; one server at a time)
    "PAUSE_ON_DOWN": False,
    # panel mode: start the next test IP while ArvanCloud is still removing the previous one
    # (it can take minutes). The removal is confirmed in the background, and the server never
    # holds more than MAX_PUBLIC_IPS_PER_SERVER public IPs. false = wait for each removal.
    "OVERLAP_RELEASE": True,
    "BUSY_RETRY_SEC": 10,             # server busy (e.g. still removing an IP): ask again after this
    "DOWN_PING_CHECK": False,         # panel mode: one extra ping check for an IP that is DOWN
    "MGMT_RETURN_WAIT_SEC": 90,       # panel mode: wait for management to answer after a release
    # ssh mode: a guard loop runs ON THE VM during a test. Every second it restores the
    # management rule/route and the test IP's rule/route, and removes a default route
    # through the test NIC. It stops by itself MGMT_GUARD_LIFE_SEC after the last heartbeat.
    "MGMT_GUARD": True,
    "MGMT_GUARD_LIFE_SEC": 900,
    "SSH_RETRIES": 6,                 # extra attempts when an ssh command cannot connect
    "SSH_RETRY_WAIT_SEC": 8,

    # ---- SSH into the VM ----------------------------------------------------
    "SSH_USER": "hani",
    "SSH_PORT": 22,
    # Path to the PUBLIC key (.pub) of the ssh-agent key to use. ssh then asks
    # the agent for exactly that key (IdentitiesOnly). "" = any agent key.
    "SSH_PUBKEY": "",
    # SSH_KEY: a path (private key, or .pub of an agent key) OR the key itself
    # (a one-line public key, or a private key with \n for line breaks).
    "SSH_KEY": "",
    "SSH_BIN": "ssh",
    "SSH_CONNECT_TIMEOUT": 20,
    # macOS/Linux: one interactive login per server (ssh may ask for a passphrase,
    # a PIN or a touch); every later command reuses that connection for this long.
    "SSH_MASTER_PERSIST_SEC": 1800,
    "SSH_LOGIN_TIMEOUT_SEC": 180,
    "SSH_EXTRA_OPTS": [],             # e.g. ["-o", "ProxyJump=bastion"]
    "SUDO": "sudo -n",                # "" if SSH_USER is root

    # ---- Test run -----------------------------------------------------------
    "ROUNDS": 5,                      # how many test IPs per SERVER in one run
    # How many test IPs IN TOTAL in one run, shared by all servers (0 = use ROUNDS per server).
    # E.g. 5 with 3 servers: the servers take turns until 5 IPs were tested.
    "TOTAL_IPS": 0,
    "CHECKS_PER_IP": 2,               # check-host cycles per test IP
    "ROUND_SPACING_SEC": 0,           # pause between rounds
    "BASELINE_CHECK": False,          # off: the management IP is known good, never judged
    # Several management IPs: test all servers at the same time (panel mode only).
    # False = one server after another.
    "PARALLEL": True,
    # What makes an IP BAD:
    #   Iran only        -> Iran reaches it, but fewer than OUTSIDE_MIN_OK nodes outside Iran do
    #   blocked in Iran  -> nodes outside Iran reach it, but Iran does not
    # GOOD needs both: reachable from Iran AND from outside Iran. 0 turns the Iran-only rule off.
    "OUTSIDE_MIN_OK": 1,
    # Every check runs from these regions (check-host.net node country codes). "iran" is the
    # Iranian group; every other region counts as "outside Iran".
    "PROBE_REGIONS": {"iran": ["ir"],
                      "europe": ["de", "nl", "fr", "gb", "se", "fi", "pl", "ch", "at", "cz", "es", "it", "ro"],
                      "usa": ["us"],
                      "asia": ["sg", "jp", "hk", "in", "kr"],
                      "other": ["au", "br", "za", "ca", "ae", "tr"]},
    "PROBE_PER_REGION": 3,            # nodes per region in each check
    "MAX_PUBLIC_IPS_PER_SERVER": 4,   # Arvan per-server cap

    # ---- Policy routing for the test IP inside the VM ------------------------
    "POLICY_TABLE": 2100,
    "POLICY_PRIORITY": 21000,
    "NIC_APPEAR_TIMEOUT_SEC": 120,
    "PORT_ACTIVE_TIMEOUT_SEC": 180,
    "RELEASE_TIMEOUT_SEC": 600,       # ArvanCloud can take several minutes to remove an IP
    "RELEASE_RETRY_SEC": 60,          # send the release again this often while the IP is still listed
    "ALLOCATION_SETTLE_SEC": 240,     # an unanswered add-public-ip: wait this long for the new port
    "ADD_IP_TIMEOUT_SEC": 120,        # add-public-ip can take over 30 s in some regions
    # add-public-ip answered with a server error (HTTP 5xx) and no new IP appeared within
    # ALLOCATION_SETTLE_SEC: ask again, up to this many requests in all. An IP that a failed
    # request still creates later is found and removed.
    "ADD_IP_ATTEMPTS": 3,
    # after a run whose last add-public-ip was never confirmed: watch this long for an IP it
    # may still create, and remove it
    "LATE_IP_WAIT_SEC": 300,
    "EGRESS_ECHO_URLS": ["https://api.ipify.org", "https://ifconfig.me/ip",
                         "https://icanhazip.com"],

    # ---- Iran reachability (check-host.net) ----------------------------------
    "CHECKHOST_BASE": "https://check-host.net",
    "CHECK_TYPE": "ping+tcp",         # tcp | ping | http, or several joined by "+": a node reaches
                                      # the IP if ANY of them gets an answer (one request per type)
    "CHECK_PORT": 22,                 # sshd listens on every address already
    "CHECK_HTTP_PATH": "/",
    "PROBE_NODES": [],
    "PROBE_NODES_FALLBACK": ["ir1.node.check-host.net", "ir2.node.check-host.net",
                             "ir3.node.check-host.net", "ir4.node.check-host.net",
                             "ir5.node.check-host.net", "ir6.node.check-host.net",
                             "ir7.node.check-host.net"],
    "PROBE_COUNTRY": "ir",
    "PROBE_MAX_NODES": 10,
    "MIN_CONCLUSIVE_NODES": 3,
    "FAIL_RATIO_THRESHOLD": 0.5,
    "CONTROL_NODES": [],
    "CONTROL_NODES_FALLBACK": ["de4.node.check-host.net", "fr2.node.check-host.net",
                               "nl1.node.check-host.net"],
    "CONTROL_MIN_SUCCESS": 1,
    "IRAN_CONTROL_TARGET": "1.1.1.1:443",
    # check-host.net pacing. Its limits are not documented, so both values are cautious:
    #   CHECK_SPACING_SEC          between two checks of the SAME IP
    #   CHECKHOST_MIN_SPACING_SEC  between any two requests, from all servers together; doubled
    #                              (up to CHECKHOST_MAX_SPACING_SEC) each time check-host refuses one
    # One server alone sends one request per CHECK_SPACING_SEC. Servers tested at the same
    # time interleave, up to one request per CHECKHOST_MIN_SPACING_SEC.
    "CHECK_SPACING_SEC": 20,
    "CHECKHOST_MIN_SPACING_SEC": 15,
    "CHECKHOST_MAX_SPACING_SEC": 60,
    "CHECKHOST_RESULT_WAIT_SEC": 30,
    "CHECKHOST_RESULT_POLL_SEC": 3,
    "CHECKHOST_LIMIT_BACKOFF_SEC": 120,
    # check-host.net itself fails now and then (HTTP 5xx, an error page, no answer). That says
    # nothing about the IP, so the script waits for it instead of judging (and using up) IPs:
    # no new IP is taken while it fails, and an IP being tested stays attached and is tested
    # once it answers. Tried again after CHECKHOST_DOWN_RETRY_SEC, doubling up to
    # CHECKHOST_DOWN_RETRY_MAX_SEC; after CHECKHOST_DOWN_MAX_WAIT_SEC the run stops.
    # Who checks a new IP:
    #   globalping  Iran = this computer (ping + TCP from your own Iranian line; NOT through a VPN),
    #               outside Iran = Globalping probes (api.globalping.io, free, no account needed;
    #               GLOBALPING_TOKEN, a free globalping.io token, raises the hourly limit)
    #   checkhost   check-host.net nodes in Iran and outside (the old way)
    "CHECKER": "globalping",
    "GLOBALPING_BASE": "https://api.globalping.io/v1",
    "GLOBALPING_TOKEN": "",
    "GLOBALPING_PER_REGION": 1,       # probes per region outside Iran in each check (free limit: 250 an hour)
    "GLOBALPING_TYPES": "tcp",        # outside checks: tcp (port CHECK_PORT), ping, or ping+tcp
    "GLOBALPING_RESULT_WAIT_SEC": 30,
    "LOCAL_PING_COUNT": 3,
    # macOS: the Iran checks from this computer go out through this network interface, around a
    # VPN (a VPN in TUN mode would otherwise answer them itself). auto = the interface of the
    # default route that is not a VPN tunnel (e.g. en0); "" = no binding (follow the routing table).
    "LOCAL_IFACE": "auto",
    # Before a run: a TCP connection from this computer to this (closed) port of the management IP
    # must NOT succeed. If it does, a VPN / proxy on this computer answers connections itself, and
    # every "Iran" result would be wrong. 0 turns the guard off.
    "LOCAL_GUARD_PORT": 1,
    "CHECKHOST_DOWN_RETRY_SEC": 30,
    "CHECKHOST_DOWN_RETRY_MAX_SEC": 120,
    "CHECKHOST_DOWN_MAX_WAIT_SEC": 1800,

    # ---- HTTP -------------------------------------------------------------------
    "HTTP_TIMEOUT_SEC": 30,
    "HTTP_RETRIES": 3,
    "HTTP_RETRY_BACKOFF_SEC": 2.0,
    "HTTP_USER_AGENT": "%s/%s" % (PROJECT, __version__),
    "LOG_LEVEL": "info",
}

IS_WINDOWS = os.name == "nt"
HOME_DIR = os.path.expanduser(os.environ.get("ABIP_HOME", "~/" + PROJECT))
KEYCHAIN_SERVICE = PROJECT

_SECRET_HINTS = ("key", "token", "secret", "password", "apikey", "authorization")

# ---- shared by every server in one run ---------------------------------------------------------
IO_LOCK = threading.RLock()       # the results files, the log files and the terminal
STOP = threading.Event()          # parallel run: set by the main thread on Ctrl-C
_TL = threading.local()           # per worker thread: .stopping, .shield
PARALLEL_ACTIVE = False           # True while worker threads are running
RULES: Dict[str, Any] = {"OUTSIDE_MIN_OK": 1, "MIN_CONCLUSIVE_NODES": 3}   # used when results are shown


class IpBudget:
    """The number of test IPs left in this run, shared by all servers (TOTAL_IPS)."""

    def __init__(self, total: int) -> None:
        self.total, self.left, self._lock = int(total), int(total), threading.Lock()

    def take(self) -> Optional[int]:
        """Claim one IP; returns its number (1..total), or None when the run has enough."""
        with self._lock:
            if self.left <= 0:
                return None
            self.left -= 1
            return self.total - self.left


IP_BUDGET: Optional[IpBudget] = None   # set by main() when TOTAL_IPS > 0


class StopRequested(BaseException):
    """Raised in a worker thread's sleep when every server was asked to stop (Ctrl-C).
    A BaseException, so the `except AgentError` handlers do not swallow it."""


def nap(seconds: float) -> None:
    """Sleep. In a parallel run a worker wakes early, once, when a stop was requested;
    after that (and while it is releasing an IP) its sleeps are ordinary again."""
    seconds = max(0.0, float(seconds))
    if not PARALLEL_ACTIVE or getattr(_TL, "stopping", False) or getattr(_TL, "shield", 0):
        time.sleep(seconds)
        return
    whole = int(seconds)
    for _ in range(whole):
        if STOP.is_set():
            break
        time.sleep(1.0)
    else:
        if seconds > whole and not STOP.is_set():
            time.sleep(seconds - whole)
    if STOP.is_set():
        _TL.stopping = True
        raise StopRequested()


@contextlib.contextmanager
def shielded() -> Any:
    """Inside this block a stop request does not interrupt sleeps (used while releasing an IP)."""
    _TL.shield = getattr(_TL, "shield", 0) + 1
    try:
        yield
    finally:
        _TL.shield -= 1


def utcnow() -> _dt.datetime:
    return _dt.datetime.now(tz=_dt.timezone.utc)


def iso(ts: Optional[_dt.datetime] = None) -> str:
    return (ts or utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if isinstance(k, str) and k.lower() != "ssh_pubkey"
                    and any(h in k.lower() for h in _SECRET_HINTS) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return re.sub(r"(?i)(apikey|bearer)\s+[A-Za-z0-9\-\._~\+/=]+", r"\1 ***REDACTED***", obj)
    return obj


class AgentError(Exception):
    """A controlled, explained failure."""


class AbortRun(AgentError):
    """Stop the whole run (no more allocations)."""


class TransientError(AgentError):
    pass


class InconclusiveError(TransientError):
    pass


class CheckHostDown(TransientError):
    """check-host.net itself failed (HTTP 5xx, an error page instead of JSON, or no answer).
    Says nothing about the IP being checked."""


# =============================================================================
# Files: config.json, state.json, events.jsonl, checks.jsonl, results.*
# =============================================================================
def _write_json_atomic(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def server_dir(ip: str) -> str:
    return os.path.join(HOME_DIR, "servers", ip)


def config_path(ip: str) -> str:
    """What `init` found for one server (server id, mgmt port, NIC, gateway)."""
    return os.path.join(server_dir(ip), "config.json")


def parse_ip_list(value: Any) -> List[str]:
    items = value if isinstance(value, list) else re.split(r"[,\s;]+", str(value or ""))
    out: List[str] = []
    for x in items:
        x = str(x).strip()
        if not x:
            continue
        if not _is_ipv4(x):
            raise AgentError("management_ip: %r is not an IPv4 address" % x)
        if x not in out:
            out.append(x)
    return out


def _migrate_legacy() -> None:
    """Move a single-server config.json/state.json from v1.0 into servers/<ip>/."""
    old = os.path.join(HOME_DIR, "config.json")
    if not os.path.isfile(old):
        return
    with contextlib.suppress(OSError, ValueError):
        with open(old, encoding="utf-8") as fh:
            ip = json.load(fh).get("MANAGEMENT_IP")
        if ip and not os.path.exists(config_path(ip)):
            os.makedirs(server_dir(ip), exist_ok=True)
            os.replace(old, config_path(ip))
            st = os.path.join(HOME_DIR, "state.json")
            if os.path.isfile(st):
                os.replace(st, os.path.join(server_dir(ip), "state.json"))


# ---- YAML input file ---------------------------------------------------------
# A small parser for the flat YAML used by arvin-agent-badip.yaml (stdlib only):
#   key: value        scalars: "quoted", 'quoted', bare strings, ints, floats,
#                     true/false/yes/no, null/~ or empty
#   key: [a, b]       inline list
#   key:              block list
#     - a
# Comments (#) and blank lines are ignored. Nested mappings are rejected.
YAML_SEARCH = ["arvin-agent-badip.yaml", os.path.join(HOME_DIR, "config.yaml")]


def _yaml_strip_comment(line: str) -> str:
    q = None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _yaml_scalar(v: str, where: str) -> Any:
    v = v.strip()
    if v == "" or v in ("~", "null", "Null", "NULL"):
        return None
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        return [_yaml_scalar(x, where) for x in _yaml_split(inner)] if inner else []
    if v.startswith(("{", "&", "*", "|", ">")):
        raise AgentError("%s: unsupported YAML value %r (keep the file flat)" % (where, v))
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if re.fullmatch(r"[-+]?\d+", v):
        return int(v)
    if re.fullmatch(r"[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?", v):
        return float(v)
    return v


def _yaml_split(s: str) -> List[str]:
    out, cur, q = [], "", None
    for ch in s:
        if q:
            cur += ch
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur += ch
        elif ch == ",":
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x.strip() for x in out]


# These keys may repeat: each `management_ip:` starts a block for one more server.
SERVER_BLOCK_KEYS = ("management_ip", "region", "server_id", "dns_record")
FQDN_RE = r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?"


def parse_simple_yaml(text: str, src: str = "yaml",
                      blocks: Optional[List[Tuple[str, Any, str]]] = None) -> Dict[str, Any]:
    """Flat YAML -> dict. If `blocks` is given, every management_ip / region / server_id line
    is also appended to it as (key, value, where), and those keys may repeat."""
    data: Dict[str, Any] = {}
    list_key: Optional[str] = None
    for n, raw in enumerate(text.splitlines(), 1):
        where = "%s line %d" % (src, n)
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise AgentError("%s: use spaces, not tabs, for indentation" % where)
        line = _yaml_strip_comment(raw)
        if not line.strip() or line.strip() in ("---", "..."):
            continue
        if line.lstrip().startswith("- "):
            if list_key is None or not raw.startswith((" ", "-")):
                raise AgentError("%s: list item without a key above it" % where)
            data[list_key].append(_yaml_scalar(line.lstrip()[2:], where))
            continue
        if line[0] == " ":
            raise AgentError("%s: nested values are not supported (keep the file flat)" % where)
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:(\s+(.*))?$", line)
        if not m:
            raise AgentError("%s: expected 'key: value', got %r" % (where, line))
        key, val = m.group(1), (m.group(3) or "")
        if blocks is not None and key in SERVER_BLOCK_KEYS:
            blocks.append((key, _yaml_scalar(val, where) if val.strip() else None, where))
            if key in data:
                continue                       # repeated in a later server block
        elif key in data:
            raise AgentError("%s: duplicate key %r" % (where, key))
        if val.strip() == "":
            data[key], list_key = [], key       # may become a block list; fixed below
            continue
        data[key], list_key = _yaml_scalar(val, where), None
    # an empty "key:" that never got list items means null
    for k, v in list(data.items()):
        if v == [] and not re.search(r"^%s\s*:\s*\[\s*\]" % re.escape(k), text, re.M):
            data[k] = None
    return data


def find_yaml(explicit: Optional[str]) -> Optional[str]:
    if explicit:
        p = os.path.expanduser(explicit)
        if not os.path.isfile(p):
            raise AgentError("config file %s not found" % p)
        return p
    for p in YAML_SEARCH:
        if os.path.isfile(p):
            return p
    return None


def parse_region_spec(text: str) -> Dict[str, List[str]]:
    """'iran=ir; europe=de,nl; usa=us' -> {'iran': ['ir'], 'europe': ['de', 'nl'], 'usa': ['us']}"""
    out: Dict[str, List[str]] = {}
    for part in str(text).split(";"):
        if not part.strip():
            continue
        if "=" not in part:
            raise AgentError("probe_regions: expected name=codes, got %r" % part.strip())
        name, codes = part.split("=", 1)
        out[name.strip().lower()] = [c.strip().lower() for c in codes.split(",") if c.strip()]
    return out


def server_blocks(blocks: List[Tuple[str, Any, str]]) -> Optional[List[str]]:
    """Repeated management_ip / region / server_id blocks -> `servers:` lines
    ("region, ip, id"). A key that appears again starts the next block. Blocks with no
    management_ip are skipped. Returns None when no key repeats (the single-value form)."""
    counts: Dict[str, int] = {}
    for key, _v, _w in blocks:
        counts[key] = counts.get(key, 0) + 1
    if not any(n > 1 for n in counts.values()):
        return None
    groups: List[Dict[str, Any]] = []
    cur: Dict[str, Any] = {}
    for key, val, where in blocks:
        if key in cur:
            groups.append(cur)
            cur = {}
        cur[key] = (val, where)
    if cur:
        groups.append(cur)
    lines = []
    for g in groups:
        ip, where = g.get("management_ip", (None, ""))
        if not str(ip or "").strip():
            continue                            # a server not filled in yet
        if not _is_ipv4(str(ip).strip()):
            raise AgentError("%s: management_ip %r must be one IPv4 address in a server block"
                             % (where, ip))
        region = str((g.get("region") or ("", ""))[0] or "").strip()
        sid = str((g.get("server_id") or ("", ""))[0] or "").strip()
        dns = str((g.get("dns_record") or ("", ""))[0] or "").strip().lower()
        if dns and not re.fullmatch(FQDN_RE, dns):
            raise AgentError("%s: dns_record %r is not a domain name (e.g. bamdad.example.com)"
                             % (g["dns_record"][1], dns))
        lines.append(", ".join(x for x in (region, str(ip).strip(), sid, dns) if x))
    return lines


def load_yaml_inputs(path: str) -> Dict[str, Any]:
    blocks: List[Tuple[str, Any, str]] = []
    with open(path, encoding="utf-8") as fh:
        raw = parse_simple_yaml(fh.read(), path, blocks)
    from_blocks = server_blocks(blocks)
    if from_blocks is not None:
        for k in SERVER_BLOCK_KEYS:             # the blocks replace the single-value keys
            raw.pop(k, None)
        listed = raw.get("servers") or []
        raw["servers"] = (listed if isinstance(listed, list) else [listed]) + from_blocks
        if not raw["servers"]:
            raw["servers"] = None
    out: Dict[str, Any] = {}
    unknown = []
    for k, v in raw.items():
        K = k.upper()
        if K not in DEFAULTS:
            unknown.append(k)
            continue
        if v is None or (v == "" and K != "SUDO"):
            continue                              # empty -> keep the default / init value
        if K == "SERVERS" and isinstance(v, str):
            v = [v]
        if isinstance(v, list) and K in ("MANAGEMENT_IP", "SERVER_ID"):
            v = ",".join(str(x) for x in v)       # [ip1, ip2] works as well as "ip1, ip2"
        d = DEFAULTS[K]
        if K == "PROBE_REGIONS" and isinstance(v, str):
            out[K] = parse_region_spec(v)
            continue
        if isinstance(d, bool):
            ok = isinstance(v, bool)
        elif isinstance(d, (int, float)):
            ok = isinstance(v, (int, float)) and not isinstance(v, bool)
        elif isinstance(d, list):
            ok = isinstance(v, list)
        else:
            ok = True
            v = str(v)
        if not ok:
            raise AgentError("%s: %s should be %s, got %r" % (path, k, type(d).__name__, v))
        out[K] = v
    if unknown:
        raise AgentError("%s: unknown key(s): %s" % (path, ", ".join(unknown)))
    return out


def load_config(overrides: Optional[Dict[str, Any]] = None,
                yaml_path: Optional[str] = None) -> Dict[str, Any]:
    """Global inputs: DEFAULTS < YAML inputs < CLI flags (MANAGEMENT_IP may list several)."""
    _migrate_legacy()
    cfg = copy.deepcopy(DEFAULTS)
    ypath = find_yaml(yaml_path)
    if ypath:
        cfg.update(load_yaml_inputs(ypath))
    for k, v in (overrides or {}).items():
        if v is not None:
            cfg[k] = v
    cfg["_YAML_PATH"] = ypath or ""
    RULES.update(OUTSIDE_MIN_OK=int(cfg["OUTSIDE_MIN_OK"]), MIN_CONCLUSIVE_NODES=int(cfg["MIN_CONCLUSIVE_NODES"]))
    return cfg


# ArvanCloud datacenter names -> region codes. Names not listed here are searched for by
# init (in the API's region list), and the region it finds is saved for that server.
# (codes as the panel's region menu shows them; older codes such as ir-thr-c1 still work)
REGION_ALIASES = {"bamdad": "ir-thr-ba1",
                  "forough": "ir-thr-fr1", "forogh": "ir-thr-fr1", "forugh": "ir-thr-fr1",
                  "simin": "ir-thr-si1",
                  "shahriar": "ir-tbz-sh1", "shahryar": "ir-tbz-sh1",
                  "qeysar": "ir-southwest1-a", "qaysar": "ir-southwest1-a", "gheysar": "ir-southwest1-a",
                  "goethe": "eu-west1-a", "goethe1": "eu-west1-a"}
REGION_CODE_RE = r"[a-z]{2}-[a-z]{2,}[0-9]*(-[a-z0-9]+)?"
UUID_RE = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def parse_servers(items: Any) -> List[Dict[str, str]]:
    """`servers:` lines -> [{ip, region, name, server_id}]. The parts of a line can come in any
    order, separated by commas or spaces: an IPv4 address, a server UUID, and a datacenter
    name (bamdad, simin, ...) or region code (ir-thr-c1)."""
    out: List[Dict[str, str]] = []
    for raw in (items if isinstance(items, list) else [items]):
        line = str(raw or "").strip()
        if not line:
            continue
        e = {"ip": "", "region": "", "name": "", "server_id": "", "dns_record": ""}
        for tok in re.split(r"[,\s]+", line):
            if not tok:
                continue
            if _is_ipv4(tok):
                e["ip"] = tok
            elif re.fullmatch(FQDN_RE, tok.lower()):
                e["dns_record"] = tok.lower().rstrip(".")
            elif re.fullmatch(UUID_RE, tok):
                e["server_id"] = tok.lower()
            elif re.fullmatch(REGION_CODE_RE, tok.lower()):
                e["region"] = tok.lower()
            elif re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", tok):
                e["name"] = tok.lower()
            else:
                raise AgentError("servers: cannot read %r in line %r (expected a datacenter name, "
                                 "an IPv4 address and optionally a server ID)" % (tok, line))
        if not e["ip"]:
            if e["server_id"]:
                raise AgentError("servers: line %r has a server ID but no management IP" % line)
            continue                       # a datacenter with no server filled in yet: skipped
        if any(x["ip"] == e["ip"] for x in out):
            raise AgentError("servers: %s is listed twice" % e["ip"])
        out.append(e)
    return out


def server_config(base: Dict[str, Any], ip: str, index: int, count: int,
                  entry: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Per-server config: DEFAULTS < saved by `init` < YAML < CLI, with MANAGEMENT_IP = ip."""
    cfg = copy.deepcopy(DEFAULTS)
    p = config_path(ip)
    if os.path.isfile(p):
        with open(p, encoding="utf-8") as fh:
            saved = json.load(fh)
        unknown = [k for k in saved if k not in DEFAULTS]
        if unknown:
            raise AgentError("unknown key(s) in %s: %s" % (p, ", ".join(unknown)))
        cfg.update(saved)
    saved_sid = cfg.get("SERVER_ID") or ""
    saved_region = cfg.get("REGION") if os.path.isfile(p) else ""
    cfg["_SAVED_REQUESTED"] = cfg.get("REGION_REQUESTED") or ""
    for k, v in base.items():
        if k in ("SERVER_ID", "REGION") or v == DEFAULTS.get(k, object()):
            continue
        cfg[k] = v
    # region: one per IP (comma list, same order), or one for all. A region that `init` found
    # and saved for this server wins over a single YAML region, since servers can be in
    # different regions.
    regs = [x.strip() for x in str(base.get("REGION") or "").split(",") if x.strip()]
    if len(regs) > 1:
        if len(regs) != count:
            raise AgentError("region lists %d region(s) for %d management IP(s); give one per IP, "
                             "in the same order, or one for all" % (len(regs), count))
        cfg["REGION"] = regs[index]
    else:
        cfg["REGION"] = saved_region or (regs[0] if regs else DEFAULTS["REGION"])
    cfg["MANAGEMENT_IP"] = ip
    cfg["_YAML_PATH"] = base.get("_YAML_PATH", "")
    if entry is not None:
        # from a `servers:` line. The region asked for (a code, or a datacenter name's code) is
        # used, unless init already looked for the server under that same request and saved
        # the region it actually found it in. A name without a known code: init searches.
        name = entry.get("name") or ""
        cfg["SERVER_NAME"] = cfg.get("SERVER_NAME") or ""
        cfg["_DC_NAME"] = name
        requested = entry.get("region") or REGION_ALIASES.get(name) or ""
        cfg["REGION_REQUESTED"] = requested
        if saved_region and (not requested or cfg.get("_SAVED_REQUESTED") == requested):
            cfg["REGION"] = saved_region
        else:
            cfg["REGION"] = requested or saved_region or DEFAULTS["REGION"]
        cfg["SERVER_ID"] = entry.get("server_id") or saved_sid
        cfg["DNS_RECORD"] = entry.get("dns_record") or ""
        return cfg
    # server_id may be one UUID (single server) or a comma list in the same order as the IPs
    sids = [x.strip() for x in str(base.get("SERVER_ID") or "").split(",") if x.strip()]
    if sids:
        if len(sids) == count:
            cfg["SERVER_ID"] = sids[index]
        elif len(sids) == 1 and count == 1:
            cfg["SERVER_ID"] = sids[0]
        else:
            raise AgentError("server_id lists %d id(s) for %d management IP(s); give one per IP, "
                             "in the same order, or leave it empty" % (len(sids), count))
    else:
        cfg["SERVER_ID"] = saved_sid
    return cfg


class EventLog:
    LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40}

    def __init__(self, cfg: Dict[str, Any], quiet: bool = False, tag: str = ""):
        self.min = self.LEVELS.get(str(cfg.get("LOG_LEVEL", "info")).lower(), 20)
        self.quiet = quiet
        self.tag = tag                 # the management IP, when several servers share the screen
        os.makedirs(HOME_DIR, exist_ok=True)

    def _append(self, fname: str, rec: Dict[str, Any]) -> None:
        with IO_LOCK, contextlib.suppress(OSError):
            with open(os.path.join(HOME_DIR, fname), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(redact(rec), ensure_ascii=False, sort_keys=True) + "\n")

    def event(self, level: str, event: str, **fields: Any) -> None:
        if self.LEVELS.get(level, 20) < self.min:
            return
        rec = {"ts": iso(), "level": level, "event": event}
        if self.tag:
            rec["server"] = self.tag
        rec.update(fields)
        self._append("events.jsonl", rec)
        if not self.quiet:
            mark = {"debug": "·", "info": "•", "warning": "!", "error": "✗"}.get(level, "•")
            extra = " ".join("%s=%s" % (k, json.dumps(redact(v), ensure_ascii=False))
                             for k, v in fields.items())
            who = "[%s] " % self.tag if self.tag else ""
            with IO_LOCK:
                sys.stdout.write("%s %s%s %-24s %s\n" % (time.strftime("%H:%M:%S"), who, mark, event, extra))
                sys.stdout.flush()

    def say(self, text: str) -> None:
        """A plain progress line (tagged with the server when several share the screen)."""
        if self.quiet:
            return
        who = "[%s] " % self.tag if self.tag else ""
        with IO_LOCK:
            for line in text.split("\n"):
                sys.stdout.write((who + line if line.strip() else "") + "\n")
            sys.stdout.flush()

    def check(self, rec: Dict[str, Any]) -> None:
        r = {"ts": iso()}
        if self.tag:
            r["server"] = self.tag
        r.update(rec)
        self._append("checks.jsonl", r)

    def debug(self, e: str, **f: Any) -> None: self.event("debug", e, **f)
    def info(self, e: str, **f: Any) -> None: self.event("info", e, **f)
    def warning(self, e: str, **f: Any) -> None: self.event("warning", e, **f)
    def error(self, e: str, **f: Any) -> None: self.event("error", e, **f)


class State:
    """servers/<ip>/state.json: the allocation that is in flight on that server (if any)."""

    def __init__(self, ip: str) -> None:
        self.path = os.path.join(server_dir(ip), "state.json")
        self.data: Dict[str, Any] = {"pending": None, "runs": 0, "releasing": [], "kept": None}
        self.lock = threading.RLock()
        if os.path.isfile(self.path):
            with open(self.path, encoding="utf-8") as fh:
                self.data.update(json.load(fh))
        self.data.setdefault("releasing", [])

    def save(self) -> None:
        with self.lock:
            _write_json_atomic(self.path, self.data)

    @property
    def releasing(self) -> List[Dict[str, Any]]:
        """Test IPs whose removal was requested but not yet confirmed: [{pend, rec, recorded}]."""
        return self.data["releasing"]

    @property
    def pending(self) -> Optional[Dict[str, Any]]:
        return self.data.get("pending")

    @property
    def kept(self) -> Optional[Dict[str, Any]]:
        """DNS rotation: the IP kept attached because the DNS record points at it."""
        return self.data.get("kept")


RESULT_FIELDS = ["finished_at", "server", "run_id", "round", "ip", "port_id", "verdict", "reason",
                 "checks", "reachable_cycles", "iran_only_cycles", "blocked_cycles", "down_cycles",
                 "inconclusive_cycles", "best_ok_ratio", "egress_ok", "from_mac_tcp", "seen_before",
                 "released", "error", "regions_text", "links", "ready", "ready_from", "ready_after_sec"]


def append_result(rec: Dict[str, Any]) -> None:
    """results.jsonl is the record (append-only). results.csv is rebuilt from it each time,
    so its columns always line up and every row is shown under the current rules."""
    with IO_LOCK:
        os.makedirs(HOME_DIR, exist_ok=True)
        with open(os.path.join(HOME_DIR, "results.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        rewrite_csv()


def rewrite_csv() -> None:
    cpath = os.path.join(HOME_DIR, "results.csv")
    with IO_LOCK, contextlib.suppress(OSError):          # e.g. the file is open in a spreadsheet
        tmp = cpath + ".tmp"
        with open(tmp, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=RESULT_FIELDS, extrasaction="ignore")
            w.writeheader()
            for r in load_results():
                row = dict(r)
                kinds = row_check_kinds(r)
                row["verdict"], row["reason"] = judge_row(r)
                row["checks"] = checks_text(kinds)
                if kinds:
                    row.update(reachable_cycles=kinds.count(REACHABLE), iran_only_cycles=kinds.count(IRAN_ONLY),
                               blocked_cycles=kinds.count(BLOCKED), down_cycles=kinds.count(DOWN),
                               inconclusive_cycles=kinds.count(INCONCLUSIVE))
                row["regions_text"] = regions_text(r.get("regions") or {}) or r.get("regions_text") or ""
                row["links"] = " ".join(r.get("links") or [])
                w.writerow(row)
        os.replace(tmp, cpath)


def load_results() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    p = os.path.join(HOME_DIR, "results.jsonl")
    if os.path.isfile(p):
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                with contextlib.suppress(ValueError):
                    out.append(json.loads(line))
    return out


# =============================================================================
# Secrets: the ArvanCloud API key
# =============================================================================
def _looks_like_path(v: str) -> bool:
    return v.startswith(("~", ".", "/")) or "\\" in v or "/" in v or bool(re.match(r"^[A-Za-z]:", v)) \
        or v.lower().endswith((".txt", ".key", ".pub", ".pem"))


def _clean_api_key(v: str, src: str) -> str:
    v = v.strip()
    if v.lower().startswith("apikey "):
        v = v[7:].strip()
    if not v or not re.fullmatch(r"[\x21-\x7e]+", v):
        raise AgentError("the ArvanCloud API key from %s is empty or contains spaces/odd characters" % src)
    return v


def load_api_key(value: str = "") -> Tuple[Optional[str], str]:
    """api_key from the YAML (the key itself or a file path) -> $ARVAN_API_KEY
    -> <HOME>/api_key -> macOS Keychain."""
    value = (value or "").strip()
    if value:
        p = os.path.expanduser(value)
        if os.path.isfile(p) or _looks_like_path(value):
            if not os.path.isfile(p):
                raise AgentError("api_key looks like a file path but %s does not exist" % p)
            if not IS_WINDOWS and os.stat(p).st_mode & 0o077:
                raise AgentError("refusing %s: permissions are too open (chmod 600)" % p)
            with open(p, encoding="utf-8") as fh:
                return _clean_api_key(fh.read(), p), "file:%s" % p
        return _clean_api_key(value, "the YAML file"), "yaml (value)"
    v = os.environ.get("ARVAN_API_KEY", "").strip()
    if v:
        return _clean_api_key(v, "$ARVAN_API_KEY"), "env:$ARVAN_API_KEY"
    strip = lambda x: _clean_api_key(x, "file")  # noqa: E731
    p = os.path.join(HOME_DIR, "api_key")
    if os.path.isfile(p):
        mode = os.stat(p).st_mode
        if not IS_WINDOWS and mode & 0o077:
            raise AgentError("refusing %s: permissions %o are too open (chmod 600)" % (p, mode & 0o777))
        with open(p, encoding="utf-8") as fh:
            v = fh.read().strip()
        if v:
            return strip(v), "file:%s" % p
    if sys.platform == "darwin":
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            r = subprocess.run(["security", "find-generic-password", "-a", getpass.getuser(),
                                "-s", KEYCHAIN_SERVICE, "-w"],
                               capture_output=True, text=True, timeout=20)
            if r.returncode == 0 and r.stdout.strip():
                return strip(r.stdout), "keychain:%s" % KEYCHAIN_SERVICE
    if IS_WINDOWS:
        return None, ("missing: in PowerShell run  $env:ARVAN_API_KEY = Read-Host -MaskInput 'API key'  "
                      "or set api_key in the YAML file (the key itself or a file path)")
    return None, ("missing: set $ARVAN_API_KEY, write %s (chmod 600), or store it in the "
                  "macOS Keychain (see README)" % p)


# =============================================================================
# HTTP client
# =============================================================================
class HttpResponse:
    def __init__(self, status: int, headers: Dict[str, str], body: bytes, url: str):
        self.status, self.headers, self.body, self.url = status, headers, body, url

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8")) if self.body else None
        except (ValueError, UnicodeDecodeError):
            return None


class AmbiguousRequestError(TransientError):
    """A non-idempotent request failed in a way where it MAY have been applied."""


def _short_url(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return "%s://%s%s" % (p.scheme, p.netloc, p.path)


CA_FALLBACKS = ["/etc/ssl/cert.pem",                       # macOS, FreeBSD, Alpine
                "/etc/ssl/certs/ca-certificates.crt",      # Debian/Ubuntu
                "/etc/pki/tls/certs/ca-bundle.crt"]        # RHEL/Fedora


def make_ssl_context() -> ssl.SSLContext:
    """Verifying TLS context. Python from python.org on macOS ships without root
    certificates ("CERTIFICATE_VERIFY_FAILED ... unable to get local issuer
    certificate"), so when the default store is empty, load the system bundle
    (or certifi if it is installed). Verification is never turned off."""
    ctx = ssl.create_default_context()
    if os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR"):
        return ctx                                 # the user chose a bundle explicitly
    with contextlib.suppress(Exception):
        if ctx.cert_store_stats().get("x509_ca", 0) > 0:
            return ctx
    candidates = list(CA_FALLBACKS)
    with contextlib.suppress(Exception):
        import certifi  # type: ignore
        candidates.insert(0, certifi.where())
    for path in candidates:
        if os.path.isfile(path):
            with contextlib.suppress(ssl.SSLError, OSError):
                ctx.load_verify_locations(cafile=path)
                return ctx
    return ctx


class Http:
    def __init__(self, cfg: Dict[str, Any], log: EventLog, read_only: bool = False):
        self.cfg, self.log, self.read_only = cfg, log, read_only
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=make_ssl_context()))
        self.mutations: List[str] = []
        self._sunset_warned: set = set()

    def request(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                json_body: Any = None, idempotent: Optional[bool] = None,
                retries: Optional[int] = None, timeout: Optional[float] = None,
                raw_body: Optional[bytes] = None) -> HttpResponse:
        method = method.upper()
        mutating = method not in ("GET", "HEAD")
        if mutating and self.read_only:
            raise AgentError("SAFETY: refusing %s %s in dry-run mode" % (method, _short_url(url)))
        if idempotent is None:
            idempotent = not mutating
        hdrs = {"User-Agent": self.cfg["HTTP_USER_AGENT"], "Accept": "application/json"}
        hdrs.update(headers or {})
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        elif raw_body is not None:
            data = raw_body
            hdrs["Content-Type"] = "application/json"
        n = int(self.cfg["HTTP_RETRIES"] if retries is None else retries)
        attempts = 1 + (n if idempotent else 0)
        backoff = float(self.cfg["HTTP_RETRY_BACKOFF_SEC"])
        if mutating:
            self.mutations.append("%s %s" % (method, _short_url(url)))
        for attempt in range(attempts):
            try:
                req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
                with self._opener.open(req, timeout=float(timeout or self.cfg["HTTP_TIMEOUT_SEC"])) as r:
                    status, rh, body = r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
            except urllib.error.HTTPError as exc:
                status = exc.code
                rh = {k.lower(): v for k, v in (exc.headers or {}).items()}
                try:
                    body = exc.read()
                except Exception:  # noqa: BLE001
                    body = b""
            except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError, OSError) as exc:
                if attempt < attempts - 1:
                    nap(backoff * (2 ** attempt))
                    continue
                if mutating and not idempotent:
                    raise AmbiguousRequestError("%s %s failed at network level (%s); it MAY have "
                                                "been applied" % (method, _short_url(url), exc))
                hint = ""
                if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                    hint = (" | fix: run '/Applications/Python 3.x/Install Certificates.command' "
                            "(python.org Python on macOS), or  export SSL_CERT_FILE=/etc/ssl/cert.pem")
                raise TransientError("%s %s network error: %s%s" % (method, _short_url(url), exc, hint))
            for h in ("sunset", "deprecation"):
                if h in rh and h not in self._sunset_warned:
                    self._sunset_warned.add(h)
                    self.log.warning("api_deprecation_header", header=h, value=rh[h])
            if (status >= 500 or status == 429) and attempt < attempts - 1:
                wait = backoff * (2 ** attempt)
                ra = rh.get("retry-after")
                if ra and ra.isdigit():
                    wait = max(wait, min(float(ra), 120.0))
                nap(wait)
                continue
            return HttpResponse(status, rh, body, url)
        raise TransientError("request failed")  # pragma: no cover


# =============================================================================
# ArvanCloud IaaS v1 API (same endpoints as the official CLI / Terraform provider)
# =============================================================================
class ApiError(AgentError):
    def __init__(self, method: str, url: str, status: int, message: str, rid: Optional[str]):
        self.status = status
        self.kind = {401: "unauthenticated", 403: "forbidden", 404: "not_found",
                     420: "quota_exceeded", 429: "rate_limited"}.get(
            status, "server_error" if status >= 500 else "client_error")
        super().__init__("%s %s -> HTTP %d (%s): %s%s" % (
            method, _short_url(url), status, self.kind, message,
            " [X-AR-Request-Id=%s]" % rid if rid else ""))

    @property
    def transient(self) -> bool:
        return self.kind in ("rate_limited", "server_error")


def _api_message(resp: HttpResponse) -> str:
    j = resp.json
    if isinstance(j, dict):
        for k in ("message", "error", "errors", "detail"):
            if j.get(k):
                v = j[k]
                return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)[:500]
    return resp.text[:300]


def _is_ipv4(s: Any) -> bool:
    try:
        return isinstance(ipaddress.ip_address(str(s)), ipaddress.IPv4Address)
    except ValueError:
        return False


def _is_public_ipv4(s: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(s))
        return isinstance(ip, ipaddress.IPv4Address) and ip.is_global
    except ValueError:
        return False


class ArvanAPI:
    def __init__(self, cfg: Dict[str, Any], http: Http, api_key: Optional[str]):
        self.cfg, self.http, self._key = cfg, http, api_key
        self.base = cfg["ARVAN_API_BASE"].rstrip("/")
        self.server_id = cfg.get("SERVER_ID") or ""

    def _headers(self) -> Dict[str, str]:
        if not self._key:
            raise AbortRun("no ArvanCloud API key available")
        return {"Authorization": self.cfg["API_KEY_PREFIX"] + self._key}

    def call(self, method: str, url: str, body: Any = None, idempotent: Optional[bool] = None,
             allow_404: bool = False, empty_body: bool = False) -> Any:
        resp = self.http.request(method, url, headers=self._headers(), json_body=body,
                                 idempotent=idempotent, raw_body=b"" if empty_body else None)
        if 200 <= resp.status < 300:
            j = resp.json
            return j["data"] if isinstance(j, dict) and "data" in j else j
        if resp.status == 404 and allow_404:
            return None
        raise ApiError(method, url, resp.status, _api_message(resp), resp.headers.get("x-ar-request-id"))

    def _r(self, path: str) -> str:
        return "%s/regions/%s%s" % (self.base, self.cfg["REGION"], path)

    def list_servers(self) -> List[Dict[str, Any]]:
        return self.call("GET", self._r("/servers")) or []

    def list_regions(self, hint: str = "") -> List[str]:
        """Region codes: from GET /ecc/v1/details (as the Terraform provider does), else
        KNOWN_REGIONS. Regions whose entry mentions `hint` (a datacenter name) come first."""
        found: List[str] = []
        with contextlib.suppress(AgentError):
            matched: List[str] = []
            for d in self.call("GET", self.base + "/details") or []:
                if not isinstance(d, dict):
                    continue
                text = " ".join(str(v) for v in d.values()).lower()
                for k in ("code", "region"):
                    v = str(d.get(k) or "")
                    if re.fullmatch(REGION_CODE_RE, v) and v not in found:
                        found.append(v)
                        if hint and hint.lower() in text:
                            matched.append(v)
            found = matched + [v for v in found if v not in matched]
        for v in self.cfg.get("KNOWN_REGIONS") or []:
            if v not in found:
                found.append(v)
        return found

    def get_server(self) -> Dict[str, Any]:
        return self.call("GET", self._r("/servers/%s" % self.server_id)) or {}

    def list_networks(self) -> List[Dict[str, Any]]:
        return self.call("GET", self._r("/networks")) or []

    def get_quotas(self) -> Any:
        return self.call("GET", self._r("/quota"))

    # Endpoints (ArvanCloud IaaS API 1.0, https://www.arvancloud.ir/api/iaas/1.0):
    #   POST   /servers/{id}/add-public-ip         {"type": "ipv4", "security_groups": [firewall id]}
    #   DELETE /ports/{port_id}                    "deletes an instance port, this deallocates its
    #                                              public IP address as well" = releases a test IP
    #   GET    /networks                           subnets[].servers[].ips[] = the ports
    # PATCH /networks/{id}/detach takes a NETWORK id and detaches the whole network from the
    # server; it is only a fallback for an API that has no DELETE /ports/{id}.
    def add_public_ip_preview(self) -> Dict[str, Any]:
        return {"method": "POST", "url": self._r("/servers/%s/add-public-ip" % self.server_id),
                "body": None}

    def add_public_ip(self, body: Optional[Dict[str, Any]] = None) -> Any:
        """BILLABLE and NOT idempotent: one request per call. body=None sends an empty body
        (as the Terraform provider does); otherwise the given JSON body is sent."""
        url = self.add_public_ip_preview()["url"]
        resp = self.http.request("POST", url, headers=self._headers(), json_body=body,
                                 idempotent=False, raw_body=None if body is not None else b"",
                                 timeout=float(self.cfg["ADD_IP_TIMEOUT_SEC"]))
        if 200 <= resp.status < 300:
            return resp.json
        raise ApiError("POST", url, resp.status,
                       "%s | raw response: %s" % (_api_message(resp), resp.text[:400]),
                       resp.headers.get("x-ar-request-id"))

    def list_firewalls(self) -> List[Dict[str, Any]]:
        """GET /securities (the panel's Firewall list): [{id, name}]."""
        return self.call("GET", self._r("/securities")) or []

    def firewall_for_new_ip(self) -> List[str]:
        cfg = self.cfg
        if cfg.get("FIREWALL_ID"):
            return [str(cfg["FIREWALL_ID"]).strip()]
        if cfg.get("FIREWALL_NAME"):
            want = str(cfg["FIREWALL_NAME"]).strip().lower()
            fws = self.list_firewalls()
            hit = [f for f in fws if str(f.get("name") or "").strip().lower() == want]
            if not hit:
                raise AbortRun("no firewall named %r in the panel; names available: %s. Set "
                               "firewall_name in the YAML file to one of these"
                               % (cfg["FIREWALL_NAME"], ", ".join(str(f.get("name")) for f in fws) or "none"))
            return [str(hit[0]["id"])]
        return self.server_security_group_ids()

    def server_security_group_ids(self) -> List[str]:
        out = []
        for g in self.get_server().get("security_groups") or []:
            gid = g.get("id") if isinstance(g, dict) else g
            if gid:
                out.append(str(gid))
        return out

    def detach_preview(self, port_id: str) -> Dict[str, Any]:
        return {"method": "DELETE", "url": self._r("/ports/%s" % port_id), "body": None}

    def detach_port(self, port_id: str) -> Any:
        """Release a test IP: DELETE /ports/{port_id}."""
        p = self.detach_preview(port_id)
        return self.call("DELETE", p["url"], idempotent=True)

    def legacy_detach(self, port_id: str) -> Any:
        """Old route (PATCH /networks/{id}/detach), used only if DELETE /ports/{id} is not there."""
        return self.call("PATCH", self._r("/networks/%s/detach" % port_id),
                         body={"server_id": self.server_id}, idempotent=False)

    # ---- CDN DNS (same API key): {CDN_API_BASE}/domains/{zone}/dns-records[/{id}] ----------
    # An A record's value is a list of {"ip", "port", "weight", "country"}.
    DNS_FIELDS = ("type", "name", "value", "ttl", "cloud", "upstream_https", "ip_filter_mode")

    def _dns_url(self, zone: str, rid: str = "") -> str:
        return "%s/domains/%s/dns-records%s" % (self.cfg["CDN_API_BASE"].rstrip("/"), zone,
                                                "/" + rid if rid else "")

    def dns_find_a(self, fqdn: str) -> Tuple[str, str, Optional[Dict[str, Any]]]:
        """fqdn -> (zone, record name, the A record or None). The zone is the longest parent
        domain the CDN account has (bamdad.r-one.ir -> r-one.ir, name "bamdad")."""
        labels = fqdn.lower().rstrip(".").split(".")
        last: Optional[AgentError] = None
        for i in range(0, len(labels) - 1):
            zone, name = ".".join(labels[i:]), ".".join(labels[:i]) or "@"
            try:
                recs = self.call("GET", self._dns_url(zone) + "?" + urllib.parse.urlencode(
                    {"search": "" if name == "@" else name, "per_page": 100})) or []
            except ApiError as exc:
                if exc.status in (400, 404, 422):     # not a domain of this account: try its parent
                    last = exc
                    continue
                raise
            hit = [r for r in recs if isinstance(r, dict) and str(r.get("type") or "").lower() == "a"
                   and str(r.get("name") or "").lower().rstrip(".") in (name, fqdn.lower().rstrip("."))]
            return zone, name, (hit[0] if hit else None)
        raise AbortRun("no CDN domain of this account contains %s (%s); add the domain in the "
                       "panel's CDN section, or check dns_record" % (fqdn, last))

    @staticmethod
    def dns_a_ips(record: Optional[Dict[str, Any]]) -> List[str]:
        vals = (record or {}).get("value") or []
        vals = vals if isinstance(vals, list) else [vals]
        return [str(v.get("ip")) for v in vals if isinstance(v, dict) and v.get("ip")]

    def dns_set_a(self, fqdn: str, ip: str) -> List[str]:
        """Point the A record at `ip` (only that IP), creating it if needed. Returns the IPs it
        had before. Keeps the record's other settings (TTL, CDN proxy on/off, ...)."""
        zone, name, rec = self.dns_find_a(fqdn)
        before = self.dns_a_ips(rec)
        if rec is None:
            body: Dict[str, Any] = {"type": "a", "name": name, "ttl": int(self.cfg["DNS_TTL"]), "cloud": False,
                                    "value": [{"ip": ip, "port": None, "weight": 100, "country": ""}],
                                    "upstream_https": "default",
                                    "ip_filter_mode": {"count": "single", "order": "none", "geo_filter": "none"}}
            self.call("POST", self._dns_url(zone), body=body, idempotent=False)
        else:
            body = {k: rec[k] for k in self.DNS_FIELDS if k in rec}
            vals = rec.get("value") if isinstance(rec.get("value"), list) else []
            first = dict(vals[0]) if vals and isinstance(vals[0], dict) else {}
            first["ip"] = ip
            body["value"] = [first]
            self.call("PUT", self._dns_url(zone, str(rec["id"])), body=body, idempotent=True)
        _z, _n, now = self.dns_find_a(fqdn)
        if self.dns_a_ips(now) != [ip]:
            raise AgentError("the A record of %s shows %s after the update, not %s"
                             % (fqdn, self.dns_a_ips(now) or "nothing", ip))
        return before

    @staticmethod
    def server_ipv4s(server: Dict[str, Any]) -> List[str]:
        out = []
        for _net, addrs in (server.get("addresses") or {}).items():
            for a in addrs or []:
                if _is_ipv4(a.get("addr")):
                    out.append(a["addr"])
        return out

    def ports(self, networks: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        """Every port of THIS server, from the networks listing:
        [{ip, port_id, mac, public, float_ip, version, network_id, network_name, cidr, gateway}]."""
        out: List[Dict[str, Any]] = []
        seen: set = set()
        for n in (networks if networks is not None else self.list_networks()):
            for sn in n.get("subnets") or []:
                for srv in sn.get("servers") or []:
                    if srv.get("id") != self.server_id:
                        continue
                    for x in srv.get("ips") or []:
                        ip = x.get("ip") or x.get("ip_address") or x.get("addr")
                        if not ip:
                            continue
                        key = (x.get("port_id") or x.get("id"), ip)
                        if key in seen:          # the same port is listed under several subnets
                            continue
                        seen.add(key)
                        out.append({"ip": ip,
                                    "port_id": x.get("port_id") or x.get("id"),
                                    "mac": str(x.get("mac_address") or x.get("mac_addr") or "").lower(),
                                    "public": x.get("public") if "public" in x else x.get("is_public"),
                                    "float_ip": bool(x.get("float_ip")),
                                    "version": str(x.get("version") or ""),
                                    "network_id": n.get("id"), "network_name": n.get("name"),
                                    "cidr": sn.get("cidr"), "gateway": sn.get("gateway_ip")})
        return out

    def public_inventory(self) -> List[Dict[str, Any]]:
        """The server's public IPv4 ports (floating IPs are not ports, so they are left out)."""
        inv = []
        for x in self.ports():
            if not _is_ipv4(x["ip"]) or x["float_ip"] or not x["port_id"]:
                continue
            if x["public"] is True or (x["public"] is None and _is_public_ipv4(x["ip"])):
                inv.append(x)
        return inv


# =============================================================================
# check-host.net reachability from Iran (with control nodes outside Iran)
# =============================================================================
# What one check (one check-host request from every region) can say about an IP:
#   REACHABLE  Iran reaches it and so does the world outside Iran
#   IRAN_ONLY  Iran reaches it, the world outside Iran does not   -> bad
#   BLOCKED    the world outside Iran reaches it, Iran does not    -> bad
#   DOWN       nobody reaches it
REACHABLE, BLOCKED, INCONCLUSIVE, DOWN, IRAN_ONLY = "REACHABLE", "BLOCKED", "INCONCLUSIVE", "DOWN", "IRAN_ONLY"


class CheckHostLimit(TransientError):
    pass


CHECK_TYPES = ("tcp", "ping", "http")


def check_types(cfg: Dict[str, Any]) -> List[str]:
    """CHECK_TYPE as a list: "ping+tcp" -> ["ping", "tcp"]."""
    out = [t.strip().lower() for t in re.split(r"[+,\s]+", str(cfg.get("CHECK_TYPE") or "")) if t.strip()]
    bad = [t for t in out if t not in CHECK_TYPES]
    if not out or bad:
        raise AbortRun("CHECK_TYPE must be tcp, ping or http, or several joined by + (e.g. ping+tcp); got %r"
                       % cfg.get("CHECK_TYPE"))
    return list(dict.fromkeys(out))


def checks_a_port(cfg: Dict[str, Any]) -> bool:
    return any(t in ("tcp", "http") for t in check_types(cfg))


def merge_node_results(parts: List[Tuple[str, str, str]]) -> Tuple[str, str]:
    """One node's results for several check types [(type, v, detail)] -> (v, detail):
    ok if ANY type got an answer, fail if none did and at least one failed, else unknown."""
    vs = [v for _t, v, _d in parts]
    v = "ok" if "ok" in vs else "fail" if "fail" in vs else "unknown"
    return v, "; ".join("%s: %s" % (t, d) for t, _v, d in parts)


def classify_node_result(ctype: str, value: Any) -> Tuple[str, str]:
    """One node's raw check-host result -> ('ok'|'fail'|'unknown', detail)."""
    if value is None:
        return "unknown", "pending/no result"
    try:
        if ctype == "tcp":
            if not isinstance(value, list) or not value or value[0] is None:
                return "unknown", "no data"
            first = value[0]
            if isinstance(first, dict) and "error" in first:
                return "fail", str(first.get("error"))
            if isinstance(first, dict) and ("time" in first or "address" in first):
                return "ok", "connected in %ss" % first.get("time")
            return "unknown", "unparsed"
        if ctype == "ping":
            if not isinstance(value, list) or not value:
                return "unknown", "no data"
            pings = value[0]
            if not isinstance(pings, list) or not pings or pings[0] is None:
                return "unknown", "no data"
            oks = [p for p in pings if isinstance(p, list) and p and p[0] == "OK"]
            return ("ok", "%d/%d replies" % (len(oks), len(pings))) if oks else \
                   ("fail", "0/%d replies" % len(pings))
        if ctype == "http":
            if not isinstance(value, list) or not value or not isinstance(value[0], list):
                return "unknown", "no data"
            r = value[0]
            code = r[3] if len(r) > 3 else None
            if code not in (None, "", 0):
                return "ok", "HTTP %s" % code
            return ("ok" if (r[0] if r else 0) == 1 else "fail"), str(r[2] if len(r) > 2 else "")
    except (TypeError, IndexError, KeyError) as exc:
        return "unknown", "parse error: %s" % exc
    return "unknown", "unsupported check type"


def _answer_text(resp: HttpResponse) -> str:
    """A short description of an answer that is not the expected JSON: "HTTP 500 (<page title>)"
    for an error page, else the start of the body."""
    text = resp.text or ""
    if "<html" in text.lower():
        parts = []
        for tag in ("title", "h1"):
            m = re.search(r"<%s[^>]*>(.*?)</%s>" % (tag, tag), text, re.I | re.S)
            t = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", m.group(1)))).strip() if m else ""
            if t and t not in parts:
                parts.append(t)
        what = ": ".join(parts)[:120] or "an error page"
    else:
        what = re.sub(r"\s+", " ", text).strip()[:120]
    return "HTTP %s%s" % (resp.status, " (%s)" % what if what else "")


def _net_error(exc: Exception) -> str:
    """A network error from Http.request -> "no answer (The read operation timed out)"."""
    return "no answer (%s)" % str(exc).split("network error: ", 1)[-1].split(" | ", 1)[0]


class CheckHost:
    # Shared by every server in a run: check-host.net sees one client, so submissions from
    # all servers are paced together (one per CHECKHOST_MIN_SPACING_SEC).
    last_submit = 0.0
    spacing: Optional[float] = None    # current pacing; starts at CHECKHOST_MIN_SPACING_SEC
    down_since: Optional[float] = None  # the checker has been failing since (all servers)
    NAME, SITE = "check-host.net", "https://check-host.net"
    _lock = threading.Lock()
    PREFERRED_CONTROL_COUNTRIES = ("de", "nl", "fi", "fr", "se", "gb", "pl", "ch", "at", "cz")

    def __init__(self, cfg: Dict[str, Any], http: Http, log: EventLog):
        self.cfg, self.http, self.log = cfg, http, log
        self.base = cfg["CHECKHOST_BASE"].rstrip("/")
        self._nodes: Optional[Dict[str, Any]] = None
        self.last_own_submit = 0.0     # this server's latest request (CHECK_SPACING_SEC)
        self.waited = 0.0              # seconds this server spent waiting for check-host.net
        self._retry: Optional[float] = None   # set while check-host.net is failing

    def nodes(self) -> Dict[str, Any]:
        if self._nodes is None:
            resp = self.http.request("GET", self.base + "/nodes/hosts", retries=1)
            j = resp.json if resp.status == 200 else None
            if not isinstance(j, dict) or not isinstance(j.get("nodes"), dict):
                raise TransientError("check-host /nodes/hosts unavailable (HTTP %s)" % resp.status)
            self._nodes = j["nodes"]
        return self._nodes

    def probe_nodes(self) -> List[str]:
        if self.cfg["PROBE_NODES"]:
            return list(self.cfg["PROBE_NODES"])
        try:
            cc = str(self.cfg["PROBE_COUNTRY"]).lower()
            found = sorted(n for n, m in self.nodes().items()
                           if str((m.get("location") or [""])[0]).lower() == cc)
            if found:
                return found[: int(self.cfg["PROBE_MAX_NODES"])]
        except TransientError as exc:
            self.log.warning("checkhost_nodes_unavailable", error=str(exc))
        return list(self.cfg["PROBE_NODES_FALLBACK"])

    def region_nodes(self, codes: List[str], per: int) -> List[str]:
        """Up to `per` check-host nodes in each of the given country codes."""
        try:
            nodes = self.nodes()
        except TransientError as exc:
            self.log.warning("checkhost_nodes_unavailable", error=str(exc))
            return []
        out: List[str] = []
        for cc in codes:
            found = sorted(n for n, m in nodes.items()
                           if str((m.get("location") or [""])[0]).lower() == cc.lower())
            out += found[:per]
        return out

    def control_nodes(self) -> List[str]:
        if self.cfg["CONTROL_NODES"]:
            return list(self.cfg["CONTROL_NODES"])
        with contextlib.suppress(TransientError):
            nodes, picked = self.nodes(), []
            for cc in self.PREFERRED_CONTROL_COUNTRIES:
                for n in sorted(nodes):
                    if str((nodes[n].get("location") or [""])[0]).lower() == cc:
                        picked.append(n)
                        break
                if len(picked) >= 3:
                    break
            if picked:
                return picked
        return list(self.cfg["CONTROL_NODES_FALLBACK"])

    def _get(self, url: str) -> HttpResponse:
        """One paced request to check-host.net. CheckHostDown when it does not answer."""
        with CheckHost._lock:                               # servers take turns
            if CheckHost.spacing is None:
                CheckHost.spacing = float(self.cfg["CHECKHOST_MIN_SPACING_SEC"])
            wait = CheckHost.last_submit + CheckHost.spacing - time.time()
            if wait > 0:
                self.log.debug("checkhost_pacing", sleep_sec=int(wait))
                nap(wait)
            CheckHost.last_submit = self.last_own_submit = time.time()
            try:
                return self.http.request("GET", url, retries=0)
            except TransientError as exc:
                raise CheckHostDown(_net_error(exc))

    def submit(self, ctype: str, host: str, nodes: List[str]) -> Tuple[str, Dict[str, Any], str]:
        q = [("host", host)] + [("node", n) for n in nodes]
        resp = self._get("%s/check-%s?%s" % (self.base, ctype, urllib.parse.urlencode(q)))
        j = resp.json
        if resp.status == 429 or (isinstance(j, dict) and j.get("error") == "limit_exceeded"):
            raise CheckHostLimit("check-host.net rate limit")
        if resp.status >= 500 or not isinstance(j, dict):
            raise CheckHostDown(_answer_text(resp))
        if resp.status != 200 or not j.get("ok"):
            raise InconclusiveError("check-host.net refused the check: HTTP %s %s"
                                    % (resp.status, json.dumps(j)[:200]))
        return str(j["request_id"]), dict(j.get("nodes") or {}), str(j.get("permanent_link") or "")

    def results(self, rid: str, nodes: List[str]) -> Dict[str, Any]:
        deadline = time.time() + float(self.cfg["CHECKHOST_RESULT_WAIT_SEC"])
        last: Optional[Dict[str, Any]] = None
        error = ""
        while True:
            nap(float(self.cfg["CHECKHOST_RESULT_POLL_SEC"]))
            try:
                resp = self.http.request("GET", "%s/check-result/%s" % (self.base, rid), retries=1)
                if resp.status == 200 and isinstance(resp.json, dict):
                    last = resp.json
                    if all(last.get(n) is not None for n in nodes):
                        return last
                else:
                    error = _answer_text(resp)
            except TransientError as exc:
                error = _net_error(exc)
            if time.time() >= deadline:
                if last is None and error:              # not one answer: check-host.net is failing
                    raise CheckHostDown("%s, asked for the results" % error)
                return last or {}

    def run(self, ctype: str, host: str, nodes: List[str],
            note: str = "the IP stays attached and is checked as soon as check-host.net answers again"
            ) -> Tuple[Dict[str, Any], List[str], str]:
        limited = False
        while True:
            t0 = time.time()
            try:
                rid, accepted, link = self.submit(ctype, host, nodes)
                acc = [n for n in nodes if n in accepted] or list(accepted.keys())
                out = self.results(rid, acc), acc, link
                self._back()
                return out
            except CheckHostDown as exc:
                self.waited += time.time() - t0
                self._wait_out(exc, host, note)
            except CheckHostLimit:
                self._back()
                if limited:
                    raise InconclusiveError("check-host.net rate limit persisted")
                limited = True
                backoff = float(self.cfg["CHECKHOST_LIMIT_BACKOFF_SEC"])
                self.log.warning("checkhost_limit_backoff", sleep_sec=backoff)
                with CheckHost._lock:                       # every server backs off, not only this one
                    cur = CheckHost.spacing or float(self.cfg["CHECKHOST_MIN_SPACING_SEC"])
                    CheckHost.spacing = min(max(cur * 2, 1.0),
                                            max(cur, float(self.cfg["CHECKHOST_MAX_SPACING_SEC"])))
                    self.log.warning("checkhost_slower", spacing_sec=int(CheckHost.spacing))
                    CheckHost.last_submit = max(CheckHost.last_submit,
                                                time.time() + backoff - CheckHost.spacing)

    def ensure_up(self, ctype: str, host: str, nodes: List[str], note: str) -> None:
        """Send one check (its result is not needed) and wait while check-host.net fails."""
        while True:
            t0 = time.time()
            try:
                self.submit(ctype, host, nodes)
            except CheckHostDown as exc:
                self.waited += time.time() - t0
                self._wait_out(exc, host, note)
                continue
            except (CheckHostLimit, InconclusiveError):
                pass                                        # it answered: it is up
            self._back()
            return

    def _diagnose(self, host: str) -> str:
        """One check WITHOUT a node list: is check-host.net down, or does it fail on our nodes?"""
        q = urllib.parse.urlencode([("host", host), ("max_nodes", "3")])
        try:
            resp = self._get("%s/check-ping?%s" % (self.base, q))
        except CheckHostDown as exc:
            return "a check without a node list fails too (%s): check-host.net itself is down" % exc
        j = resp.json
        if resp.status == 200 and isinstance(j, dict) and j.get("ok"):
            return ("a check WITHOUT a node list works, so check-host.net fails on one of the nodes "
                    "this script asks for; set probe_nodes / probe_regions in the YAML to avoid it")
        return ("a check without a node list fails too (%s): check-host.net itself is down, or it "
                "refuses this computer's IP" % _answer_text(resp))

    def _wait_out(self, exc: CheckHostDown, host: str, note: str) -> None:
        """check-host.net failed: wait, so the caller can try again. AbortRun once it has been
        failing for CHECKHOST_DOWN_MAX_WAIT_SEC (counted for all servers together)."""
        cfg, now = self.cfg, time.time()
        limit = float(cfg["CHECKHOST_DOWN_MAX_WAIT_SEC"])
        with CheckHost._lock:
            if CheckHost.down_since is None:
                CheckHost.down_since = now
            down = now - CheckHost.down_since
        if self._retry is None:                             # the start of an outage, for this server
            self._retry = float(cfg["CHECKHOST_DOWN_RETRY_SEC"])
            self.log.warning("checkhost_down", error=str(exc), why=self._diagnose(host),
                             note="this is %s failing, not the IP; %s" % (self.NAME, note))
        if down >= limit:
            raise AbortRun("%s has not worked for %d min (last answer: %s); stopped so that no more IPs "
                           "are used. Run again once %s works" % (self.NAME, down // 60, exc, self.SITE))
        wait = max(1.0, min(self._retry, limit - down))
        self.log.say("  %s has been failing for %s (%s); trying again in %ds (gives up after "
                     "%d min) ..." % (self.NAME, "%dm%02ds" % divmod(int(down), 60) if down >= 60 else "%ds" % down,
                                      exc, int(wait), int(limit) // 60))
        nap(wait)
        self.waited += wait
        self._retry = min(self._retry * 2, float(cfg["CHECKHOST_DOWN_RETRY_MAX_SEC"]))

    def _back(self) -> None:
        """check-host.net answered: the outage (if any) is over."""
        with CheckHost._lock:
            since, CheckHost.down_since = CheckHost.down_since, None
        if self._retry is not None:
            self._retry = None
            self.log.info("checkhost_back", checker=self.NAME,
                          down_for_sec=int(time.time() - since) if since else 0)


class Reachability:
    """One cycle = one check-host request from Iranian + control nodes."""

    def __init__(self, cfg: Dict[str, Any], ch: CheckHost, log: EventLog):
        self.cfg, self.ch, self.log = cfg, ch, log

    def target(self, ip: str, t: Optional[str] = None) -> str:
        t, port = t or check_types(self.cfg)[0], int(self.cfg["CHECK_PORT"])
        if t == "tcp":
            return "%s:%d" % (ip, port)
        if t == "http":
            return "%s://%s:%d%s" % ("https" if port == 443 else "http", ip, port, self.cfg["CHECK_HTTP_PATH"])
        return ip

    def preflight(self, ip: str) -> None:
        """Before a new IP is taken: make sure check-host.net takes checks (it fails now and
        then). One check of `ip` is sent; while check-host.net fails, wait."""
        probes, others, _r = self.nodes()
        t = check_types(self.cfg)[0]
        self.ch.ensure_up(t, self.target(ip, t), probes + others,
                          "no new IP is taken until it answers again")

    def nodes(self) -> Tuple[List[str], List[str], Dict[str, str]]:
        """(Iranian nodes, nodes outside Iran, node -> region)."""
        probes = self.ch.probe_nodes()                       # the Iranian group
        region_of: Dict[str, str] = {n: "iran" for n in probes}
        per = int(self.cfg["PROBE_PER_REGION"])
        for name, codes in (self.cfg.get("PROBE_REGIONS") or {}).items():
            if name == "iran":
                continue
            for n in self.ch.region_nodes(list(codes), per):
                region_of.setdefault(n, name)
        others = [n for n, r in region_of.items() if r != "iran"]
        if not others:                                       # no regional nodes: old control set
            for n in self.ch.control_nodes():
                if n not in probes:
                    region_of[n] = "control"
                    others.append(n)
        return probes, others, region_of

    def cycle(self, ip: str, purpose: str) -> Dict[str, Any]:
        types = check_types(self.cfg)
        ctype = "+".join(types)
        probes, others, region_of = self.nodes()
        # one check-host request per type; a node reaches the IP if any type got an answer
        results: Dict[str, List[Tuple[str, str, str]]] = {}
        links: List[str] = []
        for t in types:
            raw, accepted, lk = self.ch.run(t, self.target(ip, t), probes + others)
            links.append(lk)
            for n in accepted:
                v, d = classify_node_result(t, raw.get(n))
                results.setdefault(n, []).append((t, v, d))
        link = " ".join(x for x in links if x)
        per_node = {}
        for n, parts in results.items():
            v, d = merge_node_results(parts)
            per_node[n] = {"v": v, "d": d, "probe": n in probes, "region": region_of.get(n, "?")}
        by_region: Dict[str, Dict[str, int]] = {}
        for x in per_node.values():
            b = by_region.setdefault(x["region"], {"ok": 0, "fail": 0, "unknown": 0})
            b["ok" if x["v"] == "ok" else "fail" if x["v"] == "fail" else "unknown"] += 1
        ir = {k: x for k, x in per_node.items() if x["probe"]}
        ctl = {k: x for k, x in per_node.items() if not x["probe"]}
        ok = [n for n, x in ir.items() if x["v"] == "ok"]
        fail = [n for n, x in ir.items() if x["v"] == "fail"]
        unknown = [n for n in probes if n not in ok and n not in fail]
        ctl_ok = sum(1 for x in ctl.values() if x["v"] == "ok")
        ctl_concl = sum(1 for x in ctl.values() if x["v"] in ("ok", "fail"))
        res: Dict[str, Any] = {"purpose": purpose, "ip": ip, "type": ctype,
                               "target": " ".join(self.target(ip, t) for t in types),
                               "link": link, "ok": len(ok), "fail": len(fail), "unknown": len(unknown),
                               "control_ok": ctl_ok, "outside_ok": ctl_ok, "outside_fail": ctl_concl - ctl_ok,
                               "nodes": per_node, "by_region": by_region}
        min_c, thr = int(self.cfg["MIN_CONCLUSIVE_NODES"]), float(self.cfg["FAIL_RATIO_THRESHOLD"])
        need_out = int(self.cfg["OUTSIDE_MIN_OK"])

        def finish(verdict: str, why: str) -> Dict[str, Any]:
            concl = res["ok"] + res["fail"]
            res.update(verdict=verdict, why=why, ok_ratio=round(res["ok"] / concl, 3) if concl else None)
            self.log.check(res)
            self.log.event("info" if verdict == REACHABLE else "warning", "reachability_cycle",
                           purpose=purpose, ip=ip, verdict=verdict,
                           iran="%d/%d" % (res["ok"], concl), outside="%d/%d" % (ctl_ok, ctl_concl),
                           why=why, link=link)
            return res

        def iran_reaches_it(how: str) -> Dict[str, Any]:
            """Iran reaches the IP. That is only good if the world outside Iran reaches it too."""
            if need_out <= 0 or ctl_ok >= need_out:
                return finish(REACHABLE, "%s and %d/%d nodes outside Iran" % (how, ctl_ok, ctl_concl))
            if ctl_concl < min_c:
                return finish(INCONCLUSIVE, "%s, but only %d node(s) outside Iran gave an answer"
                              % (how, ctl_concl))
            return finish(IRAN_ONLY, "%s, but %d of %d nodes outside Iran did (Iran-only IP)"
                          % (how, ctl_ok, ctl_concl))

        if len(ok) + len(fail) < min_c:
            return finish(INCONCLUSIVE, "only %d conclusive Iranian nodes (< %d)" % (len(ok) + len(fail), min_c))
        if len(fail) / float(len(ok) + len(fail)) <= thr:
            return iran_reaches_it("%d/%d Iranian nodes reached it" % (len(ok), len(ok) + len(fail)))
        if ctl_ok < int(self.cfg["CONTROL_MIN_SUCCESS"]):
            if ctl_concl == 0:
                return finish(INCONCLUSIVE, "Iran failed but no control node answered")
            return finish(DOWN, "unreachable from outside Iran too (OS config, firewall or "
                                "security group problem, not an Iran block)")
        guard = str(self.cfg.get("IRAN_CONTROL_TARGET") or "").strip()
        if guard:
            graw, _gacc, glink = self.ch.run("tcp", guard, fail)
            healthy = [n for n in fail if classify_node_result("tcp", graw.get(n))[0] == "ok"]
            res["probe_guard"] = {"target": guard, "link": glink, "healthy_failing_nodes": healthy}
            dropped = [n for n in fail if n not in healthy]
            for n in dropped:
                per_node[n]["d"] += " (ignored: node cannot reach control target)"
            fail = healthy
            res["fail"], res["unknown"] = len(fail), len(unknown) + len(dropped)
            if len(ok) + len(fail) < min_c:
                return finish(INCONCLUSIVE, "Iranian probe nodes look unhealthy (cannot reach %s)" % guard)
            if len(fail) / float(len(ok) + len(fail)) <= thr:
                return iran_reaches_it("after probe-health filtering %d/%d Iranian nodes reached it"
                                       % (len(ok), len(ok) + len(fail)))
        return finish(BLOCKED, "%d/%d Iranian nodes failed while %d node(s) outside Iran reached it "
                               "(blocked in Iran)" % (len(fail), len(ok) + len(fail), ctl_ok))


CONTINENT_OF = {c: "EU" for c in "de nl fr gb se fi pl ch at cz es it ro be dk no ie pt hu bg gr ua lt lv ee".split()}
CONTINENT_OF.update({c: "AS" for c in "sg jp hk in kr tw id my th vn ae tr il sa kz pk ph".split()})
CONTINENT_OF.update({"us": "NA", "ca": "NA", "mx": "NA", "br": "SA", "ar": "SA", "cl": "SA",
                     "za": "AF", "ng": "AF", "ke": "AF", "eg": "AF", "au": "OC", "nz": "OC"})


class Globalping(CheckHost):
    """Outside-Iran checks through the Globalping API (probes run by volunteers worldwide).
    Same outage handling as CheckHost: HTTP 5xx / no answer -> wait, the IP stays attached."""
    NAME, SITE = "Globalping", "https://api.globalping.io"
    _post_lock = threading.Lock()
    last_post = 0.0

    def __init__(self, cfg: Dict[str, Any], http: Http, log: EventLog):
        super().__init__(cfg, Http(cfg, log), log)      # own Http: its POSTs are not cloud changes
        self.base = str(cfg["GLOBALPING_BASE"]).rstrip("/")
        tok = str(cfg.get("GLOBALPING_TOKEN") or os.environ.get("GLOBALPING_TOKEN") or "").strip()
        self.headers = {"Authorization": "Bearer " + tok} if tok else {}

    def probe_nodes(self) -> List[str]:
        return ["this computer"]

    def _diagnose(self, host: str) -> str:
        return "the Globalping API does not answer, or answers with an error"

    def _req(self, method: str, url: str, body: Any = None) -> HttpResponse:
        try:
            return self.http.request(method, url, headers=self.headers, json_body=body,
                                     idempotent=True, retries=0)
        except TransientError as exc:
            raise CheckHostDown(_net_error(exc))

    def locations(self, by_cc: bool = True) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        """Globalping locations for the regions outside Iran, and country/continent -> region."""
        per, locs, region_of = int(self.cfg["GLOBALPING_PER_REGION"]), [], {}
        for name, codes in (self.cfg.get("PROBE_REGIONS") or {}).items():
            codes = [c.lower() for c in codes if c.lower() != "ir"]
            if name == "iran" or not codes:
                continue
            if by_cc and len(codes) == 1:
                locs.append({"country": codes[0].upper(), "limit": per})
                region_of[codes[0].upper()] = name
            else:
                conts = sorted({CONTINENT_OF.get(c, "") for c in codes} - {""})
                for ct in conts[:1]:
                    locs.append({"continent": ct, "limit": per})
                    region_of[ct] = name
                for c in codes:
                    region_of.setdefault(c.upper(), name)
        return locs, region_of

    def measure(self, kind: str, ip: str, locs: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], str]:
        """One measurement (kind ping or tcp) -> (results, link). Waits out outages and limits."""
        opts: Dict[str, Any] = {"packets": 3}
        if kind == "tcp":
            opts.update(protocol="TCP", port=int(self.cfg["CHECK_PORT"]))
        body = {"type": "ping", "target": ip, "locations": locs, "measurementOptions": opts}
        while True:
            t0 = time.time()
            try:
                with Globalping._post_lock:                 # servers take turns, 2 s apart
                    nap(Globalping.last_post + 2.0 - time.time())
                    Globalping.last_post = self.last_own_submit = time.time()
                    resp = self._req("POST", self.base + "/measurements", body)
                if resp.status == 429:
                    reset = str((resp.headers or {}).get("x-ratelimit-reset") or "60")
                    wait = min(3600.0, max(10.0, float(reset) if reset.isdigit() else 60.0))
                    self.log.warning("globalping_limit", wait_sec=int(wait),
                                     note="the free hourly limit is used up; set globalping_token "
                                          "(free at globalping.io) for a higher one")
                    nap(wait)
                    self.waited += wait
                    continue
                j = resp.json
                if resp.status == 422 and isinstance(j, dict) and "no_probes" in json.dumps(j) \
                        and any("country" in x for x in locs):
                    locs = body["locations"] = self.locations(by_cc=False)[0]   # no probe in a country
                    continue
                if resp.status >= 500 or not isinstance(j, dict):
                    raise CheckHostDown(_answer_text(resp))
                if resp.status not in (200, 201, 202) or not j.get("id"):
                    raise InconclusiveError("Globalping refused the check: HTTP %s %s"
                                            % (resp.status, json.dumps(j)[:200]))
                mid = str(j["id"])
                link = "%s/measurements/%s" % (self.base, mid)
                deadline = time.time() + float(self.cfg["GLOBALPING_RESULT_WAIT_SEC"])
                res: Dict[str, Any] = {}
                while True:
                    nap(1.0)
                    r = self._req("GET", link)
                    if r.status == 200 and isinstance(r.json, dict):
                        res = r.json
                        if res.get("status") != "in-progress":
                            break
                    if time.time() >= deadline:
                        break
                self._back()
                return list(res.get("results") or []), link
            except CheckHostDown as exc:
                self.waited += time.time() - t0
                self._wait_out(exc, ip, "the IP stays attached and is checked as soon as Globalping answers")

    def ensure_up(self, ctype: str, host: str, nodes: List[str], note: str) -> None:
        while True:
            t0 = time.time()
            try:
                r = self._req("GET", self.base + "/probes")
                if r.status >= 500 or not isinstance(r.json, list):
                    raise CheckHostDown(_answer_text(r))
                self._back()
                return
            except CheckHostDown as exc:
                self.waited += time.time() - t0
                self._wait_out(exc, host, note)


def probe_result_ok(item: Dict[str, Any]) -> str:
    """One Globalping probe result -> ok / fail / unknown."""
    r = item.get("result") or {}
    if r.get("status") not in ("finished", "failed"):
        return "unknown"
    rcv = (r.get("stats") or {}).get("rcv")
    if isinstance(rcv, (int, float)):
        return "ok" if rcv > 0 else "fail"
    return "fail" if r.get("status") == "failed" else "unknown"


_IFACE_CACHE: Dict[str, str] = {}
_TUNNEL_PREFIXES = ("utun", "ipsec", "ppp", "tun", "tap", "wg", "gif", "stf", "lo")


def local_iface(setting: Any) -> str:
    """The interface the local checks are bound to ("" = none). macOS only."""
    want = str(setting if setting is not None else "auto").strip()
    if sys.platform != "darwin" or not want:
        return ""
    if want.lower() != "auto":
        return want
    if "auto" not in _IFACE_CACHE:
        found = ""
        try:
            out = subprocess.run(["netstat", "-rn", "-f", "inet"], capture_output=True, text=True,
                                 timeout=10).stdout
            for line in out.splitlines():
                f = line.split()
                if len(f) >= 4 and f[0] == "default" and not f[-1].startswith(_TUNNEL_PREFIXES) \
                        and not f[1].startswith("link#"):
                    found = f[-1]
                    break
        except (OSError, subprocess.SubprocessError):
            pass
        _IFACE_CACHE["auto"] = found
    return _IFACE_CACHE["auto"]


def _bound_connect(ip: str, port: int, iface: str, timeout: float) -> None:
    """TCP connect from this computer, out through `iface` when given (macOS IP_BOUND_IF)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if iface:
            s.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(iface))   # IP_BOUND_IF
        s.settimeout(timeout)
        s.connect((ip, port))
    finally:
        s.close()


def local_reach(ip: str, port: int, kinds: List[str], count: int = 3, iface: str = "") -> Tuple[str, str]:
    """From this computer: ping and/or a TCP connect. Only a completed connection counts: a
    refusal may be a reset injected by a filter on the way. -> (ok|fail, detail)"""
    parts = []
    if "ping" in kinds:
        if IS_WINDOWS:
            cmd = ["ping", "-n", str(count), "-w", "2000", ip]
        elif sys.platform == "darwin":
            cmd = ["ping", "-c", str(count), "-t", str(count * 2 + 2)] + (["-b", iface] if iface else []) + [ip]
        else:
            cmd = ["ping", "-c", str(count), "-w", str(count * 2 + 2), ip]
        try:
            ok = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=count * 3 + 5).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        parts.append(("ping", ok))
    if "tcp" in kinds:
        try:
            _bound_connect(ip, port, iface, 5.0)
            ok = True
        except OSError:
            ok = False
        parts.append(("tcp %d" % port, ok))
    good = any(ok for _k, ok in parts)
    return ("ok" if good else "fail"), ", ".join("%s %s" % (k, "ok" if ok else "no answer") for k, ok in parts)


def local_path_intercepted(ip: str, port: int, iface: str = "") -> bool:
    """True when a TCP connection to a closed port of `ip` succeeds: something on this computer
    (a VPN in TUN mode, a transparent proxy) accepts connections instead of the real host."""
    try:
        _bound_connect(ip, port, iface, 5.0)
        return True
    except OSError:
        return False


class GlobalpingReach(Reachability):
    """Iran = this computer; outside Iran = Globalping probes. Same result format and verdicts."""
    guard_ok = False

    def preflight(self, ip: str) -> None:
        port = int(self.cfg.get("LOCAL_GUARD_PORT") or 0)
        iface = local_iface(self.cfg.get("LOCAL_IFACE"))
        if port and not self.guard_ok:
            if iface:
                self.log.info("local_checks_via", iface=iface,
                              note="the Iran checks from this computer go out through %s, around any VPN" % iface)
            if local_path_intercepted(ip, port, iface):
                raise AbortRun(
                    "a VPN or proxy on this computer answers connections itself (a TCP connection to "
                    "the closed port %s:%d succeeded), so the Iran check from this computer would be "
                    "wrong. Turn the VPN off, or let it send Iranian addresses direct (e.g. a "
                    "geoip:ir -> direct rule), and run again. No IP was taken." % (ip, port))
            GlobalpingReach.guard_ok = True
        self.ch.ensure_up("ping", ip, [], "no new IP is taken until it answers again")

    def cycle(self, ip: str, purpose: str) -> Dict[str, Any]:
        cfg = self.cfg
        local_kinds = check_types(cfg)
        lv, ld = local_reach(ip, int(cfg["CHECK_PORT"]), local_kinds, int(cfg["LOCAL_PING_COUNT"]),
                             local_iface(cfg.get("LOCAL_IFACE")))
        kinds = [t for t in re.split(r"[+,\s]+", str(cfg["GLOBALPING_TYPES"]).lower()) if t in ("ping", "tcp")] \
            or ["tcp"]
        locs, region_of = self.ch.locations()
        nodes: Dict[str, Dict[str, Any]] = {"this computer": {"v": lv, "d": ld, "probe": True, "region": "iran"}}
        links = []
        per_region: Dict[str, Dict[str, int]] = {}
        for kind in kinds:
            results, link = self.ch.measure(kind, ip, locs)
            links.append(link)
            counts: Dict[str, Dict[str, int]] = {}
            for i, item in enumerate(results):
                pr = item.get("probe") or {}
                reg = region_of.get(str(pr.get("country") or "").upper()) or \
                    region_of.get(str(pr.get("continent") or "").upper()) or "other"
                v = probe_result_ok(item)
                key = "%s %s/%s#%d" % (kind, pr.get("country"), pr.get("city"), i)
                nodes[key] = {"v": v, "d": "AS%s %s" % (pr.get("asn"), pr.get("network") or ""),
                              "probe": False, "region": reg}
                c = counts.setdefault(reg, {"ok": 0, "fail": 0, "unknown": 0})
                c[v] += 1
            for reg, c in counts.items():                   # a region: the best of the check types
                b = per_region.setdefault(reg, {"ok": 0, "fail": 0, "unknown": 0})
                if (c["ok"], c["ok"] + c["fail"]) > (b["ok"], b["ok"] + b["fail"]):
                    per_region[reg] = c
        by_region = dict(per_region)
        by_region["iran"] = {"ok": int(lv == "ok"), "fail": int(lv != "ok"), "unknown": 0}
        out_ok = sum(c["ok"] for c in per_region.values())
        out_concl = sum(c["ok"] + c["fail"] for c in per_region.values())
        need = int(cfg["OUTSIDE_MIN_OK"])
        iran_ok = lv == "ok"
        if iran_ok:
            if need <= 0 or out_ok >= need:
                verdict, why = REACHABLE, "reached from this computer in Iran (%s) and %d/%d probes outside Iran" % (ld, out_ok, out_concl)
            elif out_concl == 0:
                verdict, why = INCONCLUSIVE, "reached from Iran (%s), but no probe outside Iran gave an answer" % ld
            else:
                verdict, why = IRAN_ONLY, "reached from Iran (%s), but by %d of %d probes outside Iran (Iran-only IP)" % (ld, out_ok, out_concl)
        elif out_ok > 0:
            verdict, why = BLOCKED, "no answer from this computer in Iran (%s) while %d/%d probes outside Iran reached it (blocked in Iran)" % (ld, out_ok, out_concl)
        elif out_concl:
            verdict, why = DOWN, "unreachable from Iran (%s) and from %d probes outside Iran" % (ld, out_concl)
        else:
            verdict, why = INCONCLUSIVE, "no answer from Iran (%s) and no probe outside Iran gave an answer" % ld
        res: Dict[str, Any] = {"purpose": purpose, "ip": ip, "type": "+".join(kinds), "target": ip,
                               "link": " ".join(links), "ok": int(iran_ok), "fail": int(not iran_ok), "unknown": 0,
                               "control_ok": out_ok, "outside_ok": out_ok, "outside_fail": out_concl - out_ok,
                               "nodes": nodes, "by_region": by_region, "verdict": verdict, "why": why,
                               "ok_ratio": 1.0 if iran_ok else 0.0}
        self.log.check(res)
        self.log.event("info" if verdict == REACHABLE else "warning", "reachability_cycle",
                       purpose=purpose, ip=ip, verdict=verdict, iran=ld,
                       outside="%d/%d" % (out_ok, out_concl), why=why)
        return res


CHECK_LETTER = {REACHABLE: "R", IRAN_ONLY: "I", BLOCKED: "B", DOWN: "D", INCONCLUSIVE: "?"}
CHECK_WORDS = {REACHABLE: "reachable", IRAN_ONLY: "Iran only", BLOCKED: "blocked in Iran", DOWN: "down"}


def aggregate_verdict(kinds: List[str]) -> Tuple[str, str]:
    """Per-IP state from its checks -> (state, reason).

      GOOD   reachable from Iran AND from outside Iran
      BAD    Iran only (no node outside Iran reached it), or blocked in Iran (only outside did)
      DOWN   no region reached it
      MIXED  the checks disagree

    A state needs more than half of the checks that gave a clear answer."""
    r, io, b, d = (kinds.count(x) for x in (REACHABLE, IRAN_ONLY, BLOCKED, DOWN))
    n = r + io + b + d
    if n == 0:
        return "INCONCLUSIVE", "no check gave a clear answer"
    if 2 * r > n:
        return "GOOD", ""
    if 2 * (io + b) > n:
        if io and b:
            return "BAD", "Iran only / blocked in Iran"
        return "BAD", "Iran only" if io else "blocked in Iran"
    if 2 * d > n:
        return "DOWN", "no region reached it"
    return "MIXED", "checks disagree: " + ", ".join(CHECK_WORDS[x] for x in (REACHABLE, IRAN_ONLY, BLOCKED, DOWN)
                                                     if x in kinds)


def checks_text(kinds: List[str]) -> str:
    """One letter per check: R reachable, I Iran only, B blocked in Iran, D down, ? unclear."""
    return "".join(CHECK_LETTER.get(k, "?") for k in kinds)


def row_check_kinds(row: Dict[str, Any]) -> List[str]:
    """The kind of each check of a saved result, under the CURRENT rules. Results saved before
    the Iran-only rule stored a check as REACHABLE whenever Iran reached the IP; they are
    re-read here from the counts they kept (nodes outside Iran that reached the IP)."""
    need = int(RULES.get("OUTSIDE_MIN_OK") or 0)
    min_c = int(RULES.get("MIN_CONCLUSIVE_NODES") or 1)
    cycles = row.get("cycles") or []
    outside_total = sum(int(d.get("ok", 0)) + int(d.get("fail", 0))
                        for name, d in (row.get("regions") or {}).items() if name != "iran")
    kinds: List[str] = []
    for c in cycles:
        v = c.get("verdict") or INCONCLUSIVE
        if v in (REACHABLE, IRAN_ONLY):
            ok = c.get("outside_ok", c.get("control_ok"))
            if "outside_fail" in c:
                answered = int(ok or 0) + int(c["outside_fail"] or 0)
            else:                                   # older result: only the totals were kept
                answered = outside_total // max(1, len(cycles))
            if need <= 0:
                v = REACHABLE
            elif ok is not None and int(ok) >= need:
                v = REACHABLE
            elif ok is not None and answered >= min_c:
                v = IRAN_ONLY
        kinds.append(v)
    return kinds


def judge_row(row: Dict[str, Any]) -> Tuple[str, str]:
    """(state, reason) of a saved result under the current rules."""
    kinds = row_check_kinds(row)
    if not kinds:                                   # never tested (e.g. released after an error)
        return str(row.get("verdict") or "?"), str(row.get("reason") or row.get("error") or "")
    return aggregate_verdict(kinds)


# =============================================================================
# SSH into the VM (system ssh client + macOS ssh-agent)
# =============================================================================
class SshError(AgentError):
    pass


class Ssh:
    def __init__(self, cfg: Dict[str, Any], log: EventLog):
        self.cfg, self.log = cfg, log
        self.host = cfg["MANAGEMENT_IP"]
        try:
            self.identity, self.pub_id, self.key_kind = resolve_ssh_identity(cfg)
        except AgentError:
            if str(cfg.get("VM_CONFIG_MODE")) != "panel":
                raise
            self.identity, self.pub_id, self.key_kind = None, None, "none"   # ssh is not used

    def base_cmd(self, multiplex: bool = True) -> List[str]:
        c = self.cfg
        cmd = [c["SSH_BIN"], "-p", str(c["SSH_PORT"]),
               "-o", "BatchMode=yes",
               "-o", "ConnectTimeout=%d" % int(c["SSH_CONNECT_TIMEOUT"]),
               "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
               "-o", "StrictHostKeyChecking=accept-new"]
        if multiplex and not IS_WINDOWS:     # Windows OpenSSH has no ControlMaster support
            cmd += ["-o", "ControlMaster=no", "-o", "ControlPath=/tmp/abip-%C"]   # reuse the master only
        elif not IS_WINDOWS:
            cmd += ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
        if self.identity:
            cmd += ["-o", "IdentityFile=%s" % self.identity, "-o", "IdentitiesOnly=yes"]
        cmd += list(c.get("SSH_EXTRA_OPTS") or [])
        cmd += ["%s@%s" % (c["SSH_USER"], self.host)]
        return cmd

    # ---- one interactive login, then a shared connection (macOS/Linux) ---------------
    def master_alive(self) -> bool:
        p = subprocess.run(self.base_cmd() + ["-O", "check"], capture_output=True, timeout=15)
        return p.returncode == 0

    def ensure_master(self) -> None:
        """Log in ONCE with the terminal attached, so ssh can ask for a key passphrase,
        a security-key PIN or a touch. All later commands reuse this connection and
        never authenticate again. Not available on Windows (no ControlMaster there)."""
        if IS_WINDOWS or self.master_alive():
            return
        c = self.cfg
        target = "%s@%s" % (c["SSH_USER"], self.host)

        def login(with_identity: bool) -> bool:
            cmd = [c["SSH_BIN"], "-p", str(c["SSH_PORT"]),
                   "-o", "ConnectTimeout=%d" % int(c["SSH_CONNECT_TIMEOUT"]),
                   "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
                   "-o", "StrictHostKeyChecking=accept-new",
                   "-o", "ControlMaster=yes", "-o", "ControlPath=/tmp/abip-%C",
                   "-o", "ControlPersist=%d" % int(c["SSH_MASTER_PERSIST_SEC"])]
            if with_identity and self.identity:
                cmd += ["-o", "IdentityFile=%s" % self.identity, "-o", "IdentitiesOnly=yes"]
            cmd += list(c.get("SSH_EXTRA_OPTS") or []) + ["-f", "-N", target]
            try:
                p = subprocess.run(cmd, timeout=float(c["SSH_LOGIN_TIMEOUT_SEC"]))   # terminal attached
            except subprocess.TimeoutExpired:
                raise SshError("ssh login to %s was not completed within %ss"
                               % (target, c["SSH_LOGIN_TIMEOUT_SEC"]))
            return p.returncode == 0 and self.master_alive()

        print("ssh login to %s (ssh may ask for a passphrase, a PIN or a touch) ..." % target, flush=True)
        if login(True):
            return
        # a slow first connection ("timed out during banner exchange") is not a key problem
        print("ssh login did not complete; trying once more ...", flush=True)
        if login(True):
            return
        if self.identity:
            print("login with ssh_key failed; trying again the way plain `ssh %s` does ..." % target,
                  flush=True)
            if login(False):
                self.log.warning("ssh_key_not_used", detail="logged in with ssh's default keys instead; "
                                                            "set ssh_key to \"\" in the YAML file")
                return
        raise SshError("ssh login to %s failed (see the ssh messages above). Check that "
                       "`ssh %s` works by hand" % (target, target))

    def fresh_ok(self) -> bool:
        """Is the management path still healthy?

        macOS/Linux: run a command over the already-open connection. Routing changes on
        the VM apply to every packet from the management IP, so this tests the same
        path as a new connection would. A bare TCP probe of port 22 is NOT used:
        sshd (OpenSSH 9.8+, PerSourcePenalties) penalises clients that connect without
        authenticating and then refuses them, which made the probe itself fail.
        Windows (no shared connection): a new, authenticated ssh."""
        try:
            self.run("true", multiplex=not IS_WINDOWS, timeout=30)
            return True
        except SshError:
            return False

    def run(self, remote: str, stdin: Optional[str] = None, check: bool = True,
            timeout: float = 60, multiplex: bool = True) -> subprocess.CompletedProcess:
        tries = 1 + max(0, int(self.cfg.get("SSH_RETRIES") or 0))
        last = ""
        for attempt in range(tries):
            if attempt:
                self.log.warning("ssh_retry", attempt=attempt, of=tries - 1, error=last[:160])
                nap(float(self.cfg.get("SSH_RETRY_WAIT_SEC") or 5))
            try:
                if multiplex:
                    self.ensure_master()
                cmd = self.base_cmd(multiplex) + ["--", remote]
                self.log.debug("ssh", remote=remote)
                p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout,
                                   encoding="utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                last = "timed out after %ss running: %s" % (timeout, remote)
                continue
            except SshError as exc:                 # the login itself failed
                last = str(exc)
                continue
            if p.returncode == 255:                 # connection-level failure: retry
                last = (p.stderr or "").strip()[:300]
                continue
            break
        else:
            raise SshError("ssh %s@%s failed after %d attempt(s): %s"
                           % (self.cfg["SSH_USER"], self.host, tries, last))
        if check and p.returncode != 0:
            raise SshError("remote command failed (rc=%d): %s\n%s"
                           % (p.returncode, remote, (p.stderr or p.stdout).strip()[:500]))
        return p

    def sudo_sh(self, script: str, check: bool = True, timeout: float = 60) -> subprocess.CompletedProcess:
        """Run a POSIX sh script as root (script sent on stdin, so no quoting issues)."""
        sudo = self.sudo_prefix()
        return self.run(("%s sh -s" % sudo).strip(), stdin="set -e\n" + script, check=check,
                        timeout=timeout)

    def ip_json(self, args: str) -> List[Dict[str, Any]]:
        out = self.run("ip -j %s" % args, check=False).stdout.strip()
        try:
            return json.loads(out) if out else []
        except ValueError:
            return []

    def sudo_prefix(self) -> str:
        if str(self.cfg.get("SSH_USER")) == "root":
            return ""                          # already root: no sudo needed
        return (self.cfg.get("SUDO") or "").strip()

    def close_master(self) -> None:
        if IS_WINDOWS:
            return
        with contextlib.suppress(Exception):
            subprocess.run(self.base_cmd() + ["-O", "exit"], capture_output=True, timeout=10)

    # ---- inspection helpers ----------------------------------------------------
    def iface_for_mac(self, mac: str) -> Optional[str]:
        for link in self.ip_json("link show"):
            if str(link.get("address", "")).lower() == mac.lower():
                return link.get("ifname")
        return None

    def addr_info(self, ip: str) -> Optional[Tuple[str, int]]:
        for a in self.ip_json("-4 addr show"):
            for ai in a.get("addr_info", []):
                if ai.get("local") == ip:
                    return a.get("ifname"), int(ai.get("prefixlen"))
        return None

    def gateway_on(self, ifname: str) -> Optional[str]:
        for r in self.ip_json("-4 route show default"):
            if r.get("dev") == ifname and r.get("gateway"):
                return r["gateway"]
        return None

    def egress_from(self, src_ip: str) -> Optional[str]:
        """Public IP seen by echo services for traffic sourced from src_ip."""
        seen: Dict[str, int] = {}
        for url in self.cfg["EGRESS_ECHO_URLS"]:
            p = self.run("curl -4 -s --noproxy '*' --max-time 8 --interface %s %s || "
                         "wget -4 -q --no-proxy -T 8 --bind-address=%s -O - %s"
                         % (shlex.quote(src_ip), shlex.quote(url), shlex.quote(src_ip), shlex.quote(url)),
                         check=False, timeout=40)
            words = p.stdout.split()
            if words and _is_ipv4(words[0]):
                seen[words[0]] = seen.get(words[0], 0) + 1
                if seen[words[0]] >= 2:
                    return words[0]
        return max(seen, key=lambda k: seen[k]) if seen else None


PUBKEY_PREFIXES = ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")


def _write_private(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.chmod(path, 0o600)
    if IS_WINDOWS:   # Windows OpenSSH refuses private keys other users can read
        user = os.environ.get("USERNAME") or getpass.getuser()
        subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", "%s:F" % user],
                       capture_output=True, text=True)


def resolve_ssh_identity(cfg: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], str]:
    """(IdentityFile path or None, "<type> <base64>" of the public key or None, kind).
    kind: none | agent-pub (agent must hold it) | private (ssh reads the file)."""
    v = str(cfg.get("SSH_KEY") or cfg.get("SSH_PUBKEY") or "").strip()
    if not v:
        return None, None, "none"
    import hashlib
    tag = hashlib.sha256(v.encode("utf-8")).hexdigest()[:10]
    kdir = os.path.join(HOME_DIR, "keys")
    if v.startswith(PUBKEY_PREFIXES) and len(v.split()) >= 2:          # public key text
        path = os.path.join(kdir, "inline-%s.pub" % tag)
        os.makedirs(kdir, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(v + "\n")
        return path, " ".join(v.split()[:2]), "agent-pub"
    if "PRIVATE KEY" in v:                                             # private key text
        text = v.replace("\\n", "\n").strip() + "\n"
        if not text.startswith("-----BEGIN"):
            raise AgentError("ssh_key looks like a private key but does not start with -----BEGIN")
        path = os.path.join(kdir, "inline-%s" % tag)
        _write_private(path, text)
        return path, None, "private"
    path = os.path.expanduser(v)                                       # a file path
    if not os.path.isfile(path):
        raise AgentError("ssh_key %s: no such file (give a key file path, a public key line "
                         "'ssh-ed25519 AAAA...', or a private key)" % path)
    if path.endswith(".pub"):
        return path, pubkey_id(path), "agent-pub"
    return path, pubkey_id(path + ".pub") if os.path.isfile(path + ".pub") else None, "private"


def agent_keys() -> Tuple[bool, List[str], str]:
    """(ok, ["<type> <base64>"...], message) from the local ssh-agent."""
    if IS_WINDOWS:
        hint = ("start the agent and load the key in an ADMIN PowerShell:  "
                "Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent; "
                "then (normal PowerShell):  ssh-add $HOME\\.ssh\\id_ed25519")
    else:
        hint = "ssh-add --apple-use-keychain ~/.ssh/id_ed25519" if sys.platform == "darwin" \
            else "ssh-add ~/.ssh/id_ed25519"
        if not os.environ.get("SSH_AUTH_SOCK"):
            return False, [], "SSH_AUTH_SOCK is not set: no ssh-agent in this shell (%s)" % hint
    try:
        p = subprocess.run(["ssh-add", "-L"], capture_output=True, text=True, timeout=10,
                           encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        return False, [], "ssh-add failed: %s" % exc
    if p.returncode != 0:
        return False, [], "ssh-agent has no keys or is not running (%s). Fix: %s" \
            % ((p.stdout or p.stderr).strip()[:150], hint)
    keys = [" ".join(l.split()[:2]) for l in p.stdout.splitlines() if l.strip()]
    return True, keys, "%d key(s) in agent" % len(keys)


def pubkey_id(path: str) -> Optional[str]:
    with contextlib.suppress(OSError):
        with open(os.path.expanduser(path), encoding="utf-8") as fh:
            parts = fh.read().split()
            return " ".join(parts[:2]) if len(parts) >= 2 else None
    return None


# =============================================================================
# Remote shell snippets (run as root inside the VM)
# =============================================================================
def sh_vars(**kv: Any) -> str:
    return "".join("%s=%s\n" % (k, shlex.quote(str(v))) for k, v in kv.items())


MGMT_PROTECT_SH = r"""
OK=/run/arvin-agent-badip.mgmt-ok
rm -f "$OK"
ip route replace "$MNET" dev "$MIF" src "$MIP" table "$MT"
ip route replace default via "$MGW" dev "$MIF" table "$MT"
ip rule show | grep -q "from $MIP lookup $MT" || ip rule add from "$MIP/32" lookup "$MT" priority "$MPR"
# watchdog: undo unless a NEW ssh session confirms within $WD seconds
nohup setsid sh -c "sleep $WD; [ -f $OK ] || { ip rule del from $MIP/32 lookup $MT; ip route flush table $MT; }" \
  >/dev/null 2>&1 </dev/null &
echo armed
"""

MGMT_GUARD_SH = r"""
D=/run/arvin-agent-badip
mkdir -p "$D"
cat > "$D/guard.env" <<E
MIP='$MIP'
MIF='$MIF'
MGW='$MGW'
MNET='$MNET'
MT='$MT'
MPR='$MPR'
LIFE='$LIFE'
E
date +%s > "$D/guard.alive"
cat > "$D/guard.sh" <<'G'
#!/bin/sh
# arvin-agent-badip guard: keeps the management path alive while a test IP is attached
D=/run/arvin-agent-badip
. "$D/guard.env"
while [ -f "$D/guard.alive" ]; do
  NOW=$(date +%s); LAST=$(cat "$D/guard.alive" 2>/dev/null || echo 0)
  [ $((NOW - LAST)) -gt "$LIFE" ] && break
  ip rule show | grep -q "from $MIP lookup $MT" || ip rule add from "$MIP/32" lookup "$MT" priority "$MPR"
  ip route replace "$MNET" dev "$MIF" src "$MIP" table "$MT" 2>/dev/null
  ip route replace default via "$MGW" dev "$MIF" table "$MT" 2>/dev/null
  ip -4 route show default dev "$MIF" table main | grep -q . || ip route add default via "$MGW" dev "$MIF" 2>/dev/null
  if [ -f "$D/test.env" ]; then
    . "$D/test.env"
    if ip link show dev "$IF" >/dev/null 2>&1; then
      ip link set dev "$IF" up 2>/dev/null
      ip -4 addr show dev "$IF" | grep -q " $IP/" || ip addr add "$IP/$PLEN" dev "$IF" 2>/dev/null
      ip route replace "$NET" dev "$IF" src "$IP" table "$T" 2>/dev/null
      ip route replace default via "$GW" dev "$IF" table "$T" 2>/dev/null
      ip rule show | grep -q "from $IP lookup $T" || ip rule add from "$IP/32" lookup "$T" priority "$PR"
      ip -4 route show default dev "$IF" table main | while read -r r; do
        ip route del $r dev "$IF" table main 2>/dev/null
      done
    fi
  fi
  sleep 1
done
rm -f "$D/guard.alive" "$D/test.env"
G
pkill -f "$D/guard.sh" 2>/dev/null || true
nohup setsid sh "$D/guard.sh" >/dev/null 2>&1 </dev/null &
echo guard
"""

MGMT_GUARD_STOP_SH = r"""
D=/run/arvin-agent-badip
rm -f "$D/guard.alive" "$D/test.env"
pkill -f "$D/guard.sh" 2>/dev/null || true
"""

MGMT_UNPROTECT_SH = r"""
while ip rule show | grep -q "from $MIP lookup $MT"; do ip rule del from "$MIP/32" lookup "$MT" || break; done
ip route flush table "$MT" 2>/dev/null || true
rm -f /run/arvin-agent-badip.mgmt-ok
"""

TESTIP_UP_SH = r"""
ip link set dev "$IF" up
ip -4 addr show dev "$IF" | grep -q " $IP/" || ip addr add "$IP/$PLEN" dev "$IF"
ip route replace "$NET" dev "$IF" src "$IP" table "$T"
ip route replace default via "$GW" dev "$IF" table "$T"
ip rule show | grep -q "from $IP lookup $T" || ip rule add from "$IP/32" lookup "$T" priority "$PR"
sysctl -qw net.ipv4.conf.all.rp_filter=2 || true
sysctl -qw "net.ipv4.conf.$IF.rp_filter=2" || true
# a hot-plugged NIC may get a DHCP default route in main: remove it so that
# normal egress keeps using the management NIC
ip -4 route show default dev "$IF" table main | while read -r r; do
  ip route del $r dev "$IF" table main || true
done
echo up
"""

# Read-only facts about a test IP that is unreachable from everywhere (verdict DOWN).
TESTIP_DIAG_SH = r"""
set +e
echo "== address on $IF";            ip -4 addr show dev "$IF"
echo "== link state / counters";     ip -s link show dev "$IF"
RX1=$(cat /sys/class/net/$IF/statistics/rx_packets 2>/dev/null)
echo "== policy rules";              ip rule show
echo "== table $T";                  ip route show table "$T"
echo "== main table default";        ip route show default
echo "== route for replies from $IP"; ip route get 1.1.1.1 from "$IP"
echo "== rp_filter";                 sysctl net.ipv4.conf.all.rp_filter "net.ipv4.conf.$IF.rp_filter"
echo "== neighbour (gateway ARP)";   ip neigh show dev "$IF"
echo "== ping gateway $GW from $IP"; ping -c 2 -W 2 -I "$IP" "$GW" 2>&1 | tail -3
echo "== ping 1.1.1.1 from $IP";     ping -c 2 -W 2 -I "$IP" 1.1.1.1 2>&1 | tail -3
echo "== listeners on port $PORT";   (ss -ltnH 2>/dev/null || netstat -ltn) | grep -E ":$PORT\\b" | head -5
echo "== local tcp to $IP:$PORT";    (timeout 3 bash -c "echo > /dev/tcp/$IP/$PORT" 2>/dev/null && echo open) || \
                                     (command -v nc >/dev/null && nc -z -w 3 "$IP" "$PORT" && echo open) || echo "not open / no tool"
echo "== ufw";                       ufw status 2>/dev/null | head -8
echo "== nftables (first lines)";    nft list ruleset 2>/dev/null | head -40
echo "== iptables (first lines)";    iptables -S 2>/dev/null | head -20
sleep 5
RX2=$(cat /sys/class/net/$IF/statistics/rx_packets 2>/dev/null)
echo "== packets received on $IF in 5 s: $((RX2 - RX1))"
true
"""

TESTIP_DOWN_SH = r"""
rm -f /run/arvin-agent-badip/test.env        # so the guard stops restoring this test IP
sleep 2
while ip rule show | grep -q "from $IP lookup"; do ip rule del from "$IP/32" || break; done
ip route flush table "$T" 2>/dev/null || true
if [ -n "$IF" ]; then ip addr del "$IP/$PLEN" dev "$IF" 2>/dev/null || true; fi
echo down
"""


# =============================================================================
# The agent
# =============================================================================
# ---- VM agent: from every public IPv4 on the server (except management), ping 1.1.1.1 and
# 8.8.8.8 and log the result. Runs on its own (systemd), so it also works in panel mode while
# management is unusable; the script reads the log afterwards over ssh.
VM_AGENT_LOG = "/var/log/arvin-ip-watch.jsonl"
VM_AGENT_SH = r"""#!/bin/sh
# arvin-agent-badip VM agent.
# 1) Source routing: every public IPv4 answers through its own interface and gateway. With
#    several NICs, DHCP gives each one a default route of the same metric and the replies of all
#    IPs leave through the first one, where ArvanCloud's anti-spoofing drops them: only one IP
#    works. Each IP gets table 1000+ifindex (its subnet + its default) and "from IP lookup it".
# 2) Ping TARGETS from each public IPv4 (except the management IP) when it appears, then every
#    EVERY seconds; one JSON line per test in LOG.
MIP="__MIP__"; LOG="__LOG__"; TARGETS="__TARGETS__"; EVERY=__EVERY__
srcroute() {
  have=""
  for pair in $(ip -4 -o addr show scope global | awk '{print $2"|"$4}'); do
    dev=${pair%%|*}; cidr=${pair#*|}; ip=${cidr%%/*}
    gw=$(ip -4 route show default dev "$dev" | awk '{print $3; exit}')
    [ -n "$gw" ] || continue
    idx=$(cat /sys/class/net/"$dev"/ifindex 2>/dev/null) || continue
    tbl=$((1000 + idx))
    net=$(ip -4 route show dev "$dev" proto kernel scope link | awk '{print $1; exit}')
    [ -n "$net" ] && ip route replace "$net" dev "$dev" src "$ip" table "$tbl" 2>/dev/null
    ip route replace default via "$gw" dev "$dev" src "$ip" table "$tbl" 2>/dev/null
    ip rule show | grep -q "from $ip lookup $tbl\b" || ip rule add from "$ip" lookup "$tbl" priority "$tbl"
    have="$have $ip "
  done
  ip rule show | awk -F'[: \t]+' '$1>=1000 && $1<2000 && $2=="from" {print $1, $3}' | while read -r prio src; do
    case "$have" in *" $src "*) ;; *) ip rule del priority "$prio" 2>/dev/null; ip route flush table "$prio" 2>/dev/null;; esac
  done
}
while :; do
  srcroute
  now=$(date +%s)
  for pair in $(ip -4 -o addr show scope global | awk '{print $2"|"$4}'); do
    dev=${pair%%|*}; ip=${pair#*|}; ip=${ip%%/*}
    [ "$ip" = "$MIP" ] && continue
    case "$ip" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) continue;; esac
    f=/run/arvin-ip-watch.$ip
    last=$(cat "$f" 2>/dev/null || echo 0)
    [ $((now - last)) -lt "$EVERY" ] && continue
    echo "$now" > "$f"
    res=""
    for t in $TARGETS; do
      if ping -n -c 2 -W 2 -I "$ip" "$t" >/dev/null 2>&1; then r=ok; else r=fail; fi
      res="$res\"$t\":\"$r\","
    done
    via=$(ip -4 route get 1.1.1.1 from "$ip" 2>&1 | head -n 1 | tr -d '"\\' | tr -s ' ')
    echo "{\"t\":$now,\"ip\":\"$ip\",\"dev\":\"$dev\",$res\"route\":\"$via\"}" >> "$LOG"
  done
  if [ -f "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 2000000 ]; then
    tail -n 2000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
  fi
  sleep 5
done
"""
VM_AGENT_UNIT = """[Unit]
Description=arvin-agent-badip: source routing for each public IP, and pings from each new one
After=network-online.target

[Service]
ExecStart=/usr/local/sbin/arvin-ip-watch
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""


def _server_busy(exc: "ApiError") -> bool:
    """A refusal because the server is in the middle of another change (OpenStack: task_state)."""
    text = str(exc).lower()
    return exc.status in (409, 423) or any(w in text for w in (
        "task_state", "busy", "in progress", "locked", "another operation", "try again later"))


class Agent:
    def __init__(self, cfg: Dict[str, Any], log: EventLog, dry_run: bool = False,
                 need_key: bool = True):
        self.cfg, self.log, self.dry_run = cfg, log, dry_run
        self.http = Http(cfg, log, read_only=dry_run)
        key, src = load_api_key(cfg.get("API_KEY") or cfg.get("API_KEY_FILE") or "")
        if need_key and not key:
            raise AgentError("ArvanCloud API key " + src)
        self.key_source = src
        self.api = ArvanAPI(cfg, self.http, key)
        self.ssh = Ssh(cfg, log)
        checker = str(cfg.get("CHECKER") or "globalping").strip().lower()
        if checker not in ("globalping", "checkhost"):
            raise AgentError("checker must be globalping or checkhost, not %r" % checker)
        if checker == "globalping":
            self.ch = Globalping(cfg, self.http, log)
            self.reach: Reachability = GlobalpingReach(cfg, self.ch, log)
        else:
            self.ch = CheckHost(cfg, self.http, log)
            self.reach = Reachability(cfg, self.ch, log)
        self.state = State(cfg["MANAGEMENT_IP"])
        if cfg["VM_CONFIG_MODE"] not in ("panel", "ssh"):
            raise AgentError("vm_config_mode must be panel or ssh")
        self.panel = cfg["VM_CONFIG_MODE"] == "panel"
        self.release_threads: List[threading.Thread] = []
        self.release_failed: List[str] = []
        self.last_rows: List[Dict[str, Any]] = []

    # ---------------------------------------------------------------- helpers --
    @staticmethod
    def _wait_for(fn: Callable[[], Any], timeout: float, interval: float = 3.0) -> Any:
        deadline = time.time() + float(timeout)
        while True:
            v = fn()
            if v:
                return v
            if time.time() >= deadline:
                return None
            nap(interval)

    def _require_init(self) -> None:
        missing = [k for k in ("MANAGEMENT_IP", "SERVER_ID", "MANAGEMENT_PORT_ID") if not self.cfg.get(k)]
        if missing:
            raise AgentError("server %s is not initialised (%s missing): run `%s init`"
                             % (self.cfg.get("MANAGEMENT_IP"), ", ".join(missing), PROJECT))

    def _protected(self) -> Tuple[set, set]:
        ports, ips = {self.cfg["MANAGEMENT_PORT_ID"]}, {self.cfg["MANAGEMENT_IP"]}
        kept = self.state.kept
        if kept:                                  # the IP the DNS record points at
            ports.add(kept.get("port_id"))
            ips.add(kept.get("ip"))
        return ports, ips

    def _mgmt_vars(self) -> str:
        c = self.cfg
        return sh_vars(MIP=c["MANAGEMENT_IP"], MIF=c["MANAGEMENT_IFACE"], MGW=c["MANAGEMENT_GATEWAY"],
                       MNET=c["MANAGEMENT_CIDR"], MT=c["MGMT_TABLE"], MPR=c["MGMT_PRIORITY"],
                       WD=c["MGMT_WATCHDOG_SEC"])

    # ------------------------------------------------------------------- init --
    def _find_in_region(self, mgmt_ip: str) -> Optional[Dict[str, Any]]:
        """The server in cfg["REGION"]: by SERVER_ID if set, else by its management IP."""
        cfg = self.cfg
        if cfg.get("SERVER_ID"):
            self.api.server_id = cfg["SERVER_ID"]
            try:
                return self.api.get_server() or None
            except ApiError as exc:
                if exc.kind in ("not_found", "forbidden", "client_error"):
                    return None
                raise
        try:
            matches = [s for s in self.api.list_servers() if mgmt_ip in ArvanAPI.server_ipv4s(s)]
        except ApiError as exc:
            if exc.kind in ("not_found", "forbidden", "client_error"):
                return None
            raise
        if len(matches) > 1:
            raise AgentError("found %d servers in region %s with IP %s; set server_id"
                             % (len(matches), cfg["REGION"], mgmt_ip))
        return matches[0] if matches else None

    def _find_server(self, mgmt_ip: str) -> None:
        """Find the server; if it is not in its configured region, search every region and
        remember the one it is in (init saves it)."""
        cfg = self.cfg
        first = cfg["REGION"]
        srv = self._find_in_region(mgmt_ip)
        if not srv:
            how = "server %s" % cfg["SERVER_ID"] if cfg.get("SERVER_ID") else "IP %s" % mgmt_ip
            print("not in region %s; searching the other regions for %s ..." % (first, how))
            for region in self.api.list_regions(cfg.get("_DC_NAME") or ""):
                if region == first:
                    continue
                cfg["REGION"] = region
                srv = self._find_in_region(mgmt_ip)
                if srv:
                    print("found in region %s" % region)
                    break
        if not srv:
            cfg["REGION"] = first
            if cfg.get("SERVER_ID"):
                raise AgentError("server %s was not found in any region. Check the ID in the panel, or set "
                                 "server_id to \"\" so the server is found by its IP" % cfg["SERVER_ID"])
            raise AgentError("no server with IP %s was found in any region (searched %s)"
                             % (mgmt_ip, ", ".join(self.api.list_regions())))
        cfg["SERVER_ID"] = srv.get("id") or cfg.get("SERVER_ID")
        cfg["SERVER_NAME"] = srv.get("name") or cfg.get("SERVER_NAME") or ""
        self.api.server_id = cfg["SERVER_ID"]

    def inspect(self) -> int:
        """Read-only: save what the API returns for this server, to debug field names."""
        ip = self.cfg["MANAGEMENT_IP"]
        self._find_server(ip)
        srv, nets = self.api.get_server(), self.api.list_networks()
        mine = []
        for n in nets:                      # keep only this server's entries (others are not needed)
            n2 = {k: v for k, v in n.items() if k != "subnets"}
            n2["subnets"] = []
            for sn in n.get("subnets") or []:
                sv = [x for x in (sn.get("servers") or []) if x.get("id") == self.api.server_id]
                if sv:
                    sn2 = dict(sn)
                    sn2["servers"] = sv
                    n2["subnets"].append(sn2)
            if n2["subnets"]:
                mine.append(n2)
        for k in ("password",):
            srv.pop(k, None)
        path = os.path.join(server_dir(ip), "inspect.json")
        _write_json_atomic(path, {"server": srv, "networks_for_this_server": mine,
                                  "network_count": len(nets),
                                  "network_keys": sorted({k for n in nets for k in n}),
                                  "subnet_keys": sorted({k for n in nets for sn in (n.get("subnets") or [])
                                                         for k in sn})})
        ports = self.api.ports(nets)
        print("server %s (%s): %d network(s) listed, %d port(s) found for this server"
              % (srv.get("name"), self.api.server_id, len(nets), len(ports)))
        for x in ports:
            print("  %-16s port=%s mac=%s public=%s float=%s subnet=%s gw=%s net=%s"
                  % (x["ip"], x["port_id"], x["mac"] or "?", x["public"], x["float_ip"], x["cidr"],
                     x["gateway"], x["network_name"]))
        print("raw API data saved to %s" % path)
        return 0

    def init(self, mgmt_ip: str) -> int:
        if not _is_ipv4(mgmt_ip):
            raise AgentError("management IP %r is not an IPv4 address" % mgmt_ip)
        cfg = self.cfg
        cfg["MANAGEMENT_IP"] = mgmt_ip
        self.ssh.host = mgmt_ip
        # 1) panel side: which server and which port carries the management IP
        self._find_server(mgmt_ip)
        srv = self.api.get_server()
        cfg["SERVER_NAME"] = srv.get("name") or cfg.get("SERVER_NAME") or ""
        allp = self.api.ports()
        inv = self.api.public_inventory()
        mine = [x for x in inv if x["ip"] == mgmt_ip]
        if not mine:
            if not allp:
                raise AgentError("the networks listing shows no ports for server %s (%s). Run `%s inspect` "
                                 "and send the saved file so the field names can be matched"
                                 % (cfg["SERVER_ID"], cfg["SERVER_NAME"], PROJECT))
            raise AgentError("IP %s is not a public IPv4 port of server %s (%s); the API lists: %s. "
                             "If it is a floating IP, use the server's own public IP instead"
                             % (mgmt_ip, cfg["SERVER_ID"], cfg["SERVER_NAME"],
                                ", ".join("%s%s" % (x["ip"], " (float)" if x["float_ip"] else "")
                                          for x in allp)))
        cfg["MANAGEMENT_PORT_ID"] = mine[0]["port_id"]
        print("server   : %s (%s) in %s" % (cfg["SERVER_NAME"], cfg["SERVER_ID"], cfg["REGION"]))
        print("mgmt IP  : %s on port %s" % (mgmt_ip, cfg["MANAGEMENT_PORT_ID"]))
        # 2) VM side over SSH (ssh mode only; panel mode never logs in to the VM)
        if self.panel:
            _write_json_atomic(config_path(mgmt_ip), {k: cfg[k] for k in (
                "REGION", "REGION_REQUESTED", "SERVER_ID", "SERVER_NAME", "MANAGEMENT_IP",
                "MANAGEMENT_PORT_ID")})
            print("mode     : panel (ArvanCloud configures new IPs on the VM; no ssh is used)")
            print("saved    : %s" % config_path(mgmt_ip))
            return 0
        self.ssh.run("true")
        ai = self.ssh.addr_info(mgmt_ip)
        if ai:
            cfg["MANAGEMENT_IFACE"], plen = ai
            cfg["MANAGEMENT_CIDR"] = str(ipaddress.ip_network("%s/%d" % (mgmt_ip, plen), strict=False))
            cfg["MANAGEMENT_GATEWAY"] = self.ssh.gateway_on(cfg["MANAGEMENT_IFACE"]) or ""
        if not (ai and cfg["MANAGEMENT_GATEWAY"]):
            cfg["PROTECT_MGMT_ROUTE"] = False
            print("WARNING: %s is not on a VM interface with a default route (NAT?). Management-route "
                  "protection is OFF." % mgmt_ip)
        print("VM side  : iface=%s cidr=%s gw=%s  (ssh %s@%s ok)"
              % (cfg["MANAGEMENT_IFACE"] or "?", cfg["MANAGEMENT_CIDR"] or "?",
                 cfg["MANAGEMENT_GATEWAY"] or "?", cfg["SSH_USER"], mgmt_ip))
        keep = {k: cfg[k] for k in ("REGION", "REGION_REQUESTED", "SERVER_ID", "SERVER_NAME", "MANAGEMENT_IP",
                                    "MANAGEMENT_PORT_ID", "MANAGEMENT_IFACE", "MANAGEMENT_GATEWAY",
                                    "MANAGEMENT_CIDR", "PROTECT_MGMT_ROUTE")}
        _write_json_atomic(config_path(mgmt_ip), keep)
        print("saved    : %s" % config_path(mgmt_ip))
        return 0

    # -------------------------------------------------------------- preflight --
    def preflight(self) -> int:
        self._require_init()
        cfg, bad = self.cfg, 0
        self.api.server_id = cfg["SERVER_ID"]

        def row(ok: Optional[bool], name: str, detail: str) -> None:
            nonlocal bad
            tag = {True: "PASS", False: "FAIL", None: "WARN"}[ok]
            bad += 1 if ok is False else 0
            print("[%s] %-26s %s" % (tag, name, detail))

        row(True, "api key", self.key_source)
        try:
            srv = self.api.get_server()
            row(True, "server", "%s (%s) status=%s" % (srv.get("name"), cfg["SERVER_ID"], srv.get("status")))
            inv = self.api.public_inventory()
            ips = ", ".join("%s%s" % (x["ip"], " [mgmt]" if x["port_id"] == cfg["MANAGEMENT_PORT_ID"] else "")
                            for x in inv)
            m = [x for x in inv if x["port_id"] == cfg["MANAGEMENT_PORT_ID"] and x["ip"] == cfg["MANAGEMENT_IP"]]
            row(bool(m), "management ip on port", cfg["MANAGEMENT_IP"] + " / " + cfg["MANAGEMENT_PORT_ID"])
            room = int(cfg["MAX_PUBLIC_IPS_PER_SERVER"]) - len(inv)
            row(room >= 1, "ip headroom", "%d public IPv4 now (%s); room for %d more" % (len(inv), ips, max(room, 0)))
            if m:
                row(bool(m[0]["mac"] and m[0]["cidr"] and m[0]["gateway"]), "port details from api",
                    "mac=%s subnet=%s gw=%s" % (m[0]["mac"] or "?", m[0]["cidr"] or "?", m[0]["gateway"] or "?"))
            with contextlib.suppress(Exception):
                self.api.get_quotas()
                row(True, "quotas read", "ok")
        except AgentError as exc:
            row(False, "arvan api", str(exc))
        if self.panel:
            row(True, "vm config mode", "panel: ArvanCloud configures new IPs on the VM, no ssh is used")
        else:
            self._preflight_ssh(row)
        if isinstance(self.ch, Globalping):
            try:
                self.ch.ensure_up("ping", cfg["MANAGEMENT_IP"], [], "")
                row(True, "globalping", "API answers; Iran is checked from this computer (no VPN!)")
            except AgentError as exc:
                row(False, "globalping", str(exc))
            print("\n%s" % ("all required checks passed" if not bad else "%d check(s) FAILED" % bad))
            return 0 if not bad else 1
        try:
            probes = self.ch.probe_nodes()
            row(len(probes) >= int(cfg["MIN_CONCLUSIVE_NODES"]), "check-host iran nodes",
                "%d: %s" % (len(probes), ", ".join(p.split(".")[0] for p in probes)))
        except AgentError as exc:
            row(False, "check-host", str(exc))
        print("\n%s" % ("all required checks passed" if not bad else "%d check(s) FAILED" % bad))
        return 0 if not bad else 1

    def _preflight_ssh(self, row: Callable[..., None]) -> None:
        cfg = self.cfg
        ssh_ok = False
        try:
            self.ssh.run("true")
            ssh_ok = True
        except SshError:
            pass
        # the ssh login itself is the real test; the agent only matters when it fails
        ok, keys, msg = agent_keys()
        if ssh_ok or self.ssh.key_kind == "private":
            if not ok:
                row(None, "ssh-agent", "not running or empty; not needed, the ssh login works without it")
        else:
            row(ok, "ssh-agent", msg)
            if ok and self.ssh.key_kind == "agent-pub":
                row(bool(self.ssh.pub_id and self.ssh.pub_id in keys), "agent has ssh_key",
                    "%s %s" % ((self.ssh.pub_id or "?")[:40] + "...", "" if self.ssh.pub_id else
                                "(cannot read the public key)"))
        try:
            self.ssh.run("true")
            row(True, "ssh", "%s@%s:%s" % (cfg["SSH_USER"], cfg["MANAGEMENT_IP"], cfg["SSH_PORT"]))
            p = self.ssh.sudo_sh("id -u", check=False)
            sudo_ok = p.returncode == 0 and p.stdout.strip() == "0"
            if not sudo_ok:
                print("       fix, on the server:  echo '%s ALL=(ALL) NOPASSWD:ALL' | sudo tee "
                      "/etc/sudoers.d/90-%s-nopasswd && sudo chmod 440 /etc/sudoers.d/90-%s-nopasswd"
                      % ((cfg["SSH_USER"],) * 3))
            row(sudo_ok, "passwordless sudo",
                (p.stderr or p.stdout).strip()[:120] or "ok")
            p = self.ssh.run("command -v ip; command -v curl || command -v wget", check=False)
            tools = p.stdout.split()
            row(len(tools) >= 2, "remote tools (ip, curl)", " ".join(tools) or "missing")
            if checks_a_port(cfg):
                p = self.ssh.run("ss -ltnH 2>/dev/null || netstat -ltn", check=False)
                port = int(cfg["CHECK_PORT"])
                wild = any(re.search(r"(^|\s)(0\.0\.0\.0|\*|\[::\]|::):%d\s" % port, l + " ")
                           for l in p.stdout.splitlines())
                row(True if wild else None, "listener on CHECK_PORT",
                    "port %d %s" % (port, "listens on all addresses" if wild else
                                    "NOT seen on 0.0.0.0/:: (test IPs would look DOWN)"))
            eg = self.ssh.egress_from(cfg["MANAGEMENT_IP"])
            if eg == cfg["MANAGEMENT_IP"]:
                row(True, "mgmt egress ip", str(eg))
            else:
                # not fatal: the test measures INBOUND reachability of each test IP
                row(None, "mgmt egress ip", "%s (outbound traffic leaves through another address: a VPN, "
                                            "tunnel or provider NAT; inbound tests still work)" % eg)
            if cfg["PROTECT_MGMT_ROUTE"]:
                row(bool(cfg["MANAGEMENT_GATEWAY"] and cfg["MANAGEMENT_IFACE"]), "mgmt route data",
                    "%s via %s" % (cfg["MANAGEMENT_IFACE"], cfg["MANAGEMENT_GATEWAY"]))
            else:
                row(None, "mgmt route protection", "OFF")
        except SshError as exc:
            row(False, "ssh", str(exc))

    # ------------------------------------------------------------ mgmt route --
    def protect_mgmt(self) -> None:
        if self.panel or not self.cfg["PROTECT_MGMT_ROUTE"]:
            return
        self.ssh.sudo_sh(self._mgmt_vars() + MGMT_PROTECT_SH)
        # confirm that a FRESH connection still reaches sshd and that the existing session
        # still works; otherwise the watchdog in the VM undoes the pin
        try:
            if not self.ssh.fresh_ok():
                raise SshError("the ssh session stopped answering")
            self.ssh.run(("%s touch /run/arvin-agent-badip.mgmt-ok" % self.ssh.sudo_prefix()).strip(),
                         timeout=30)
        except SshError as exc:
            raise AbortRun("management SSH failed after pinning the management route (%s); the VM "
                           "watchdog reverts it within %ss" % (exc, self.cfg["MGMT_WATCHDOG_SEC"]))
        self.log.info("mgmt_route_pinned", ip=self.cfg["MANAGEMENT_IP"], table=self.cfg["MGMT_TABLE"])
        if self.cfg["MGMT_GUARD"]:
            self.ssh.sudo_sh(self._mgmt_vars() + sh_vars(LIFE=int(self.cfg["MGMT_GUARD_LIFE_SEC"]))
                             + MGMT_GUARD_SH)
            self.log.info("mgmt_guard_started", life_sec=self.cfg["MGMT_GUARD_LIFE_SEC"])

    def guard_beat(self) -> None:
        """Tell the guard on the VM that this computer is still running the test."""
        if not self.panel and self.cfg["PROTECT_MGMT_ROUTE"] and self.cfg["MGMT_GUARD"]:
            with contextlib.suppress(AgentError):
                self.ssh.sudo_sh("[ -f /run/arvin-agent-badip/guard.alive ] && "
                                 "date +%s > /run/arvin-agent-badip/guard.alive || true")

    def unprotect_mgmt(self) -> None:
        if not self.panel and self.cfg["PROTECT_MGMT_ROUTE"]:
            with contextlib.suppress(AgentError):
                self.ssh.sudo_sh(MGMT_GUARD_STOP_SH + self._mgmt_vars() + MGMT_UNPROTECT_SH)
                self.log.info("mgmt_route_unpinned")

    # --------------------------------------------------------------- release --
    def _check_releasable(self, pend: Dict[str, Any]) -> None:
        port_id, ip = pend.get("port_id"), pend.get("ip")
        prot_ports, prot_ips = self._protected()
        if port_id in prot_ports or ip in prot_ips or port_id in set(pend.get("ports_before") or []):
            raise AbortRun("SAFETY: refusing to release %s/%s: it is the management port or existed "
                           "before this round" % (ip, port_id))

    def request_release(self, pend: Dict[str, Any]) -> None:
        """Ask ArvanCloud to remove the test IP (quick). Guarded: never the management port or a
        port that existed before the round. Confirming it is confirm_release()."""
        port_id, ip = pend.get("port_id"), pend.get("ip")
        self._check_releasable(pend)
        # OS side first (best effort; detaching the port removes the NIC anyway)
        with contextlib.suppress(AgentError):
            if self.panel:
                raise AgentError("panel mode: the panel removes the IP from the VM")
            self.ssh.sudo_sh(sh_vars(IP=ip, IF=pend.get("iface") or "", PLEN=pend.get("plen") or 32,
                                     T=pend.get("table") or self.cfg["POLICY_TABLE"]) + TESTIP_DOWN_SH)
        if any(x["port_id"] == port_id for x in self.api.public_inventory()):
            self.log.info("release_request", ip=ip, port_id=port_id)
            self._send_detach(pend)

    def _send_detach(self, pend: Dict[str, Any]) -> None:
        """DELETE /ports/{port_id}. Whether the IP is really gone is decided from what the API
        lists, not from this reply."""
        port_id = pend["port_id"]
        try:
            self.api.detach_port(port_id)
            return
        except AmbiguousRequestError as exc:
            self.log.warning("release_ambiguous", error=str(exc))
            return
        except ApiError as exc:
            if exc.status not in (404, 405):
                # e.g. a second request while the first is still being carried out
                self.log.warning("release_request_refused", ip=pend.get("ip"), error=str(exc))
                return
            # 404: the port is gone, or this API has no DELETE /ports/{id}; the listing decides
            if not any(x["port_id"] == port_id for x in self.api.public_inventory()):
                return
            self.log.warning("release_delete_port_unsupported", ip=pend.get("ip"), error=str(exc),
                             detail="still listed; trying PATCH /networks/{id}/detach")
        try:
            self.api.legacy_detach(port_id)
        except AgentError as exc:
            self.log.warning("release_request_refused", ip=pend.get("ip"), error=str(exc))

    def confirm_release(self, pend: Dict[str, Any]) -> bool:
        """Wait until neither the port listing nor the server's address list has the test IP.
        The removal is requested again every RELEASE_RETRY_SEC; gives up after RELEASE_TIMEOUT_SEC."""
        port_id, ip = pend.get("port_id"), pend.get("ip")

        def still_attached() -> bool:
            inv = self.api.public_inventory()
            if any(x["port_id"] == port_id for x in inv):
                return True
            if any(x["ip"] == ip for x in inv):       # ArvanCloud handed the same IP to a new port
                return False
            return ip in ArvanAPI.server_ipv4s(self.api.get_server())

        start = time.time()
        deadline = start + float(self.cfg["RELEASE_TIMEOUT_SEC"])
        retry = float(self.cfg["RELEASE_RETRY_SEC"])
        gone = False
        while True:
            gone = bool(self._wait_for(lambda: not still_attached(), max(1.0, min(retry, deadline - time.time())), 5))
            if gone or time.time() >= deadline:
                break
            if any(x["port_id"] == port_id for x in self.api.public_inventory()):
                self.log.warning("release_request_again", ip=ip, port_id=port_id,
                                 detail="still attached after %ds; asking ArvanCloud again" % int(time.time() - start))
                self._send_detach(pend)
        if not gone:
            self.log.error("release_not_confirmed", ip=ip, port_id=port_id,
                           detail="the API still lists the IP on the server; remove it in the panel")
            return False
        self.log.info("released", ip=ip, port_id=port_id, took_sec=int(time.time() - start))
        return True

    def release(self, pend: Dict[str, Any]) -> bool:
        """Request the removal of the test IP and wait until it is confirmed."""
        if not pend.get("port_id"):
            return False
        self.request_release(pend)
        return self.confirm_release(pend)

    # ------------------------------------------------- removal in the background --
    def _release_in_background(self, pend: Dict[str, Any], rec: Optional[Dict[str, Any]],
                               recorded: bool = False) -> None:
        """The removal of `pend` was requested. Confirm it in a background thread, then write the
        IP's result row. Recorded in state.json, so an interrupted run finishes it next time."""
        entry = {"pend": pend, "rec": rec, "recorded": recorded}
        with self.state.lock:
            if not any((e.get("pend") or {}).get("port_id") == pend.get("port_id") for e in self.state.releasing):
                self.state.releasing.append(entry)
            if (self.state.pending or {}).get("port_id") == pend.get("port_id"):
                self.state.data["pending"] = None
            self.state.save()

        def work() -> None:
            with shielded():
                try:
                    ok = self.confirm_release(pend)
                except Exception as exc:  # noqa: BLE001 - a failed confirmation must not vanish
                    self.log.error("release_error", ip=pend.get("ip"), error=str(exc))
                    ok = False
                self._release_done(pend, rec, recorded, ok)

        th = threading.Thread(target=work, name="release-%s" % pend.get("ip"), daemon=True)
        self.release_threads.append(th)
        th.start()

    def _release_done(self, pend: Dict[str, Any], rec: Optional[Dict[str, Any]], recorded: bool,
                      ok: bool) -> None:
        if rec is not None:
            rec["released"] = ok
            if not ok:
                rec["error"] = ((rec.get("error") or "") + "; removal not confirmed").lstrip("; ")
        if not recorded:
            append_result(rec if rec is not None else {
                "server": self.cfg["MANAGEMENT_IP"], "run_id": pend.get("run_id"), "round": pend.get("round"),
                "ip": pend.get("ip"), "port_id": pend.get("port_id"), "finished_at": iso(),
                "verdict": "ERROR", "released": ok, "error": "left by an interrupted run; released"})
        elif ok:                                     # its row was written earlier as "not released"
            append_result({"server": self.cfg["MANAGEMENT_IP"], "run_id": pend.get("run_id"),
                           "round": pend.get("round"), "ip": pend.get("ip"), "port_id": pend.get("port_id"),
                           "finished_at": iso(), "verdict": "RELEASED", "released": True})
        with self.state.lock:
            if ok:
                self.state.data["releasing"] = [e for e in self.state.releasing
                                                if (e.get("pend") or {}).get("port_id") != pend.get("port_id")]
            else:
                for e in self.state.releasing:
                    if (e.get("pend") or {}).get("port_id") == pend.get("port_id"):
                        e["recorded"] = True
                self.release_failed.append(pend.get("ip"))
            self.state.save()

    def _releases_in_flight(self) -> int:
        return sum(1 for t in self.release_threads if t.is_alive())

    def _wait_background_releases(self) -> None:
        alive = self._releases_in_flight()
        if alive:
            self.log.say("\nwaiting for ArvanCloud to finish removing %d test IP(s) ..." % alive)
        for t in self.release_threads:
            while t.is_alive():
                t.join(0.5)

    def _resume_leftovers(self) -> int:
        """Test IPs left by an interrupted run: the IP of an unfinished round, and IPs whose
        removal was never confirmed. Their removal is (re)started in the background."""
        n = 0
        pend = self.state.pending
        if pend and not pend.get("port_id"):         # stopped between the request and its result
            n += self.sweep_unconfirmed(float(self.cfg["ALLOCATION_SETTLE_SEC"]))
            pend = None
        if pend and pend.get("port_id"):
            self.log.say("a test IP from an interrupted run is still attached: removing %s" % pend["ip"])
            self.request_release(pend)
            self._release_in_background(pend, None)
            n += 1
        for e in list(self.state.releasing):
            p = e.get("pend") or {}
            if not p.get("port_id") or any(t.name == "release-%s" % p.get("ip") and t.is_alive()
                                           for t in self.release_threads):
                continue
            self.log.say("finishing the removal of %s (requested by an earlier run)" % p.get("ip"))
            with contextlib.suppress(AgentError):
                if any(x["port_id"] == p["port_id"] for x in self.api.public_inventory()):
                    self._send_detach(p)
            self._release_in_background(p, e.get("rec"), bool(e.get("recorded")))
            n += 1
        return n

    def _orphan_ports(self, ports_before: List[str]) -> List[Dict[str, Any]]:
        """Public ports that are not the management IP, not the kept IP, not being removed,
        and not on the server when the unconfirmed add-public-ip was sent: created by it."""
        prot_ports, prot_ips = self._protected()
        busy = {(e.get("pend") or {}).get("port_id") for e in self.state.releasing}
        return [x for x in self.api.public_inventory() if x["port_id"] not in set(ports_before)
                and x["port_id"] not in prot_ports and x["ip"] not in prot_ips and x["port_id"] not in busy]

    def sweep_unconfirmed(self, wait: float) -> int:
        """An add-public-ip whose result was never seen (timeout, HTTP 5xx, Ctrl-C): ArvanCloud
        may still create the IP minutes later, even more than one after repeated requests.
        Watch for up to `wait` seconds and remove every IP it created; then forget it."""
        pend = self.state.pending
        if not pend or pend.get("port_id"):
            return 0
        before = pend.get("ports_before") or []
        self.log.say("  an add-public-ip was not confirmed: watching up to %ds for an IP it may still "
                     "create, to remove it ..." % int(wait))
        found = self._wait_for(lambda: self._orphan_ports(before), wait, 10) or []
        nap(5)                                       # a second late IP right behind the first
        with contextlib.suppress(AgentError, TransientError):
            found = self._orphan_ports(before) or found
        for x in found:
            ep = {"run_id": pend.get("run_id"), "round": pend.get("round"), "ports_before": before,
                  "ip": x["ip"], "port_id": x["port_id"], "mac": x.get("mac") or ""}
            self.log.warning("late_ip_removed", ip=x["ip"], port_id=x["port_id"],
                             detail="created by an add-public-ip that was not confirmed")
            with contextlib.suppress(AgentError, TransientError):
                self.request_release(ep)
                self._release_in_background(ep, None)
        with self.state.lock:
            self.state.data["pending"] = None
            self.state.save()
        if not found:
            self.log.say("  no IP appeared: nothing to remove")
        return len(found)

    def _take_new_port(self, pend: Dict[str, Any], ports_before: List[str]) -> Optional[Dict[str, Any]]:
        """The new port of this round. After a repeated add-public-ip, an earlier request may
        have created an IP too: every new port is this round's, one is tested and the others
        are removed at once."""
        prot_ports, prot_ips = self._protected()
        new = [x for x in self.api.public_inventory() if x["port_id"] not in set(ports_before)
               and x["port_id"] not in prot_ports and x["ip"] not in prot_ips]
        if not new:
            return None
        for extra in new[1:]:
            self.log.warning("extra_ip_removed", ip=extra["ip"], port_id=extra["port_id"],
                             detail="created by an earlier add-public-ip that answered with an error")
            ep = {"run_id": pend.get("run_id"), "round": pend.get("round"), "ports_before": ports_before,
                  "ip": extra["ip"], "port_id": extra["port_id"], "mac": extra.get("mac") or ""}
            with contextlib.suppress(AgentError, TransientError):
                self.request_release(ep)
                self._release_in_background(ep, None, recorded=True)
        return new[0]

    def _find_new_port(self, ports_before: List[str]) -> Optional[Dict[str, Any]]:
        new = [x for x in self.api.public_inventory() if x["port_id"] not in set(ports_before)]
        if len(new) > 1:
            raise AbortRun("%d new public ports appeared during the round (%s); refusing to guess"
                           % (len(new), ", ".join("%s/%s" % (x["ip"], x["port_id"]) for x in new)))
        return new[0] if new else None

    # ------------------------------------------------------------------ round --
    def one_round(self, run_id: str, n: int, seen: set) -> Dict[str, Any]:
        cfg = self.cfg
        rec: Dict[str, Any] = {"server": cfg["MANAGEMENT_IP"], "run_id": run_id, "round": n, "started_at": iso(), "ip": None,
                               "port_id": None, "verdict": "ERROR", "cycles": [], "links": [],
                               "released": None, "error": None}
        said = False
        while True:
            if self.release_failed:
                raise AbortRun("the removal of test IP(s) %s could NOT be confirmed; stopping. Run "
                               "`%s cleanup --yes` or remove them in the panel"
                               % (", ".join(self.release_failed), PROJECT))
            inv = self.api.public_inventory()
            mg = [x for x in inv if x["port_id"] == cfg["MANAGEMENT_PORT_ID"] and x["ip"] == cfg["MANAGEMENT_IP"]]
            if not mg:
                raise AbortRun("management IP %s is no longer on port %s; stopping"
                               % (cfg["MANAGEMENT_IP"], cfg["MANAGEMENT_PORT_ID"]))
            if len(inv) < int(cfg["MAX_PUBLIC_IPS_PER_SERVER"]):
                break
            if not self._releases_in_flight():
                raise AbortRun("server already has %d public IPv4 (cap %s); release extras in the panel"
                               % (len(inv), cfg["MAX_PUBLIC_IPS_PER_SERVER"]))
            if not said:
                self.log.say("  the server is at its limit of %s public IPs; waiting for ArvanCloud to "
                             "remove a previous test IP ..." % cfg["MAX_PUBLIC_IPS_PER_SERVER"])
                said = True
            nap(5)
        ports_before = sorted({p["port_id"] for p in self.api.ports() if p["port_id"]})
        pend: Dict[str, Any] = {"run_id": run_id, "round": n, "ports_before": ports_before,
                                "add_sent_at": iso(), "table": int(cfg["POLICY_TABLE"])}
        self.state.data["pending"] = pend
        self.state.save()                                   # write-ahead before the billable POST
        # ---- 1) allocate --------------------------------------------------------
        attempts = max(1, int(cfg["ADD_IP_ATTEMPTS"]))
        new = None
        for attempt in range(1, attempts + 1):
            self.log.info("allocate_request", round=n, firewall_name=cfg.get("FIREWALL_NAME"),
                          **({"attempt": "%d/%d" % (attempt, attempts)} if attempt > 1 else {}))
            data: Any = None
            server_error = False
            try:
                data = self._allocate_call()
            except AmbiguousRequestError as exc:
                self.log.warning("allocate_ambiguous", error=str(exc))
            except ApiError as exc:
                if not exc.transient:
                    if attempt == 1:
                        self.state.data["pending"] = None
                        self.state.save()
                    raise AbortRun("add-public-ip refused: %s" % exc)
                server_error = exc.status >= 500
                self.log.warning("allocate_ambiguous", error=str(exc))
            if isinstance(data, dict):
                fixed = [f for f in (data.get("fixed_ips") or []) if isinstance(f, dict)]
                ip4 = next((f.get("ip_address") for f in fixed if _is_ipv4(f.get("ip_address"))), None)
                pid = data.get("port_id") or data.get("id")
                if pid and ip4:
                    new = {"ip": ip4, "port_id": pid,
                           "mac": str(data.get("mac_addr") or data.get("mac_address") or "").lower()}
            if not new:   # reply lost or unparsed: find it by diffing the port list
                self.log.say("  waiting up to %ss for the new IP to show up in the port list ..."
                             % cfg["ALLOCATION_SETTLE_SEC"])
                new = self._wait_for(lambda: self._take_new_port(pend, ports_before),
                                     cfg["ALLOCATION_SETTLE_SEC"], 5)
            if new or not server_error or attempt == attempts:
                break
            self.log.warning("allocate_retry", round=n,
                             detail="ArvanCloud answered with a server error and no IP appeared within "
                                    "%ss; asking again (%d/%d)" % (cfg["ALLOCATION_SETTLE_SEC"], attempt + 1, attempts))
        if not new:
            # keep 'pending' (with ports_before): the IP may still show up later, and
            # `cleanup` will find and release it by diffing the port list again
            raise AbortRun("add-public-ip sent but no new port appeared within %ss; check the "
                           "panel, then run `%s cleanup --yes`" % (cfg["ALLOCATION_SETTLE_SEC"], PROJECT))
        if new["port_id"] in set(ports_before) or new["ip"] == cfg["MANAGEMENT_IP"]:
            raise AbortRun("allocation result points at a pre-existing port/IP (%s)" % new)
        pend.update(ip=new["ip"], port_id=new["port_id"], mac=new.get("mac") or "")
        self.state.save()
        rec.update(ip=new["ip"], port_id=new["port_id"], seen_before=new["ip"] in seen)
        self.last_rows.append(rec)                          # this run's report
        self.log.info("allocated", round=n, ip=new["ip"], port_id=new["port_id"], mac=new.get("mac"),
                      seen_before=rec["seen_before"])
        finished = False                                    # False: Ctrl-C / stop in flight
        try:
            self._configure_and_test(pend, rec)
            finished = True
        except (AgentError, TransientError) as exc:
            finished = True
            rec["error"] = str(exc)
            self.log.error("round_error", round=n, ip=new["ip"], error=str(exc))
            if isinstance(exc, AbortRun):
                rec["abort"] = True
        finally:
            # ---- 4) release (always; a stop request waits until it is requested) ---
            with shielded():
                self._finish_rec(rec)
                background = self.panel and bool(cfg["OVERLAP_RELEASE"])
                rotated = bool(cfg.get("DNS_RECORD") and finished and not rec.get("abort")
                               and self._rotate_dns(pend, rec))
                if rotated:
                    append_result(rec)
                else:
                    try:
                        self.request_release(pend)
                        requested = True
                    except (AgentError, TransientError) as exc:
                        requested = False
                        rec["released"] = False
                        rec["error"] = ((rec["error"] or "") + "; release: %s" % exc).lstrip("; ")
                    if requested and background:
                        self._release_in_background(pend, rec)
                    else:
                        if requested:
                            try:
                                rec["released"] = self.confirm_release(pend)
                            except (AgentError, TransientError) as exc:
                                rec["released"] = False
                                rec["error"] = ((rec["error"] or "") + "; release: %s" % exc).lstrip("; ")
                        if rec["released"]:
                            self.state.data["pending"] = None
                            self.state.save()
                        append_result(rec)
        return self._round_done(n, rec)

    def _round_done(self, n: int, rec: Dict[str, Any]) -> Dict[str, Any]:
        self.log.info("round_result", round=n, ip=rec["ip"], verdict=rec["verdict"],
                      why=rec.get("reason") or "", regions=rec["regions_text"],
                      released=("kept: %s points at it" % self.cfg["DNS_RECORD"]) if rec.get("kept") else
                      "being removed in the background" if rec["released"] is None else rec["released"])
        if rec["released"] is False:
            raise AbortRun("test IP %s (port %s) could NOT be confirmed released; stopping. Run "
                           "`%s cleanup --yes` or detach it in the panel" % (rec["ip"], rec["port_id"], PROJECT))
        if rec.get("abort"):
            raise AbortRun(rec["error"])
        return rec

    def _rotate_dns(self, pend: Dict[str, Any], rec: Dict[str, Any]) -> bool:
        """DNS rotation: point DNS_RECORD at this round's IP and keep the IP; then remove the IP
        the record pointed at before (kept by an earlier round). False if the record could not
        be updated: the round's IP is then released as usual and the record is left as it was."""
        fqdn, ip = self.cfg["DNS_RECORD"], pend["ip"]
        if self.cfg.get("DNS_ONLY_GOOD") and rec.get("verdict") != "GOOD":
            self.log.warning("dns_not_updated", record=fqdn, ip=ip, verdict=rec.get("verdict"),
                             detail="only a GOOD IP goes into the record; it keeps pointing at %s"
                             % ((self.state.kept or {}).get("ip") or "the IP it had"))
            return False
        try:
            before = self.api.dns_set_a(fqdn, ip)
        except (AgentError, TransientError) as exc:
            self.log.error("dns_update_failed", record=fqdn, ip=ip, error=str(exc))
            rec["error"] = ((rec.get("error") or "") + "; DNS: %s" % exc).lstrip("; ")
            return False
        self.log.info("dns_updated", record=fqdn, ip=ip, was=",".join(before) or "(new record)")
        old = self.state.kept
        with self.state.lock:
            self.state.data["kept"] = dict(pend, dns_record=fqdn, kept_at=iso())
            self.state.data["pending"] = None
            self.state.save()
        rec.update(kept=True, released=None)
        if old and old.get("port_id") and old.get("port_id") != pend.get("port_id"):
            self.log.info("removing_previous_ip", ip=old.get("ip"), port_id=old.get("port_id"))
            try:
                self.request_release(old)
                self._release_in_background(old, None, recorded=True)
            except (AgentError, TransientError) as exc:
                self.log.error("previous_ip_not_removed", ip=old.get("ip"), error=str(exc))
                with self.state.lock:                # still attached: remembered for cleanup
                    self.state.releasing.append({"pend": old, "rec": None, "recorded": True})
                    self.state.save()
        return True

    def release_kept(self) -> int:
        """Point the DNS record back at the management IP and remove the kept IP."""
        self._require_init()
        self.api.server_id = self.cfg["SERVER_ID"]
        kept = self.state.kept
        if not kept:
            print("no kept IP")
            return 0
        fqdn = kept.get("dns_record") or self.cfg.get("DNS_RECORD")
        if fqdn:
            self.api.dns_set_a(fqdn, self.cfg["MANAGEMENT_IP"])
            self.log.info("dns_updated", record=fqdn, ip=self.cfg["MANAGEMENT_IP"], was=kept.get("ip"))
        with self.state.lock:
            self.state.data["kept"] = None
            self.state.save()
        with shielded():
            ok = self.release(kept)
        if ok:
            append_result({"server": self.cfg["MANAGEMENT_IP"], "ip": kept.get("ip"), "port_id": kept.get("port_id"),
                           "run_id": kept.get("run_id"), "round": kept.get("round"), "finished_at": iso(),
                           "verdict": "RELEASED", "released": True})
            return 0
        with self.state.lock:
            self.state.releasing.append({"pend": kept, "rec": None, "recorded": True})
            self.state.save()
        return 2

    # ---------------------------------------------------------------- VM agent --
    def _vm_ssh_hosts(self) -> List[str]:
        """Where the server can be reached: a kept (GOOD) IP first, since management is
        unusable while it is attached; then the management IP."""
        kept = (self.state.kept or {}).get("ip")
        return [h for h in (kept, self.cfg["MANAGEMENT_IP"]) if h]

    def _vm_ssh(self, fn: Callable[[], Any]) -> Any:
        last: Optional[Exception] = None
        for host in self._vm_ssh_hosts():
            self.ssh.host = host
            try:
                return fn()
            except AgentError as exc:
                last = exc
                self.log.warning("vm_ssh_failed", host=host, error=str(exc)[:200])
            finally:
                self.ssh.host = self.cfg["MANAGEMENT_IP"]
        raise AgentError("could not reach the server over ssh (%s): %s"
                         % (", ".join(self._vm_ssh_hosts()), last))

    def vm_agent(self, action: str) -> int:
        """install | remove | show the VM agent (over ssh, with sudo)."""
        self._require_init()
        if action == "install":
            script = (VM_AGENT_SH.replace("__MIP__", self.cfg["MANAGEMENT_IP"]).replace("__LOG__", VM_AGENT_LOG)
                      .replace("__TARGETS__", " ".join(self.cfg["VM_PING_TARGETS"]))
                      .replace("__EVERY__", str(int(self.cfg["VM_PING_EVERY_SEC"]))))
            sh = ("cat > /usr/local/sbin/arvin-ip-watch <<'ARVIN_EOF'\n%sARVIN_EOF\n"
                  "chmod 755 /usr/local/sbin/arvin-ip-watch\n"
                  "cat > /etc/systemd/system/arvin-ip-watch.service <<'ARVIN_EOF'\n%sARVIN_EOF\n"
                  "systemctl daemon-reload\nsystemctl enable arvin-ip-watch >/dev/null 2>&1\n"
                  "systemctl restart arvin-ip-watch\nsleep 1\nsystemctl is-active arvin-ip-watch\n"
                  % (script, VM_AGENT_UNIT))
            out = self._vm_ssh(lambda: self.ssh.sudo_sh(sh, timeout=60)).stdout.strip()
            with self.state.lock:
                self.state.data["vm_agent"] = True
                self.state.save()
            print("VM agent installed on %s (%s): it pings %s from every new public IP, logged in %s"
                  % (self.cfg["MANAGEMENT_IP"], out.splitlines()[-1] if out else "?",
                     " and ".join(self.cfg["VM_PING_TARGETS"]), VM_AGENT_LOG))
            return 0
        if action == "remove":
            self._vm_ssh(lambda: self.ssh.sudo_sh(
                "systemctl disable --now arvin-ip-watch 2>/dev/null || true\n"
                "rm -f /usr/local/sbin/arvin-ip-watch /etc/systemd/system/arvin-ip-watch.service\n"
                "systemctl daemon-reload\n", timeout=60))
            with self.state.lock:
                self.state.data["vm_agent"] = False
                self.state.save()
            print("VM agent removed from %s" % self.cfg["MANAGEMENT_IP"])
            return 0
        rows = [r for r in load_results() if r.get("server") == self.cfg["MANAGEMENT_IP"] and r.get("ip")
                and r.get("round") != 0 and r.get("cycles")]
        print(self.vm_report(rows[-int(self.cfg.get("VM_SHOW_LAST") or 10):], since=0))
        return 0

    def vm_log(self) -> List[Dict[str, Any]]:
        out = self._vm_ssh(lambda: self.ssh.run("tail -n 3000 %s 2>/dev/null || true" % VM_AGENT_LOG,
                                                 check=False, timeout=60)).stdout
        entries = []
        for line in out.splitlines():
            with contextlib.suppress(ValueError):
                e = json.loads(line)
                if isinstance(e, dict) and e.get("ip"):
                    entries.append(e)
        return entries

    def vm_report(self, rows: List[Dict[str, Any]], since: float) -> str:
        """What the server itself saw for each tested IP: was the address on the VM, and could
        it ping VM_PING_TARGETS from it."""
        entries = self.vm_log()
        targets = list(self.cfg["VM_PING_TARGETS"])
        fmt = "%-16s %-7s %-12s " + " ".join("%-13s" for _ in targets) + " %s"
        lines = ["server-side checks on %s (the VM agent pings from each test IP):" % self.cfg["MANAGEMENT_IP"],
                 fmt % tuple(["IP", "STATE", "ON VM"] + ["ping " + t for t in targets] + ["ROUTE"])]
        result: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            ip = r["ip"]
            mine = [e for e in entries if e.get("ip") == ip and float(e.get("t") or 0) >= since]
            state = judge_row(r)[0] if r.get("cycles") else r.get("verdict") or "?"
            if not mine:
                cells = ["no"] + ["-" for _ in targets] + ["the panel never put this address on the VM"]
                result[ip] = {"on_vm": False}
            else:
                cells = ["yes (%s)" % (mine[-1].get("dev") or "?")]
                res: Dict[str, Any] = {"on_vm": True, "dev": mine[-1].get("dev"), "route": mine[-1].get("route")}
                for t in targets:
                    ok = sum(1 for e in mine if e.get(t) == "ok")
                    cells.append("%s %d/%d" % ("ok" if ok else "FAIL", ok, len(mine)))
                    res[t] = "%d/%d" % (ok, len(mine))
                cells.append(str(mine[-1].get("route") or "")[:60])
                result[ip] = res
            r["vm"] = result[ip]
            lines.append((fmt % tuple([ip, state] + cells)).rstrip())
            if mine:
                fails = [e for e in mine if any(e.get(t) == "fail" for t in targets)]
                if fails:
                    t0, t1 = (time.strftime("%H:%M:%S", time.localtime(float(e["t"]))) for e in (fails[0], fails[-1]))
                    first_seen = time.strftime("%H:%M:%S", time.localtime(float(mine[0]["t"])))
                    lines.append("%-16s   ping failed in %d of %d tests, between %s and %s (on the VM since %s)"
                                 % ("", len(fails), len(mine), t0, t1, first_seen))
        lines.append("ON VM no: the address never showed up on the server. ping FAIL from an address that "
                     "is on the VM: the server cannot send from it (routing on the VM, or ArvanCloud's network)")
        text = "\n".join(lines)
        with contextlib.suppress(OSError):
            with open(os.path.join(server_dir(self.cfg["MANAGEMENT_IP"]), "vm-checks.txt"), "a",
                      encoding="utf-8") as fh:
                fh.write("\n[%s]\n%s\n" % (iso(), text))
        return text

    def vm_report_after_run(self) -> None:
        """After a run: if the VM agent is installed, print what the server saw."""
        if not self.state.data.get("vm_agent") or not self.last_rows:
            return
        try:
            print("\n" + self.vm_report([r for r in self.last_rows if r.get("ip")],
                                        since=self.run_started - 60))
        except AgentError as exc:
            self.log.warning("vm_report_failed", error=str(exc)[:300],
                             detail="run `%s vm-agent show` later" % PROJECT)

    def _finish_rec(self, rec: Dict[str, Any]) -> None:
        """The verdict of a tested IP, from its checks."""
        rec["finished_at"] = iso()
        vs = [c["verdict"] for c in rec["cycles"]]
        rec["regions_text"] = regions_text(rec.get("regions") or {})
        rec.update(checks=checks_text(vs), reachable_cycles=vs.count(REACHABLE),
                   iran_only_cycles=vs.count(IRAN_ONLY), blocked_cycles=vs.count(BLOCKED),
                   down_cycles=vs.count(DOWN), inconclusive_cycles=vs.count(INCONCLUSIVE),
                   best_ok_ratio=max([c.get("ok_ratio") or 0 for c in rec["cycles"]] or [None]))
        if vs:
            rec["verdict"], rec["reason"] = aggregate_verdict(vs)

    def _allocate_call(self) -> Any:
        """Send add-public-ip with the default firewall: {"type": "ipv4", "security_groups": [id]}.
        ArvanCloud refuses a request with no firewall, and a refusal creates nothing, so a
        refusal because the server is busy (e.g. still removing an IP) is asked again."""
        fw = self.api.firewall_for_new_ip()
        self.log.info("allocate_firewall", firewall_name=self.cfg.get("FIREWALL_NAME"), firewall_ids=fw)
        body = {"type": self.cfg["IP_TYPE"], "security_groups": fw}
        start, said = time.time(), False
        while True:
            try:
                return self.api.add_public_ip(body)
            except ApiError as exc:
                limit = float(self.cfg["RELEASE_TIMEOUT_SEC"]) if self._releases_in_flight() else 60.0
                if not _server_busy(exc) or time.time() - start >= limit:
                    raise
                if not said:
                    self.log.say("  ArvanCloud says the server is busy (%s); asking again every %ss ..."
                                 % (str(exc)[-120:], self.cfg["BUSY_RETRY_SEC"]))
                    said = True
                nap(float(self.cfg["BUSY_RETRY_SEC"]))

    def _configure_and_test(self, pend: Dict[str, Any], rec: Dict[str, Any]) -> None:
        cfg, ip = self.cfg, pend["ip"]
        # ---- 2) wait for the port and the NIC; configure it inside the VM ------
        port: Dict[str, Any] = {}

        def listed() -> bool:
            nonlocal port
            port = next((x for x in self.api.ports() if x["port_id"] == pend["port_id"]), {})
            return bool(port and port.get("mac"))

        if not self._wait_for(listed, cfg["PORT_ACTIVE_TIMEOUT_SEC"], 5):
            raise AgentError("port %s is not listed with a MAC address after %ss"
                             % (pend["port_id"], cfg["PORT_ACTIVE_TIMEOUT_SEC"]))
        first: Optional[Dict[str, Any]] = None
        if self.panel:
            # the panel writes the netplan config and the route for the new IP by itself
            settle = float(cfg["NEW_IP_SETTLE_SEC"])
            self.log.info("waiting_for_panel", ip=ip, seconds=int(settle),
                          note="the panel configures the IP on the VM; management is unusable meanwhile")
            nap(settle)
            first = self._wait_ready(ip, rec)       # the first check anyone answered = check 1
        else:
            self._ssh_configure(pend, rec, port)
        # ---- informational: TCP from this Mac ----------------------------------------
        if checks_a_port(cfg):
            try:
                with socket.create_connection((ip, int(cfg["CHECK_PORT"])), timeout=5):
                    rec["from_mac_tcp"] = True
            except OSError:
                rec["from_mac_tcp"] = False
        # ---- 3) test from Iran and outside Iran ---------------------------------------
        if first is not None and rec.get("ready") is False:
            self._record_cycle(rec, first)          # nobody answered within READY_WAIT_SEC: DOWN
            if cfg["DOWN_PING_CHECK"]:
                self._diagnose_down(pend, rec)
            if cfg.get("PAUSE_ON_DOWN") and sys.stdin.isatty():
                self.log.say(
                    "\n  PAUSED: %s (port %s, MAC %s) is attached but answers nobody.\n"
                    "  Open the server's console in the panel and run:\n"
                    "    ip -br addr; ip route; ip rule; sudo tcpdump -ni any icmp or port 22\n"
                    "  (then ping %s from anywhere and watch tcpdump). Press Enter to release it and go on ..."
                    % (ip, pend.get("port_id"), pend.get("mac"), ip))
                with contextlib.suppress(EOFError):
                    input()
            return
        for i in range(int(cfg["CHECKS_PER_IP"])):
            self.guard_beat()
            if i == 0 and first is not None:
                res = first
            else:
                if i or rec.get("ready_probes"):
                    self.log.say("  waiting for the next check of %s (checks of one IP are %ss apart) ..."
                                 % (ip, cfg["CHECK_SPACING_SEC"]))
                    nap(self.ch.last_own_submit + float(cfg["CHECK_SPACING_SEC"]) - time.time())
                try:
                    res = self.reach.cycle(ip, "test-ip")
                except InconclusiveError as exc:
                    res = {"verdict": INCONCLUSIVE, "why": str(exc)}
            self._record_cycle(rec, res)
            if res.get("verdict") == DOWN:
                # unreachable from every region: a server/network fault, not an Iran block
                if self.panel:
                    if i + 1 < int(cfg["CHECKS_PER_IP"]):      # maybe the panel is not done yet
                        self.log.say("  %s is not answering from anywhere yet; waiting %ss before the "
                                     "next check ..." % (ip, cfg["DOWN_RETRY_WAIT_SEC"]))
                        nap(float(cfg["DOWN_RETRY_WAIT_SEC"]))
                    continue
                self._diagnose_down(pend, rec)      # ssh mode: collect facts while the IP is up
                break
        if self.panel and rec["cycles"] and all(c["verdict"] == DOWN for c in rec["cycles"]) \
                and cfg["DOWN_PING_CHECK"]:
            self._diagnose_down(pend, rec)

    @staticmethod
    def _record_cycle(rec: Dict[str, Any], res: Dict[str, Any]) -> None:
        rec["cycles"].append({k: res.get(k) for k in ("verdict", "why", "ok", "fail", "unknown",
                                                     "control_ok", "outside_ok", "outside_fail",
                                                     "ok_ratio", "link") if k in res})
        tot = rec.setdefault("regions", {})
        for region, d in (res.get("by_region") or {}).items():
            t = tot.setdefault(region, {"ok": 0, "fail": 0, "unknown": 0})
            for k in ("ok", "fail", "unknown"):
                t[k] += int(d.get(k) or 0)
        if res.get("link"):
            rec["links"].append(res["link"])

    def _wait_ready(self, ip: str, rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Panel mode: the panel needs a variable time to configure a new IP, and an IP checked
        before it is up looks DOWN everywhere. Check it (Iran and outside Iran, one request) every
        CHECK_SPACING_SEC until some node answers; that check is returned and counts as check 1.
        Nobody answers within READY_WAIT_SEC: the last check is returned and rec["ready"] is
        False (the IP is DOWN). READY_WAIT_SEC 0, or check-host never answering: None."""
        cfg = self.cfg
        wait = float(cfg["READY_WAIT_SEC"])
        if wait <= 0:
            return None
        spacing = float(cfg["CHECK_SPACING_SEC"])
        start, tries = time.time(), max(1, int(wait // max(spacing, 1.0)) + 1)
        waited0 = self.ch.waited

        def elapsed() -> int:                       # time spent waiting for check-host.net excluded
            return int(time.time() - start - (self.ch.waited - waited0))

        last: Optional[Dict[str, Any]] = None
        for n in range(tries):
            if rec.get("ready_probes"):              # two requests about one IP stay CHECK_SPACING_SEC apart
                nap(self.ch.last_own_submit + spacing - time.time())
            self.guard_beat()
            rec["ready_probes"] = rec.get("ready_probes", 0) + 1
            try:
                res = self.reach.cycle(ip, "test-ip" if n == 0 else "ready")
            except InconclusiveError as exc:
                self.log.warning("ready_check_failed", ip=ip, error=str(exc))
                continue
            last = res
            if int(res.get("ok") or 0) + int(res.get("outside_ok") or 0) > 0:
                rec.update(ready=True, ready_from="iran" if res.get("ok") else "outside",
                           ready_after_sec=elapsed())
                if n:
                    self.log.say("  %s answers after %ds; that check counts as check 1"
                                 % (ip, rec["ready_after_sec"]))
                return res
            if elapsed() >= wait or n + 1 >= tries:
                break
            self.log.say("  %s does not answer from anywhere yet (the panel may still be setting it up); "
                         "checking again in %ds ..." % (ip, int(spacing)))
        if last is None:
            return None
        rec.update(ready=False, ready_after_sec=elapsed())
        self.log.warning("not_ready", ip=ip, waited_sec=rec["ready_after_sec"])
        self.log.say("  %s did not answer from anywhere within %ds: DOWN" % (ip, int(wait)))
        return last

    def _mgmt_back(self) -> bool:
        """Panel mode: after a release the panel restores the management route. Wait for
        port SSH_PORT on the management IP to accept a connection again (a few probes only:
        sshd penalises sources that connect often without logging in)."""
        cfg = self.cfg
        deadline = time.time() + float(cfg["MGMT_RETURN_WAIT_SEC"])
        while True:
            try:
                with socket.create_connection((cfg["MANAGEMENT_IP"], int(cfg["SSH_PORT"])), timeout=8):
                    self.log.info("management_back", ip=cfg["MANAGEMENT_IP"])
                    return True
            except OSError:
                if time.time() >= deadline:
                    self.log.warning("management_not_back_yet", ip=cfg["MANAGEMENT_IP"],
                                     waited_sec=cfg["MGMT_RETURN_WAIT_SEC"])
                    return False
                nap(20)

    def _ssh_configure(self, pend: Dict[str, Any], rec: Dict[str, Any], port: Dict[str, Any]) -> None:
        """ssh mode only: put the test IP on its NIC with source policy routing."""
        cfg, ip = self.cfg, pend["ip"]
        pend["mac"] = pend.get("mac") or port["mac"]
        if not pend["mac"]:
            raise AgentError("unknown MAC for port %s" % pend["port_id"])
        ifname = self._wait_for(lambda: self.ssh.iface_for_mac(pend["mac"]), cfg["NIC_APPEAR_TIMEOUT_SEC"])
        if not ifname:
            raise AgentError("no NIC with MAC %s appeared in the VM within %ss (no NIC hot-plug?)"
                             % (pend["mac"], cfg["NIC_APPEAR_TIMEOUT_SEC"]))
        if ifname == cfg["MANAGEMENT_IFACE"]:
            raise AbortRun("new port's MAC maps to the management interface %s; refusing" % ifname)
        pend["iface"] = ifname
        cidr, gw = port.get("cidr"), port.get("gateway")
        with contextlib.suppress(ValueError, TypeError):
            if cidr and ipaddress.ip_address(ip) not in ipaddress.ip_network(cidr, strict=False):
                cidr = gw = None                    # listing does not match this IP: use the NIC
        if not (cidr and gw):           # fallback: what DHCP put on the NIC
            ai = self.ssh.addr_info(ip)
            gw = gw or self.ssh.gateway_on(ifname)
            if ai and not cidr:
                cidr = str(ipaddress.ip_network("%s/%d" % (ip, ai[1]), strict=False))
        if not (cidr and gw):
            raise AgentError("cannot determine subnet/gateway for %s" % ip)
        pend.update(plen=ipaddress.ip_network(cidr, strict=False).prefixlen, cidr=cidr, gateway=gw)
        self.state.save()
        tvars = sh_vars(IF=ifname, IP=ip, PLEN=pend["plen"], NET=str(ipaddress.ip_network(cidr, strict=False)),
                        GW=gw, T=pend["table"], PR=cfg["POLICY_PRIORITY"])
        guard = ""
        if cfg["PROTECT_MGMT_ROUTE"] and cfg["MGMT_GUARD"]:     # the guard keeps these in place
            guard = ("mkdir -p /run/arvin-agent-badip\ncat > /run/arvin-agent-badip/test.env <<'E'\n"
                     + tvars + "E\n")
        self.ssh.sudo_sh(tvars + guard + TESTIP_UP_SH)
        self.log.info("configured", ip=ip, iface=ifname, cidr=cidr, gateway=gw)
        # management must still be fine
        if not self.ssh.fresh_ok():
            raise AgentError("the management IP stopped accepting new SSH connections after the "
                             "test IP was configured")
        self.ssh.run("true", timeout=30)
        # ---- outbound from the test IP -------------------------------------------
        eg = self.ssh.egress_from(ip)
        rec["egress_ok"] = (eg == ip)
        if eg != ip:
            self.log.warning("egress_mismatch", ip=ip, seen=eg)

    def _diagnose_down(self, pend: Dict[str, Any], rec: Dict[str, Any]) -> None:
        cfg, ip = self.cfg, pend["ip"]
        out = ["test IP %s on %s, iface %s, subnet %s, gateway %s"
               % (ip, cfg["MANAGEMENT_IP"], pend.get("iface"), pend.get("cidr"), pend.get("gateway")),
               "tcp %s:%s from this computer: %s" % (ip, cfg["CHECK_PORT"], rec.get("from_mac_tcp")), ""]
        try:
            if self.panel:
                raise AgentError("panel mode: no ssh while a test IP is attached")
            p = self.ssh.sudo_sh(sh_vars(IF=pend.get("iface") or "", IP=ip, GW=pend.get("gateway") or "",
                                         T=pend.get("table"), PORT=cfg["CHECK_PORT"]) + TESTIP_DIAG_SH,
                                 check=False, timeout=90)
            out.append(p.stdout + (("\n[stderr]\n" + p.stderr) if p.stderr.strip() else ""))
        except AgentError as exc:
            out.append("could not collect from the VM: %s" % exc)
        if "ping" not in check_types(cfg):          # does ICMP get through when TCP does not?
            saved = cfg["CHECK_TYPE"]
            try:
                cfg["CHECK_TYPE"] = "ping"
                pr = self.reach.cycle(ip, "diag-ping")
                out.append("\ncheck-host PING from all regions: %s (%s) %s  %s"
                           % (pr.get("verdict"), pr.get("why"), regions_text(pr.get("by_region") or {}),
                              pr.get("link")))
                rec["diag_ping"] = pr.get("verdict")
            except AgentError as exc:
                out.append("\ncheck-host ping failed: %s" % exc)
            finally:
                cfg["CHECK_TYPE"] = saved
        path = os.path.join(server_dir(cfg["MANAGEMENT_IP"]), "diag-%s.txt" % ip)
        with contextlib.suppress(OSError):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(out) + "\n")
        rec["diag_file"] = path
        self.log.say("\n----- diagnostics for DOWN test IP %s (saved to %s) -----\n%s\n"
                     "----- end of diagnostics -----\n" % (ip, path, "\n".join(out)))

    # -------------------------------------------------------------------- run --
    def test(self, rounds: int, summary: bool = True) -> int:
        """Run `rounds` rounds on this server. summary=False (parallel run): the caller prints
        one combined summary for all servers."""
        self.last_rows = []
        self.run_started = time.time()
        _TL.stopping = False
        self._require_init()
        self.api.server_id = self.cfg["SERVER_ID"]
        run_id = time.strftime("%Y%m%d-%H%M%S-") + _uuid.uuid4().hex[:4]
        self.state.data["runs"] = int(self.state.data.get("runs") or 0) + 1
        self.state.save()
        seen = {r.get("ip") for r in load_results() if r.get("ip")}
        self.log.info("run_start", run_id=run_id, rounds=rounds, server=self.cfg["SERVER_ID"],
                      mgmt_ip=self.cfg["MANAGEMENT_IP"])
        if not self.panel:
            self.ssh.run("true")
        if self.cfg["BASELINE_CHECK"]:
            with contextlib.suppress(InconclusiveError):
                b = self.reach.cycle(self.cfg["MANAGEMENT_IP"], "baseline-mgmt")
                append_result({"server": self.cfg["MANAGEMENT_IP"], "run_id": run_id, "round": 0, "ip": self.cfg["MANAGEMENT_IP"],
                               "port_id": self.cfg["MANAGEMENT_PORT_ID"], "finished_at": iso(),
                               "verdict": "MGMT-" + aggregate_verdict([b["verdict"]])[0],
                               "links": [b.get("link")] if b.get("link") else [], "released": "n/a"})
        out = self.last_rows
        rc = 0
        try:
            if self.state.pending or self.state.releasing:
                with shielded():
                    self._resume_leftovers()       # IPs left by an interrupted run: remove them
            self.protect_mgmt()
            for n in range(1, rounds + 1):
                slot = IP_BUDGET.take() if IP_BUDGET is not None else None
                if IP_BUDGET is not None and slot is None:
                    break                          # the run has tested its total number of IPs
                if n > 1:
                    nap(float(self.cfg["ROUND_SPACING_SEC"]))
                if slot is not None:
                    self.log.say("\n===== IP %d of %d in this run (round %d on this server) ====="
                                 % (slot, IP_BUDGET.total, n))
                else:
                    self.log.say("\n===== round %d/%d =====" % (n, rounds))
                self.guard_beat()
                if n == 1 or CheckHost.down_since is not None:
                    self.reach.preflight(self.cfg["MANAGEMENT_IP"])
                rec = self.one_round(run_id, n, seen)
                seen.add(rec["ip"])
        except AbortRun as exc:
            self.log.error("run_aborted", reason=str(exc))
            rc = 2
        except (KeyboardInterrupt, StopRequested):
            _TL.stopping = True                    # from here on this thread's sleeps are ordinary
            self.log.warning("interrupted")
            pend = self.state.pending
            if pend and not pend.get("port_id"):
                # Stopped between the request for an IP and the API listing it (that takes a
                # while). Wait for it to appear, so it can be released instead of left behind.
                self.log.say("\nstopping: waiting for the IP that was just requested, to release it ...")
                with contextlib.suppress(AgentError):
                    found = self._wait_for(lambda: self._find_new_port(pend.get("ports_before") or []),
                                           self.cfg["ALLOCATION_SETTLE_SEC"], 5)
                    if found:
                        pend.update(ip=found["ip"], port_id=found["port_id"], mac=found["mac"])
                        self.state.save()
            if pend and pend.get("port_id"):
                self.log.say("\nstopping: removing the in-flight test IP %s ..." % pend.get("ip"))
                with contextlib.suppress(AgentError):
                    self.request_release(pend)
                    self._release_in_background(pend, None)
            rc = 4
        finally:
            pend = self.state.pending
            if pend and not pend.get("port_id") and not getattr(_TL, "stopping", False):
                # an add-public-ip that answered with an error / never answered: ArvanCloud may
                # still create the IP. Watch for it now, so it is not left attached.
                with shielded(), contextlib.suppress(AgentError, TransientError):
                    self.sweep_unconfirmed(float(self.cfg["LATE_IP_WAIT_SEC"]))
            self.unprotect_mgmt()
            try:
                self._wait_background_releases()
            except KeyboardInterrupt:
                self.log.say("\nnot waiting any longer. The removal requests were sent and ArvanCloud "
                             "finishes them; the next run (or `%s cleanup --yes`) confirms them." % PROJECT)
                rc = 4
        if (self.panel and out and not self.release_failed and not self.state.releasing
                and not self._releases_in_flight() and not self.state.kept):
            self._mgmt_back()
        if self.state.kept:
            self.log.say("\nkept: %s is attached and %s points at it (`%s cleanup --yes --release-kept` "
                         "points the record back at %s and removes it)"
                         % (self.state.kept.get("ip"), self.state.kept.get("dns_record"), PROJECT,
                            self.cfg["MANAGEMENT_IP"]))
        if summary:
            print("\n" + run_report(out))
            self.vm_report_after_run()
            save_state_file()
            if self.state.pending or self.state.releasing:
                print("\n!! a test IP is still attached or not confirmed removed: run `%s cleanup --yes`"
                      % PROJECT)
            print("results: %s  (table: `%s state`, file: %s)"
                  % (os.path.join(HOME_DIR, "results.csv"), PROJECT, os.path.join(HOME_DIR, "state.txt")))
        if self.state.pending or self.state.releasing:
            rc = rc or 2
        return rc

    def dry_run_report(self, rounds: int) -> int:
        self._require_init()
        self.api.server_id = self.cfg["SERVER_ID"]
        inv = self.api.public_inventory()
        print("DRY RUN: nothing is allocated, configured or released.\n")
        print("server %s, public IPv4 now: %s" % (self.cfg["SERVER_ID"], ", ".join(x["ip"] for x in inv)))
        if not self.panel and self.cfg["PROTECT_MGMT_ROUTE"]:
            print("\nonce per run, in the VM as root (pins mgmt replies; %ss watchdog):\n%s"
                  % (self.cfg["MGMT_WATCHDOG_SEC"], self._mgmt_vars() + MGMT_PROTECT_SH))
        a, d = self.api.add_public_ip_preview(), self.api.detach_preview("<NEW_PORT_ID>")
        try:
            fw = self.api.firewall_for_new_ip()              # read-only lookup of the firewall's ID
        except AgentError as exc:
            fw = ["<not found: %s>" % exc]
        print("each of %d rounds:" % rounds)
        print("  1. %s %s %s" % (a["method"], a["url"],
                                 json.dumps({"type": self.cfg["IP_TYPE"], "security_groups": fw})))
        if self.panel:
            print("  2. wait for the new port in GET /networks, then %ss for the panel to configure it "
                  "on the VM (no ssh; management is unusable until step 4)" % self.cfg["NEW_IP_SETTLE_SEC"])
            if self.cfg["OVERLAP_RELEASE"]:
                print("     (step 4 is confirmed in the background: the next IP starts while ArvanCloud "
                      "removes this one, up to %s public IPs on the server)" % self.cfg["MAX_PUBLIC_IPS_PER_SERVER"])
            if float(self.cfg["READY_WAIT_SEC"]) > 0:
                print("     then check it every %ss (Iran and outside Iran at once) until a node answers, "
                      "up to %ss; that check counts as check 1"
                      % (self.cfg["CHECK_SPACING_SEC"], self.cfg["READY_WAIT_SEC"]))
        else:
            print("  2. wait for the new port in GET /networks + its NIC (MAC) in the VM, then as root:")
            print("     " + TESTIP_UP_SH.strip().replace("\n", "\n     "))
        print("  3. %d check-host %s cycle(s) to <NEW_IP>%s from: %s"
              % (int(self.cfg["CHECKS_PER_IP"]), self.cfg["CHECK_TYPE"],
                 ":%s" % self.cfg["CHECK_PORT"] if checks_a_port(self.cfg) else "",
                 ", ".join(n.split(".")[0] for n in self.ch.probe_nodes())))
        if self.cfg.get("DNS_RECORD"):
            print("  4. DNS rotation: PUT %s (A record %s -> <NEW_IP>); the new IP is KEPT, and the IP "
                  "kept before is removed: %s %s"
                  % (self.api._dns_url("<zone>", "<record id>"), self.cfg["DNS_RECORD"], d["method"], d["url"]))
        else:
            print("  4. %s %s%s, then wait until the port is gone"
                  % (d["method"], d["url"], " " + json.dumps(d["body"]) if d["body"] is not None else ""))
        print("  5. append to %s" % os.path.join(HOME_DIR, "results.csv"))
        print("\nmutating HTTP requests made during this dry run: %d" % len(self.http.mutations))
        return 0

    # ---------------------------------------------------------------- cleanup --
    def cleanup(self, release_kept: bool = False) -> int:
        """Remove every test IP an interrupted run left behind, and wait until it is confirmed.
        The IP kept for DNS rotation is left alone unless release_kept."""
        self._require_init()
        self.api.server_id = self.cfg["SERVER_ID"]
        if release_kept:
            rc = self.release_kept()
            if rc:
                return rc
        elif self.state.kept:
            print("kept (DNS record points at it, not removed): %s" % self.state.kept.get("ip"))
        if not (self.state.pending or self.state.releasing):
            print("nothing pending")
            return 0
        with shielded():
            n = self._resume_leftovers()
            if not n:
                print("nothing was left attached")
                return 0
            self._wait_background_releases()
        self.unprotect_mgmt()
        if self.release_failed:
            print("NOT confirmed yet: %s; check the panel and re-run cleanup" % ", ".join(self.release_failed))
            return 2
        print("released")
        return 0

REGION_ORDER = [("iran", "IR"), ("europe", "EU"), ("usa", "US"), ("asia", "ASIA"), ("other", "OTHER")]


def regions_text(regions: Dict[str, Dict[str, int]]) -> str:
    parts = []
    for key, label in REGION_ORDER:
        d = regions.get(key)
        if d:
            concl = int(d.get("ok", 0)) + int(d.get("fail", 0))
            parts.append("%s %s/%s" % (label, d.get("ok", 0), concl))
    return "  ".join(parts)


def _ip_key(ip: Any) -> Tuple[int, Any]:
    try:
        return 0, int(ipaddress.ip_address(str(ip)))
    except ValueError:
        return 1, str(ip)


def latest_per_ip(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One row per (server, ip): its newest test. A row without checks (an IP released after
    an error) is only used when the IP was never tested. `released` is the IP's latest
    release status, so an IP that `cleanup` released later is not shown as still attached."""
    last: Dict[Tuple[str, str], Dict[str, Any]] = {}
    released: Dict[Tuple[str, str], Any] = {}
    for r in rows:
        if not r.get("ip") or r.get("round") == 0:
            continue
        key = (r.get("server") or "", r["ip"])
        if r.get("released") in (True, False):
            released[key] = r["released"]
        if r.get("cycles") or not (last.get(key) or {}).get("cycles"):
            last[key] = r
    out = [dict(r, released=released[k]) if k in released else r for k, r in last.items()]
    return sorted(out, key=lambda r: (r.get("server") or "", _ip_key(r.get("ip"))))


STATE_ORDER = ["GOOD", "BAD", "MIXED", "DOWN", "INCONCLUSIVE"]
STATE_FMT = "%-16s %-13s %-40s %-6s %-7s %-5s %-5s %-6s %s"


def state_table(rows: List[Dict[str, Any]]) -> str:
    """One line per tested IP: its state, why, and each region's reachable/tested node counts
    from its latest test. GOOD first, then BAD, then the rest."""
    if not rows:
        return "(no tested IPs yet)"
    judged = [(r,) + judge_row(r) for r in rows]
    tested = [x for x in judged if x[0].get("cycles")]
    untested = [x[0] for x in judged if not x[0].get("cycles")]
    servers = sorted({x[0].get("server") or "" for x in tested})
    lines: List[str] = []
    for srv in servers:
        if len(servers) > 1:
            lines += ["", "== server %s ==" % (srv or "?")]
        lines.append(STATE_FMT % ("IP", "STATE", "WHY", "IRAN", "EUROPE", "USA", "ASIA", "OTHER", "LAST TEST"))
        mine = [x for x in tested if (x[0].get("server") or "") == srv]
        mine.sort(key=lambda x: (STATE_ORDER.index(x[1]) if x[1] in STATE_ORDER else len(STATE_ORDER),
                                 _ip_key(x[0].get("ip"))))
        for r, state, why in mine:
            if r.get("released") is False:
                why = ("STILL ATTACHED" + ("; " + why if why else ""))
            regs = r.get("regions") or {}
            cells = []
            for key, _label in REGION_ORDER:
                d = regs.get(key)
                cells.append("%s/%s" % (d["ok"], d["ok"] + d["fail"]) if d else "-")
            lines.append((STATE_FMT % (r["ip"], state, why[:40], *cells,
                                       str(r.get("finished_at") or "").replace("T", " ")[:16])).rstrip())
    lines.append("")
    for state in STATE_ORDER:
        ips = sorted({x[0]["ip"] for x in tested if x[1] == state}, key=_ip_key)
        if ips:
            lines.append("%-5s %d: %s" % (state, len(ips), ", ".join(ips)))
    gone = sorted({r["ip"] for r in untested if r.get("released") is not False}, key=_ip_key)
    stuck = sorted({r["ip"] for r in untested if r.get("released") is False}, key=_ip_key)
    if gone:
        lines.append("not tested (released after an error): %s" % ", ".join(gone))
    if stuck:
        lines.append("STILL ATTACHED, not tested: %s  (run `%s cleanup --yes`, or remove it in the panel)"
                     % (", ".join(stuck), PROJECT))
    lines += ["",
              "counts are reachable/tested nodes in that region, from the IP's latest test",
              "GOOD = reachable from Iran AND from outside Iran",
              "BAD  = Iran only (no node outside Iran reached it), or blocked in Iran (only outside did)"]
    return "\n".join(lines).lstrip("\n")


def run_report(rows: List[Dict[str, Any]]) -> str:
    """The IPs tested in THIS run, with their state (`state` shows every IP ever tested)."""
    rows = [r for r in rows if r.get("ip")]
    if not rows:
        return "this run: no IP was tested"
    return ("===== this run: %d IP(s) tested =====\n" % len(rows)) + state_table(latest_per_ip(rows))


def save_state_file() -> str:
    with IO_LOCK:
        text = state_table(latest_per_ip(load_results()))
        with contextlib.suppress(OSError):
            os.makedirs(HOME_DIR, exist_ok=True)
            with open(os.path.join(HOME_DIR, "state.txt"), "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
    return text


def summary_table(rows: List[Dict[str, Any]]) -> str:
    """One line per round. checks: one letter per check (R reachable, I Iran only,
    B blocked in Iran, D down, ? unclear)."""
    if not rows:
        return "(no results)"
    fmt = "%-20s %-16s %-5s %-16s %-12s %-6s %-8s %s"
    lines = [fmt % ("finished", "server", "round", "ip", "verdict", "checks", "released", "regions / why")]
    for r in rows:
        state, why = judge_row(r)
        regions = regions_text(r.get("regions") or {}) or r.get("regions_text") or ""
        lines.append((fmt % (r.get("finished_at") or "", r.get("server") or "-", r.get("round"),
                             r.get("ip") or "-", state, checks_text(row_check_kinds(r)) or "-",
                             r.get("released"),
                             regions + ("   (%s)" % why if why and r.get("cycles") else ""))).rstrip())
        if r.get("error"):
            lines.append("      error: %s" % r["error"])
    return "\n".join(lines)


# =============================================================================
# CLI
# =============================================================================
EPILOG = """\
typical first use on Windows (PowerShell):
  ssh-add $HOME/.ssh/id_ed25519                # ssh-agent service must be running
  $env:ARVAN_API_KEY = Read-Host -MaskInput "API key"
  python arvin_agent_badip.py init             # reads arvin-agent-badip.yaml
  python arvin_agent_badip.py preflight
  python arvin_agent_badip.py test --dry-run
  python arvin_agent_badip.py test --rounds 1 --yes

typical first use (on your Mac):
  ssh-add --apple-use-keychain ~/.ssh/id_ed25519
  security add-generic-password -U -a "$USER" -s %(p)s -w      # paste the API key
  ./arvin_agent_badip.py init        # reads management_ip (one or "ip1, ip2") from the YAML
  ./arvin_agent_badip.py preflight
  ./arvin_agent_badip.py test --dry-run
  ./arvin_agent_badip.py test --rounds 1 --yes        # one billable round first
  ./arvin_agent_badip.py test --yes                   # 5 rounds
  ./arvin_agent_badip.py results --bad

exit codes: 0 ok, 1 error, 2 aborted / something left pending, 4 interrupted
""" % {"p": PROJECT}


def run_parallel(cfgs: List[Dict[str, Any]]) -> int:
    """Test every server at the same time: one worker thread per server. Each server runs its
    own rounds; check-host requests from all of them are paced together. Ctrl-C asks every
    worker to stop, and each one first releases the test IP it has attached."""
    global PARALLEL_ACTIVE
    agents: List[Agent] = []
    codes: Dict[str, int] = {}
    for c in cfgs:
        ip = c["MANAGEMENT_IP"]
        try:
            agents.append(Agent(c, EventLog(c, tag=ip)))
        except AgentError as exc:
            print("error [%s]: %s" % (ip, exc), file=sys.stderr)
            codes[ip] = 1

    def work(agent: Agent) -> None:
        ip = agent.cfg["MANAGEMENT_IP"]
        try:
            codes[ip] = agent.test(int(agent.cfg["ROUNDS"]), summary=False)
        except AgentError as exc:
            agent.log.error("server_failed", error=str(exc))
            codes[ip] = 1
        except StopRequested:
            codes[ip] = 4
        except Exception as exc:  # noqa: BLE001 - one server must not take the others down
            agent.log.error("server_crashed", error="%s: %s" % (type(exc).__name__, exc))
            codes[ip] = 1

    print("testing %d servers at the same time: %s" % (len(agents), ", ".join(a.cfg["MANAGEMENT_IP"] for a in agents)))
    threads = [threading.Thread(target=work, args=(ag,), name=ag.cfg["MANAGEMENT_IP"]) for ag in agents]
    stopped = False
    STOP.clear()
    PARALLEL_ACTIVE = True
    try:
        for t in threads:
            t.start()
        while any(t.is_alive() for t in threads):
            for t in threads:
                t.join(0.5)
    except KeyboardInterrupt:
        stopped = True
        with IO_LOCK:
            print("\nCtrl-C: stopping every server. Attached test IPs are released first; "
                  "this can take a few minutes ...", flush=True)
        STOP.set()
        for t in threads:           # a second Ctrl-C ends the wait; the workers still finish releasing
            if t.ident is not None:
                t.join()
    PARALLEL_ACTIVE = False
    STOP.clear()
    rows = [r for ag in agents for r in getattr(ag, "last_rows", [])]
    rows.sort(key=lambda r: (r.get("finished_at") or "", r.get("server") or ""))
    print("\n" + run_report(rows))
    for ag in agents:                  # one server at a time: ssh may ask for a touch/PIN
        ag.vm_report_after_run()
    save_state_file()
    pending = [ag.cfg["MANAGEMENT_IP"] for ag in agents
               if State(ag.cfg["MANAGEMENT_IP"]).pending or State(ag.cfg["MANAGEMENT_IP"]).releasing]
    if pending:
        print("\n!! an allocation is still pending on %s: run `%s cleanup --yes`" % (", ".join(pending), PROJECT))
    print("results: %s  (table: `%s state`, file: %s)"
          % (os.path.join(HOME_DIR, "results.csv"), PROJECT, os.path.join(HOME_DIR, "state.txt")))
    return max([4 if stopped else 0, 2 if pending else 0] + list(codes.values()))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog=PROJECT, description=__doc__.split("\n\n")[0].strip(),
                                 epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--region")
    ap.add_argument("--ssh-user")
    ap.add_argument("--ssh-key", "--ssh-pubkey", dest="ssh_key",
                    help="SSH key: a file path or the key itself (public key line or private key)")
    ap.add_argument("--server", help="only these management IP(s) from the YAML file (comma list)")
    ap.add_argument("--ssh-port", type=int)
    ap.add_argument("-c", "--config", help="YAML inputs file (default: ./arvin-agent-badip.yaml, "
                                           "then ~/arvin-agent-badip/config.yaml)")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("init", help="save the management IP and find the server")
    p.add_argument("--management-ip", help="default: management_ip from the YAML file (comma list ok)")
    p.add_argument("--server-id", help="only with a single management IP")
    sub.add_parser("preflight", help="read-only checks: API key, server, SSH, sudo, check-host")
    p = sub.add_parser("test", help="allocate, test and release test IPs (billable)")
    p.add_argument("--rounds", type=int, help="test IPs per server")
    p.add_argument("--ips", type=int, help="test IPs in total, shared by all servers (overrides --rounds)")
    p.add_argument("--checks-per-ip", type=int)
    p.add_argument("--check-type", help="tcp, ping, http, or several joined by + (default ping+tcp)")
    p.add_argument("--check-port", type=int)
    p.add_argument("--no-baseline", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--pause-on-down", action="store_true",
                   help="when an IP is DOWN, wait for Enter before releasing it (to inspect it in the console)")
    p.add_argument("--sequential", action="store_true",
                   help="several management IPs: test one server after another, not all at once")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    p = sub.add_parser("cleanup", help="release a test IP left behind by a crash")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--release-kept", action="store_true",
                   help="DNS rotation: point the record back at the management IP and remove the kept IP")
    p = sub.add_parser("results", help="show saved results")
    p.add_argument("--bad", action="store_true", help="only BAD IPs")
    p.add_argument("--good", action="store_true", help="only GOOD IPs")
    p.add_argument("--last", type=int, default=0)
    p = sub.add_parser("vm-agent", help="install/remove the VM agent that pings 1.1.1.1 and 8.8.8.8 "
                                        "from each test IP on the server, or show what it saw")
    p.add_argument("action", choices=["install", "remove", "show"])
    sub.add_parser("status", help="show config and anything pending")
    sub.add_parser("state", help="one line per IP: GOOD/BAD and the result from each region")
    sub.add_parser("inspect", help="read-only: save what the API returns for the server(s)")
    a = ap.parse_args(argv)
    a.server_id_check = bool(getattr(a, "server_id", None))
    for name in ("server_id", "management_ip", "rounds", "checks_per_ip", "check_type", "check_port",
                 "no_baseline", "dry_run", "sequential", "yes", "bad", "good", "last", "ips", "release_kept",
                 "pause_on_down", "action"):
        if not hasattr(a, name):
            setattr(a, name, None)
    if not a.cmd:
        ap.print_help()
        print("\nno command given. Start with:\n  python arvin_agent_badip.py init\n"
              "  python arvin_agent_badip.py preflight")
        return 1

    ov: Dict[str, Any] = {"REGION": a.region, "SSH_USER": a.ssh_user, "SSH_KEY": a.ssh_key,
                          "SSH_PORT": a.ssh_port, "LOG_LEVEL": "debug" if a.verbose else None}
    if a.cmd == "test":
        ov.update(ROUNDS=a.rounds, TOTAL_IPS=a.ips, CHECKS_PER_IP=a.checks_per_ip, CHECK_TYPE=a.check_type,
                  CHECK_PORT=a.check_port, BASELINE_CHECK=False if a.no_baseline else None,
                  PARALLEL=False if (a.sequential or a.pause_on_down) else None,
                  PAUSE_ON_DOWN=True if a.pause_on_down else None)
    if a.cmd == "init":
        ov["SERVER_ID"] = a.server_id
        ov["MANAGEMENT_IP"] = a.management_ip
    try:
        base = load_config(ov, a.config)
        log = EventLog(base, quiet=a.cmd in ("results", "status", "state"))
        if a.cmd == "state":
            rows = latest_per_ip(load_results())
            if a.server:
                rows = [r for r in rows if r.get("server") in parse_ip_list(a.server)]
                print(state_table(rows))
            else:
                print(save_state_file())
                print("\nsaved: %s" % os.path.join(HOME_DIR, "state.txt"))
                rewrite_csv()                      # keep results.csv in step with the current rules
            return 0
        if a.cmd == "results":
            rows = load_results()
            if a.bad:
                rows = [r for r in rows if judge_row(r)[0] == "BAD"]
            if a.good:
                rows = [r for r in rows if judge_row(r)[0] == "GOOD"]
            if a.server:
                rows = [r for r in rows if r.get("server") in parse_ip_list(a.server)]
            if a.last:
                rows = rows[-a.last:]
            print(summary_table(rows))
            return 0
        entries: Optional[List[Dict[str, str]]] = None
        if base.get("SERVERS") and not a.management_ip:
            entries = parse_servers(base["SERVERS"]) or None    # all lines empty: older keys
        if entries:
            ips = [e["ip"] for e in entries]
        else:
            ips = parse_ip_list(base.get("MANAGEMENT_IP"))
        if a.server:
            only = parse_ip_list(a.server)
            unknown = [x for x in only if x not in ips]
            if unknown:
                raise AgentError("--server %s is not in management_ip (%s)"
                                 % (", ".join(unknown), ", ".join(ips) or "empty"))
            sel = only
        else:
            sel = ips
        if not sel:
            yp = find_yaml(a.config)
            where = ("read %s: every server block is empty or commented out" % os.path.abspath(yp)
                     if yp else "no YAML file found: looked for %s in %s, and %s"
                     % (YAML_SEARCH[0], os.getcwd(), YAML_SEARCH[1]))
            raise AgentError("no management IP (%s): fill in management_ip in one of the server "
                             "blocks of the YAML file, or use --management-ip" % where)
        if a.server_id_check and len(ips) > 1:
            raise AgentError("--server-id only works with one management IP; with several, put a "
                             "comma list in server_id (same order) or leave it empty")
        cfgs = [server_config(base, ip, ips.index(ip), len(ips),
                              entry=entries[ips.index(ip)] if entries else None) for ip in sel]
        if a.cmd == "status":
            print("inputs :", base.get("_YAML_PATH") or "(no YAML file found)")
            print("home   :", HOME_DIR)
            for c in cfgs:
                st = State(c["MANAGEMENT_IP"])
                print("\n== %s ==" % c["MANAGEMENT_IP"])
                print(json.dumps(redact({k: c[k] for k in (
                    "REGION", "SERVER_ID", "SERVER_NAME", "MANAGEMENT_PORT_ID", "MANAGEMENT_IFACE",
                    "MANAGEMENT_GATEWAY", "SSH_USER", "ROUNDS", "CHECKS_PER_IP", "CHECK_TYPE",
                    "CHECK_PORT", "DNS_RECORD")}), indent=2))
                print("pending:", json.dumps(st.pending) if st.pending else "none")
                if st.kept:
                    print("kept   : %s (%s points at it)" % (st.kept.get("ip"), st.kept.get("dns_record")))
                if st.releasing:
                    print("being removed:", ", ".join(str((e.get("pend") or {}).get("ip")) for e in st.releasing))
            return 0
        if a.cmd == "cleanup" and not a.yes:
            print("cleanup changes the server(s): re-run with --yes")
            return 1
        real_test = a.cmd == "test" and not a.dry_run
        parallel = (real_test and len(cfgs) > 1 and bool(base["PARALLEL"])
                    and all(c["VM_CONFIG_MODE"] == "panel" for c in cfgs))
        if real_test and len(cfgs) > 1 and bool(base["PARALLEL"]) and not parallel:
            print("note: vm_config_mode is ssh, so the servers are tested one after another")
        if real_test and not a.yes:
            rounds = (int(base["TOTAL_IPS"]) if int(base["TOTAL_IPS"] or 0) > 0
                      else sum(int(c["ROUNDS"]) for c in cfgs))
            ans = input("This allocates and releases %d billable public IPv4(s) on %d server(s) (%s)%s. "
                        "Continue? [y/N] " % (rounds, len(cfgs), ", ".join(sel),
                                              ", all servers at the same time" if parallel else ""))
            if ans.strip().lower() not in ("y", "yes"):
                return 1
        global IP_BUDGET
        IP_BUDGET = None
        if real_test and int(base["TOTAL_IPS"] or 0) > 0:
            IP_BUDGET = IpBudget(int(base["TOTAL_IPS"]))
            total = int(base["TOTAL_IPS"])
            for c in cfgs:
                # in parallel, whichever server is free takes the next IP; one after another,
                # each server does its share (rounded up; the shared count stops at the total)
                c["ROUNDS"] = total if parallel else -(-total // len(cfgs))
        if parallel:
            return run_parallel(cfgs)
        if (a.cmd == "test" and a.dry_run and len(cfgs) > 1 and bool(base["PARALLEL"])
                and all(c["VM_CONFIG_MODE"] == "panel" for c in cfgs)):
            print("note: a real run tests these %d servers at the same time" % len(cfgs))
        rc = 0
        combined = real_test and len(cfgs) > 1          # one report for all servers at the end
        run_rows: List[Dict[str, Any]] = []
        for c in cfgs:
            if len(cfgs) > 1:
                print("\n################ server %s ################" % c["MANAGEMENT_IP"])
            try:
                agent = Agent(c, log, dry_run=(a.cmd == "test" and a.dry_run))
                if a.cmd == "init":
                    r = agent.init(c["MANAGEMENT_IP"])
                elif a.cmd == "inspect":
                    r = agent.inspect()
                elif a.cmd == "preflight":
                    r = agent.preflight()
                elif a.cmd == "cleanup":
                    r = agent.cleanup(release_kept=bool(a.release_kept))
                elif a.cmd == "vm-agent":
                    r = agent.vm_agent(a.action)
                elif a.dry_run:
                    r = agent.dry_run_report(int(c["ROUNDS"]))
                else:
                    try:
                        r = agent.test(int(c["ROUNDS"]), summary=not combined)
                    finally:
                        run_rows += getattr(agent, "last_rows", [])
                    left = State(c["MANAGEMENT_IP"])
                    if r == 4 or left.pending or left.releasing:
                        rc = max(rc, r or 2)
                        print("stopping: not continuing with the other servers")
                        break
            except AgentError as exc:
                print("error [%s]: %s" % (c["MANAGEMENT_IP"], exc), file=sys.stderr)
                r = 1
            rc = max(rc, r)
        if combined:
            print("\n" + run_report(run_rows))
            save_state_file()
            pending = [c["MANAGEMENT_IP"] for c in cfgs
                       if State(c["MANAGEMENT_IP"]).pending or State(c["MANAGEMENT_IP"]).releasing]
            if pending:
                print("\n!! an allocation is still pending on %s: run `%s cleanup --yes`"
                      % (", ".join(pending), PROJECT))
            print("results: %s  (table: `%s state`, file: %s)"
                  % (os.path.join(HOME_DIR, "results.csv"), PROJECT, os.path.join(HOME_DIR, "state.txt")))
        return rc
    except AgentError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 4


if __name__ == "__main__":
    for _stream in (sys.stdout, sys.stderr):     # Windows consoles may not be UTF-8
        with contextlib.suppress(AttributeError, ValueError):
            _stream.reconfigure(errors="replace")
    sys.exit(main())
