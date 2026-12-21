"""End-to-end test of arvin_agent_badip against a fake ArvanCloud API, fake VMs over a
fake ssh, and a fake check-host. Run:  python3 tests/test_mock.py"""
import contextlib
import itertools
import types
import json
import os
import subprocess
import sys
import tempfile

home = tempfile.mkdtemp()
os.chdir(home)
os.environ["ABIP_HOME"] = home
os.environ["ARVAN_API_KEY"] = "Apikey xyz"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import arvin_agent_badip as m  # noqa: E402

m.time.sleep = lambda s: None
m.DEFAULTS["VM_CONFIG_MODE"] = "ssh"          # the ssh-mode tests come first; panel mode is last
m.DEFAULTS["CHECKER"] = "checkhost"           # most sections fake check-host; Globalping is tested last


def _no_conn(*a, **k):
    raise OSError("mock")


m.socket.create_connection = _no_conn


class FakeServer:
    def __init__(s, sid, net):                      # net: "185.1.1" / "185.2.2"
        s.sid, s.net = sid, net
        s.mgmt = net + ".10"
        s.ports = [{"id": "p-mgmt-" + sid, "ips": [s.mgmt], "mac_address": "aa:%s" % sid[-1],
                    "network_id": "n-" + sid, "security_group_ids": ["sg1"], "status": "ACTIVE"}]
        s.n = itertools.count(20)
        s.detached = []
        s.fail_add = None

    def server(s):
        return {"id": s.sid, "name": "vm-" + s.sid, "security_groups": [{"id": "sg1"}],
                "addresses": {"pub": [{"addr": ip, "is_public": True} for p in s.ports for ip in p["ips"]]}}


cloud = {"srv1": FakeServer("srv1", "185.1.1"), "srv2": FakeServer("srv2", "185.2.2")}
by_ip = {c.mgmt: c for c in cloud.values()}
keys_seen = []


def fake_networks():
    """Same shape as the Terraform provider's NetworkDetails: subnets[].servers[].ips[]."""
    nets = []
    for c in cloud.values():
        nets.append({"id": "n-" + c.sid, "name": "public-" + c.sid, "subnets": [{
            "id": "sub-" + c.sid, "cidr": c.net + ".0/24", "gateway_ip": c.net + ".1",
            "servers": [{"id": c.sid, "name": "vm-" + c.sid,
                         "ips": [{"ip": p["ips"][0], "mac_address": p["mac_address"], "port_id": p["id"],
                                  "public": True, "float_ip": False, "version": "4",
                                  "subnet_id": "sub-" + c.sid} for p in c.ports]},
                        {"id": "someone-else", "ips": [{"ip": c.net + ".99", "port_id": "p-other",
                                                        "mac_address": "ff:ff", "public": True}]}]}]})
    return nets


NO_DELETE_PORTS = False
legacy_calls = []


def release_pid(method, url):
    """The port a release request is for (DELETE /ports/{id} or the old PATCH .../detach)."""
    if method == "DELETE" and "/ports/" in url:
        return url.split("/ports/")[1].split("/")[0]
    if method == "PATCH" and url.endswith("/detach"):
        return url.split("/networks/")[1].split("/")[0]
    return None


# fake CDN DNS: zone r-one.ir with one A record "bamdad"
dns = {"zone": "r-one.ir", "records": [{"id": "rec1", "type": "a", "name": "bamdad", "ttl": 120,
                                        "cloud": False, "upstream_https": "default", "is_protected": False,
                                        "ip_filter_mode": {"count": "single", "order": "none", "geo_filter": "none"},
                                        "value": [{"ip": "185.1.1.10", "port": None, "weight": 100, "country": ""}]}],
       "puts": [], "fail": False}


def fake_dns(method, url, body):
    rest = url.split("/cdn/4.0/domains/")[1]
    zone, _, tail = rest.partition("/dns-records")
    if zone != dns["zone"]:
        raise m.ApiError(method, url, 404, "Domain not found", None)
    if dns["fail"] and method != "GET":
        raise m.ApiError(method, url, 422, "invalid", None)
    if method == "GET":
        return [dict(r) for r in dns["records"]]
    if method == "PUT":
        rid = tail.strip("/")
        assert set(body) <= {"type", "name", "value", "ttl", "cloud", "upstream_https", "ip_filter_mode"}, body
        assert body["type"] == "a" and body["name"] == "bamdad" and len(body["value"]) == 1, body
        assert body["value"][0]["weight"] == 100                  # the record's other settings are kept
        for r in dns["records"]:
            if r["id"] == rid:
                r["value"] = body["value"]
        dns["puts"].append(body["value"][0]["ip"])
        return {}
    if method == "POST":
        dns["records"].append(dict(body, id="rec%d" % (len(dns["records"]) + 1)))
        dns["puts"].append(body["value"][0]["ip"])
        return {}
    raise AssertionError((method, url))


def fake_call(self, method, url, body=None, idempotent=None, allow_404=False, empty_body=False):
    keys_seen.append(self._key)
    if "/cdn/4.0/" in url:
        return fake_dns(method, url, body)
    path = url.split("/regions/ir-thr-ba1")[1]
    parts = path.strip("/").split("/")
    if method == "GET" and path == "/servers":
        return [c.server() for c in cloud.values()]
    if method == "GET" and path == "/networks":
        return fake_networks()
    if method == "GET" and path == "/quota":
        return {}
    if method == "GET" and path == "/securities":
        return [{"id": "sg1", "name": "Default"}, {"id": "sg2", "name": "allow-any"}]
    if parts[0] == "servers":
        c = cloud[parts[1]]
        if method == "GET" and len(parts) == 2:
            return c.server()
        if method == "POST" and parts[2] == "add-public-ip":
            if body is None or not body.get("security_groups"):   # no firewall: refused, like the API
                raise m.ApiError("POST", url, 422, "Bad Request", None)
            assert body == {"type": "ipv4", "security_groups": ["sg1"]}, body
            k = next(c.n)
            c.ports.append({"id": "p-%s-%d" % (c.sid, k), "ips": ["%s.%d" % (c.net, k)],
                            "mac_address": "bb:%02d" % k})
            if c.fail_add == "lost":
                raise m.AmbiguousRequestError("lost")
            return None                              # the real reply carries no port details
    if (method == "DELETE" and parts[0] == "ports" and len(parts) == 2) or \
            (method == "PATCH" and parts[0] == "networks" and parts[2] == "detach"):
        pid = parts[1]
        if method == "DELETE" and NO_DELETE_PORTS:          # an API without DELETE /ports/{id}
            raise m.ApiError(method, url, 404, "Not Found", None)
        assert not pid.startswith("p-mgmt"), "tried to release the management port!"
        assert pid != "p-other", "tried to release another server's port!"
        hit = False
        for c in cloud.values():
            if any(p["id"] == pid for p in c.ports):
                if method == "PATCH":
                    assert body["server_id"] == c.sid
                legacy_calls.extend([pid] if method == "PATCH" else [])
                c.detached.append(pid)
                c.ports = [p for p in c.ports if p["id"] != pid]
                hit = True
        if method == "DELETE" and not hit:
            raise m.ApiError(method, url, 404, "port id was not found", None)
        return {}
    raise AssertionError((method, path))


m.ArvanAPI.call = fake_call


def _fake_http_request(self, method, url, headers=None, json_body=None, idempotent=None,
                       retries=None, timeout=None, raw_body=None):
    """add-public-ip goes straight through Http.request: route it to the same fake API."""
    if method == "POST" and "/add-public-ip" in url:
        body = json_body
        try:
            data = fake_call(types.SimpleNamespace(_key="k"), method, url, body=body, idempotent=False,
                             empty_body=raw_body == b"")
            return m.HttpResponse(200, {}, json.dumps({"data": data}).encode(), url)
        except m.ApiError as exc:
            return m.HttpResponse(exc.status, {}, b'{"message":"Bad Request"}', url)
    return _orig_request(self, method, url, headers, json_body, idempotent, retries, timeout, raw_body)


_orig_request = m.Http.request
m.Http.request = _fake_http_request

scripts = []
ssh_cmds = []


def fake_run(self, remote, stdin=None, check=True, timeout=60, multiplex=True):
    ssh_cmds.append(self.base_cmd(multiplex))
    scripts.append((self.host, remote, stdin))
    c = by_ip[self.host]
    out = ""
    if remote.startswith("ip -j link"):
        out = json.dumps([{"ifname": "eth%d" % i, "address": p["mac_address"]} for i, p in enumerate(c.ports)])
    elif remote.startswith("ip -j -4 addr"):
        out = json.dumps([{"ifname": "eth0", "addr_info": [{"local": c.mgmt, "prefixlen": 24}]}])
    elif remote.startswith("ip -j -4 route"):
        out = json.dumps([{"dev": "eth0", "gateway": c.net + ".1"}])
    elif remote.startswith("curl"):
        out = remote.split("--interface ")[1].split()[0] + "\n"
    elif "sh -s" in remote and stdin and "id -u" in stdin:
        out = "0\n"
    elif remote.startswith("command -v"):
        out = "/usr/sbin/ip\n/usr/bin/curl\n"
    elif remote.startswith("ss "):
        out = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    return subprocess.CompletedProcess(remote, 0, out, "")


m.Ssh.run = fake_run
m.Ssh.close_master = lambda self: None
m.Ssh.fresh_ok = lambda self: True
m.agent_keys = lambda: (True, ["ssh-ed25519 AAAAPUB"], "1 key")

verd = itertools.cycle(["REACHABLE", "BLOCKED", "BLOCKED"])


def fake_cycle(self, ip, purpose):
    v = "REACHABLE" if purpose == "baseline-mgmt" else next(verd)
    return {"verdict": v, "why": "mock", "ok": 5 if v == "REACHABLE" else 0, "fail": 0 if v == "REACHABLE" else 5,
            "unknown": 0, "control_ok": 3, "ok_ratio": 1.0 if v == "REACHABLE" else 0.0,
            "link": "https://check-host.net/check-report/x"}


ORIG_CYCLE, ORIG_PROBE = m.Reachability.cycle, m.CheckHost.probe_nodes
ORIG_RUN, ORIG_SUBMIT = m.CheckHost.run, m.CheckHost.submit
ORIG_PREFLIGHT = m.Reachability.preflight
m.Reachability.cycle = fake_cycle
m.Reachability.preflight = lambda self, ip: None      # check-host.net is up (tested at the end)
m.CheckHost.probe_nodes = lambda self: ["ir1", "ir2", "ir3"]

y = os.path.join(home, "in.yaml")


def yaml(text):
    open(y, "w").write(text)
    return ["--config", y]


S1, S2 = "185.1.1.10", "185.2.2.10"

# ---- single server ----------------------------------------------------------------
C = yaml("management_ip: %s\nssh_key: ssh-ed25519 AAAAPUB me@mac\n" % S1)
assert m.main(C + ["init"]) == 0
cfg = json.load(open(m.config_path(S1)))
assert cfg["MANAGEMENT_PORT_ID"] == "p-mgmt-srv1" and cfg["MANAGEMENT_GATEWAY"] == "185.1.1.1", cfg
assert m.main(C + ["preflight"]) == 0
assert m.main(C + ["inspect"]) == 0
insp = json.load(open(os.path.join(m.server_dir(S1), "inspect.json")))
assert insp["networks_for_this_server"][0]["subnets"][0]["servers"][0]["id"] == "srv1"
assert "someone-else" not in json.dumps(insp)
assert m.main(C + ["test", "--dry-run"]) == 0
assert m.main(C + ["test", "--yes"]) == 0
c1 = cloud["srv1"]
assert len(c1.detached) == 5 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"], c1.detached
rows = m.load_results()
assert len(rows) == 5 and all(r["server"] == S1 for r in rows), rows
assert any(s and 'ip rule add from "$MIP/32"' in s for _, _, s in scripts)
assert any(s and 'ip rule del from "$MIP/32"' in s for _, _, s in scripts)
# ssh used the inline public key through a written .pub file
idf = [x for x in ssh_cmds[-1] if x.startswith("IdentityFile=")][0].split("=", 1)[1]
assert idf.endswith(".pub") and open(idf).read().startswith("ssh-ed25519 AAAAPUB"), idf

# lost allocation reply -> reconciled by port diff
c1.fail_add = "lost"
assert m.main(C + ["test", "--yes", "--rounds", "1", "--no-baseline"]) == 0
assert [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
c1.fail_add = None

# a crash after the IP was added (the removal was never requested): the IP is left pending
orig_cat, orig_req = m.Agent._configure_and_test, m.Agent.request_release


def boom(self, p, r):
    raise KeyboardInterrupt


m.Agent._configure_and_test = boom
m.Agent.request_release = lambda self, p: (_ for _ in ()).throw(KeyboardInterrupt())
m.main(C + ["test", "--yes", "--rounds", "1", "--no-baseline"])
m.Agent._configure_and_test, m.Agent.request_release = orig_cat, orig_req
assert m.State(S1).pending and len(c1.ports) == 2
# the next run removes the leftover IP first, then tests as usual
nd = len(c1.detached)
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert len(c1.detached) == nd + 2 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
assert not m.State(S1).pending and not m.State(S1).releasing
assert m.load_results()[-2]["error"] == "left by an interrupted run; released"
assert m.main(C + ["cleanup", "--yes"]) == 0              # nothing left
print("SINGLE OK")

# ---- several servers, comma separated -------------------------------------------------
C = yaml('management_ip: "%s, %s"\nrounds: 2\nbaseline_check: false\n' % (S1, S2))
assert m.main(C + ["init"]) == 0
assert json.load(open(m.config_path(S2)))["SERVER_ID"] == "srv2"
assert m.main(C + ["preflight"]) == 0
n1, n2 = len(c1.detached), len(cloud["srv2"].detached)
assert m.main(C + ["test", "--yes"]) == 0
assert len(c1.detached) == n1 + 2 and len(cloud["srv2"].detached) == n2 + 2
assert [p["id"] for p in cloud["srv2"].ports] == ["p-mgmt-srv2"]
srv2_rows = [r for r in m.load_results() if r.get("server") == S2]
assert len(srv2_rows) == 2 and all(r["ip"].startswith("185.2.2.") for r in srv2_rows), srv2_rows
# --server limits a run to one of them
n1 = len(c1.detached)
assert m.main(C + ["--server", S2, "test", "--yes", "--rounds", "1"]) == 0
assert len(c1.detached) == n1
assert m.main(C + ["--server", "9.9.9.9", "status"]) == 1
# YAML list form works too
C = yaml("management_ip: [%s, %s]\n" % (S1, S2))
assert m.main(C + ["status"]) == 0
# server_id must match the number of IPs
C = yaml('management_ip: "%s, %s"\nserver_id: srv1\n' % (S1, S2))
assert m.main(C + ["status"]) == 1
print("MULTI OK")

# ---- API key: value or path ------------------------------------------------------------
saved = os.environ.pop("ARVAN_API_KEY")
kf = os.path.join(home, "key.txt")
open(kf, "w").write("Apikey from-file\n")
os.chmod(kf, 0o600)
assert m.load_api_key("apikey 11111111-2222-3333-4444-555555555555")[0] == "11111111-2222-3333-4444-555555555555"
assert m.load_api_key("11111111-2222-3333-4444-555555555555")[0] == "11111111-2222-3333-4444-555555555555"
assert m.load_api_key(kf) == ("from-file", "file:%s" % kf)
try:
    m.load_api_key("C:/nope/key.txt")
    raise SystemExit("accepted missing key file")
except m.AgentError as e:
    print("rejected:", e)
C = yaml('management_ip: %s\napi_key: "Apikey yaml-value"\n' % S1)
keys_seen.clear()
assert m.main(C + ["preflight"]) == 0 and keys_seen and set(keys_seen) == {"yaml-value"}
C = yaml("management_ip: %s\napi_key_file: %s\n" % (S1, kf))       # old name still works
keys_seen.clear()
assert m.main(C + ["preflight"]) == 0 and set(keys_seen) == {"from-file"}
os.environ["ARVAN_API_KEY"] = saved
print("API KEY OK")

# ---- SSH key: value or path --------------------------------------------------------------
priv_text = "-----BEGIN OPENSSH PRIVATE KEY-----\\nAAAA\\nBBBB\\n-----END OPENSSH PRIVATE KEY-----"
base = m.load_config({}, None)
base.update(SSH_KEY=priv_text)
path, pub, kind = m.resolve_ssh_identity(base)
assert kind == "private" and open(path).read().splitlines()[1] == "AAAA"
assert (os.stat(path).st_mode & 0o777) == 0o600
pf = os.path.join(home, "id_test")
open(pf, "w").write("x")
base.update(SSH_KEY=pf)
assert m.resolve_ssh_identity(base) == (pf, None, "private")
open(pf + ".pub", "w").write("ssh-ed25519 AAAAPUB c\n")
base.update(SSH_KEY=pf + ".pub")
assert m.resolve_ssh_identity(base) == (pf + ".pub", "ssh-ed25519 AAAAPUB", "agent-pub")
base.update(SSH_KEY="~/nope/id_ed25519")
try:
    m.resolve_ssh_identity(base)
    raise SystemExit("accepted missing ssh key")
except m.AgentError as e:
    print("rejected:", e)
C = yaml('management_ip: %s\nssh_key: "%s"\n' % (S1, priv_text))
assert m.main(C + ["preflight"]) == 0
print("SSH KEY OK")

# ---- YAML parser ----------------------------------------------------------------------
repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
tpl = m.load_yaml_inputs(os.path.join(repo, "arvin-agent-badip.yaml"))
assert tpl["ROUNDS"] == 5 and tpl["PROBE_NODES"] == [] and "MANAGEMENT_IP" not in tpl, tpl
open(y, "w").write('management_ip: 185.1.1.10   # mgmt\nrounds: 2\nssh_extra_opts:\n  - "-o"\n'
                   '  - "ProxyJump=b # x"\ncheck_type: ping\nbaseline_check: no\n')
assert m.load_yaml_inputs(y) == {"MANAGEMENT_IP": "185.1.1.10", "ROUNDS": 2,
                                 "SSH_EXTRA_OPTS": ["-o", "ProxyJump=b # x"],
                                 "CHECK_TYPE": "ping", "BASELINE_CHECK": False}
for bad in ("rounds: five\n", "foo: 1\n", "a:\n  b: 1\n"):
    open(y, "w").write(bad)
    try:
        m.load_yaml_inputs(y)
        raise SystemExit("accepted bad yaml: %r" % bad)
    except m.AgentError as e:
        print("rejected:", e)
C = yaml("management_ip: 185.1.1.10, 1.2.3\n")
assert m.main(C + ["status"]) == 1
print("YAML OK")

# ---- Windows behaviour -------------------------------------------------------------------
m.IS_WINDOWS = True
cw = m.server_config(m.load_config({"SSH_USER": "root"}, None), S1, 0, 1)
ssh = m.Ssh(cw, m.EventLog(cw, quiet=True))
cmd = " ".join(ssh.base_cmd())
assert "ControlMaster" not in cmd and "ControlPath" not in cmd, cmd
assert ssh.sudo_prefix() == ""
os.chmod(kf, 0o644)
assert m.load_api_key(kf)[0] == "from-file"          # no chmod check on Windows
m.IS_WINDOWS = False
assert m.main([]) == 1
print("WINDOWS OK")
print("ALL OK")

# ---- TLS: empty default CA store falls back to a system bundle, still verifying ------------
ctx = m.make_ssl_context()
assert ctx.verify_mode == m.ssl.CERT_REQUIRED and ctx.check_hostname
print("TLS OK")

# ---- a port listed under two subnets is counted once -----------------------------------------
dup_nets = fake_networks()
dup_nets[0]["subnets"].append(dict(dup_nets[0]["subnets"][0]))
cdup = m.server_config(m.load_config({}, None), S1, 0, 1)
inv_dup = m.ArvanAPI(cdup, m.Http(cdup, m.EventLog(cdup, quiet=True)), "k")
inv_dup.server_id = "srv1"
assert len(inv_dup.public_inventory()) == len(inv_dup.public_inventory()) and \
    len(inv_dup.ports(dup_nets)) == len(inv_dup.ports(fake_networks()))
print("DUPLICATE OK")

# ---- SSH: normal commands reuse the master and never authenticate ---------------------------
cs = m.server_config(m.load_config({}, None), S1, 0, 1)
cmdl = m.Ssh(cs, m.EventLog(cs, quiet=True)).base_cmd()
assert "ControlMaster=no" in cmdl and "BatchMode=yes" in cmdl and "ControlPath=/tmp/abip-%C" in cmdl
print("SSH MASTER OK")

# ---- firewall by name ------------------------------------------------------------------------
cfw = m.server_config(m.load_config({}, None), S1, 0, 1)
apifw = m.ArvanAPI(cfw, m.Http(cfw, m.EventLog(cfw, quiet=True)), "k")
apifw.server_id = "srv1"
assert apifw.firewall_for_new_ip() == ["sg1"]                     # "Default" by name
cfw["FIREWALL_NAME"] = "allow-any"; assert apifw.firewall_for_new_ip() == ["sg2"]
cfw["FIREWALL_NAME"] = ""; cfw["FIREWALL_ID"] = "sg9"; assert apifw.firewall_for_new_ip() == ["sg9"]
cfw["FIREWALL_ID"] = ""; cfw["FIREWALL_NAME"] = "nope"
try:
    apifw.firewall_for_new_ip(); raise SystemExit("accepted unknown firewall name")
except m.AbortRun as e:
    print("rejected:", str(e)[:80])
print("FIREWALL OK")

# ---- regions, verdict rules, re-judging of saved results, state table ---------------------------
regs = {"iran": {"ok": 3, "fail": 0, "unknown": 0}, "europe": {"ok": 2, "fail": 1, "unknown": 0}}
assert m.regions_text(regs) == "IR 3/3  EU 2/3", m.regions_text(regs)

R_, I_, B_, D_, Q_ = m.REACHABLE, m.IRAN_ONLY, m.BLOCKED, m.DOWN, m.INCONCLUSIVE
agg = m.aggregate_verdict
assert agg([R_, R_]) == ("GOOD", "")
assert agg([I_, I_]) == ("BAD", "Iran only")
assert agg([B_, B_]) == ("BAD", "blocked in Iran")
assert agg([I_, B_]) == ("BAD", "Iran only / blocked in Iran")
assert agg([D_, D_]) == ("DOWN", "no region reached it")
assert agg([R_, D_]) == ("MIXED", "checks disagree: reachable, down")
assert agg([R_, I_])[0] == "MIXED" and agg([R_, B_])[0] == "MIXED"
assert agg([R_, Q_]) == ("GOOD", "") and agg([Q_, Q_])[0] == "INCONCLUSIVE"
assert agg([R_, R_, D_])[0] == "GOOD" and agg([I_, I_, R_])[0] == "BAD" and agg([D_, D_, R_])[0] == "DOWN"
assert m.checks_text([R_, I_, B_, D_, Q_]) == "RIBD?"


def old_row(ip, checks, regions, rnd=1, released=True, t="2026-11-11T14:26:12Z"):
    """A result as it was saved BEFORE the Iran-only rule: a check is REACHABLE whenever Iran
    reached the IP, and only control_ok says how many nodes outside Iran did."""
    return {"server": S1, "ip": ip, "round": rnd, "verdict": "GOOD", "released": released, "finished_at": t,
            "cycles": [{"verdict": v, "ok": 7, "fail": 0, "control_ok": c} for v, c in checks],
            "regions": {k: {"ok": o, "fail": f, "unknown": 0} for k, (o, f) in regions.items()}}


# the five IPs of a real run, as they were stored (all "GOOD" at the time)
iran_only = {"iran": (14, 0), "europe": (0, 34), "usa": (0, 6), "asia": (0, 8), "other": (0, 8)}
world = {"iran": (14, 0), "europe": (33, 2), "usa": (6, 0), "asia": (7, 1), "other": (8, 0)}
flaky = {"iran": (4, 10), "europe": (9, 27), "usa": (1, 5), "asia": (3, 5), "other": (4, 4)}
rows_s = [old_row("37.32.26.100", [(R_, 0), (R_, 0)], iran_only),
          old_row("37.32.26.26", [(R_, 0), (R_, 0)], iran_only),
          old_row("95.38.187.230", [(R_, 17), (D_, 0)], flaky),
          old_row("37.32.26.66", [(R_, 27), (R_, 27)], world),
          old_row("37.32.27.127", [(R_, 0), (R_, 0)], iran_only, released=False),
          {"server": S1, "ip": "94.101.185.166", "round": 1, "verdict": "ERROR", "released": True,
           "error": "released by cleanup", "finished_at": "t"},
          {"server": S1, "ip": S1, "round": 0, "verdict": "MGMT-GOOD"}]
assert m.judge_row(rows_s[0]) == ("BAD", "Iran only"), m.judge_row(rows_s[0])
assert m.judge_row(rows_s[2]) == ("MIXED", "checks disagree: reachable, down")
assert m.judge_row(rows_s[3]) == ("GOOD", "")
assert m.judge_row(rows_s[5]) == ("ERROR", "released by cleanup")
m.RULES["OUTSIDE_MIN_OK"] = 0                                  # rule off: Iran alone decides again
assert m.judge_row(rows_s[0]) == ("GOOD", "")
m.RULES["OUTSIDE_MIN_OK"] = 1
# a result with no evidence from outside Iran keeps what was stored
assert m.judge_row(old_row("9.9.9.9", [(R_, 0)], {"iran": (7, 0)})) == ("GOOD", "")
# a later "released by cleanup" row does not hide an earlier real test of the same IP
both = [rows_s[3], {"server": S1, "ip": "37.32.26.66", "round": 2, "verdict": "ERROR", "released": True}]
assert m.latest_per_ip(both)[0].get("cycles")

# a tested IP left attached, then released by `cleanup` later: no longer shown as attached
later = rows_s + [{"server": S1, "ip": "37.32.27.127", "round": 5, "verdict": "ERROR", "released": True,
                   "error": "released by cleanup", "finished_at": "t9"}]
row_127 = [r for r in m.latest_per_ip(later) if r["ip"] == "37.32.27.127"][0]
assert row_127["released"] is True and row_127.get("cycles") and m.judge_row(row_127)[0] == "BAD"
assert "STILL ATTACHED" not in m.state_table(m.latest_per_ip(later))
# an IP left attached before it could be tested is reported as attached, not as released
stuck = [{"server": S1, "ip": "5.5.5.5", "round": 1, "verdict": "ERROR", "released": False, "error": "x"}]
st_stuck = m.state_table(m.latest_per_ip(stuck))
assert "STILL ATTACHED, not tested: 5.5.5.5" in st_stuck and "released after an error" not in st_stuck, st_stuck

latest = m.latest_per_ip(rows_s)
assert S1 not in [r["ip"] for r in latest] and len(latest) == 6
st = m.state_table(latest)
print(st)
lines_st = st.split("\n")
assert lines_st[1].startswith("37.32.26.66") and " GOOD " in lines_st[1], lines_st[1]      # GOOD first
assert [l.split()[1] for l in lines_st[2:5]] == ["BAD", "BAD", "BAD"] and "Iran only" in lines_st[2]
assert "STILL ATTACHED" in st and "0/34" in st and "33/35" in st
assert "GOOD  1: 37.32.26.66" in st and "BAD   3: 37.32.26.26, 37.32.26.100, 37.32.27.127" in st
assert "MIXED 1: 95.38.187.230" in st and "not tested (released after an error): 94.101.185.166" in st
print("STATE OK")

# ---- one check reaches every region; GOOD needs Iran AND outside Iran ----------------------------
fake_nodes = {"ir1.node": {"location": ["ir"]}, "ir2.node": {"location": ["ir"]}, "ir3.node": {"location": ["ir"]},
              "de1.node": {"location": ["de"]}, "us1.node": {"location": ["us"]}, "sg1.node": {"location": ["sg"]}}
m.Reachability.cycle, m.CheckHost.probe_nodes = ORIG_CYCLE, ORIG_PROBE
cr = m.server_config(m.load_config({}, None), S1, 0, 1)
cr.update(PROBE_NODES=[], CONTROL_NODES=[], IRAN_CONTROL_TARGET="", CHECK_TYPE="tcp")
logr = m.EventLog(cr, quiet=True)
chr_ = m.CheckHost(cr, m.Http(cr, logr), logr)
chr_.nodes = lambda: fake_nodes
seen_nodes = []
failing = {"de1.node"}                                   # which nodes cannot reach the IP
def fake_run(self, ctype, host, nodes):
    seen_nodes.extend(nodes)
    raw = {n: ([{"error": "timeout"}] if n in failing else [{"time": 0.1, "address": "x"}]) for n in nodes}
    return raw, nodes, "https://check-host.net/check-report/y"
m.CheckHost.run = fake_run
m.CheckHost.submit = None
reach = m.Reachability(cr, chr_, logr)
res = reach.cycle(S1, "test")
assert set(seen_nodes) == {"ir1.node", "ir2.node", "ir3.node", "de1.node", "us1.node", "sg1.node"}, seen_nodes
assert res["by_region"]["iran"] == {"ok": 3, "fail": 0, "unknown": 0}, res["by_region"]
assert res["by_region"]["europe"] == {"ok": 0, "fail": 1, "unknown": 0}, res["by_region"]
assert res["verdict"] == "REACHABLE" and res["outside_ok"] == 2 and res["outside_fail"] == 1, res
# Iran reaches it, nobody outside Iran does -> Iran only (bad)
failing.clear(); failing.update({"de1.node", "us1.node", "sg1.node"})
res = reach.cycle(S1, "test")
assert res["verdict"] == "IRAN_ONLY" and res["outside_ok"] == 0 and res["outside_fail"] == 3, res
# one single node outside Iran is enough to not be "Iran only"
failing.clear(); failing.update({"de1.node", "us1.node"})
assert reach.cycle(S1, "test")["verdict"] == "REACHABLE"
# the rule can be turned off
cr["OUTSIDE_MIN_OK"] = 0
failing.clear(); failing.update({"de1.node", "us1.node", "sg1.node"})
assert reach.cycle(S1, "test")["verdict"] == "REACHABLE"
cr["OUTSIDE_MIN_OK"] = 1
# outside reaches it, Iran does not -> blocked in Iran (bad)
failing.clear(); failing.update({"ir1.node", "ir2.node", "ir3.node"})
assert reach.cycle(S1, "test")["verdict"] == "BLOCKED"
# nobody reaches it -> down
failing.update({"de1.node", "us1.node", "sg1.node"})
assert reach.cycle(S1, "test")["verdict"] == "DOWN"
print("REGIONS OK")

# ---- DOWN verdict: diagnostics are collected before the release ---------------------------------
m.Reachability.cycle = lambda self, ip, purpose: {"verdict": "DOWN", "why": "mock", "ok": 0, "fail": 5,
                                                  "unknown": 0, "control_ok": 0, "ok_ratio": 0.0,
                                                  "link": "l", "by_region": {"iran": {"ok": 0, "fail": 5, "unknown": 0}}}
C = yaml("management_ip: %s\n" % S1)
nd = len(cloud["srv1"].detached)
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
last = m.load_results()[-1]
assert last["verdict"] == "DOWN" and len(last["cycles"]) == 1 and os.path.isfile(last["diag_file"]), last
assert len(cloud["srv1"].detached) == nd + 1 and "ping gateway" in [s for _, _, s in scripts if s and "rp_filter" in s][-1]
print("DIAG OK")

# ---- panel mode (default): no ssh at all during init, preflight, test, cleanup ------------------
m.DEFAULTS["VM_CONFIG_MODE"] = "panel"
good = {"verdict": "REACHABLE", "why": "mock", "ok": 5, "fail": 0, "unknown": 0, "control_ok": 3,
        "ok_ratio": 1.0, "link": "l", "by_region": {"iran": {"ok": 5, "fail": 0, "unknown": 0},
                                                    "europe": {"ok": 3, "fail": 0, "unknown": 0}}}
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
m.CheckHost.probe_nodes = lambda self: ["ir1", "ir2", "ir3"]
m.socket.create_connection = lambda *a, **k: __import__("contextlib").nullcontext()
C = yaml("management_ip: %s\nssh_key: ~/nope/missing_key\n" % S1)      # a bad ssh key must not matter
n_ssh, nd = len(scripts), len(cloud["srv1"].detached)
assert m.main(C + ["init"]) == 0
assert m.main(C + ["preflight"]) == 0
assert m.main(C + ["test", "--dry-run"]) == 0
assert m.main(C + ["test", "--yes", "--rounds", "2"]) == 0
assert len(scripts) == n_ssh, "panel mode must not use ssh"
assert len(cloud["srv1"].detached) == nd + 2 and [p["id"] for p in cloud["srv1"].ports] == ["p-mgmt-srv1"]
last = m.load_results()[-1]
assert last["verdict"] == "GOOD" and last["regions"]["europe"]["ok"] == 6, last
assert os.path.isfile(os.path.join(home, "state.txt"))
# all checks DOWN in panel mode: every cycle is run, then the IP is still released
m.Reachability.cycle = lambda self, ip, purpose: {"verdict": "DOWN", "why": "mock", "ok": 0, "fail": 5,
                                                  "unknown": 0, "control_ok": 0, "ok_ratio": 0.0, "link": "l",
                                                  "by_region": {"iran": {"ok": 0, "fail": 5, "unknown": 0}}}
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
last = m.load_results()[-1]
assert last["verdict"] == "DOWN" and len(last["cycles"]) == 1 and last["released"] is True, last
assert len(scripts) == n_ssh
print("PANEL OK")

# ---- panel mode: check until the new IP answers; the first answered check counts as check 1 ---------
up = {"after": 0, "cycles": 0}                   # the IP answers once `after` checks were sent
DOWN_RES = {"verdict": "DOWN", "why": "mock", "ok": 0, "fail": 5, "unknown": 0, "control_ok": 0,
            "outside_ok": 0, "outside_fail": 5, "ok_ratio": 0.0, "link": "l",
            "by_region": {"iran": {"ok": 0, "fail": 5, "unknown": 0}}}


def late_cycle(self, ip, purpose):            # DOWN everywhere until the IP is up
    up["cycles"] += 1
    return dict(good) if up["cycles"] > up["after"] else dict(DOWN_RES)


m.Reachability.cycle = late_cycle
# 1) it answers at once: that check is check 1, then one more check -> 2 checks in all
up.update(after=0, cycles=0)
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
last = m.load_results()[-1]
assert up["cycles"] == 2 and last["ready"] is True and len(last["cycles"]) == 2, (up, last)
assert last["verdict"] == "GOOD", last
# 2) the panel is slow: nobody answers for 3 checks; the 4th answers and counts as check 1
up.update(after=3, cycles=0)
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
last = m.load_results()[-1]
assert up["cycles"] == 5 and last["ready"] is True and len(last["cycles"]) == 2, (up, last)
assert last["verdict"] == "GOOD", last                              # before: DOWN
# 3) only nodes outside Iran reach it (blocked in Iran): that is an answer, the test goes on
blocked = {"verdict": "BLOCKED", "why": "mock", "ok": 0, "fail": 5, "unknown": 0, "control_ok": 3,
           "outside_ok": 3, "outside_fail": 0, "ok_ratio": 0.0, "link": "l",
           "by_region": {"iran": {"ok": 0, "fail": 5, "unknown": 0}, "europe": {"ok": 3, "fail": 0, "unknown": 0}}}
m.Reachability.cycle = lambda self, ip, purpose: dict(blocked)
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
last = m.load_results()[-1]
assert last["ready_from"] == "outside" and last["verdict"] == "BAD" and len(last["cycles"]) == 2, last
# 4) it never answers: the wait is bounded (ready_wait_sec / check_spacing_sec + 1 checks), then DOWN
m.Reachability.cycle = late_cycle
up.update(after=10 ** 6, cycles=0)
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
last = m.load_results()[-1]
assert last["ready"] is False and last["verdict"] == "DOWN" and last["released"] is True, last
assert up["cycles"] == 120 // 20 + 1 and len(last["cycles"]) == 1, (up, last)
# 5) ready_wait_sec: 0 turns the wait off: the checks run once each
up.update(after=0, cycles=0)
assert m.main(yaml("management_ip: %s\nready_wait_sec: 0\n" % S1) + ["test", "--yes", "--rounds", "1"]) == 0
assert up["cycles"] == 2
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
print("READY OK")

# ---- results.csv is rebuilt from results.jsonl: same columns in every row, current rules -------------
import csv as _csv
with open(os.path.join(home, "results.csv"), newline="", encoding="utf-8") as fh:
    rd = _csv.reader(fh)
    header = next(rd)
    body = list(rd)
all_rows = m.load_results()
assert header == m.RESULT_FIELDS and len(body) == len(all_rows), (len(body), len(all_rows))
assert all(len(r) == len(header) for r in body)
vcol, rcol = header.index("verdict"), header.index("reason")
assert [(r[vcol], r[rcol]) for r in body] == [m.judge_row(r) for r in all_rows]
print("CSV OK")

# ---- nap(): a worker is woken once by a stop request; a release is shielded from it -----------------
import threading
out_nap = {}


def nap_once():
    try:
        m.nap(5)
        out_nap["first"] = "slept"
    except m.StopRequested:
        out_nap["first"] = "woken"
    m.nap(5)                                   # the same worker is not interrupted a second time
    out_nap["second"] = "slept"


def nap_shielded():
    with m.shielded():
        m.nap(5)
        out_nap["shielded"] = "slept"
    try:
        m.nap(1)
        out_nap["after"] = "slept"
    except m.StopRequested:
        out_nap["after"] = "woken"


m.PARALLEL_ACTIVE = True
m.STOP.set()
for fn in (nap_once, nap_shielded):
    th = threading.Thread(target=fn)
    th.start()
    th.join(10)
m.PARALLEL_ACTIVE = False
m.STOP.clear()
assert out_nap == {"first": "woken", "second": "slept", "shielded": "slept", "after": "woken"}, out_nap
m.nap(0)                                       # outside a parallel run it is an ordinary sleep
print("NAP OK")

# ---- several servers are tested at the same time (panel mode) -----------------------------------------
import contextlib as _ctx
import io as _io
barrier = threading.Barrier(2, timeout=20)     # both servers must be inside a check at the same moment
met, calls, call_lock = set(), [], threading.Lock()


def par_cycle(self, ip, purpose):
    me = threading.current_thread().name
    with call_lock:
        calls.append((me, ip))
        first = me not in met
        met.add(me)
    if first:
        barrier.wait()                         # times out (and fails the test) if the run is sequential
    return dict(good)


m.Reachability.cycle = par_cycle
C = yaml('management_ip: "%s, %s"\nrounds: 3\n' % (S1, S2))
assert m.main(C + ["init"]) == 0
c2 = cloud["srv2"]
n1, n2, rows0 = len(c1.detached), len(c2.detached), len(m.load_results())
buf = _io.StringIO()
with _ctx.redirect_stdout(buf):
    rc = m.main(C + ["test", "--yes"])
text = buf.getvalue()
assert rc == 0, text[-1500:]
assert "testing 2 servers at the same time" in text
assert "[%s] " % S1 in text and "[%s] " % S2 in text          # every line says which server it is about
assert len(c1.detached) == n1 + 3 and len(c2.detached) == n2 + 3
assert [p["id"] for p in c1.ports] == ["p-mgmt-srv1"] and [p["id"] for p in c2.ports] == ["p-mgmt-srv2"]
new_rows = m.load_results()[rows0:]
assert len(new_rows) == 6 and sorted(r["server"] for r in new_rows) == [S1] * 3 + [S2] * 3, new_rows
assert all(r["verdict"] == "GOOD" and r["released"] is True for r in new_rows)
assert {name for name, _ in calls} == {S1, S2}                # one worker thread per server
assert all(ip.startswith("185.1.1.") == (name == S1) for name, ip in calls)   # each tests its own IPs
assert not m.State(S1).pending and not m.State(S2).pending
with open(os.path.join(home, "results.jsonl"), encoding="utf-8") as fh:        # no torn lines
    assert all(json.loads(line) for line in fh)

# --sequential: one server after another, in the main thread
calls.clear()
m.Reachability.cycle = lambda self, ip, purpose: (calls.append((threading.current_thread().name, ip)), dict(good))[1]
buf = _io.StringIO()
with _ctx.redirect_stdout(buf):
    rc = m.main(C + ["test", "--yes", "--sequential", "--rounds", "1"])
assert rc == 0 and "at the same time" not in buf.getvalue()
assert {name for name, _ in calls} == {"MainThread"} and len(calls) == 4
print("PARALLEL OK")

# ---- Ctrl-C in a parallel run: every server stops, and releases its test IP first -------------------
import _thread
fired = []


def stop_cycle(self, ip, purpose):
    with call_lock:
        first = not fired
        fired.append(ip)
    if first:
        _thread.interrupt_main()               # as if Ctrl-C was pressed during this check
        assert m.STOP.wait(30), "the main thread never asked the workers to stop"
    return dict(good)


m.Reachability.cycle = stop_cycle
n1, n2 = len(c1.detached), len(c2.detached)
buf = _io.StringIO()
with _ctx.redirect_stdout(buf):
    rc = m.main(C + ["test", "--yes", "--rounds", "50"])
text = buf.getvalue()
assert rc == 4, (rc, text[-1500:])
assert "Ctrl-C: stopping every server" in text
assert [p["id"] for p in c1.ports] == ["p-mgmt-srv1"] and [p["id"] for p in c2.ports] == ["p-mgmt-srv2"], text[-1500:]
assert not m.State(S1).pending and not m.State(S2).pending
done = (len(c1.detached) - n1) + (len(c2.detached) - n2)
assert 1 <= done < 100, done                   # it stopped long before the 50 rounds per server
assert not m.PARALLEL_ACTIVE and not m.STOP.is_set()
print("PARALLEL STOP OK")

# ---- Ctrl-C between the request for an IP and the API listing it: it is found and released ----------
orig_find = m.Agent._take_new_port
state_find = {"n": 0}


def slow_find(self, pend, ports_before):
    state_find["n"] += 1
    if state_find["n"] == 1:
        raise KeyboardInterrupt            # Ctrl-C while the script waits for the new IP to be listed
    return orig_find(self, pend, ports_before)


m.Agent._take_new_port = slow_find
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
C = yaml("management_ip: %s\n" % S1)
nd = len(c1.detached)
rc = m.main(C + ["test", "--yes", "--rounds", "3"])
m.Agent._take_new_port = orig_find
assert rc == 4, rc
assert len(c1.detached) == nd + 1 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]   # found and released
assert not m.State(S1).pending
print("STOP WINDOW OK")

# ---- check-host pacing: one queue for all servers; two checks of one IP are further apart ------------
m.CheckHost.run, m.CheckHost.submit = ORIG_RUN, ORIG_SUBMIT
naps, replies = [], []
real_nap, saved_request = m.nap, m.Http.request
m.nap = lambda sec: naps.append(float(sec))          # record the waits instead of waiting


def ch_http(self, method, url, headers=None, json_body=None, idempotent=None, retries=None, timeout=None,
            raw_body=None):
    if "/check-tcp?" in url:
        body = replies.pop(0) if replies else {"ok": 1, "request_id": "r1", "permanent_link": "l",
                                               "nodes": {"ir1": []}}
        return m.HttpResponse(200, {}, json.dumps(body).encode(), url)
    if "/check-result/" in url:
        return m.HttpResponse(200, {}, json.dumps({"ir1": [{"time": 0.1, "address": "x"}]}).encode(), url)
    raise AssertionError(url)


m.Http.request = ch_http
cp = m.server_config(m.load_config({}, None), S1, 0, 1)
assert cp["CHECKHOST_MIN_SPACING_SEC"] == 15 and cp["CHECK_SPACING_SEC"] == 20
m.CheckHost.spacing = None
lg = m.EventLog(cp, quiet=True)
ch_a, ch_b = m.CheckHost(cp, m.Http(cp, lg), lg), m.CheckHost(cp, m.Http(cp, lg), lg)     # two servers
m.CheckHost.last_submit = 0.0
ch_a.submit("tcp", "1.1.1.1:22", ["ir1"])
assert naps == []                                     # the first request goes out at once
ch_b.submit("tcp", "2.2.2.2:22", ["ir1"])             # another server, right after it
assert len(naps) == 1 and 14 <= naps[0] <= 15, naps   # it waits its turn in the shared queue
assert 0 < ch_a.last_own_submit <= ch_b.last_own_submit
# check-host answers "limit exceeded": the queue backs off for 2 minutes, for every server
naps.clear()
replies[:] = [{"error": "limit_exceeded"}]
m.CheckHost.last_submit = 0.0
ch_a.run("tcp", "1.1.1.1:22", ["ir1"])
assert any(119 <= x <= 120 for x in naps), naps
assert m.CheckHost.spacing == 30                      # and the queue is slower from now on
replies[:] = [{"error": "limit_exceeded"}, {"error": "limit_exceeded"}]
with contextlib.suppress(m.InconclusiveError):
    ch_a.run("tcp", "1.1.1.1:22", ["ir1"])
replies[:] = [{"error": "limit_exceeded"}]
ch_a.run("tcp", "1.1.1.1:22", ["ir1"])
assert m.CheckHost.spacing == 60                      # capped at checkhost_max_spacing_sec
m.CheckHost.spacing = None
m.Http.request = saved_request


def paced_cycle(self, ip, purpose):                   # as a real check does: note when it was sent
    self.ch.last_own_submit = m.time.time()
    return dict(good)


m.Reachability.cycle = paced_cycle
m.CheckHost.last_submit = 0.0
naps.clear()
C = yaml("management_ip: %s\n" % S1)
assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert any(19 <= x <= 20 for x in naps), naps         # the IP's second check: 20 s after its first
m.nap = real_nap
print("PACING OK")

# ---- a server in another region: init searches the regions and remembers the one it is in ---------
S3 = "185.3.3.10"
srv3 = FakeServer("srv3", "185.3.3")
other_region = "ir-tbz-dc1"
base_call = m.ArvanAPI.call
region_calls = []


def region_call(self, method, url, body=None, idempotent=None, allow_404=False, empty_body=False):
    if url.endswith("/ecc/v1/details"):
        return [{"code": "ir-thr-ba1", "dc": "x"}, {"code": other_region, "dc": "y"}, {"code": "not a code"}]
    region = url.split("/regions/")[1].split("/")[0]
    region_calls.append(region)
    if "/servers/nope" in url:                       # an ID that exists in no region
        raise m.ApiError(method, url, 404, "Instance not found", None)
    if region not in ("ir-thr-ba1", other_region):   # nothing of ours in the other regions
        raise m.ApiError(method, url, 404, "Not Found", None)
    if region == other_region:
        path = url.split("/regions/" + other_region)[1]
        if method == "GET" and path == "/servers":
            return [srv3.server()]
        if method == "GET" and path == "/servers/srv3":
            return srv3.server()
        if method == "GET" and path == "/networks":
            return [{"id": "n-srv3", "name": "public", "subnets": [{
                "id": "sub3", "cidr": "185.3.3.0/24", "gateway_ip": "185.3.3.1",
                "servers": [{"id": "srv3", "ips": [{"ip": S3, "mac_address": "aa:3", "port_id": "p-mgmt-srv3",
                                                    "public": True, "float_ip": False}]}]}]}]
        raise AssertionError((method, path))
    if "/servers/srv3" in url:                       # srv3 does not exist in ir-thr-ba1
        raise m.ApiError(method, url, 404, "Instance not found", None)
    return base_call(self, method, url, body, idempotent, allow_404, empty_body)


m.ArvanAPI.call = region_call
assert m.ArvanAPI(m.load_config({}, None), None, "k").list_regions()[:2] == ["ir-thr-ba1", other_region]

# by server ID: not in ir-thr-ba1 -> found in ir-tbz-dc1, and saved
C = yaml('management_ip: "%s, %s"\nserver_id: "srv1, srv3"\nregion: ir-thr-ba1\n' % (S1, S3))
assert m.main(C + ["init"]) == 0
assert json.load(open(m.config_path(S3)))["REGION"] == other_region
assert json.load(open(m.config_path(S1)))["REGION"] == "ir-thr-ba1"
base3 = m.load_config({}, y)
assert m.server_config(base3, S3, 1, 2)["REGION"] == other_region          # the saved region wins
assert m.server_config(base3, S1, 0, 2)["REGION"] == "ir-thr-ba1"

# by IP (no server_id): found by searching the regions too
os.remove(m.config_path(S3))
C = yaml('management_ip: "%s, %s"\n' % (S1, S3))
assert m.main(C + ["init"]) == 0
cfg3 = json.load(open(m.config_path(S3)))
assert cfg3["REGION"] == other_region and cfg3["SERVER_ID"] == "srv3", cfg3

# a region per IP (comma list) is used as given; a wrong count is refused
C = yaml('management_ip: "%s, %s"\nregion: "ir-thr-ba1, %s"\n' % (S1, S3, other_region))
b3 = m.load_config({}, y)
assert m.server_config(b3, S1, 0, 2)["REGION"] == "ir-thr-ba1" and m.server_config(b3, S3, 1, 2)["REGION"] == other_region
C = yaml('management_ip: "%s, %s"\nregion: "a-b-c, d-e-f, g-h-i"\n' % (S1, S3))
assert m.main(C + ["status"]) == 1

# a server ID that exists nowhere: a clear error after searching
C = yaml('management_ip: "%s"\nserver_id: "nope"\n' % S3)
os.remove(m.config_path(S3))
assert m.main(C + ["init"]) == 1
m.ArvanAPI.call = base_call
print("REGIONS SEARCH OK")

# ---- a slow release: ArvanCloud ignores the first request; the script asks again and waits ---------
import contextlib as _ctx2
import io as _io2
ignored, base_call2 = set(), m.ArvanAPI.call


def slow_detach(self, method, url, body=None, idempotent=None, allow_404=False, empty_body=False):
    pid = release_pid(method, url)
    if pid:
        if pid not in ignored:                    # the first request for each port is not carried out
            ignored.add(pid)
            return {}
    return base_call2(self, method, url, body, idempotent, allow_404, empty_body)


m.ArvanAPI.call = slow_detach
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
C = yaml("management_ip: %s\nrelease_timeout_sec: 5\nrelease_retry_sec: 0.3\n" % S1)
old_ips = {r["ip"] for r in m.load_results() if r.get("ip")}
buf = _io2.StringIO()
with _ctx2.redirect_stdout(buf):
    rc = m.main(C + ["test", "--yes", "--rounds", "2"])
out2 = buf.getvalue()
m.ArvanAPI.call = base_call2
assert rc == 0, out2[-1500:]
assert out2.count("release_request_again") == 2 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"], out2[-1500:]
# the report at the end shows only the IPs of this run
report = out2.split("===== this run:")[1]
assert report.startswith(" 2 IP(s) tested"), report[:200]
run_ips = {r["ip"] for r in m.load_results()[-2:]}
assert all(ip in report for ip in run_ips) and not any(ip in report for ip in old_ips), report
print("SLOW RELEASE OK")

# ---- --ips N: N test IPs in total, shared by all servers ------------------------------------------
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
C = yaml('management_ip: "%s, %s"\n' % (S1, S2))
for extra, label in ((["--ips", "3"], "parallel"), (["--ips", "3", "--sequential"], "sequential")):
    before = len(m.load_results())
    buf = _io2.StringIO()
    with _ctx2.redirect_stdout(buf):
        rc = m.main(C + ["test", "--yes"] + extra)
    new = m.load_results()[before:]
    assert rc == 0 and len(new) == 3, (label, rc, len(new), buf.getvalue()[-800:])
    assert {r["server"] for r in new} == {S1, S2}, (label, [r["server"] for r in new])   # both took part
    assert "IP 3 of 3 in this run" in buf.getvalue() and "IP 4 of" not in buf.getvalue()
    assert "this run: 3 IP(s) tested" in buf.getvalue()
assert [p["id"] for p in c1.ports] == ["p-mgmt-srv1"] and [p["id"] for p in cloud["srv2"].ports] == ["p-mgmt-srv2"]
assert m.main(C + ["test", "--yes", "--ips", "2", "--dry-run"]) == 0
print("TOTAL IPS OK")

# ---- `servers:` one line per server ------------------------------------------------------------------
sv = m.parse_servers(["bamdad, 185.1.1.10, 893DDA2F-b97d-4d75-8652-4bd7772f15dc", "185.2.2.10 qeysar",
                      "ir-thr-c1, 185.3.3.10"])
assert sv == [{"ip": "185.1.1.10", "region": "", "name": "bamdad", "server_id": "893dda2f-b97d-4d75-8652-4bd7772f15dc", "dns_record": ""},
              {"ip": "185.2.2.10", "region": "", "name": "qeysar", "server_id": "", "dns_record": ""},
              {"ip": "185.3.3.10", "region": "ir-thr-c1", "name": "", "server_id": "", "dns_record": ""}], sv
assert m.parse_servers(["bamdad"]) == []                  # not filled in yet: skipped
for bad in (["bamdad 1.2.3.4", "simin 1.2.3.4"], ["bamdad 1.2.3.4 x/y"]):
    try:
        m.parse_servers(bad); raise SystemExit("accepted %r" % bad)
    except m.AgentError as e:
        print("rejected:", e)
# the template loads, and its example lines are comments (no server set)
tpl2 = m.load_yaml_inputs(os.path.join(repo, "arvin-agent-badip.yaml"))
assert tpl2.get("SERVERS") is None and "MANAGEMENT_IP" not in tpl2, tpl2      # 5 empty blocks: no server
# panel region codes, and lines not filled in yet
assert m.parse_servers(["bamdad, ,", "qeysar, 1.2.3.4", "ir-southwest1-a 5.6.7.8"]) == [
    {"ip": "1.2.3.4", "region": "", "name": "qeysar", "server_id": "", "dns_record": ""},
    {"ip": "5.6.7.8", "region": "ir-southwest1-a", "name": "", "server_id": "", "dns_record": ""}]
assert m.REGION_ALIASES["qeysar"] == "ir-southwest1-a" and m.REGION_ALIASES["forough"] == "ir-thr-fr1"
try:
    m.parse_servers(["simin, , d1d55623-8ef2-441e-b8f1-61c2db57824b"]); raise SystemExit("accepted")
except m.AgentError as e:
    print("rejected:", e)
# every line empty: the older management_ip key is used
C = yaml("servers:\n  - bamdad, ,\n  - simin, ,\nmanagement_ip: %s\n" % S1)
assert m.main(C + ["status"]) == 0
C = yaml("servers:\n  - bamdad, ,\n")
assert m.main(C + ["status"]) == 1
# a file with servers: lines; aliases give the region, an unknown name is searched for by init
m.ArvanAPI.call = region_call
for f in (m.config_path(S1), m.config_path(S3)):
    if os.path.isfile(f): os.remove(f)
# qeysar's region is ir-southwest1-a, but this server is in ir-tbz-dc1: init searches and finds it
C = yaml("servers:\n  - bamdad, %s\n  - qeysar, %s\n" % (S1, S3))
assert m.main(C + ["init"]) == 0
assert json.load(open(m.config_path(S1)))["REGION"] == "ir-thr-ba1"
assert json.load(open(m.config_path(S3)))["REGION"] == other_region
b4 = m.load_config({}, y)
ents = m.parse_servers(b4["SERVERS"])
assert m.server_config(b4, S3, 1, 2, entry=ents[1])["REGION"] == other_region      # saved region is used
assert m.main(C + ["--server", S3, "status"]) == 0
m.ArvanAPI.call = base_call
print("SERVERS LIST OK")

# ---- an explicit region code the server is not in: init finds the right one, and later runs use it -----
m.ArvanAPI.call = region_call
if os.path.isfile(m.config_path(S3)): os.remove(m.config_path(S3))
C = yaml("servers:\n  - ir-southwest1-a, %s\n" % S3)
b5 = m.load_config({}, y)
assert m.server_config(b5, S3, 0, 1, entry=m.parse_servers(b5["SERVERS"])[0])["REGION"] == "ir-southwest1-a"
assert m.main(C + ["init"]) == 0                       # searched, found in ir-tbz-dc1, saved
saved5 = json.load(open(m.config_path(S3)))
assert saved5["REGION"] == other_region and saved5["REGION_REQUESTED"] == "ir-southwest1-a", saved5
assert m.server_config(b5, S3, 0, 1, entry=m.parse_servers(b5["SERVERS"])[0])["REGION"] == other_region
# the YAML asks for another region: that new request is used (and init would look again)
C = yaml("servers:\n  - ir-thr-si1, %s\n" % S3)
b6 = m.load_config({}, y)
assert m.server_config(b6, S3, 0, 1, entry=m.parse_servers(b6["SERVERS"])[0])["REGION"] == "ir-thr-si1"
m.ArvanAPI.call = base_call
print("REGION REQUEST OK")

# ---- one block per server: management_ip / region / server_id repeated -----------------------------
open(y, "w").write("""
management_ip: "%s"
region: ir-thr-ba1
server_id: "893dda2f-b97d-4d75-8652-4bd7772f15dc"

management_ip: ""
region: ir-thr-fr1
server_id: ""

management_ip: "%s"
region: ir-southwest1-a
server_id: ""

rounds: 2
""" % (S1, S3))
d7 = m.load_yaml_inputs(y)
assert d7["SERVERS"] == ["ir-thr-ba1, %s, 893dda2f-b97d-4d75-8652-4bd7772f15dc" % S1,
                         "ir-southwest1-a, %s" % S3], d7
assert "MANAGEMENT_IP" not in d7 and "REGION" not in d7 and d7["ROUNDS"] == 2
assert [e["ip"] for e in m.parse_servers(d7["SERVERS"])] == [S1, S3]
# a single block is the ordinary single-server form
open(y, "w").write('management_ip: "%s"\nregion: ir-thr-ba1\n' % S1)
d8 = m.load_yaml_inputs(y)
assert d8["MANAGEMENT_IP"] == S1 and "SERVERS" not in d8, d8
# blocks run end to end: init searches for the server whose region is wrong
m.ArvanAPI.call = region_call
for f in (m.config_path(S1), m.config_path(S3)):
    if os.path.isfile(f): os.remove(f)
open(y, "w").write('management_ip: "%s"\nregion: ir-thr-ba1\nserver_id: ""\n\n'
                   'management_ip: "%s"\nregion: ir-southwest1-a\nserver_id: ""\n' % (S1, S3))
C = ["--config", y]
assert m.main(C + ["init"]) == 0
assert json.load(open(m.config_path(S3)))["REGION"] == other_region
assert m.main(C + ["status"]) == 0
# bad values are refused with the line number
open(y, "w").write('management_ip: "1.2.3.4, 5.6.7.8"\nregion: a-b-c\nmanagement_ip: "9.9.9.9"\n')
try:
    m.load_yaml_inputs(y); raise SystemExit("accepted two IPs in one block")
except m.AgentError as e:
    print("rejected:", e)
m.ArvanAPI.call = base_call
print("SERVER BLOCKS OK")

# ---- overlap: the next IP starts while ArvanCloud is still removing the previous one ----------------
# A removal finishes after `reads` port listings; the background confirmation's listings take a
# moment each, so the main thread really does go on while a removal is under way.
slow = {"reads": 40, "removing": {}, "max_ips": 0, "busy_refusals": 0, "busy": True}
base_call3, base_req3 = m.ArvanAPI.call, m.Http.request
pause = threading.Event()


def slow_cloud(self, method, url, body=None, idempotent=None, allow_404=False, empty_body=False):
    c = cloud["srv1"]
    pid = release_pid(method, url)
    if pid:
        if any(p["id"] == pid for p in c.ports):
            slow["removing"].setdefault(pid, slow["reads"])
        return {}
    if method == "GET" and url.endswith("/networks"):
        if threading.current_thread().name.startswith("release-"):
            pause.wait(0.005)                                     # ArvanCloud takes its time
        for pid in list(slow["removing"]):
            slow["removing"][pid] -= 1
            if slow["removing"][pid] <= 0:
                del slow["removing"][pid]
                c.detached.append(pid)
                c.ports = [p for p in c.ports if p["id"] != pid]
        slow["max_ips"] = max(slow["max_ips"], len(c.ports))
    return base_call3(self, method, url, body, idempotent, allow_404, empty_body)


def busy_request(self, method, url, headers=None, json_body=None, idempotent=None, retries=None,
                 timeout=None, raw_body=None):
    if method == "POST" and "/add-public-ip" in url and slow["busy"] and slow["removing"]:
        slow["busy_refusals"] += 1                                # OpenStack: one change at a time
        return m.HttpResponse(409, {}, b'{"message":"Cannot attach_interface while in task_state deleting"}', url)
    return base_req3(self, method, url, headers, json_body, idempotent, retries, timeout, raw_body)


m.ArvanAPI.call, m.Http.request = slow_cloud, busy_request
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
C = yaml("management_ip: %s\nmax_public_ips_per_server: 3\n" % S1)
nd, rows0 = len(c1.detached), len(m.load_results())
# a) the server refuses new IPs while one is being removed: asked again, never stopped
buf = _io2.StringIO()
with _ctx2.redirect_stdout(buf):
    rc = m.main(C + ["test", "--yes", "--rounds", "3"])
out3 = buf.getvalue()
assert rc == 0, out3[-1500:]
assert slow["busy_refusals"] > 0 and "server is busy" in out3, (slow, out3[-800:])
assert len(c1.detached) == nd + 3 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
new3 = m.load_results()[rows0:]
assert len(new3) == 3 and all(r["released"] is True and r["verdict"] == "GOOD" for r in new3), new3
assert not m.State(S1).pending and not m.State(S1).releasing
# b) the server accepts new IPs during a removal: they overlap, but never above the limit (3)
slow.update(busy=False, max_ips=0)
nd = len(c1.detached)
buf = _io2.StringIO()
with _ctx2.redirect_stdout(buf):
    assert m.main(C + ["test", "--yes", "--rounds", "4"]) == 0
assert slow["max_ips"] == 3, slow                       # mgmt + one being removed + the new one
assert "at its limit of 3 public IPs" in buf.getvalue()
assert len(c1.detached) == nd + 4 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
assert not m.State(S1).releasing
# c) overlap_release: false waits for each removal (never more than mgmt + 1)
slow.update(max_ips=0)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(yaml("management_ip: %s\noverlap_release: false\n" % S1) + ["test", "--yes", "--rounds", "2"]) == 0
assert slow["max_ips"] == 2, slow
# d) a removal left unconfirmed by an earlier run is finished by the next run, and its result is kept
st = m.State(S1)
leftover = {"port_id": "p-srv1-left", "ip": "185.1.1.250", "ports_before": [], "run_id": "old", "round": 1}
c1.ports.append({"id": "p-srv1-left", "ips": ["185.1.1.250"], "mac_address": "cc:01"})
st.data["releasing"] = [{"pend": leftover, "rec": {"server": S1, "ip": "185.1.1.250", "round": 1,
                                                   "verdict": "GOOD", "cycles": [dict(good)], "released": None},
                         "recorded": False}]
st.save()
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert "p-srv1-left" not in [p["id"] for p in c1.ports] and not m.State(S1).releasing
assert any(r.get("ip") == "185.1.1.250" and r.get("released") is True for r in m.load_results())
m.ArvanAPI.call, m.Http.request = base_call3, base_req3
print("OVERLAP OK")

# ---- Ctrl-C while earlier IPs are still being removed: everything is still removed --------------------
m.ArvanAPI.call, m.Http.request = slow_cloud, busy_request
slow.update(busy=False, reads=60, removing={})
calls = {"n": 0}


def ctrl_c_on_third_check(self, ip, purpose):
    calls["n"] += 1
    if calls["n"] == 3:                     # round 2, first check: round 1's IP is still being removed
        assert slow["removing"], "round 1's IP should still be under removal here"
        raise KeyboardInterrupt
    return dict(good)


m.Reachability.cycle = ctrl_c_on_third_check
C = yaml("management_ip: %s\n" % S1)
nd = len(c1.detached)
with _ctx2.redirect_stdout(_io2.StringIO()):
    rc = m.main(C + ["test", "--yes", "--rounds", "5"])
assert rc == 4, rc
assert len(c1.detached) == nd + 2 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"], c1.ports
assert not m.State(S1).pending and not m.State(S1).releasing
m.ArvanAPI.call, m.Http.request = base_call3, base_req3
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
print("CTRL-C OVERLAP OK")

# ---- release: DELETE /ports/{id} is used; an API without it falls back to PATCH .../detach ------------
C = yaml("management_ip: %s\n" % S1)
nd, nl = len(c1.detached), len(legacy_calls)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "2"]) == 0
assert len(c1.detached) == nd + 2 and len(legacy_calls) == nl          # DELETE did it, no fallback
NO_DELETE_PORTS = True
nd = len(c1.detached)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert len(c1.detached) == nd + 1 and len(legacy_calls) == nl + 1      # 404 + still listed: fallback
assert [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
NO_DELETE_PORTS = False
print("DELETE PORT OK")

# ---- ping+tcp: a node reaches the IP if either ping or TCP gets an answer ---------------------------
PING_OK = [[["OK", 0.05]]]
PING_FAIL = [[["TIMEOUT", 3.0]]]
TCP_OK = [{"time": 0.05, "address": "x"}]
TCP_FAIL = [{"error": "Connection timed out"}]
cr = m.server_config(m.load_config({}, None), S1, 0, 1)
cr.update(PROBE_NODES=["ir1", "ir2", "ir3"], PROBE_REGIONS={}, CONTROL_NODES=["de1", "nl1", "fi1"],
          IRAN_CONTROL_TARGET="")
assert m.check_types(cr) == ["ping", "tcp"]
lgr = m.EventLog(cr, quiet=True)


class FakeCH:
    def __init__(self, answers):
        self.answers, self.sent = answers, []

    def probe_nodes(self):
        return list(cr["PROBE_NODES"])

    def control_nodes(self):
        return list(cr["CONTROL_NODES"])

    def region_nodes(self, codes, per):
        return []

    def run(self, t, host, nodes):
        self.sent.append((t, host))
        return {n: self.answers[t](n) for n in nodes}, list(nodes), "link-" + t


def verdict(ping, tcp):
    ch = FakeCH({"ping": ping, "tcp": tcp})
    r = ORIG_CYCLE(m.Reachability(cr, ch, lgr), "188.1.1.1", "test")
    assert [t for t, _ in ch.sent] == ["ping", "tcp"] and ("tcp", "188.1.1.1:22") in ch.sent, ch.sent
    return r["verdict"]


iran = lambda n: n.startswith("ir")                                   # noqa: E731
# ICMP filtered outside Iran, but TCP answers everywhere: reachable, not "Iran only"
assert verdict(lambda n: PING_OK if iran(n) else PING_FAIL, lambda n: TCP_OK) == m.REACHABLE
# port 22 filtered, ping answers everywhere: reachable, not DOWN
assert verdict(lambda n: PING_OK, lambda n: TCP_FAIL) == m.REACHABLE
# only Iran answers either: Iran only
assert verdict(lambda n: PING_OK if iran(n) else PING_FAIL, lambda n: TCP_FAIL) == m.IRAN_ONLY
# nothing answers anything: DOWN
assert verdict(lambda n: PING_FAIL, lambda n: TCP_FAIL) == m.DOWN
cr["CHECK_TYPE"] = "tcp"
assert m.check_types(cr) == ["tcp"]
cr["CHECK_TYPE"] = "ping+smtp"
with contextlib.suppress(m.AbortRun):
    m.check_types(cr)
    raise AssertionError("ping+smtp should be refused")
print("PING+TCP OK")


# ---- DNS rotation: each new IP is kept and put in the A record; the one kept before is removed -----
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
C = yaml("management_ip: %s\nregion: ir-thr-ba1\nserver_id: srv1\ndns_record: bamdad.r-one.ir\n"
         "management_ip: \"\"\nregion: ir-thr-fr1\nserver_id: \"\"\ndns_record: \"\"\n" % S1)
nd, rows0 = len(c1.detached), len(m.load_results())
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "3"]) == 0
st = m.State(S1)
kept = st.kept
assert kept and kept["dns_record"] == "bamdad.r-one.ir", st.data
assert len(dns["puts"]) == 3 and dns["puts"][-1] == kept["ip"], dns["puts"]
assert m.ArvanAPI.dns_a_ips(dns["records"][0]) == [kept["ip"]]
assert len(c1.detached) == nd + 2                          # rounds 1 and 2's IPs removed, round 3's kept
assert sorted(p["id"] for p in c1.ports) == sorted(["p-mgmt-srv1", kept["port_id"]]), c1.ports
assert not st.pending and not st.releasing
# the next run keeps going from the kept IP: it is removed once the record points at a new one
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
st2 = m.State(S1)
assert st2.kept["ip"] != kept["ip"] and kept["port_id"] not in [p["id"] for p in c1.ports]
assert len(c1.detached) == nd + 3
# plain cleanup leaves the kept IP alone
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["cleanup", "--yes"]) == 0
assert m.State(S1).kept and len(c1.ports) == 2
# a BAD IP is not put in the record: it is released and the record stays on the kept (GOOD) IP
bad_cycle = dict(good, verdict="BLOCKED", ok=0, fail=5,
                 by_region={"iran": {"ok": 0, "fail": 5, "unknown": 0}, "europe": {"ok": 3, "fail": 0, "unknown": 0}})
m.Reachability.cycle = lambda self, ip, purpose: dict(bad_cycle)
k_good, puts0, nd = m.State(S1).kept["ip"], len(dns["puts"]), len(c1.detached)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "2"]) == 0
assert m.State(S1).kept["ip"] == k_good and len(dns["puts"]) == puts0 and len(c1.detached) == nd + 2
assert m.ArvanAPI.dns_a_ips(dns["records"][0]) == [k_good] and len(c1.ports) == 2
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
# the record cannot be updated: the round's IP is released as usual and the kept IP stays
dns["fail"] = True
k_before = m.State(S1).kept["ip"]
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert m.State(S1).kept["ip"] == k_before and len(c1.ports) == 2
assert m.ArvanAPI.dns_a_ips(dns["records"][0]) == [k_before]
dns["fail"] = False
# --release-kept: the record goes back to the management IP and the kept IP is removed
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["cleanup", "--yes", "--release-kept"]) == 0
assert not m.State(S1).kept and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
assert m.ArvanAPI.dns_a_ips(dns["records"][0]) == [S1]
# a record that does not exist yet is created
dns["records"].clear()
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert dns["records"] and dns["records"][0]["name"] == "bamdad"
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["cleanup", "--yes", "--release-kept"]) == 0
assert [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
# Ctrl-C during a round: the in-flight IP is released, not kept, and the record is untouched
puts0 = len(dns["puts"])


def stop_now(self, ip, purpose):
    raise KeyboardInterrupt


m.Reachability.cycle = stop_now
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 4
assert len(dns["puts"]) == puts0 and not m.State(S1).kept and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
print("DNS ROTATION OK")

# ---- VM agent: installed over ssh; its log says what the server itself saw for each test IP ----------
vm_calls, vm_log_lines = [], []
saved_ssh_run = m.Ssh.run


def vm_ssh_run(self, remote, stdin=None, check=True, timeout=60, multiplex=True):
    vm_calls.append((self.host, remote, stdin))
    out = ""
    if remote.startswith("tail -n"):
        out = "\n".join(vm_log_lines) + "\n"
    elif stdin and "systemctl is-active" in stdin:
        out = "active\n"
    return subprocess.CompletedProcess(remote, 0, out, "")


m.Ssh.run = vm_ssh_run
C = yaml("management_ip: %s\n" % S1)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["vm-agent", "install"]) == 0
inst = vm_calls[-1][2]
assert "ping -n -c 2 -W 2 -I" in inst and 'MIP="%s"' % S1 in inst and "1.1.1.1 8.8.8.8" in inst
assert "/etc/systemd/system/arvin-ip-watch.service" in inst and vm_calls[-1][0] == S1   # no kept IP: management
assert m.State(S1).data["vm_agent"] is True
# a run: the server saw the first IP and pinged out from it, but never had the second one
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
now = int(m.time.time())
orig_vm_log = m.Agent.vm_log


def logged_vm_log(self):
    ips = [r["ip"] for r in self.last_rows]
    vm_log_lines[:] = [json.dumps({"t": now + 5, "ip": ips[0], "dev": "eth1", "1.1.1.1": "ok", "8.8.8.8": "ok",
                                   "route": "1.1.1.1 from %s via x dev eth1" % ips[0]}),
                       "not json", json.dumps({"t": now - 9999, "ip": ips[1], "dev": "eth1", "1.1.1.1": "ok"})]
    return orig_vm_log(self)


m.Agent.vm_log = logged_vm_log
buf = _io2.StringIO()
with _ctx2.redirect_stdout(buf):
    assert m.main(C + ["test", "--yes", "--rounds", "2"]) == 0
out = buf.getvalue()
assert "server-side checks on %s" % S1 in out, out[-2000:]
lines = [l for l in out.splitlines() if l.startswith("185.1.1.")]
first, second = [l for l in lines if "yes (eth1)" in l], [l for l in lines if " no " in l]
assert first and "ok 1/1" in first[0] and second and "never put this address" in second[0], lines
assert os.path.isfile(os.path.join(m.server_dir(S1), "vm-checks.txt"))
m.Agent.vm_log = orig_vm_log
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["vm-agent", "remove"]) == 0
assert "disable --now arvin-ip-watch" in vm_calls[-1][2] and m.State(S1).data["vm_agent"] is False
m.Ssh.run = saved_ssh_run
print("VM AGENT OK")

# ---- add-public-ip answers HTTP 500: asked again; an IP the failed request creates late is removed ----
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
plan = {"mode": "none", "fails": 0, "late": []}
base_req_500 = m.Http.request


def flaky_add(self, method, url, headers=None, json_body=None, idempotent=None, retries=None,
              timeout=None, raw_body=None):
    if method == "POST" and "/add-public-ip" in url and plan["fails"] > 0:
        plan["fails"] -= 1
        if plan["mode"] == "late":            # the failed request DID create an IP, shown later
            plan["late"].append(True)
        return m.HttpResponse(500, {}, b"500 json", url)
    if method == "POST" and "/add-public-ip" in url and plan["late"]:
        plan["late"].clear()                   # the late IP from the failed request shows up now
        base_req_500(self, method, url, headers, json_body, idempotent, retries, timeout, raw_body)
    return base_req_500(self, method, url, headers, json_body, idempotent, retries, timeout, raw_body)


m.Http.request = flaky_add
C = yaml("management_ip: %s\nallocation_settle_sec: 1\n" % S1)
# 1) the first request fails and creates nothing: the second one gives the IP
plan.update(mode="none", fails=1)
nd = len(c1.detached)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert plan["fails"] == 0 and len(c1.detached) == nd + 1 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
assert not m.State(S1).pending
# 2) the failed request created an IP after all: two new IPs; one is tested, the other removed
plan.update(mode="late", fails=1)
nd = len(c1.detached)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert len(c1.detached) == nd + 2 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"], c1.ports
# 3) every request fails and nothing is created: the round stops after add_ip_attempts requests; the
#    end of the run watches for late IPs, finds none, and forgets the request
C = yaml("management_ip: %s\nallocation_settle_sec: 1\nlate_ip_wait_sec: 1\n" % S1)
plan.update(mode="none", fails=10)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 2
assert plan["fails"] == 7 and not m.State(S1).pending and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
# 4) every request fails, but ArvanCloud creates two IPs late: the end of the run removes both
orig_sweep = m.Agent.sweep_unconfirmed


def late_two(self, wait):
    for k in (91, 92):
        c1.ports.append({"id": "p-srv1-late%d" % k, "ips": ["185.1.1.%d" % k], "mac_address": "cc:%d" % k})
    return orig_sweep(self, wait)


m.Agent.sweep_unconfirmed = late_two
plan.update(mode="none", fails=10)
nd = len(c1.detached)
with _ctx2.redirect_stdout(_io2.StringIO()):
    m.main(C + ["test", "--yes", "--rounds", "1"])
m.Agent.sweep_unconfirmed = orig_sweep
assert len(c1.detached) == nd + 2 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"], c1.ports
assert not m.State(S1).pending and not m.State(S1).releasing
# 5) a pending request left by an earlier run: cleanup finds BOTH late IPs and removes them
st = m.State(S1)
st.data["pending"] = {"run_id": "x", "round": 1, "ports_before": ["p-mgmt-srv1"]}
st.save()
for k in (93, 94):
    c1.ports.append({"id": "p-srv1-late%d" % k, "ips": ["185.1.1.%d" % k], "mac_address": "cc:%d" % k})
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["cleanup", "--yes"]) == 0
assert [p["id"] for p in c1.ports] == ["p-mgmt-srv1"] and not m.State(S1).pending
m.Http.request = base_req_500
print("ADD-IP RETRY OK")

# ---- check-host.net itself fails (HTTP 500 page / no answer): wait, do not use up IPs ---------------
PAGE_500 = (b'<!DOCTYPE html>\n<html lang="en" class="dark:bg-neutral-900"><head><title>Server Error</title>'
            b'</head><body><h1>500 | Server Error</h1></body></html>')
assert m._answer_text(m.HttpResponse(500, {}, PAGE_500, "u")) == "HTTP 500 (Server Error: 500 | Server Error)"
assert m._net_error(m.TransientError("GET https://check-host.net/check-ping network error: The read "
                                     "operation timed out")) == "no answer (The read operation timed out)"
OK_SUBMIT = json.dumps({"ok": 1, "request_id": "r1", "permanent_link": "l", "nodes": {"ir1": []}}).encode()
chs = {"ok_first": 0, "down": 0, "timeouts": 0, "bad_node": False, "sent": []}
base_req_ch, saved_nodes = m.Http.request, m.CheckHost.nodes


def ch_outage(self, method, url, headers=None, json_body=None, idempotent=None, retries=None, timeout=None,
              raw_body=None):
    if url.startswith("https://check-host.net/check-result/"):
        return m.HttpResponse(200, {}, json.dumps({"ir1": [{"time": 0.1, "address": "x"}]}).encode(), url)
    if url.startswith("https://check-host.net/check-"):
        chs["sent"].append(url)
        if chs["bad_node"]:                       # fails only when asked for particular nodes
            return m.HttpResponse(500 if "node=" in url else 200, {}, PAGE_500 if "node=" in url else OK_SUBMIT, url)
        if chs["ok_first"] > 0:
            chs["ok_first"] -= 1
        elif chs["timeouts"] > 0:
            chs["timeouts"] -= 1
            raise m.TransientError("GET %s network error: The read operation timed out" % url)
        elif chs["down"] > 0:
            chs["down"] -= 1
            return m.HttpResponse(500, {}, PAGE_500, url)
        return m.HttpResponse(200, {}, OK_SUBMIT, url)
    return base_req_ch(self, method, url, headers, json_body, idempotent, retries, timeout, raw_body)


def events(name):
    out = []
    for root, _dirs, files in os.walk(home):
        if "events.jsonl" in files:
            with open(os.path.join(root, "events.jsonl")) as fh:
                out += [e for e in map(json.loads, fh) if e.get("event") == name]
    return out


m.Http.request = ch_outage
m.CheckHost.nodes = lambda self: {}
m.CheckHost.spacing = m.CheckHost.down_since = None
cfo = m.server_config(m.load_config({}, None), S1, 0, 1)
assert cfo["CHECKHOST_DOWN_RETRY_SEC"] == 30 and cfo["CHECKHOST_DOWN_MAX_WAIT_SEC"] == 1800
lgo = m.EventLog(cfo, quiet=True)
# 1) no answer, then HTTP 500, then it works: the same check is sent again; waits 30 s, then 60 s
naps.clear()
m.nap = lambda sec: naps.append(float(sec))
cho = m.CheckHost(cfo, m.Http(cfo, lgo), lgo)
nd0, nb0 = len(events("checkhost_down")), len(events("checkhost_back"))
chs.update(timeouts=1, down=2, sent=[])
raw, acc, _lk = cho.run("tcp", "1.2.3.4:22", ["ir1"])
assert acc == ["ir1"] and raw["ir1"][0]["time"] == 0.1
assert 30.0 in naps and 60.0 in naps and cho.waited >= 90, (naps, cho.waited)
assert len(chs["sent"]) == 4 and "max_nodes=3" in chs["sent"][1], chs["sent"]   # one diagnosis request
down = events("checkhost_down")[nd0:]
assert len(down) == 1 and "no answer" in down[0]["error"] and "fails too" in down[0]["why"], down
assert len(events("checkhost_back")) == nb0 + 1 and m.CheckHost.down_since is None and cho._retry is None
# 2) it fails only when asked for our nodes: the diagnosis says so
chs.update(bad_node=True)
assert "WITHOUT a node list works" in cho._diagnose("1.2.3.4")
chs.update(bad_node=False)
# 3) failing for longer than checkhost_down_max_wait_sec: the run stops
cho0 = m.CheckHost(dict(cfo, CHECKHOST_DOWN_MAX_WAIT_SEC=0), m.Http(cfo, lgo), lgo)
chs.update(down=99)
try:
    cho0.run("tcp", "1.2.3.4:22", ["ir1"])
    raise AssertionError("no abort")
except m.AbortRun as exc:
    assert "check-host.net has not worked" in str(exc) and "HTTP 500 (Server Error" in str(exc), exc
m.nap = real_nap
m.CheckHost.down_since = None
# 4) a whole run while check-host.net is down from the start: no IP is taken at all
m.Reachability.preflight = ORIG_PREFLIGHT


def ch_cycle(self, ip, purpose):                      # a check that really goes through CheckHost.run
    self.ch.run("tcp", ip + ":22", ["ir1"])
    return dict(good)


m.Reachability.cycle = ch_cycle
C = yaml("management_ip: %s\ncheckhost_down_max_wait_sec: 0\n" % S1)
nd, nres = len(c1.detached), len(m.load_results())
chs.update(ok_first=0, down=99, sent=[])
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "3"]) == 2
assert len(c1.detached) == nd and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
assert len(m.load_results()) == nres and not m.State(S1).pending
m.CheckHost.down_since = None
# 5) it fails while an IP is being tested and comes back: that same IP is tested, no other IP is used
C = yaml("management_ip: %s\n" % S1)
chs.update(ok_first=1, down=3, sent=[])               # the check before the round works, then 3 failures
nb0 = len(events("checkhost_back"))
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "1"]) == 0
assert len(c1.detached) == nd + 1 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
last = m.load_results()[-1]
assert last["verdict"] == "GOOD" and len(m.load_results()) == nres + 1, last
assert len(events("checkhost_back")) == nb0 + 1
# 6) it fails while an IP is tested and does not come back: that IP is removed and the run stops
C = yaml("management_ip: %s\ncheckhost_down_max_wait_sec: 0\n" % S1)
chs.update(ok_first=1, down=999, sent=[])
with _ctx2.redirect_stdout(_io2.StringIO()) as out6:
    assert m.main(C + ["test", "--yes", "--rounds", "3"]) == 2
assert len(c1.detached) == nd + 2 and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
last = m.load_results()[-1]
assert last["verdict"] == "ERROR" and "check-host.net has not worked" in last["error"], last
assert "not tested (released after an error)" in out6.getvalue()
m.Http.request, m.CheckHost.nodes = base_req_ch, saved_nodes
m.Reachability.preflight = lambda self, ip: None
m.Reachability.cycle = lambda self, ip, purpose: dict(good)
m.CheckHost.down_since = None
print("CHECK-HOST OUTAGE OK")

# ---- checker: globalping (Iran = this computer, outside Iran = Globalping probes) -------------------
m.DEFAULTS["CHECKER"] = "globalping"
gp = {"posts": [], "down": 0, "no_probes_cc": False, "rcv": 3, "limit": 0}
base_req_gp = m.Http.request


def gp_http(self, method, url, headers=None, json_body=None, idempotent=None, retries=None, timeout=None,
            raw_body=None):
    if url.startswith("https://api.globalping.io/v1/"):
        if gp["down"] > 0:
            gp["down"] -= 1
            return m.HttpResponse(502, {}, PAGE_500, url)
        if url.endswith("/probes"):
            return m.HttpResponse(200, {}, b"[]", url)
        if method == "POST":
            gp["posts"].append(json_body)
            if gp["limit"]:
                gp["limit"] -= 1
                return m.HttpResponse(429, {"x-ratelimit-reset": "30"}, b'{"error":{"type":"too_many_requests"}}', url)
            if gp["no_probes_cc"] and any("country" in x for x in json_body["locations"]):
                return m.HttpResponse(422, {}, b'{"error":{"type":"no_probes_found"}}', url)
            return m.HttpResponse(202, {}, b'{"id":"M1","probesCount":4}', url)
        res = [{"probe": {"country": "DE", "continent": "EU", "city": "Berlin", "asn": 1, "network": "n"},
                "result": {"status": "finished", "stats": {"total": 3, "rcv": gp["rcv"]}}},
               {"probe": {"country": "US", "continent": "NA", "city": "NYC", "asn": 2, "network": "n"},
                "result": {"status": "finished", "stats": {"total": 3, "rcv": gp["rcv"]}}}]
        return m.HttpResponse(200, {}, json.dumps({"status": "finished", "results": res}).encode(), url)
    return base_req_gp(self, method, url, headers, json_body, idempotent, retries, timeout, raw_body)


m.Http.request = gp_http
local = {"v": ("ok", "ping ok, tcp 22 ok")}
saved_local = m.local_reach
m.local_reach = lambda ip, port, kinds, count=3, iface="": local["v"]
saved_guard = m.local_path_intercepted
m.local_path_intercepted = lambda ip, port, iface="": False
cg = m.server_config(m.load_config({}, None), S1, 0, 1)
cg["PROBE_REGIONS"] = {"iran": ["ir"], "europe": ["de", "nl"], "usa": ["us"]}
lg2 = m.EventLog(cg, quiet=True)
g = m.Globalping(cg, m.Http(cg, lg2), lg2)
rg = m.GlobalpingReach(cg, g, lg2)
locs, reg = g.locations()
assert locs == [{"continent": "EU", "limit": 1}, {"country": "US", "limit": 1}], locs
r = rg.cycle("5.5.5.5", "test")
assert r["verdict"] == "REACHABLE" and r["outside_ok"] == 2 and r["by_region"]["usa"]["ok"] == 1, r
body = gp["posts"][-1]
assert body["measurementOptions"] == {"packets": 3, "protocol": "TCP", "port": 22} and body["target"] == "5.5.5.5"
local["v"] = ("fail", "ping no answer")                       # outside reaches it, Iran does not
assert rg.cycle("5.5.5.5", "t")["verdict"] == "BLOCKED"
gp["rcv"] = 0
assert rg.cycle("5.5.5.5", "t")["verdict"] == "DOWN"
local["v"] = ("ok", "ping ok")
assert rg.cycle("5.5.5.5", "t")["verdict"] == "IRAN_ONLY"
gp["rcv"] = 3
# no probe in a requested country: asked again by continent
gp.update(no_probes_cc=True, posts=[])
assert rg.cycle("5.5.5.5", "t")["verdict"] == "REACHABLE"
assert all("continent" in x for x in gp["posts"][-1]["locations"]), gp["posts"]
gp["no_probes_cc"] = False
# hourly limit: waits for the reset, then goes on; an API outage (502): waits, same as check-host
gp.update(limit=1, down=2)
assert rg.cycle("5.5.5.5", "t")["verdict"] == "REACHABLE" and g.waited >= 30
m.CheckHost.down_since = None
# a whole panel run with the globalping checker
C = yaml("management_ip: %s\n" % S1)
nd = len(c1.detached)
m.Reachability.cycle, m.Reachability.preflight = ORIG_CYCLE, ORIG_PREFLIGHT   # GlobalpingReach is real
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "2"]) == 0
assert len(c1.detached) == nd + 2 and m.load_results()[-1]["verdict"] == "GOOD", m.load_results()[-1]
# a VPN on this computer answers every connection: the run stops before any IP is taken
m.GlobalpingReach.guard_ok = False
m.local_path_intercepted = lambda ip, port, iface="": True
nd = len(c1.detached)
with _ctx2.redirect_stdout(_io2.StringIO()):
    assert m.main(C + ["test", "--yes", "--rounds", "2"]) == 2
assert len(c1.detached) == nd and [p["id"] for p in c1.ports] == ["p-mgmt-srv1"]
m.local_path_intercepted = saved_guard
m.Http.request, m.local_reach = base_req_gp, saved_local
m.DEFAULTS["CHECKER"] = "checkhost"
print("GLOBALPING OK")
