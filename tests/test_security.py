import ipaddress
from pathlib import Path
import pytest
import app as wc


def test_validate_args_and_allowlisted_tool(monkeypatch):
    monkeypatch.setattr(wc, "resolve_and_check", lambda host: ["203.0.113.10"])
    argv, tool, targets = wc.validate_command("curl -sS --max-time 5 https://example.test/")
    assert argv[0] == wc.TOOLS["curl"]["path"]
    assert tool == "curl" and "example.test" in targets
    with pytest.raises(wc.Reject): wc.validate_command("unknown-tool https://example.test")
    with pytest.raises(wc.Reject): wc.validate_command("curl --config /tmp/x https://example.test")
    with pytest.raises(wc.NeedsAggressiveConfirmation, match="ffuf.rate"):
        wc.validate_command("ffuf -u https://example.test/FUZZ -rate 100 -w /tmp/list.txt")
    sqlargv,_,_=wc.validate_command("sqlmap -u https://example.test/?id=1 --dbs")
    assert "--level" in sqlargv and "--risk" in sqlargv and "--batch" in sqlargv


def test_permissive_mode_allows_unlisted_tools_but_keeps_scope_fail_closed(monkeypatch):
    monkeypatch.setitem(wc.CONFIG, "unrestricted", True)
    monkeypatch.setattr(wc.shutil, "which", lambda name: "/usr/bin/echo" if name == "ctf-helper-tool" else None)
    argv, tool, targets = wc.validate_command("ctf-helper-tool local-input")
    assert argv == ["/usr/bin/echo", "local-input"] and tool == "ctf-helper-tool" and targets == {}

    def outside_scope(_host):
        raise wc.Reject("hors scope")
    monkeypatch.setattr(wc, "resolve_and_check", outside_scope)
    with pytest.raises(wc.Reject, match="hors scope"):
        wc.validate_command("ctf-helper-tool https://outside.example/")


def test_crypto_api_md5_and_aes_roundtrip_when_dependency_is_installed():
    client = wc.app.test_client()
    headers = {"Host": f"127.0.0.1:{wc.PORT}", "X-Token": wc.TOKEN}
    digest = client.post("/api/crypto", json={"action": "md5", "input": "hello"}, headers=headers)
    assert digest.status_code == 200 and digest.json["result"] == "5d41402abc4b2a76b9719d911017c592"
    try:
        from Crypto.Cipher import AES  # noqa: F401
    except ImportError:
        unavailable = client.post("/api/crypto", json={"action": "ecb-encrypt", "input": "hello",
                                                        "key_hex": "00" * 16}, headers=headers)
        assert unavailable.status_code == 503
        return
    key = "00" * 16
    encrypted = client.post("/api/crypto", json={"action": "cbc-encrypt", "input": "hello",
                                                   "key_hex": key, "iv_hex": "11" * 16}, headers=headers)
    assert encrypted.status_code == 200
    decrypted = client.post("/api/crypto", json={"action": "cbc-decrypt", "input": encrypted.json["result"],
                                                   "key_hex": key, "iv_hex": "11" * 16}, headers=headers)
    assert decrypted.status_code == 200 and decrypted.json["result"] == "hello"


def test_test_fixture_redirects_all_app_writes_to_tmp_path():
    assert Path(wc.RESULTS_DIR).is_relative_to(Path(__import__("tempfile").gettempdir()))
    assert Path(wc.AUDIT_PATH).is_relative_to(Path(__import__("tempfile").gettempdir()))
    assert Path(wc.RESULTS_DIR).is_dir()


@pytest.mark.parametrize("cmd", ["curl https://example.test/a|id", "curl https://example.test/a&id", "curl https://example.test/<x>", "curl https://example.test/$(id)", "curl https://example.test/`id`", "curl https://example.test/a\nb", "curl https://example.test/a\0b"])
def test_injection_attempts_rejected(cmd):
    with pytest.raises(wc.Reject): wc.validate_command(cmd)


def test_scope_dns_all_addresses_checked(monkeypatch):
    monkeypatch.setattr(wc, "SCOPE", {"domains": ["in.test"], "ips": [], "cidrs": ["203.0.113.0/24"]})
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("203.0.113.4",0)),(None,None,None,None,("198.51.100.7",0))])
    with pytest.raises(wc.Reject, match="hors scope"): wc.resolve_and_check("sub.in.test")


def test_scope_explicit_ip(monkeypatch):
    monkeypatch.setattr(wc, "SCOPE", {"domains": [], "ips": [], "cidrs": ["10.10.0.0/16"]})
    assert wc.resolve_and_check("10.10.1.2") == ["10.10.1.2"]
    with pytest.raises(wc.Reject): wc.resolve_and_check("169.254.169.254")


def test_host_origin_and_token_validation():
    client = wc.app.test_client()
    assert client.get("/", headers={"Host":"evil.test"}).status_code == 403
    assert client.post("/api/exec", json={"cmd":""}, headers={"Host":f"127.0.0.1:{wc.PORT}","Origin":"http://evil.test","X-Token":wc.TOKEN}).status_code == 403
    assert client.post("/api/exec", json={"cmd":""}, headers={"Host":f"127.0.0.1:{wc.PORT}","X-Token":"bad"}).status_code == 403
    r = client.post("/api/exec", data="{}", content_type="text/plain", headers={"Host":f"127.0.0.1:{wc.PORT}","X-Token":wc.TOKEN})
    assert r.status_code == 415


def test_csp_nonce_and_plan_vuln_normalization(monkeypatch):
    client = wc.app.test_client()
    r1 = client.get("/", headers={"Host": f"127.0.0.1:{wc.PORT}"})
    r2 = client.get("/", headers={"Host": f"127.0.0.1:{wc.PORT}"})
    assert "unsafe-inline" not in r1.headers["Content-Security-Policy"]
    nonce=r1.headers["Content-Security-Policy"].split("script-src 'nonce-",1)[1].split("'",1)[0]
    assert f'<script nonce="{nonce}">' in r1.get_data(as_text=True)
    assert f'<style nonce="{nonce}">' in r1.get_data(as_text=True)
    assert " style=" not in r1.get_data(as_text=True)
    assert r1.get_data(as_text=True) != r2.get_data(as_text=True)
    assert 'x" onmouseover="alert(1)' not in r1.get_data(as_text=True)


def test_scope_host_forms_and_noncanonical_ips(monkeypatch):
    monkeypatch.setattr(wc, "SCOPE", {"domains": ["in.test"], "ips": ["203.0.113.8"], "cidrs": ["2001:db8::/32"]})
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("203.0.113.8",0))])
    for value in ["https://user@in.test:443/a", "in.test:443", "in.test/path", "https://in.test/path", "--url=https://in.test", "https://in.test/list"]:
        assert wc.extract_and_check_targets([value])
    assert wc.extract_and_check_targets(["https://in.test/list"])
    assert wc.extract_and_check_targets(["2001:db8::1"])
    assert wc.extract_and_check_targets(["2001:db8::/32"])
    assert wc.extract_and_check_targets(["203.0.113.8"])
    for value in ["2130706433", "0x7f000001", "0177.0.0.1", "::ffff:127.0.0.1", "fe80::1%eth0"]:
        with pytest.raises(wc.Reject): wc.extract_and_check_targets([value])
    with pytest.raises(wc.Reject): wc.extract_and_check_targets(["[::1]"])


def test_dns_change_between_validation_and_run_rejected(monkeypatch,tmp_path):
    monkeypatch.setattr(wc, "SCOPE", {"domains": ["in.test"], "ips": [], "cidrs": ["203.0.113.0/24"]})
    monkeypatch.setattr(wc,"AUDIT_PATH",str(tmp_path/"audit.jsonl"))
    calls = iter(["203.0.113.9", "127.0.0.1"])
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,(next(calls),0))])
    monkeypatch.setattr(wc.subprocess, "run", lambda *a, **k: pytest.fail("must not execute after DNS change"))
    assert wc.run_command("curl https://in.test/")["blocked"]


def test_direct_http_fetch_rejects_dns_rebinding(monkeypatch):
    monkeypatch.setattr(wc, "resolve_and_check", lambda host: ["203.0.113.4"])
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(wc.socket.AF_INET, wc.socket.SOCK_STREAM, 6, "", ("198.51.100.5", 80))])
    with pytest.raises(wc.Reject, match="DNS modifié ou hors scope"):
        wc._checked_connection_info("in.test", 80)


def test_repeater_does_not_auto_add_out_of_scope_host(monkeypatch):
    monkeypatch.setattr(wc, "SCOPE", {"domains": [], "ips": [], "cidrs": []})
    monkeypatch.setattr(wc, "resolve_and_check", lambda host: (_ for _ in ()).throw(wc.Reject("hors scope")))
    client = wc.app.test_client()
    headers = {"Host": f"127.0.0.1:{wc.PORT}", "X-Token": wc.TOKEN}
    response = client.post("/api/replay", json={"req": "GET / HTTP/1.1\nHost: outside.example"}, headers=headers)
    assert response.status_code == 400 and "hors scope" in response.json["error"]
    assert wc.SCOPE == {"domains": [], "ips": [], "cidrs": []}


def test_validated_dns_pinning_for_curl_and_nmap(monkeypatch):
    monkeypatch.setattr(wc, "SCOPE", {"domains": ["in.test"], "ips": [], "cidrs": ["203.0.113.0/24"]})
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("203.0.113.9",0))])
    curl, tool, targets = wc.validate_command("curl -sS https://in.test:8443/a")
    pinned = wc.pin_validated_targets(curl, tool, targets)
    assert pinned[-2:] == ["--resolve", "in.test:8443:203.0.113.9"]
    nmap, tool, targets = wc.validate_command("nmap -sV -T3 in.test")
    assert "203.0.113.9" in wc.pin_validated_targets(nmap, tool, targets)
    ffuf, tool, targets = wc.validate_command("ffuf -u http://in.test:8080/FUZZ -w /tmp/list.txt")
    ffuf = wc.pin_validated_targets(ffuf, tool, targets)
    assert "http://203.0.113.9:8080/FUZZ" in ffuf and ffuf[-2:] == ["-H", "Host: in.test"]
    sqlmap, tool, targets = wc.validate_command("sqlmap -u http://in.test/item?id=1")
    sqlmap = wc.pin_validated_targets(sqlmap, tool, targets)
    assert "http://203.0.113.9/item?id=1" in sqlmap and "--host" in sqlmap and "--ignore-redirects" in sqlmap


def test_audit_redacts_cookie_and_output_path_is_denied(monkeypatch, tmp_path):
    monkeypatch.setattr(wc, "AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    wc.audit('curl -H "Cookie: s=abc" https://in.test', "in.test", {}, "refusée", "test")
    assert "abc" not in (tmp_path / "audit.jsonl").read_text()
    wc.audit('curl -H "Authorization: Bearer secret123" --data-raw=payload https://user:pass@in.test/?token=xyz', "in.test", {}, "refusée", "test")
    logged=(tmp_path / "audit.jsonl").read_text()
    for secret in ("secret123","payload","user:pass","xyz"):
        assert secret not in logged
    with pytest.raises(wc.Reject): wc.validate_command("nmap -oN ../../x example.test")
    out=wc.result_output_path("../../x", "nmap")
    assert out.resolve().is_relative_to(wc.RESULTS_DIR)
    assert ".." not in out.name and "_nmap_" in out.name
    with pytest.raises(wc.Reject): wc.validate_command("curl -o ../../x https://example.test")


def test_execution_error_does_not_disclose_local_paths(monkeypatch, tmp_path):
    monkeypatch.setattr(wc, "SCOPE", {"domains": ["example.test"], "ips": [], "cidrs": ["203.0.113.0/24"]})
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("203.0.113.4",0))])
    monkeypatch.setattr(wc, "AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(wc.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("/home/private/file")))
    result = wc.run_command("curl https://example.test/")
    assert "/home/private" not in result["output"]
    assert "/home/private" not in (tmp_path / "audit.jsonl").read_text()


def test_aggressive_confirmation_contract(monkeypatch,tmp_path):
    monkeypatch.setattr(wc, "SCOPE", {"domains": ["example.test"], "ips": [], "cidrs": ["203.0.113.0/24"]})
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("203.0.113.4",0))])
    monkeypatch.setattr(wc, "AUDIT_PATH", str(tmp_path/"audit.jsonl"))
    monkeypatch.setattr(wc, "RESULTS_DIR", str(tmp_path/"results")); (tmp_path/"results").mkdir()
    monkeypatch.setattr(wc.subprocess, "run", lambda *a, **k: __import__("subprocess").CompletedProcess(a[0],0,"ok",""))
    client=wc.app.test_client(); headers={"Host":f"127.0.0.1:{wc.PORT}","X-Token":wc.TOKEN}
    cmd="ffuf -u https://example.test/FUZZ -rate 40 -w /tmp/list.txt"
    r=client.post("/api/exec",json={"cmd":cmd},headers=headers)
    assert r.status_code==409 and r.json["needs_confirmation"] is True
    r=client.post("/api/exec",json={"cmd":cmd,"confirm_aggressive":True},headers=headers)
    assert r.status_code==200 and r.json["code"]==0
    assert '"aggressive_confirmed": true' in open(wc.AUDIT_PATH).read()
    r=client.post("/api/exec",json={"cmd":cmd,"confirm_aggressive":"false"},headers=headers)
    assert r.status_code==409


def test_aggressive_confirmation_never_overrides_scope(monkeypatch, tmp_path):
    monkeypatch.setattr(wc,"SCOPE",{"domains":["example.test"],"ips":[],"cidrs":["203.0.113.0/24"]})
    monkeypatch.setattr(wc.socket,"getaddrinfo",lambda *a,**k:[(None,None,None,None,("198.51.100.9",0))])
    monkeypatch.setattr(wc,"AUDIT_PATH",str(tmp_path/"audit.jsonl"))
    client=wc.app.test_client();headers={"Host":f"127.0.0.1:{wc.PORT}","X-Token":wc.TOKEN}
    r=client.post("/api/exec",json={"cmd":"ffuf -u https://example.test/FUZZ -rate 40 -w /tmp/list.txt","confirm_aggressive":True},headers=headers)
    assert r.status_code==200 and r.json["blocked"] is True


def test_aggressive_absolute_cap_rejected(monkeypatch):
    monkeypatch.setattr(wc,"resolve_and_check",lambda host:["203.0.113.8"])
    with pytest.raises(wc.Reject): wc.validate_command("ffuf -u https://example.test/FUZZ -rate 101 -w /tmp/list.txt",confirm_aggressive=True)


def test_safe_defaults_are_added(monkeypatch):
    monkeypatch.setattr(wc, "SCOPE", {"domains": ["example.test"], "ips": [], "cidrs": ["203.0.113.0/24"]})
    monkeypatch.setattr(wc.socket, "getaddrinfo", lambda *a, **k: [(None,None,None,None,("203.0.113.4",0))])
    argv,_,_=wc.validate_command("ffuf -u https://example.test/FUZZ -w /tmp/list.txt")
    assert "-rate" in argv and argv[argv.index("-rate")+1]=="20"
    argv,_,_=wc.validate_command("sqlmap -u https://example.test/?id=1")
    assert "--level" in argv and "--risk" in argv and "--batch" in argv
    argv,_,_=wc.validate_command("wpscan --url https://example.test")
    assert "--throttle" in argv and "--random-user-agent" in argv


def test_launcher_checks_port_before_starting_server():
    launcher=Path(wc.HERE)/"launch.sh"
    source=launcher.read_text()
    assert "Port ${PORT} déjà occupé" in source
    assert "socket.socket" in source and "bind((\"127.0.0.1\", int(sys.argv[1])))" in source
