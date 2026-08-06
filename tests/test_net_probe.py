"""Shared net-operation probe — generic hunt for basic network primitives + surrounding code blocks.

All fixtures use synthetic hosts (``*.invalid``) and generic code so the test can't encode any real
artwork — the probe is driven by network PRIMITIVES, never by hostnames."""

from __future__ import annotations

from autopsy.readers import net_probe


def test_lingo_net_calls_are_found_with_blocks() -> None:
    src = (
        "on openStack\n"
        '  put getNetText("http://host.invalid/feed") into gID\n'
        "  netTextResult(gID)\n"
        "end\n"
    )
    blocks = net_probe.find_net_call_blocks(src, "lingo")
    assert blocks
    calls = " ".join(b["call"].lower() for b in blocks)
    assert "getnettext" in calls or "nettextresult" in calls
    assert any("openStack" in b["block"] for b in blocks)  # the enclosing handler is captured


def test_java_socket_and_url_calls_are_found() -> None:
    src = "void run(){ Socket s = new Socket(h,80); URL u = new URL(x); u.openConnection(); }"
    blocks = net_probe.find_net_call_blocks(src, "java")
    joined = " ".join(b["call"] for b in blocks)
    assert "Socket" in joined or "URL" in joined or "openConnection" in joined


def test_dotnet_and_native_families() -> None:
    assert net_probe.has_net_signal("var c = new HttpClient(); c.GetAsync(u);", "dotnet")
    assert net_probe.has_net_signal("gethostbyname(host); connect(fd);", "native")


def test_no_network_ops_returns_empty() -> None:
    src = "on mouseUp\n  go to frame 5\n  beep\nend"
    assert net_probe.find_net_call_blocks(src, "lingo") == []
    assert net_probe.has_net_signal(src, "lingo") is False


def test_bare_url_scheme_is_a_signal_for_any_runtime() -> None:
    # even without a known call primitive, a URL scheme counts as a network signal
    assert net_probe.has_net_signal("see rtsp://host.invalid/stream", "native")
    blocks = net_probe.find_net_call_blocks("connect to ftp://host.invalid/pub now", "java")
    assert blocks


def test_blocks_are_capped_and_deduped() -> None:
    src = "\n".join(f'getNetText("http://h{i}.invalid")' for i in range(60))
    blocks = net_probe.find_net_call_blocks(src, "lingo")
    assert 0 < len(blocks) <= 20  # _MAX_BLOCKS


# --- per-runtime primitive coverage (synthetic code, no real hosts) -----------------------------


def test_every_task_runtime_has_patterns() -> None:
    """The charter families are all present (flash/javascript/lingo/java/dotnet/native/python)."""
    for rt in ("flash", "javascript", "lingo", "java", "dotnet", "native", "python"):
        assert net_probe.NET_CALL_PATTERNS.get(rt), rt


def test_no_hardcoded_host_or_url_in_patterns() -> None:
    """Red-flag guard: no pattern encodes a scheme:// or a host literal.

    ``flash.net``/``java.net`` are legit API PACKAGE namespaces (not hosts), so the guard targets the
    real tells of a hardcoded endpoint: a URL scheme and stock host tokens.
    """
    for rt, pats in net_probe.NET_CALL_PATTERNS.items():
        for p in pats:
            src = p.pattern.lower()
            assert "://" not in src, (rt, src)
            assert "example" not in src, (rt, src)
            assert "www." not in src, (rt, src)
            assert ".com" not in src and ".org" not in src, (rt, src)


def test_flash_as3_and_as2_primitives() -> None:
    as3 = "var l:URLLoader = new URLLoader(); l.load(new URLRequest(u)); navigateToURL(req);"
    assert net_probe.has_net_signal(as3, "flash")
    b3 = net_probe.find_net_call_blocks(as3, "flash")
    assert any("URLLoader" in x["call"] or "navigateToURL" in x["call"] for x in b3)
    # AS2 verbs + flash.net.* + Socket
    as2 = "loadVariables(url, this);\ngetURL(target);\nvar s = new flash.net.Socket();"
    assert net_probe.has_net_signal(as2, "flash")


def test_javascript_primitives() -> None:
    for snippet in (
        "var x = new XMLHttpRequest(); x.open('GET', u);",
        "fetch(u).then(r => r.json());",
        "const ws = new WebSocket(u);",
        "navigator.sendBeacon(u, data);",
        "const es = new EventSource(u);",
        "$.getJSON(u, cb);",
        "axios.get(u);",
        "const pc = new RTCPeerConnection(cfg);",
        "import(u).then(m => m.run());",
    ):
        assert net_probe.has_net_signal(snippet, "javascript"), snippet


def test_java_okhttp_and_apache_and_jdk_http() -> None:
    for snippet in (
        "Socket s = new Socket(h, 80);",
        "URL u = new URL(x); u.openConnection();",
        "HttpClient c = HttpClient.newHttpClient(); c.send(req, h);",
        "OkHttpClient client = new OkHttpClient();",
        "HttpGet get = new HttpGet(uri); org.apache.http.client.execute(get);",
    ):
        assert net_probe.has_net_signal(snippet, "java"), snippet


def test_dotnet_primitives() -> None:
    for snippet in (
        "var c = new HttpClient(); await c.GetAsync(u);",
        "var w = new WebClient(); w.DownloadString(u);",
        "var t = new TcpClient(); t.Connect(h, 80);",
        "var ws = new ClientWebSocket();",
        "var r = new RestClient(baseUrl);",
        "Dns.GetHostEntry(h);",
    ):
        assert net_probe.has_net_signal(snippet, "dotnet"), snippet


def test_native_winsock_wininet_curl_opentransport() -> None:
    for snippet in (
        "WSAStartup(ver, &wsa); s = socket(AF_INET, SOCK_STREAM, 0); connect(s, addr, len);",
        "h = InternetOpenA(agent, 0, 0, 0, 0); InternetReadFile(req, buf, n, &got);",
        "URLDownloadToFileW(0, url, path, 0, 0);",
        "curl_easy_setopt(curl, CURLOPT_URL, u); curl_easy_perform(curl);",
        "err = OTOpenEndpoint(cfg, 0, &info, &ref); OTConnect(ref, &call, 0);",
        "URLSimpleDownload(url, dest, 0, 0, 0, 0);",
    ):
        assert net_probe.has_net_signal(snippet, "native"), snippet


def test_python_frozen_primitives() -> None:
    for snippet in (
        "import urllib.request\nurllib.request.urlopen(u)",
        "import requests\nrequests.get(u)",
        "import socket\ns = socket.socket()",
        "import http.client\nc = http.client.HTTPConnection(h)",
        "import aiohttp\nasync with aiohttp.ClientSession() as s: pass",
        "from ftplib import FTP\nftplib.FTP(h)",
    ):
        assert net_probe.has_net_signal(snippet, "python"), snippet


def test_negative_no_false_fire_on_inert_code() -> None:
    """Non-network code in each family must NOT signal (guards over-broad primitives)."""
    assert not net_probe.has_net_signal("int x = add(a, b); render(scene);", "java")
    assert not net_probe.has_net_signal("document.getElementById('x').focus();", "javascript")
    assert not net_probe.has_net_signal("var a = 1; trace(a);", "flash")
    assert not net_probe.has_net_signal("print('hello'); x = len(items)", "python")


# --- transport classification (raw_socket vs proxy_aware) — RUN-MODE driven, not format -----------


def test_projector_getnettext_is_raw_socket() -> None:
    """A getNetText/INetURL PROJECTOR does its own DNS + raw socket → raw_socket (ignores WinInet)."""
    src = 'put getNetText("http://host.invalid/feed") into gID  -- via INetURL Xtra'
    assert net_probe.transport_hint(src, "lingo", run_mode="projector") == "raw_socket"
    # the block carries the tag when run_mode is threaded through the finder
    blocks = net_probe.find_net_call_blocks(src, "lingo", run_mode="projector")
    assert blocks and all(b["transport"] == "raw_socket" for b in blocks)


def test_director_urldownloadtofile_is_proxy_aware_not_raw() -> None:
    """A Director work whose ONLY net call is URLDownloadToFile (WinInet) must classify proxy_aware —
    even as a projector — because WinInet honours the system proxy. The required anti-set-fitting test."""
    src = 'URLDownloadToFileW(0, "http://host.invalid/x", "cache.dat", 0, 0)'
    assert net_probe.transport_hint(src, "lingo", run_mode="projector") == "proxy_aware"
    assert net_probe.transport_hint(src, "lingo", run_mode="unknown") == "proxy_aware"
    blocks = net_probe.find_net_call_blocks(src, "native", run_mode="projector")
    assert blocks and all(b["transport"] == "proxy_aware" for b in blocks)


def test_same_engine_flips_by_run_mode_not_format() -> None:
    """The GENERALIZATION GUARD: the SAME getNetText source is raw in a projector but proxy_aware as a
    browser plugin — the decision is run mode, never the file format."""
    src = 'getNetText("http://host.invalid/feed")'
    assert net_probe.transport_hint(src, "lingo", run_mode="projector") == "raw_socket"
    assert net_probe.transport_hint(src, "lingo", run_mode="plugin") == "proxy_aware"
    assert net_probe.transport_hint(src, "lingo", run_mode="browser") == "proxy_aware"


def test_run_mode_from_runtime_reuses_detector_labels_not_extension() -> None:
    assert net_probe.run_mode_from_runtime("Macromedia Director (bundled projector)") == "projector"
    assert net_probe.run_mode_from_runtime("DirPlayer or Shockwave plugin") == "plugin"
    assert net_probe.run_mode_from_runtime("Java applet (JVM)") == "applet"
    assert net_probe.run_mode_from_runtime("Macromedia Director / Shockwave") == "unknown"


def test_neterror_codes_are_a_fetch_failure_diagnostic() -> None:
    """4165/4146 in a netError branch read as fetch-failure, never as a parse/decode bug."""
    src = 'if netError(pNetID) = "OK" then textcheck else put "Error" && netError(pNetID)'
    assert net_probe.net_error_hints(src) == []  # no numeric code present
    coded = "if netError(pNetID) = 4165 then retry\nelse if netError(pNetID)=4146 then abort"
    hints = net_probe.net_error_hints(coded)
    codes = {h["code"] for h in hints}
    assert codes == {"4165", "4146"}
    assert all("parse" in h["meaning"] for h in hints)  # explicitly framed against a parse bug
