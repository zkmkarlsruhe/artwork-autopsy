"""Shared net-operation probe — generic hunt for basic network primitives + surrounding code blocks.

All fixtures use synthetic hosts (``*.invalid``) and generic code so the test can't encode any real
artwork — the probe is driven by network PRIMITIVES, never by hostnames."""

from __future__ import annotations

from autopsy.reason import net_probe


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
