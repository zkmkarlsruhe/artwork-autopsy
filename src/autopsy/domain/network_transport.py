"""Run-mode vocabulary shared by network evidence readers and report classification."""

#: run mode -> its default transport when the specific call is not itself proxy-aware. A projector /
#: standalone player owns its socket stack (raw); a hosted plugin / browser / applet delegates to the
#: browser's WinInet stack (proxy-aware). This is the run-mode axis the guard mandates — NOT format.
NET_TRANSPORT: dict[str, str] = {
    "projector": "raw_socket",
    "standalone": "raw_socket",
    "player": "raw_socket",
    "application": "raw_socket",
    "plugin": "proxy_aware",
    "browser": "proxy_aware",
    "applet": "proxy_aware",
    "hosted": "proxy_aware",
    "extension": "proxy_aware",
}


def run_mode_from_runtime(label: str) -> str:
    """Map a ``runtime-dispatch`` runtime/engine label (or a ``director_cast`` ``kind``) to a RUN MODE.

    Reuses the run-mode words the detectors already emit (``bundled projector``, ``Shockwave
    plugin``, ``Java applet``, ``Director projector``) — the anti-set-fitting guard: NEVER re-derived
    from a file extension here. Returns a key into :data:`NET_TRANSPORT` (``projector`` / ``plugin`` /
    ``browser`` / …) or ``"unknown"`` when the label carries no run-mode word.
    """
    low = (label or "").lower()
    # Hosted modes first (more specific): a "Shockwave plugin" / "Java applet" is browser-mediated.
    for key in ("applet", "plugin", "extension", "webextension", "browser", "in-page", "hosted"):
        if key in low:
            return (
                "browser"
                if key in ("in-page", "browser")
                else (
                    "applet"
                    if key == "applet"
                    else ("extension" if "extension" in key else "plugin")
                )
            )
    for key in ("projector", "standalone", "bundled", "player", "application"):
        if key in low:
            return (
                "player"
                if key == "player"
                else ("application" if key == "application" else "projector")
            )
    return "unknown"
