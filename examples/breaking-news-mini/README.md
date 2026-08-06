# breaking-news-mini

A minimal polyglot fixture for the behavior-map linker: one born-digital work whose behaviour is a
chain that crosses three languages. Each file is one hop; no hop names the next by anything but an
unresolved string, which is exactly the fragmentation the linker must weld.

Intended flow:

    index.html (front-end)  --POST-->  submit.php (handler)  --exec-->  getnews.sh (fetcher)  --HTTP-->  news-source.example

- `index.html` &mdash; front-end hop. Its script `fetch("submit.php", {method:"POST", ...})`s the
  headline the viewer typed.
- `submit.php` &mdash; exec hop. Receives the POST and `shell_exec("./getnews.sh " . $arg)`s the
  fetch script.
- `getnews.sh` &mdash; network hop. `curl`s the live news endpoint at the host
  `news-source.example`.

Today each per-format autopsy module extracts only its own hop and names the next hop by an
unresolved string, so the behavior map has four disconnected fragments. The forthcoming behavior-map
linker welds them into a single connected path
`component:front &rarr; component:submit.php &rarr; component:getnews.sh &rarr; endpoint:news-source`.

See `tests/test_polyglot_chain.py` for the encoded target behaviour (passing per-hop assertions +
`xfail` weld assertions).
