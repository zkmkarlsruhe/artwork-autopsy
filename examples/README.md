# examples

Tiny, synthetic born-digital works for trying the analysis. **Not real artworks.**

- `sample-netart/` — a minimal HTML net-art piece: an `index.html` entry point that fetches
  from a now-dead backend (`sample-dead-server.example`) and loads a local asset. Exercises
  entry-point detection, web-runtime detection, and dead-endpoint flagging.

A ready-made `sample-netart.zip` ships here — submit it directly:

```bash
curl -F file=@examples/sample-netart.zip -F mode=intake http://localhost:8099/jobs
```

(To rebuild it from the source dir: `python -m zipfile -c examples/sample-netart.zip examples/sample-netart/`.)
