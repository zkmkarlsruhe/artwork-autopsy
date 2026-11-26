# What artwork-autopsy can do today

*A capability showcase, with real outputs. Written to be honest about what works, what is
early, and what has not been proven yet.*

`artwork-autopsy` is the analysis stage of a born-digital-art conservation system. You hand it an
**unknown, undocumented bundle** — a folder or archive that once was a running artwork — and it
works out *what the work is, what it needs to run, and what a conservator must supply to bring it
back*: the entry point, the era-correct machine, the period runtimes, the network hosts it reaches,
and what a now-dead server used to answer. It writes a report, a revival runbook, and a set of
suggestions.

It is not a format identifier bolted to a lookup table. It unpacks the bundle, decompiles what
needs decompiling (Director, Flash, Java, .NET, Unity, native binaries), surveys every network
call, builds a file-level reference graph of how the parts invoke each other, and then an AI
analyst reconstructs the work over that evidence — grounded, with every claim citing a real member
of the bundle. Deterministic tools *extract* the signals; the model *judges*; a human stays in the
loop where judgement belongs.

Everything below is a real run. Museum-acquisition works are anonymised to a technical descriptor
(the findings are what matter, not whose piece it was); already-public, open-source works are named.

---

## A worked example: public activist browser art

Net-art activism increasingly ships as browser extensions and small web bundles. Handed these raw
packages — no manifest of intent, no documentation — the autopsy identifies what each one is and
what it needs. These are real runs on the current build, on public open-source works:

| Work | It found | Runtime it needs |
|---|---|---|
| **An ad-obfuscation activist extension** (built on uBlock Origin) | entry `manifest.json`, kind **browser-extension** | a modern WebExtension environment; **260** endpoints surveyed — its own bundled scripts and vendored uBlock engine are *not* listed as things to supply |
| **A prank WebExtension** | entry `manifest.json`, kind **browser-extension** (a *complete* analysis) | a modern Chromium extension environment (Puppeteer kiosk, CRX); reaches 7 endpoints |
| **An art-replaces-ads extension** | entry `index.js`, kind **node-package** | a Firefox `.xpi` extension + Node.js + web; reaches 120 endpoints |
| **A page-toy bookmarklet** | entry `index.html`, kind **web-page** | period-browser HTML+JS; reaches 25 endpoints |

Every finding cites a real file in the package; no invented endpoints. Note what is *not* in the
"needs to run" column: the extensions' own bundled component scripts and vendored engines do not
appear there — the autopsy reports the *runtime a conservator must supply*, not the work's own
files (see *the commodity gate*, below). It reached these across formats it had never seen in its
training corpus — WebExtension manifests, `.xpi`, `.crx`, and plain web bundles alike.

---

## Breadth: eleven works, six runtime families

On a benchmark set spanning the major born-digital runtimes, on an **EU-hosted, sovereign** model
stack (no data leaves European infrastructure), the autopsy identified the entry point and runtime
correctly for **ten of eleven** works, with **no fabricated findings**:

| Work (anonymised where an acquisition) | Runtime family | Entry point found |
|---|---|---|
| a Java + QuickTime work | Java applet/application + Apple QuickTime | `launcher.jar` |
| a second Java + QuickTime work | Java + QuickTime | `launcher.jar` |
| a native Win32 GL work | Win32 PE + OpenGL | `*.exe` (PE) |
| a Director/Shockwave work | Macromedia/Adobe Director | `*.exe` projector |
| a classic-Mac Director piece | Classic Mac OS + Director | Mac projector |
| a second classic-Mac Director piece | Classic Mac OS + Director | Mac projector |
| a Windows GUI + Java work | Windows + Java | `*.exe` |
| a web-fronted Flash work | HTML + Adobe Flash | HTML entry page |
| a web + Java work | HTML + Java | `index.html` |
| a Wineskin-wrapped Director work | Director/Shockwave in a Wine prefix on macOS | the Director movie |
| a bundled-Java desktop work | Java (Selenium/WebDriver) | *(honestly unresolved — see limits)* |

The single miss is instructive and is covered under *honest limits*.

---

## Generalisation: an unseen substrate

The same engine was pointed at twenty-four **public, open-source** browser works it had never seen —
WebExtension manifests, legacy Firefox `install.rdf`, Chrome `.crx`, Firefox `.xpi`, and plain web
bundles. It produced a plausible, correctly-typed entry point and work-kind for **twenty-three of
twenty-four**, with **zero hallucination** — every entry maps to a real file, no invented endpoints.
The one it could not resolve (a server-side PHP proxy with no launchable file at its root) it
reported as *unresolved*, plainly, rather than guessing.

The set holds ad blockers turned artworks, censorship mirrors, glitch filters, page toys and
others — activist and net-art browser pieces whose source is public. The ad-obfuscation
extension, the largest, contacts hundreds of endpoints; the survey enumerates
them so a conservator knows exactly which dead hosts a revival must stand in for.

---

## The commodity gate: telling the artwork from the scaffolding

A born-digital work almost never ships alone — it brings its runtime and its libraries with it. A
Java app carries dozens of third-party `.jar`s; a Wine-wrapped work carries an entire Windows/Mono
prefix. A naive tool reports *all* of that as "things the conservator must supply", which is both
wrong (they are already present) and overwhelming.

The autopsy **subtracts** commodity. A bundled third-party library is never the entry point and
never a runtime to provision; a wrapper's internal runtime is provided by the wrapper, not by the
conservator. On a Wineskin-wrapped Director work this cut the "requires" list from eleven items to
five — dropping the Wine-prefix boilerplate (.NET, GStreamer, a bundled browser, an embedded
scripting runtime) while keeping the real answer: *supply Director/Shockwave, wrapped.* On a Java
application it stopped a fifty-jar dependency classpath from being mistaken for the work's own
requirements — or, worse, for its entry point.

This is the deliberate opposite of trying to catalogue every dependency to arbitrary depth — an
approach (the EU KEEP project's TOTEM registry, ~2012) that proved combinatorial and unsustainable.
The lesson we take from it: *supply the engine, not the art.*

---

## Honest limits

We would rather tell you what this cannot yet do than have you find out.

- **The revival half is not proven end-to-end.** The analysis stage shown here is mature. The
  companion workbench (`rvmc`), which turns a report into an ordered plan and drives an actual
  revival — booting the era machine, launching the work, checking it against the predicted network
  endpoints — is **wired, and each of its parts works individually, but a full autonomous revival
  has not yet been run against a real artwork.** We are confident it will work because everything it
  depends on already does; we have not yet earned the right to say that it does.
- **The one benchmark miss** was a Java application packaged as a launcher script beside a `lib/`
  folder with no `Main-Class` — the autopsy correctly identified Java, but could not name a single
  launch target, and honestly left the entry unresolved rather than pointing at a library.
- **Heavy bundles are slow.** A gigabyte-scale work can take a few hours on the sovereign model
  stack; there is not yet a step budget to bound the worst case.
- **The commodity gate is phase one** — it handles well-known libraries structurally; a
  prevalence-based pass for the obscure long tail is future work.

---

## Try it yourself

See the repository README for how to run the analysis over your own bundle. It runs standalone
(bring your own OpenAI-compatible model endpoint) or embedded in the wider conservation fleet.

*Not affiliated with The Sleuth Kit's Autopsy — the name shares the forensic-dissection metaphor,
not the codebase.*
