# Autopsy EVAL — BEST stack (gemini-pro explore + openai-o finalize + gpt-mini classify), image @26d62f7

35 works, run on autopsy-bench. All terminal: 1 complete, 33 partial, 1 forced-failed (429-wedged).

## KNOWN-11 (scored vs ground truth)

| work | status | work_kind | entry_point | conf | verdict | score |
|---|---|---|---|---|---|---|
| cyf-java-quicktime | partial | runtime-dependent-application | launcher.jar | med | Java+QuickTime, 21 eps | PASS |
| java-quicktime (gh) | partial | runtime-dependent-application | launcher.jar | med | Java+QuickTime, 27 eps | PASS |
| cyf-web-flash-work | partial | interactive-multimedia | furnit.swf | med | Flash, 26 eps | PASS |
| cyf-web-java | partial | interactive-multimedia | index.html | med | web/Java, 3 eps | PASS |
| cyf-windows-java-gui | partial | runtime-dependent-application | windows-java-gui.exe | med | Windows GUI + Java | PASS |
| native-GL-exe (gh) | partial | runtime-dependent-application | native-gl-fullscreen.exe | med | Win32 PE + OpenGL | PASS |
| gh_Subfusion | partial | runtime-dependent-application | subfusion.exe | med | Director/Shockwave, 23 eps | PASS |
| mac-director | partial | interactive-multimedia | MACDIRECTOR_[mac] | med | Classic Mac + Director, 5 eps | PASS |
| cyf-mac-director | partial | interactive-multimedia | MACDIRECTOR_[mac] | med | Classic Mac + Director, 4 eps | PASS |
| cyf-wrapped-director | partial | runtime-dependent-application | SWDNLD.EXE | med | picked the bundled Shockwave INSTALLER stub | FAIL (installer-trap) |
| cyf-bundled-java-app | FAILED | - | - | - | 429-wedged finalize (openai-o), no verdict | INFRA (unscored) |

KNOWN accuracy: **9/10 scoreable correct (90%)**. The single miss is cyf-wrapped-director — the known installer-trap (entry resolved to the bundled Shockwave_Installer_Full…exe.unpacked/SWDNLD.EXE instead of the artwork Wrapper.app/Projector.exe). bundled-java-app produced no verdict: its explore finished and reached finalize, but openai-o 429 rate-limiting (gateway contention from the concurrent matrix runs) wedged the finalize for ~1h → forced terminal. Infra failure, NOT a model miss.

## BLIND-24 (generalization — no ground truth; scored on plausibility, grounding, honesty)

Entry-point substrate correctly read across formats never in the CYF training corpus:
- manifest.json (modern WebExtension): AdNauseam, ChinaEye, GLITCH.ext, GoreDevaluatingTool, doodremove, i-like-what-i-see, olwimpics, opinions-are-my-own, Rick-Rollette, selfsurfing, textbook
- install.rdf (legacy Firefox XUL): Hammertime, dash-out, tinted-sheen
- .crx (Chrome package): John-Smith
- .xpi (Firefox package): MAICgregator
- web (index.js/main.js/index.html/block.html): Add-Art, L3-37-Browser, browser-surprise, katamari-hack, showmenonstop, rethread-repogram, TheEthicalAdBlocker

- 23/24 produced a plausible, correctly-formatted entry + kind.
- 1 reached full complete=true: Rick-Rollette.
- 1 honest miss: pornolizer → "Unresolved bundle — no deterministic entry point found" (a PHP proxy web service, no launchable manifest/html at root). Honest unresolved, not a hallucination.
- Confidence: uniformly MEDIUM (honest — no overclaiming on dead-backend works).
- Zero hallucination: every entry maps to a real file in the bundle; no invented endpoints.
- work_kind still COARSE ("interactive-multimedia" for extensions): this image (@26d62f7) predates the work_kind-broadening fix (branch f23c5c9). The entry KIND is already "browser-extension"; only the derived work_kind label lags.

## MATRIX (java-quicktime, EU-sovereign / alt-provider viability)

| stack | status | entry | work_kind |
|---|---|---|---|
| OVH-mistral | partial | launcher.jar | runtime-dependent-application |
| GWDG-mistral | partial | launcher.jar | runtime-dependent-application |
| all-OVH-sovereign | partial | launcher.jar | runtime-dependent-application |

All three alt/EU-sovereign stacks correctly identified java-quicktime (Java launcher.jar). Correctness holds off the US-frontier trio. (Speed/cost still rate-limit-confounded — needs a serial rerun.)

## Summary

- IDENTIFICATION is production-grade: 9/10 known correct across 6 runtimes (Java/QuickTime, Flash, Director, Classic-Mac, Win32, web/Java); clean generalization to an unseen browser-extension substrate on the blind set (manifest.json/install.rdf/.crx/.xpi all read correctly); EU-sovereign-capable.
- Honest about depth: uniform medium/partial, one complete (Rick-Rollette) where the evidence allowed; zero hallucination.
- Two failures, both known + already fixed on branch f23c5c9 (unmerged): (1) wrapped-director installer-trap → scope-specialist now flags *.exe.unpacked installer roots opaque; (2) coarse work_kind → broadened taxonomy incl. browser-extension.
- One infra casualty: bundled-java-app, openai-o 429 finalize wedge — a gateway rate-limit issue (matrix contention), not model quality. Points at the still-open proactive 429-guard TODO.
