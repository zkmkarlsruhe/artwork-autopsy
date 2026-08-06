;; Lingo ``open`` statement — LOCATION only. One statement node covers several distinct behaviours the
;; Python layer separates by resolving the target shape:
;;   * ``open "http://…"``            → net navigation (target is a URL string; causal owns the host)
;;   * ``open window "X"``            → external: spawn a MIAW / window       (reference kw "window")
;;   * ``open application "X"`` / ``open "doc" with "app"`` → external: hand a file to another app
;; The target-shape discrimination is dataflow, not a structural predicate, so it lives in Python.

(open_statement) @open
