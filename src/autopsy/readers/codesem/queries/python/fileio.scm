;; Python file-I/O sites — LOCATION only. Structural predicates only (#eq?/#any-of?); regex banned.
;; The presence of ANY of these marks the work as reading/writing local files.

;; open(...) — the builtin file opener (bare call)
(call
  function: (identifier) @file_fn
  (#eq? @file_fn "open")) @file_call

;; os.open(...) / io.open(...) — the low-level / io-module openers
(call
  function: (attribute
    object: (identifier) @file_obj
    attribute: (identifier) @file_meth)
  (#eq? @file_meth "open")
  (#any-of? @file_obj "os" "io")) @file_call
