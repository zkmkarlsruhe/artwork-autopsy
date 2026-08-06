;; Python process-control sites — LOCATION only. Structural predicates only (#eq?/#any-of?); regex
;; banned. Python decides fork-bomb severity by walking up to an enclosing loop (a query cannot).

;; os.fork(...) — the classic self-replication primitive
(call
  function: (attribute
    object: (identifier) @fork_obj
    attribute: (identifier) @fork_meth)
  (#eq? @fork_obj "os")
  (#eq? @fork_meth "fork")) @fork_call

;; bare fork(...) — from `from os import fork`
(call
  function: (identifier) @fork_id
  (#eq? @fork_id "fork")) @fork_call
