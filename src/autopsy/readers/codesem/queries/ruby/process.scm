;; Ruby process-control (fork) sites — LOCATION only. Structural predicates only (#eq?/#any-of?); the
;; regex match-predicate is BANNED. Python decides fork-in-a-loop = FORK BOMB (a distinct,
;; higher-severity behaviour) by walking the enclosing loop constructs.

;; fork / fork { … } / fork do … end — the bare Kernel fork (Python confirms receiver-less).
(call
  method: (identifier) @fork_m
  (#eq? @fork_m "fork")) @fork_call

;; Process.fork(...) / Kernel.fork(...) / ::Process.fork(...) — the qualified form (Python routes the
;; receiver's LEAF constant).
(call
  receiver: [(constant) (scope_resolution)] @fork_recv
  method: (identifier) @fork_recv_m
  (#eq? @fork_recv_m "fork")) @fork_const_call

;; a BARE ``fork`` with no block and no args (``pid = fork`` / ``2.times { fork }``) parses as a plain
;; identifier, not a ``call`` — capture it too (Python drops a var named ``fork`` / a ``def fork`` / an
;; ``obj.fork`` method identifier; the fact-level dedup absorbs any overlap with the call forms above).
((identifier) @fork_ident (#eq? @fork_ident "fork"))
