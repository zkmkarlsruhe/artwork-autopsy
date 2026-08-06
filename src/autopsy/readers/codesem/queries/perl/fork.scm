; `fork` call sites — LOCATION only. `fork` is a zero-arg builtin, so it parses as a
; `func0op_call_expression` (both `fork;` and `fork();`); the `function` field is an ANONYMOUS token
; (`fork`), which a query cannot name — so this captures every `func0op_call_expression` and the
; Python layer keeps the ones whose `function` field text is `fork` (a membership test on the
; captured node, exactly like the PHP `mysql_*` prefix rule). The FORK-BOMB decision (is this fork
; inside a loop?) is a structural ANCESTOR walk in Python, not something a flat query can express.
; regex match-predicates are banned (structural predicates only).
(func0op_call_expression) @fork_op
