; File-open builtins — LOCATION only; fixed set via a STRUCTURAL `#any-of?` (no regex). Shared by two
; analyzers: file-io (every `open`/`sysopen`/`opendir` reads/writes the disk) AND shells-out (an
; `open` whose argument is a PIPE — `"cmd |"` / `"| cmd"` / a `-|`/`|-` mode — spawns a process). The
; pipe test on the argument string is a Python membership check, not a structural predicate.
; regex match-predicates are banned (structural predicates only).
(function_call_expression
  function: (function) @open_fn
  (#any-of? @open_fn "open" "sysopen" "opendir")) @open_call

; the bare no-paren form `open FH, "<", $f` parses as `ambiguous_function_call_expression`.
(ambiguous_function_call_expression
  function: (function) @open_fn
  (#any-of? @open_fn "open" "sysopen" "opendir")) @open_call
