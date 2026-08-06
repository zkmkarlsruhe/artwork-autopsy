; Shell-out sinks — LOCATION only; the Python layer resolves the command + a weldable script ref.
;
;  * `system(...)` / `exec(...)` — the classic process-launch builtins, fixed set via `#any-of?`;
;  * a `command_string` — BOTH backticks `` `cmd` `` and `qx/cmd/` are this one node type, so command
;    substitution is caught structurally (a `#` inside a string is not a comment node, so no POD/
;    comment false positive — the whole point of query-first).
;
; `open(..., "cmd |")` (a pipe open) is ALSO a shell-out, but it is located by `open.scm` (shared with
; file-io) and the pipe test is done in Python. regex match-predicates are banned (structural predicates only).
(function_call_expression
  function: (function) @sh_fn
  (#any-of? @sh_fn "system" "exec")) @sh_call

; the bare no-paren form `system "cmd"` / `exec LIST` parses as `ambiguous_function_call_expression`.
(ambiguous_function_call_expression
  function: (function) @sh_fn
  (#any-of? @sh_fn "system" "exec")) @sh_call

(command_string) @backtick
