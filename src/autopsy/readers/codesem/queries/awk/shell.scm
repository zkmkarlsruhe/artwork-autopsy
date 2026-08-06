; AWK shell-out sinks — LOCATION only; the Python layer resolves the command string + a weldable ref
; and cross-emits a network-call when the command drives a network tool. Structural predicates only
; (#eq?/#any-of?); regex match-predicates are banned.
;
;  * system("cmd") — the classic process launcher (a `func_call` named `system`);
;  * `print … | "cmd"` — output piped INTO an external command (a `piped_io_statement`);
;  * `"cmd" | getline` — input piped FROM an external command (a `piped_io_exp`).
(func_call
  (identifier) @fn
  (#eq? @fn "system")) @sys_call

(piped_io_statement) @pipe_out

(piped_io_exp) @pipe_in
