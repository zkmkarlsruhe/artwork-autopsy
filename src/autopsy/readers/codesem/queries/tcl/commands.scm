; Every Tcl command invocation — LOCATION only. A `command` node's FIRST word is the command name
; (`exec`/`open`/`socket`/`gets`/`read`/`glob`/`package`/`::http::geturl`/…); the remaining words are
; its arguments (inside a `word_list`). The command-name membership test (is this `exec`? a net
; client? a file op?) is a Python SET/prefix check over the resolved first-word text — a resolution
; step, exactly as the bash `_INTERPRETERS` / PHP `mysql_*` prefix rules live in Python. regex
; match-predicates are banned (structural predicates only).
(command
  (simple_word) @name) @cmd
