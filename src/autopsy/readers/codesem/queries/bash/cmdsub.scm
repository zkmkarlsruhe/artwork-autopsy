;; BASH command substitution — LOCATION only. `$(cmd)` and backtick `` `cmd` `` both parse to a
;; (command_substitution); capturing the node lets Python read the INNER command (a run-an-external-
;; command shell-out, matching what the old scanner flagged via its backtick/`$(...)` patterns).
(command_substitution) @sub
