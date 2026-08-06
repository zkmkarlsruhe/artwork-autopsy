; PowerShell command invocations — LOCATION only. Structural predicates only (#eq?/#any-of?); regex
; match-predicates are banned. The cmdlet-name membership test (is this a net cmdlet? a shell-out? a
; file cmdlet?) is a Python SET check over the resolved, LOWER-CASED name (PowerShell command names
; are case-INsensitive, which #any-of? cannot express) — a resolution step, as the bash
; `_INTERPRETERS` rule is.
;
;  * a named command `Invoke-WebRequest -Uri …` / `Start-Process …` / `Get-Content …` — captured with
;    its `command_name`;
;  * a call-operator invocation `& "script.ps1"` / `. .\lib.ps1` — captured with the `&`/`.` operator
;    and the invoked target expression.
(command
  (command_name) @name) @cmd

(command
  (command_invokation_operator) @op
  (command_name_expr) @op_target) @invok
