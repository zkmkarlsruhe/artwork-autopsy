; PowerShell variable reads `$name` — LOCATION only; the Python layer keeps the automatic input
; variables (`$args` / `$input` / `$MyInvocation`) as an INPUT signal (a membership test on the
; captured, lower-cased name). Structural predicates only; regex banned.
(variable) @var
