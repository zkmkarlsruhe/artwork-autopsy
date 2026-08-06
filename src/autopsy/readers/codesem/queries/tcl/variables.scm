; Variable reads `$name` — LOCATION only; the Python layer keeps the argv-family names (`argv` /
; `argc` / `argv0`) as an INPUT signal (a membership test on the captured id, not a structural
; predicate). regex match-predicates are banned (structural predicates only).
(variable_substitution
  (id) @var)
