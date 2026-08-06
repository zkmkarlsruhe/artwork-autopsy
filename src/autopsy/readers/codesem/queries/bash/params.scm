;; BASH input parameters — LOCATION only. A `$1`..`$9` positional argument parses to a
;; (simple_expansion (variable_name)); a `$@` / `$*` / `$#` parses to a (special_variable_name).
;; Python decides which of these are argv reads (a digit variable_name, or an argv special var).
[(simple_expansion (variable_name) @var)
 (simple_expansion (special_variable_name) @special)]
