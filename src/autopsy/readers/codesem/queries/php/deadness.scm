;; PHP runtime-version ceiling — LOCATION of calls to features removed in PHP 7.
;;
;; (1) The exact removed set — a structural #any-of? (never a regex match-predicate). From the PHP RFC
;;     "Remove deprecated functionality in PHP 7" + the migration guide. Everything here was removed
;;     in 7.0, so any hit puts the interpreter ceiling at <= 5.6.
(function_call_expression
  function: (name) @removed_fn
  (#any-of? @removed_fn
    "ereg" "eregi" "ereg_replace" "eregi_replace"
    "split" "spliti" "sql_regcase"
    "set_magic_quotes_runtime" "magic_quotes_runtime"
    "call_user_method" "call_user_method_array")) @removed_call

;; (2) EVERY call name — Python applies the `mysql_*` PREFIX rule over these captures. A prefix
;;     match is NOT expressible as a structural predicate, and a regex match-predicate is banned, so the
;;     prefix test is the one piece that MUST live in the Python resolution layer, not the query.
(function_call_expression function: (name) @any_fn) @any_call
