;; PHP command-execution sinks — LOCATION only.
;; Match a (function_call_expression) whose callee name is one of the exec family, and capture the
;; whole call so Python can resolve its first argument (dataflow the query cannot do). Structural
;; #any-of? membership only — NO regex match-predicate (banned; removing regex is the whole point).
(function_call_expression
  function: (name) @fn
  (#any-of? @fn
    "exec" "shell_exec" "system" "passthru" "popen" "proc_open" "pcntl_exec")) @call
