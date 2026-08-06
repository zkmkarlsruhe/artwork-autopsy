;; BASH variable assignments — the dataflow substrate. LOCATION only; Python builds the name -> value
;; index off these and resolves a fetch command's URL through it (URL=...; curl $URL). Locating the
;; assignments is the query's job; resolving the expansion is Python's.
(variable_assignment) @assign
