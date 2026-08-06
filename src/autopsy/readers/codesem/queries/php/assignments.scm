;; PHP assignments — the dataflow substrate. LOCATION only; Python builds the shallow same-file
;; $var -> RHS taint index off these ($m = $_GET['m'], last-write-wins) and resolves sink/dispatch
;; arguments through it. Locating the assignments is the query's job; resolving them is Python's.
(assignment_expression) @assign
