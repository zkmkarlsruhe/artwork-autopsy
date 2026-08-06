;; BASH variable expansions inside a command — LOCATION only, run SCOPED to a fetch command node so
;; Python can resolve $URL / ${URL} back to its assigned value (the var-resolution flow). Locating
;; the expansions is the query's job; resolving them through the assignment index is Python's.
[(simple_expansion)
 (expansion)] @exp
