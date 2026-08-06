;; Authored-DESCRIPTION handlers — LOCATION only. A Director behaviour documents itself through the
;; ``on getBehaviorDescription`` / ``on getBehaviorTooltip`` handlers, whose ``return`` string is the
;; ARTIST's own words about what the behaviour does (often the only human layer in a work whose Lingo
;; carries no ``--`` comments — e.g. a Japanese-Director piece). Structural predicates only; Python
;; resolves the handler name (CASE-FOLD — Lingo is case-insensitive) and lifts the return string
;; literals. No regex (grep-guarded).
(handler
  name: (identifier) @name
  (return_statement) @return)
