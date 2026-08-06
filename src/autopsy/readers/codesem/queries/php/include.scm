;; PHP include / require expressions — LOCATION only. Python keeps the URL / host / ships /
;; constructed-arg flow (that is dataflow, not location). Runs whole-tree (RFI scan) or scoped to a
;; case node (dispatcher routing) — same query, two callers.
[(include_expression)
 (require_expression)
 (include_once_expression)
 (require_once_expression)] @inc
