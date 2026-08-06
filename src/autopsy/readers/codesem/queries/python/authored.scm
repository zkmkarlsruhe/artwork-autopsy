;; Authored text — ``#`` comments plus DOCSTRINGS: the first ``string`` of a module / function / class
;; body (a real structural query, not a comment). The ``.`` anchor pins it as the body's FIRST child.
;; LOCATION only (structural, no regex predicate; grep-guarded); Python lifts the string_content + classifies.
(comment) @c

(module . (string) @doc)
(function_definition body: (block . (string) @doc))
(class_definition body: (block . (string) @doc))
