;; Authored text — line + block comments (javadoc = a block_comment starting ``/**``; ``@author`` /
;; ``@version`` tags inside are resolved to note_kind=author in Python). LOCATION only
;; (structural, no regex predicate; grep-guarded); the lead-strip + classification live in authored_common.
(line_comment) @c
(block_comment) @c
