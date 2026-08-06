;; Authored text — line + block comments (doc-comment = a block_comment starting ``/**`` →
;; note_kind=description). LOCATION only (structural, no regex predicate; grep-guarded); lead-strip +
;; classification live in authored_common.
(line_comment) @c
(block_comment) @c
