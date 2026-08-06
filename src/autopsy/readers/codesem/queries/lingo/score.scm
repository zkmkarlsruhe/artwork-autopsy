;; Lingo score navigation — LOCATION only. ``go`` and ``play`` are DEDICATED statement node types in
;; the grammar, so this needs no name predicate at all: the node type IS the mechanism. Python
;; resolves the target shape (movie/marker/frame reference, "label" string, next|previous|loop
;; identifier, ``the frame`` expression, or the parenthesised ``go(marker("x"))`` / ``play(frame N)``
;; argument-list form) — pure dataflow the query cannot do. A named movie/marker rides in
;; ``detail['ref']`` for the cross-module linker.

(go_statement) @go

(play_statement) @play
