;; ActionScript timeline navigation — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is BANNED. Python reads the argument (a frame/scene number, or a sibling .swf name that
;; becomes a cross-module ref for the linker).

;; loadMovie("clip.swf", 1) / loadMovieNum("clip.swf", 0) — names ANOTHER movie (a ref)
(call_expression
  function: (identifier) @lm_verb
  (#any-of? @lm_verb "loadMovie" "loadMovieNum")) @lm_call

(call_expression
  function: (member_expression property: (identifier) @lm_verb)
  (#any-of? @lm_verb "loadMovie" "loadMovieNum")) @lm_call

;; frame / scene moves: gotoAndPlay(5) / nextFrame() / stopAllSounds() …
(call_expression
  function: (identifier) @nav_verb
  (#any-of? @nav_verb
    "gotoAndPlay" "gotoAndStop" "nextFrame" "prevFrame"
    "nextScene" "prevScene" "stopAllSounds")) @nav_call

(call_expression
  function: (member_expression property: (identifier) @nav_verb)
  (#any-of? @nav_verb
    "gotoAndPlay" "gotoAndStop" "nextFrame" "prevFrame"
    "nextScene" "prevScene" "stopAllSounds")) @nav_call
