;; BASH function definitions — LOCATION only. Capture the function name + its body so Python can test
;; the FORK-BOMB signature (a body that re-invokes the function AND backgrounds it — the classic
;; `:(){ :|:& };:`). Detecting recursion+background is a tree read Python does over these captures.
(function_definition
  name: (word) @name
  body: (_) @body) @func
