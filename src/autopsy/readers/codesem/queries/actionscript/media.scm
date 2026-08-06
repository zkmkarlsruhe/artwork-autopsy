;; ActionScript media control — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is BANNED. Python emits ONE terse media fact naming the first mechanism seen.

;; call form: attachSound(…) / loadSound(…) / attachMovie(…) / NetStream(…)
(call_expression
  function: (identifier) @media_verb
  (#any-of? @media_verb "attachSound" "loadSound" "attachMovie" "NetStream")) @media_call

(call_expression
  function: (member_expression property: (identifier) @media_verb)
  (#any-of? @media_verb "attachSound" "loadSound" "attachMovie" "NetStream")) @media_call

;; constructor form: new Sound() / new Video() / new Camera() / new Microphone() / new NetStream()
(call_expression
  function: (new_expression (identifier) @media_verb)
  (#any-of? @media_verb "Sound" "Video" "Camera" "Microphone" "NetStream")) @media_call
