;; Java media control — QuickTime-for-Java (the MRJ Java+QuickTime works) + javax.sound / javax.media
;; (JMF). LOCATION only. Structural predicates only (#eq?/#any-of?); the regex match-predicate is BANNED.

;; new Movie(…) / new MoviePlayer(…)  — QTJava movie objects.
(object_creation_expression
  type: (type_identifier) @qt_ctor
  (#any-of? @qt_ctor "Movie" "MoviePlayer")) @qt_new

;; QTFactory.x() / QTSession.x() / QTJava.x()  — the QTJava entry points (class is the object).
(method_invocation
  object: (identifier) @qt_obj
  (#any-of? @qt_obj "QTFactory" "QTSession" "QTJava")) @qt_call

;; QTFactory / QTSession / QTJava / QTComponent referenced as a type (field / cast / local decl).
((type_identifier) @qt_type
  (#any-of? @qt_type "QTFactory" "QTSession" "QTJava" "QTComponent"))

;; getAudioClip(…)  — the AWT/applet audio primitive (javax.sound / AudioClip family).
(method_invocation
  name: (identifier) @snd_method
  (#any-of? @snd_method "getAudioClip" "loadAudioClip")) @snd_call

;; new AudioClip(…)  — a constructed audio clip.
(object_creation_expression
  type: (type_identifier) @snd_ctor
  (#eq? @snd_ctor "AudioClip")) @snd_new

;; Clip / SourceDataLine / AudioClip referenced as a type — javax.sound playback primitives.
((type_identifier) @snd_type
  (#any-of? @snd_type "Clip" "SourceDataLine" "AudioClip"))
