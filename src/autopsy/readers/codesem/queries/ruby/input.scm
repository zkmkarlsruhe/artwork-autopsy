;; Ruby external-input sites — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED. Python collects the distinct input mechanisms present (argv / stdin /
;; cgi params) and emits one behaviour per mechanism.

;; ARGV — command-line arguments (as a bare constant or the object of ARGV[i]).
((constant) @argv (#eq? @argv "ARGV"))

;; gets — a line from STDIN (the bare Kernel reader).
((identifier) @gets_id (#eq? @gets_id "gets"))

;; STDIN / $stdin — the standard-input stream.
((constant) @stdin_const (#eq? @stdin_const "STDIN"))
((global_variable) @stdin_gvar (#eq? @stdin_gvar "$stdin"))

;; CGI params — request parameters. Python emits this ONLY when BOTH a ``params``/``param`` reader
;; AND a ``CGI`` constant are present in the member (the CGI context) — a bare ``.params`` on an
;; arbitrary object (``config.params``) is not request input, and a bare ``CGI`` constant is usually
;; ``CGI.escape`` / ``CGI.escapeHTML`` (a string helper). Requiring both gates out either alone.
(call
  method: (identifier) @cgi_m
  (#any-of? @cgi_m "params" "param")) @cgi_call
((constant) @cgi_const (#eq? @cgi_const "CGI"))
