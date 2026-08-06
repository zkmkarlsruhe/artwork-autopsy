;; Python input sites — LOCATION only. Structural predicates only (#eq?/#any-of?); regex banned.
;; The presence of ANY of these marks the work as reading arguments / STDIN / CGI params.

;; sys.argv — the argument vector (an attribute access, not a call)
(attribute
  object: (identifier) @argv_obj
  attribute: (identifier) @argv_attr
  (#eq? @argv_obj "sys")
  (#eq? @argv_attr "argv")) @input_argv

;; input(...) / param(...) — STDIN read / CGI parameter accessor (bare call)
(call
  function: (identifier) @input_fn
  (#any-of? @input_fn "input" "param")) @input_call

;; x.param(...) — CGI parameter accessor as a method
(call
  function: (attribute
    attribute: (identifier) @input_meth)
  (#eq? @input_meth "param")) @input_call

;; cgi.FieldStorage(...) / FieldStorage(...) — the CGI form-parser
(call
  function: (attribute
    attribute: (identifier) @fs_meth)
  (#eq? @fs_meth "FieldStorage")) @input_fs

(call
  function: (identifier) @fs_id
  (#eq? @fs_id "FieldStorage")) @input_fs
