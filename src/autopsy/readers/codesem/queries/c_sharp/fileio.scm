;; C# local file-IO signals — LOCATION only. Structural predicates only (#eq?/#any-of?); regex banned.
;; Presence = the work reads/writes local files.

;; File.<anything>(...) — File.ReadAllText / File.WriteAllBytes / File.Open / File.Exists ...
(invocation_expression
  function: (member_access_expression
    expression: (identifier) @file_obj)
  (#eq? @file_obj "File")) @fileio

;; new StreamReader(...) / new StreamWriter(...) / new FileStream(...)
(object_creation_expression
  type: (identifier) @file_ctor
  (#any-of? @file_ctor "StreamReader" "StreamWriter" "FileStream")) @fileio
