; Every `use <Module>;` import — LOCATION only. The Python layer classifies the package into
; network (LWP*/HTTP::Tiny/Net::*/IO::Socket), input (CGI), or file-io (File::*/IO::File) by a
; membership/PREFIX test (a prefix like `File::` is NOT a structural predicate, so it lives in
; Python — the same rule the PHP `mysql_*` prefix follows). regex match-predicates are banned (structural predicates only).
(use_statement
  (package) @pkg) @use
