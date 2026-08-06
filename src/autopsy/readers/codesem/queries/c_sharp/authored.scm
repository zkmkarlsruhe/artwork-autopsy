;; Authored text — comments (``///`` XML-doc, ``//`` line, ``/* */`` block: one ``comment`` node) plus
;; the authored assembly metadata (``[assembly: AssemblyCompany("…")]`` / ``AssemblyCopyright("…")``).
;; LOCATION only — the ``#any-of?`` restricts to the two metadata attributes (a STRUCTURAL set-membership
;; predicate, not a regex, which is grep-banned). Python joins consecutive ``///`` + classifies.
(comment) @c

(attribute
  name: (identifier) @attr_name
  (attribute_argument_list
    (attribute_argument
      (string_literal (string_literal_content) @attr_val)))
  (#any-of? @attr_name
    "AssemblyCompany" "AssemblyCompanyAttribute"
    "AssemblyCopyright" "AssemblyCopyrightAttribute"))
