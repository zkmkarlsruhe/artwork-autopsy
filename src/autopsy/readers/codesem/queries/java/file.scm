;; Java local file I/O — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex match-predicate is BANNED.
;; new File / FileInputStream / FileOutputStream / FileReader / FileWriter / RandomAccessFile — the
;; work reads or writes local files (a bundle-content dependency the exhibition host must satisfy).
(object_creation_expression
  type: (type_identifier) @file_ctor
  (#any-of? @file_ctor
    "File" "FileInputStream" "FileOutputStream" "FileReader" "FileWriter"
    "RandomAccessFile")) @file_new
