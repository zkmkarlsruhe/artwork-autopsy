;; Authored text — ``#`` comments plus POD (``=pod`` / ``=head1 … =cut``): the grammar exposes POD as a
;; dedicated ``pod`` node, the artist's prose documentation. LOCATION only (structural, no regex predicate; grep-guarded);
;; Python strips the POD directives + classifies.
(comment) @c
(pod) @pod
