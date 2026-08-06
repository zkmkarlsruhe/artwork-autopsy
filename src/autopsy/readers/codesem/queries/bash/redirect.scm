;; BASH file redirections — LOCATION only. `> f` / `>> f` / `< f` all parse to a (file_redirect);
;; capturing the node lets Python read the operator + target and classify it (a file read/write, or —
;; when the target is a /dev/tcp//dev/udp pseudo-device — a raw-socket network reach, not file I/O).
(file_redirect) @redir
