;; C# reflection sites — LOCATION only. Structural predicates only (#eq?/#any-of?); regex banned.
;; Presence of any of these = the work loads assemblies / invokes members by name at runtime.

;; Assembly.Load / Assembly.LoadFrom / Assembly.LoadFile
(invocation_expression
  function: (member_access_expression
    expression: (identifier) @refl_obj
    name: (identifier) @refl_meth)
  (#eq? @refl_obj "Assembly")
  (#any-of? @refl_meth "Load" "LoadFrom" "LoadFile")) @reflect

;; Activator.CreateInstance / Type.GetType
(invocation_expression
  function: (member_access_expression
    expression: (identifier) @refl_obj2
    name: (identifier) @refl_meth2)
  (#any-of? @refl_obj2 "Activator" "Type")
  (#any-of? @refl_meth2 "CreateInstance" "GetType")) @reflect

;; <anything>.GetMethod(...) / <anything>.Invoke(...) — late-bound member dispatch
(invocation_expression
  function: (member_access_expression
    name: (identifier) @refl_meth3)
  (#any-of? @refl_meth3 "GetMethod" "Invoke")) @reflect
