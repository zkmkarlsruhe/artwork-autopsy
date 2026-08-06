;; C# UI toolkit signals — LOCATION only. Structural predicates only (#eq?/#any-of?); regex banned.
;; Three disjoint capture families (forms / wpf / console); Python decides the toolkit + precedence
;; (WinForms/WPF are interactive GUIs; a Console-only app is a text interaction).

;; ---- WinForms ----
(using_directive
  (qualified_name) @forms_ns
  (#any-of? @forms_ns "System.Windows.Forms" "System.Drawing")) @forms
(base_list
  (identifier) @forms_base
  (#any-of? @forms_base "Form" "UserControl" "Control")) @forms
(object_creation_expression
  type: (identifier) @forms_ctor
  (#any-of? @forms_ctor "Form")) @forms
(invocation_expression
  function: (member_access_expression
    expression: (identifier) @forms_obj)
  (#any-of? @forms_obj "Application" "MessageBox")) @forms

;; ---- WPF ----
(using_directive
  (qualified_name) @wpf_ns
  (#any-of? @wpf_ns "System.Windows.Controls" "System.Windows.Media")) @wpf
(base_list
  (identifier) @wpf_base
  (#any-of? @wpf_base "Window" "Page")) @wpf
(object_creation_expression
  type: (identifier) @wpf_ctor
  (#any-of? @wpf_ctor "Window")) @wpf
(invocation_expression
  function: (identifier) @wpf_init
  (#eq? @wpf_init "InitializeComponent")) @wpf

;; ---- Console ----
(invocation_expression
  function: (member_access_expression
    expression: (identifier) @console_obj)
  (#eq? @console_obj "Console")) @console
