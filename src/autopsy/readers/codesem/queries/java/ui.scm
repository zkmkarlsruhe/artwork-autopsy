;; Java AWT/Swing UI surface + input wiring — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is BANNED. The applet/frame base class and the listener registrations that make the work
;; interactive (mouse / key), from which Python builds ONE ``interaction`` behaviour.

;; class Foo extends Applet / JApplet / JFrame / Frame / Canvas  — a GUI surface (simple base name).
(class_declaration
  superclass: (superclass
    (type_identifier) @ui_super
    (#any-of? @ui_super "Applet" "JApplet" "JFrame" "Frame" "Canvas"))) @ui_class

;; class Foo extends java.applet.Applet  — the same, fully-qualified: match the FINAL segment.
(class_declaration
  superclass: (superclass
    (scoped_type_identifier
      (type_identifier) @ui_super
      (#any-of? @ui_super "Applet" "JApplet" "JFrame" "Frame" "Canvas")))) @ui_class

;; add*Listener(…) — input/window event wiring. Widened to the full AWT/Swing listener surface the
;; old regex scanner covered (it matched bare ``ActionListener``/``MouseListener``, so a button's
;; ``addActionListener`` and a window's ``addWindowListener`` counted as interaction too).
(method_invocation
  name: (identifier) @ui_listener
  (#any-of? @ui_listener
    "addMouseListener" "addMouseMotionListener" "addMouseWheelListener" "addKeyListener"
    "addActionListener" "addWindowListener" "addFocusListener" "addComponentListener"
    "addItemListener" "addChangeListener")) @ui_wire

;; class Foo … implements ActionListener / MouseListener / KeyListener  — the work IS the handler
;; (an anonymous or named listener impl), the other half of the old scanner's bare-interface match.
(super_interfaces
  (type_list
    (type_identifier) @ui_iface
    (#any-of? @ui_iface
      "ActionListener" "MouseListener" "MouseMotionListener" "KeyListener" "WindowListener"
      "ItemListener" "ChangeListener"))) @ui_impl

;; …the same, fully-qualified: implements java.awt.event.MouseListener — match the FINAL segment.
(super_interfaces
  (type_list
    (scoped_type_identifier
      (type_identifier) @ui_iface
      (#any-of? @ui_iface
        "ActionListener" "MouseListener" "MouseMotionListener" "KeyListener" "WindowListener"
        "ItemListener" "ChangeListener")))) @ui_impl
