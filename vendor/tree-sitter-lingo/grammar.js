/**
 * @file Lingo grammar for tree-sitter — Adobe/Macromedia Director scripting language.
 *
 * Scope: enough to statically read decompiled ProjectorRays `.ls` output for the artwork-autopsy
 * seam-first invocation-causality pass. Node names deliberately reuse the shared causal vocabulary
 * (`string`, `call`, `command`, `assignment`, plus `handler`) so the generic pass in
 * reason/codesem/analyzers.py finds seams and walks up to the enclosing `on <event>` handler.
 *
 * Grounded in two authoritative machine grammars: ScummVM's flex/bison Lingo grammar
 * (engines/director/lingo/lingo-{lex.l,gr.y} — the verbose form) and ProjectorRays' source emitter
 * (src/lingodec — the modern dot/`..` form). Lingo is line-oriented (newline terminates a
 * statement), case-insensitive for keywords, and has a verb-first no-paren command form
 * (`gotoNetPage "url"`, `go to movie "x"`) alongside parenthesized calls.
 *
 * Validated across three real export dialects: ProjectorRays decompile (glued `f(a,b)`, dot form),
 * hand-written / DirectorCastRipper (verbose `the X of Y`, else-if, one-line case), and classic-Mac
 * exports (CR line endings, SPACED calls `f (a, b)` — via the scanner's `_space_lparen` — `end
 * <name> me` signatures, bare `otherwise`). An external scanner (src/scanner.c) owns the
 * newline-terminator (peeking for a following `else`) and the spaced-call open-paren.
 *
 * Deliberately soft (kept as plain identifiers, NOT keywords) so verbose idioms parse:
 * `frame` `movie` `char` `word` `item` `line` `member` `sprite` `cast` `castLib` `number` `last`
 * `done` `loop` `previous` `window` … — ScummVM re-admits these as identifiers via CMDID/ID, and
 * `the frame` / `the number of …` need them as identifiers.
 */

const PREC = {
  postfix: 14, // .prop  [index]  call(args)
  reference: 13, // juxtaposition: `castLib pCastLib`, `frame 10`
  of: 12, // `the number of castMembers of castLib x`
  unary: 11, // -x   not x
  mul: 10, // *  /  mod
  add: 9, // +  -
  range: 8, // ..
  concat: 7, // &  &&
  compare: 6, // = <> < > <= >= contains starts
  and: 5,
  or: 4,
  command: -1, // verb-first command loses to a parenthesized call
};

module.exports = grammar({
  name: "lingo",

  word: ($) => $.identifier,

  // The external scanner owns newline→terminator, peeking for a following `else` so `if C then S1
  // <nl> else S2` (next-line else) splits cleanly from a one-liner + handler `end`. See src/scanner.c.
  externals: ($) => [$._terminator, $._terminator_before_else, $._space_lparen],

  extras: ($) => [/[ \t]/, $.comment, $.line_continuation],

  conflicts: ($) => [
    [$._primary, $._postfix_base],
    [$._expression, $.case_label_list],
    [$._lvalue, $._primary],
    [$._primary, $._settable],
    [$._expression, $._settable],
    [$.else_clause, $.if_statement],
    [$.constant, $.return_statement],
  ],

  rules: {
    source_file: ($) => seq(optional($._terminator), repeat($._definition)),

    _definition: ($) => seq(choice($.handler, $._statement), $._terminator),

    // Lingo line-continuation suppresses the statement terminator. Classic Director uses the not-sign
    // U+00AC (Option-L); many exports/editors render/emit it as a backslash — accept both.
    line_continuation: ($) => token(seq(choice("¬", "\\"), /[ \t]*/, /\r?\n/)),

    comment: ($) => token(seq("--", /[^\n]*/)),

    // ── handlers ────────────────────────────────────────────────────────────
    // The `end` line may be bare, name the handler (`end new`), or repeat the whole signature
    // (`end display me` — Director convention). Allow the name plus any trailing param identifiers.
    handler: ($) =>
      seq(
        kw("on"),
        field("name", $.identifier),
        optional(field("parameters", $.parameters)),
        $._terminator,
        field("body", repeat($._statement_line)),
        kw("end"),
        repeat(field("end_name", $.identifier)),
      ),

    parameters: ($) => seq($.identifier, repeat(seq(",", $.identifier)), optional(",")),

    _statement_line: ($) => seq($._statement, $._terminator),

    _statement: ($) =>
      choice(
        $.global_declaration,
        $.property_declaration,
        $.instance_declaration,
        $.if_statement,
        $.if_else_nextline,
        $.repeat_statement,
        $.case_statement,
        $.tell_statement,
        $.return_statement,
        $.exit_repeat_statement,
        $.next_repeat_statement,
        $.exit_statement,
        $.set_statement,
        $.put_statement,
        $.go_statement,
        $.play_statement,
        $.open_statement,
        $.assignment,
        $.command,
        $.call_statement,
      ),

    // ── declarations ────────────────────────────────────────────────────────
    global_declaration: ($) => seq(kw("global"), _idlist($)),
    property_declaration: ($) => seq(kw("property"), _idlist($)),
    instance_declaration: ($) => seq(kw("instance"), _idlist($)),

    // ── control flow ────────────────────────────────────────────────────────
    // One `if` rule (a choice), so a one-liner can't fork into a block form that steals the handler's
    // `end`. THEN-arm is inline (`then S`) or block (`then <nl> …`). Inline THEN takes an optional
    // same-line `else S2` (and `else if …` chains via the else statement being another if); block THEN
    // takes an optional `else` clause and is closed by `end if`. prec.right binds a dangling `else` to
    // the nearest inline `if`.
    if_statement: ($) =>
      prec.right(
        seq(
          kw("if"),
          field("condition", $._expression),
          kw("then"),
          choice(
            // inline THEN with an optional SAME-LINE `else S2` — no `end if`. prec.right binds a
            // dangling same-line `else` to the nearest inline `if`.
            seq(
              field("consequence", $._statement),
              optional(seq(kw("else"), field("alternative", $._statement))),
            ),
            // block THEN … [else …] end if
            seq(
              $._terminator,
              field("consequence", repeat($._statement_line)),
              optional($.else_clause),
              endkw("if"),
            ),
          ),
        ),
      ),

    // `if C then S1 <nl> else S2` — inline THEN with the `else` on the NEXT line, no `end if`. The
    // scanner emits `_terminator_before_else` (instead of a plain terminator) exactly when an `else`
    // follows the newline, so this never competes with a one-liner + the handler's `end`. `alternative`
    // may be a nested if (a next-line `else if …`). prec.right settles a dangling else.
    if_else_nextline: ($) =>
      prec.right(
        seq(
          kw("if"),
          field("condition", $._expression),
          kw("then"),
          field("consequence", $._statement),
          $._terminator_before_else,
          kw("else"),
          field("alternative", $._statement),
        ),
      ),

    else_clause: ($) =>
      seq(
        kw("else"),
        choice(
          // `else if <cond> then <nl> … [else …]` — a CHAIN sharing the outer `if`'s single `end if`
          // (NOT a nested block-if with its own `end if`), so the else-if arms don't steal it.
          seq(
            kw("if"),
            field("condition", $._expression),
            kw("then"),
            $._terminator,
            field("alternative", repeat($._statement_line)),
            optional($.else_clause),
          ),
          seq($._terminator, field("alternative", repeat($._statement_line))), // else <nl> block
          field("alternative", $._statement), // inline `else STMT` / one-line `else if … then …`
        ),
      ),

    repeat_statement: ($) =>
      seq(
        kw("repeat"),
        choice($._repeat_while, $._repeat_with_to, $._repeat_with_in),
        $._terminator,
        field("body", repeat($._statement_line)),
        endkw("repeat"),
      ),

    _repeat_while: ($) => seq(kw("while"), field("condition", $._expression)),

    _repeat_with_to: ($) =>
      seq(
        kw("with"),
        field("var", $.identifier),
        "=",
        field("from", $._expression),
        choice(kw("to"), seq(kw("down"), kw("to"))),
        field("to", $._expression),
      ),

    _repeat_with_in: ($) =>
      seq(kw("with"), field("var", $.identifier), kw("in"), field("list", $._expression)),

    // Flat body: labels and statements interleave in ONE list (no nested branch-body repeat, which
    // would fight the branch list). A label is `<expr>[, <expr>] :`; grouping label→body isn't needed
    // for the seam-first pass (it walks seams up to the handler, not the branch).
    case_statement: ($) =>
      seq(
        kw("case"),
        field("value", $._expression),
        kw("of"),
        optional(":"), // some code writes `case X of:` (Director tolerates the stray colon)
        $._terminator,
        repeat(choice($.case_label, $.otherwise_label, $._statement_line)),
        endkw("case"),
      ),

    // `label:` then a block (statements on following lines) OR an inline `label: statement`.
    case_label: ($) =>
      seq(
        field("label", $.case_label_list),
        ":",
        choice($._terminator, seq(field("body", $._statement), $._terminator)),
      ),

    case_label_list: ($) => seq($._case_label, repeat(seq(",", $._case_label))),

    _case_label: ($) => $._expression,

    // `otherwise:` OR bare `otherwise` (colon optional in this dialect), then a block or inline body.
    otherwise_label: ($) =>
      seq(
        kw("otherwise"),
        optional(":"),
        choice($._terminator, seq(field("body", $._statement), $._terminator)),
      ),

    tell_statement: ($) =>
      seq(
        kw("tell"),
        field("target", $._expression),
        choice(
          seq(kw("to"), field("body", $._statement)), // inline `tell X to STMT`
          seq($._terminator, field("body", repeat($._statement_line)), endkw("tell")),
        ),
      ),

    return_statement: ($) => seq(kw("return"), optional(field("value", $._expression))),

    exit_repeat_statement: ($) => seq(kw("exit"), kw("repeat")),
    next_repeat_statement: ($) => seq(kw("next"), kw("repeat")),
    exit_statement: ($) => kw("exit"),

    // ── verb statements (the Lingo command quirk) ─────────────────────────────
    // `set X to Y` / `set X = Y`. The LHS is a SETTABLE place (var / the-prop / chunk / `X of Y`),
    // never a full expression — otherwise the `=` separator is misread as the equality operator
    // (`set ok = a > 0` must be `set ok = (a > 0)`, not `set (ok = a) …`).
    set_statement: ($) =>
      seq(
        kw("set"),
        field("left", $._settable),
        choice(kw("to"), "="),
        field("right", $._expression),
      ),

    _settable: ($) =>
      choice(
        $.identifier,
        $.index_access,
        $.property_access,
        $.the_expression,
        $.of_expression,
        $.reference,
      ),

    // `put X into|after|before Y` (assignment) OR `put X` / `put X, Y, Z` (message-window command)
    put_statement: ($) =>
      seq(
        kw("put"),
        choice(
          seq(
            field("value", $._expression),
            choice(kw("into"), kw("after"), kw("before")),
            field("target", $._expression),
          ),
          field("arguments", $.command_arguments),
        ),
      ),

    // `go [to] <expr>` — the frame/movie/of/next/label ride in as (soft-keyword) expressions:
    // `go to frame 10`, `go to movie "y"`, `go to the frame`, `go frame X of movie Y`, `go loop`.
    // Also the ProjectorRays paren form `go(1, "movie")` (glued `(` → an `argument_list`).
    go_statement: ($) =>
      seq(kw("go"), optional(kw("to")), optional(choice($.argument_list, field("target", $._expression)))),

    // `play <expr>` / `play done` / `play movie "z"` / `play frame X of movie Y` / `play(frame, movie)`
    play_statement: ($) =>
      seq(kw("play"), optional(choice($.argument_list, field("target", $._expression)))),

    // `open <expr>` / `open <expr> with <expr>` / `open window "x"`
    open_statement: ($) =>
      seq(kw("open"), field("target", $._expression), optional(seq(kw("with"), $._expression))),

    // verb-first no-paren command: `gotoNetPage "url"`, `getNetText url`, `puppetSound 2, "x"`, and a
    // bare no-arg verb `pass` / `beep` / `updateStage`. `pass()` (glued paren) is a `call` instead.
    command: ($) =>
      prec.right(
        PREC.command,
        seq(field("name", $.identifier), optional(field("arguments", $.command_arguments))),
      ),

    command_arguments: ($) => seq($._expression, repeat(seq(",", $._expression))),

    // `pUrl = tURL`, `vars["StartPos"] = 100000`, `pSprite.blend = pFadeMin`, `the itemDelimiter = "/"`
    assignment: ($) => seq(field("left", $._lvalue), "=", field("right", $._expression)),

    _lvalue: ($) =>
      choice($.identifier, $.index_access, $.property_access, $.the_expression),

    // a bare call used as a statement: `mUpdate(me)`, `me.downloadNextAsset()`, `sendAllSprites(#x)`
    call_statement: ($) => $.call,

    // ── expressions ───────────────────────────────────────────────────────────
    _expression: ($) =>
      choice(
        $._primary,
        $.unary_expression,
        $.binary_expression,
        $.of_expression,
        $.reference,
      ),

    _primary: ($) =>
      choice(
        $.identifier,
        $.constant,
        $.integer,
        $.float,
        $.string,
        $.symbol,
        $.list,
        $.property_list,
        $.parenthesized_expression,
        $.call,
        $.property_access,
        $.index_access,
        $.the_expression,
      ),

    parenthesized_expression: ($) => seq("(", $._expression, ")"),

    // A call's `(` is glued to the callee (no space) — the real Lingo rule that separates `f(a, b)`
    // (call) from the space-separated command/reference form. `token.immediate` enforces the glue.
    call: ($) =>
      prec(PREC.postfix, seq(field("function", $._callable), field("arguments", $.argument_list))),

    // Only these can be CALLED — so a bare symbol / number / string / paren can never start a
    // statement, which lets `#label:` / `0:` / `(-1):` read cleanly as case labels, not statements.
    _callable: ($) => choice($.identifier, $.property_access, $.index_access),

    // The open-paren is GLUED (`f(a,b)` — `token.immediate`, ProjectorRays) OR SPACED (`f (a, b)` —
    // the scanner's `_space_lparen`, classic-Mac / DirectorCastRipper). Two distinct tokens, so neither
    // form collides with the command / reference readings.
    argument_list: ($) =>
      seq(
        choice(alias($._immediate_lparen, "("), alias($._space_lparen, "(")),
        optional(seq($._expression, repeat(seq(",", $._expression)), optional(","))),
        ")",
      ),

    property_access: ($) =>
      prec(
        PREC.postfix,
        seq(field("object", $._postfix_base), alias($._immediate_dot, "."), field("property", $.identifier)),
      ),

    index_access: ($) =>
      prec(
        PREC.postfix,
        seq(
          field("object", $._postfix_base),
          alias($._immediate_lbracket, "["),
          field("index", $._expression),
          "]",
        ),
      ),

    // The base a `.prop` / `[i]` / call chains off. Includes `(the stage).rect` and `[8, -8][i]`.
    _postfix_base: ($) =>
      choice(
        $.identifier,
        $.call,
        $.property_access,
        $.index_access,
        $.the_expression,
        $.parenthesized_expression,
        $.list,
        $.property_list,
      ),

    _immediate_lparen: ($) => token.immediate("("),
    _immediate_lbracket: ($) => token.immediate("["),
    _immediate_dot: ($) => token.immediate("."),

    // `the milliSeconds`, `the itemDelimiter`, `the last char`. The `of <obj>` tail (`the number of
    // castMembers of castLib x`) is supplied by the general `of_expression`, so `the X` here does NOT
    // swallow a trailing `of` — that keeps `case the keyCode of` unambiguous.
    the_expression: ($) => seq(kw("the"), field("property", $.the_property)),

    the_property: ($) => repeat1($.identifier),

    // juxtaposition reference: `castLib pCastLib`, `frame 10`, `movie "y"`. Space-separated, so it
    // never collides with a glued `f(a, b)` call (whose `(` is a `token.immediate`). The second form
    // is the verbose chunk RANGE `char 1 to 2` / `item i to len` (paired with a trailing `of <src>`).
    reference: ($) =>
      prec.left(
        PREC.reference,
        seq(
          $.identifier,
          field("from", $._primary),
          optional(seq(kw("to"), field("to", $._primary))),
        ),
      ),

    // `A of B` and the interchangeable `A in B` (`the number of items in str`).
    of_expression: ($) =>
      prec.right(PREC.of, seq($._expression, choice(kw("of"), kw("in")), $._expression)),

    unary_expression: ($) => prec(PREC.unary, seq(choice("-", kw("not")), $._expression)),

    binary_expression: ($) => {
      const table = [
        [PREC.mul, choice("*", "/", kw("mod"))],
        [PREC.add, choice("+", "-")],
        [PREC.range, ".."],
        [PREC.concat, choice("&", "&&")],
        [
          PREC.compare,
          choice("=", "<>", "<", ">", "<=", ">=", kw("contains"), kw("starts")),
        ],
        [PREC.and, kw("and")],
        [PREC.or, kw("or")],
      ];
      return choice(
        ...table.map(([precedence, operator]) =>
          prec.left(
            precedence,
            seq(
              field("left", $._expression),
              field("operator", operator),
              field("right", $._expression),
            ),
          ),
        ),
      );
    },

    // ── literals ──────────────────────────────────────────────────────────────
    // Lingo strings: double-quoted, single line, no escapes (QUOTE constant used for a literal ").
    string: ($) => token(seq('"', /[^"\n]*/, '"')),

    symbol: ($) => token(seq("#", /[A-Za-z_][A-Za-z0-9_]*/)),

    integer: ($) => /\d+/,

    // require a digit on both sides so `1..4` lexes as `1` `..` `4`, not `1.` `.4`
    float: ($) => token(/\d+\.\d+/),

    list: ($) =>
      seq("[", optional(seq($._expression, repeat(seq(",", $._expression)), optional(","))), "]"),

    property_list: ($) =>
      seq("[", choice(":", seq($.property_pair, repeat(seq(",", $.property_pair)), optional(","))), "]"),

    property_pair: ($) => seq(field("key", $._expression), ":", field("value", $._expression)),

    // `RETURN` (the carriage-return constant) shares its spelling with the `return` statement keyword;
    // in value position tree-sitter's context-aware lexer already yields an identifier, but at a
    // statement/case-label boundary the keyword wins — so admit it here so `RETURN, …:` reads as a
    // case label rather than a `return` statement. Other constants (TAB/QUOTE/SPACE/EMPTY/VOID/…) are
    // plain identifiers and need no special case.
    constant: ($) => kw("return"),

    identifier: ($) => /[A-Za-z_][A-Za-z0-9_]*/,
  },
});

/** A comma-separated identifier list with an optional trailing comma. */
function _idlist($) {
  return seq($.identifier, repeat(seq(",", $.identifier)), optional(","));
}

/** The case-insensitive regex SOURCE for a keyword (each letter → a `[aA]` class). */
function ciPattern(word) {
  return word
    .split("")
    .map((c) => (/[a-z]/i.test(c) ? `[${c.toLowerCase()}${c.toUpperCase()}]` : c))
    .join("");
}

/**
 * A case-insensitive keyword token (Lingo folds case). Higher lexical precedence than `identifier`
 * so a bare `end`/`put`/`if` at a boundary wins the tie, while `ending`/`putValue` stay identifiers
 * (longest-match beats precedence).
 */
function kw(word) {
  return token(prec(1, new RegExp(ciPattern(word))));
}

/**
 * A block terminator `end <kw>` (`end if`/`end repeat`/`end case`/`end tell`) lexed as ONE token, so
 * a bare handler `end` can NEVER be speculatively consumed as the start of a block terminator. That
 * removes the fork where a one-liner `if C then S` competed with the block form for the handler's own
 * `end`, and lets `if C then S <nl> else …` parse cleanly. Higher lexical precedence than bare `end`.
 */
function endkw(word) {
  return token(prec(2, new RegExp(ciPattern("end") + "[ \\t]+" + ciPattern(word))));
}
