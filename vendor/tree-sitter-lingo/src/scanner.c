// External scanner for tree-sitter-lingo.
//
// Lingo is newline-terminated with no `;`. The one hard case a pure LR/GLR grammar can't settle is
// the newline BEFORE an `else`: `if C then S1 <nl> else S2` (a one-line THEN with the else on the
// next line, no `end if`) is indistinguishable — until the `else` is seen — from a complete one-line
// `if C then S1` followed by the handler's own `end`. The parser can't peek that far, so it either
// steals the handler `end` or drops the else.
//
// This scanner resolves it at LEX time: at a statement boundary it consumes the newline run, then
// PEEKS the next word. If it is `else`, it emits TERMINATOR_BEFORE_ELSE; otherwise TERMINATOR. The
// grammar accepts TERMINATOR_BEFORE_ELSE only in the `if … then S <term-before-else> else …` rule,
// so the decision is made by the scanner, not a fork — the one-liner and the next-line-else split
// cleanly and the handler `end` is never in play.
//
// Deliberately minimal: it handles ONLY spaces/tabs/CR and newline runs. Comments (`--`) and line
// continuations (`¬` / `\`) stay in the grammar `extras`; the lex loop skips them and re-invokes the
// scanner at the newline. This keeps the scanner small and low-risk for the decompiled corpus (which
// has no inline comments).

#include "tree_sitter/parser.h"

enum TokenType {
  TERMINATOR,
  TERMINATOR_BEFORE_ELSE,
  SPACE_LPAREN,
};

void *tree_sitter_lingo_external_scanner_create(void) { return 0; }
void tree_sitter_lingo_external_scanner_destroy(void *payload) { (void)payload; }
unsigned tree_sitter_lingo_external_scanner_serialize(void *payload, char *buffer) {
  (void)payload;
  (void)buffer;
  return 0;
}
void tree_sitter_lingo_external_scanner_deserialize(void *payload, const char *buffer, unsigned length) {
  (void)payload;
  (void)buffer;
  (void)length;
}

static void advance(TSLexer *lexer) { lexer->advance(lexer, false); }

static bool is_ident_char(int32_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Peek (past the marked token end) whether the upcoming word is a case-insensitive `else`.
static bool upcoming_is_else(TSLexer *lexer) {
  const char *w = "else";
  for (int i = 0; w[i]; i++) {
    int32_t c = lexer->lookahead;
    int32_t lo = (c >= 'A' && c <= 'Z') ? c + 32 : c;
    if (lo != w[i]) return false;
    advance(lexer);
  }
  // must be a whole word — not the prefix of an identifier like `elseFoo`
  return !is_ident_char(lexer->lookahead);
}

bool tree_sitter_lingo_external_scanner_scan(void *payload, TSLexer *lexer, const bool *valid_symbols) {
  (void)payload;

  // A SPACED call open-paren: `openFile (a, b)` (classic-Mac / DirectorCastRipper dialect). The scanner
  // emits SPACE_LPAREN only when whitespace (no newline) precedes a `(` right where a call's arg-list is
  // expected — so a spaced `f (x)` is a distinct token from a glued `f(x)` (a `token.immediate` `(`) and
  // from the command / reference forms. No grammar ambiguity: the three never share a token here.
  if (valid_symbols[SPACE_LPAREN] && (lexer->lookahead == ' ' || lexer->lookahead == '\t')) {
    while (lexer->lookahead == ' ' || lexer->lookahead == '\t') advance(lexer);
    if (lexer->lookahead == '(') {
      advance(lexer);
      lexer->mark_end(lexer);
      lexer->result_symbol = SPACE_LPAREN;
      return true;
    }
    // Not a spaced call — fall through. (The consumed spaces are discarded on the false/again path or
    // are re-lexed as the `/[ \t]/` extra; either way they carry no meaning.)
  }

  bool term_valid = valid_symbols[TERMINATOR];
  bool before_else_valid = valid_symbols[TERMINATOR_BEFORE_ELSE];
  if (!term_valid && !before_else_valid) return false;

  // Consume a run of newlines (blank lines), inline whitespace, and `--` comment lines. The token
  // BOUNDARY is fixed at the LAST newline (mark_end there), so trailing spaces/comments after it are
  // lookahead only, and consecutive blank/comment lines collapse into ONE terminator.
  bool saw_newline = false;
  for (;;) {
    int32_t c = lexer->lookahead;
    if (c == '\n') {
      advance(lexer);
      saw_newline = true;
      lexer->mark_end(lexer);  // boundary rides to the last newline seen
    } else if (c == ' ' || c == '\t' || c == '\r') {
      advance(lexer);
    } else if (c == '-') {
      advance(lexer);
      if (lexer->lookahead == '-') {  // `--` comment to end of line
        while (lexer->lookahead != '\n' && lexer->lookahead != 0) advance(lexer);
      } else {
        break;  // a lone '-' (not a comment): the token ends at the last newline
      }
    } else {
      break;
    }
  }
  if (!saw_newline) {
    // A final statement/handler with no trailing newline: EOF acts as the terminator (classic-Mac
    // exports often end the last line at EOF, sometimes with a stray NUL which the lexer sees as EOF).
    if (term_valid && lexer->lookahead == 0) {
      lexer->mark_end(lexer);
      lexer->result_symbol = TERMINATOR;
      return true;
    }
    return false;  // no statement boundary at this position
  }

  if (before_else_valid && upcoming_is_else(lexer)) {
    lexer->result_symbol = TERMINATOR_BEFORE_ELSE;
    return true;
  }
  if (term_valid) {
    lexer->result_symbol = TERMINATOR;
    return true;
  }
  return false;
}
