//! Clean-room ABAP Cloud statement splitter, classifier, contextual keyword tagger,
//! and structured block/clause CST builder on top of `rowan`.

use rowan::{GreenNode, GreenNodeBuilder};

use super::kind::SyntaxKind;
use super::lexer::{RawToken, lex};
use crate::{Span, SyntaxError};

/// Result of parsing an ABAP Cloud source file.
pub(crate) struct RawParse {
    pub green: GreenNode,
    pub errors: Vec<SyntaxError>,
}

/// Hyphenated multi-word ABAP keywords that should be coalesced into a single token
/// when written with no intervening trivia (and not immediately following a selector/dash).
const HYPHENATED_KEYWORDS: &[&str] = &[
    "BIT-AND",
    "BIT-NOT",
    "BIT-OR",
    "BIT-XOR",
    "BREAK-POINT",
    "BYPASSING-BUFFER",
    "BYTE-CA",
    "BYTE-CN",
    "BYTE-CO",
    "BYTE-CS",
    "BYTE-NA",
    "BYTE-NS",
    "CLASS-DATA",
    "CLASS-EVENTS",
    "CLASS-METHODS",
    "CLIENT-SPECIFIED",
    "END-OF-DEFINITION",
    "END-OF-SELECTION",
    "END-TEST-INJECTION",
    "END-TEST-SEAM",
    "EXCEPTION-TABLE",
    "FIELD-GROUPS",
    "FIELD-SYMBOL",
    "FIELD-SYMBOLS",
    "LEFT-DELETED",
    "LEFT-JUSTIFIED",
    "LINE-COUNT",
    "LINE-SIZE",
    "LIST-PROCESSING",
    "LOG-POINT",
    "MOVE-CORRESPONDING",
    "NEW-LINE",
    "NEW-PAGE",
    "NO-GAPS",
    "NO-GROUPING",
    "NO-SIGN",
    "NO-ZERO",
    "NON-UNIQUE",
    "PARAMETER-TABLE",
    "PF-STATUS",
    "READ-ONLY",
    "RIGHT-DELETED",
    "RIGHT-JUSTIFIED",
    "SELECT-OPTIONS",
    "SELECTION-SCREEN",
    "START-OF-SELECTION",
    "SYSTEM-CALL",
    "TEST-INJECTION",
    "TEST-SEAM",
];

/// Tokens representing a parsed statement before block-nesting.
#[derive(Debug, Clone)]
enum ParsedUnit {
    /// A single standalone statement (from first token after previous period through its `.` or EOF).
    Single {
        kind: SyntaxKind,
        tokens: Vec<RawToken>,
        /// Indices of significant tokens in `tokens` (for quick inspection).
        sig: Vec<usize>,
    },
    /// A chained statement (`PREFIX: part1, part2.`).
    Chain {
        /// All tokens of the entire chained statement (lossless).
        tokens: Vec<RawToken>,
        /// Index of the top-level `Colon` in `tokens`.
        colon_idx: usize,
        /// Ranges `(start_idx, end_idx_exclusive, stmt_kind)` for each comma-separated part after `colon_idx`.
        parts: Vec<(usize, usize, SyntaxKind)>,
    },
}

pub(crate) fn parse_tokens(src: &str) -> RawParse {
    let (raw_tokens, mut errors) = lex(src);
    let tokens = merge_hyphenated_keywords(src, raw_tokens);
    let units = split_statements(src, &tokens, &mut errors);

    let mut builder = GreenNodeBuilder::new();
    builder.start_node(SyntaxKind::SourceFile.into());

    let mut idx = 0usize;
    emit_sequence(src, &units, &mut idx, None, &mut builder, &mut errors);

    builder.finish_node();

    RawParse {
        green: builder.finish(),
        errors,
    }
}

fn check_balanced_delimiters(tokens: &[RawToken], errors: &mut Vec<SyntaxError>) {
    let mut stack: Vec<(SyntaxKind, Span)> = Vec::new();
    for &t in tokens {
        match t.kind {
            SyntaxKind::LParen | SyntaxKind::LBracket => {
                stack.push((t.kind, Span::new(t.start, t.end)));
            }
            SyntaxKind::RParen => {
                if stack.last().is_some_and(|(k, _)| *k == SyntaxKind::LParen) {
                    stack.pop();
                } else {
                    errors.push(SyntaxError::new(
                        "unmatched closing `)`",
                        Span::new(t.start, t.end),
                    ));
                }
            }
            SyntaxKind::RBracket => {
                if stack
                    .last()
                    .is_some_and(|(k, _)| *k == SyntaxKind::LBracket)
                {
                    stack.pop();
                } else {
                    errors.push(SyntaxError::new(
                        "unmatched closing `]`",
                        Span::new(t.start, t.end),
                    ));
                }
            }
            _ => {}
        }
    }
    for (open_kind, span) in stack {
        let ch = if open_kind == SyntaxKind::LParen {
            '('
        } else {
            '['
        };
        errors.push(SyntaxError::new(format!("unclosed delimiter `{ch}`"), span));
    }
}

fn merge_hyphenated_keywords(src: &str, raw: Vec<RawToken>) -> Vec<RawToken> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let prev_is_glued_selector = out.last().is_some_and(|p: &RawToken| {
            matches!(p.kind, SyntaxKind::Dash | SyntaxKind::Selector) && p.end == raw[i].start
        });

        if !prev_is_glued_selector && raw[i].kind == SyntaxKind::Word {
            // Try 3-part hyphenated keyword (`END-OF-DEFINITION`, `START-OF-SELECTION`, ...)
            if i + 4 < raw.len()
                && raw[i + 1].kind == SyntaxKind::Dash
                && raw[i + 2].kind == SyntaxKind::Word
                && raw[i + 3].kind == SyntaxKind::Dash
                && raw[i + 4].kind == SyntaxKind::Word
                && raw[i].end == raw[i + 1].start
                && raw[i + 1].end == raw[i + 2].start
                && raw[i + 2].end == raw[i + 3].start
                && raw[i + 3].end == raw[i + 4].start
            {
                let span_text = &src[raw[i].start as usize..raw[i + 4].end as usize];
                if HYPHENATED_KEYWORDS
                    .iter()
                    .any(|kw| kw.eq_ignore_ascii_case(span_text))
                {
                    out.push(RawToken {
                        kind: SyntaxKind::Word,
                        start: raw[i].start,
                        end: raw[i + 4].end,
                    });
                    i += 5;
                    continue;
                }
            }
            // Try 2-part hyphenated keyword (`CLASS-DATA`, `FIELD-SYMBOLS`, `NON-UNIQUE`, ...)
            if i + 2 < raw.len()
                && raw[i + 1].kind == SyntaxKind::Dash
                && raw[i + 2].kind == SyntaxKind::Word
                && raw[i].end == raw[i + 1].start
                && raw[i + 1].end == raw[i + 2].start
            {
                let span_text = &src[raw[i].start as usize..raw[i + 2].end as usize];
                if HYPHENATED_KEYWORDS
                    .iter()
                    .any(|kw| kw.eq_ignore_ascii_case(span_text))
                {
                    out.push(RawToken {
                        kind: SyntaxKind::Word,
                        start: raw[i].start,
                        end: raw[i + 2].end,
                    });
                    i += 3;
                    continue;
                }
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn split_statements(
    src: &str,
    tokens: &[RawToken],
    errors: &mut Vec<SyntaxError>,
) -> Vec<ParsedUnit> {
    let mut units = Vec::new();
    let mut cur: Vec<RawToken> = Vec::new();

    for &tok in tokens {
        cur.push(tok);
        if tok.kind == SyntaxKind::Period {
            check_balanced_delimiters(&cur, errors);
            units.push(build_unit(src, std::mem::take(&mut cur)));
        }
    }

    if !cur.is_empty() {
        let has_sig = cur.iter().any(|t| !t.kind.is_trivia());
        if has_sig {
            check_balanced_delimiters(&cur, errors);
            let last = cur.last().copied().unwrap();
            errors.push(SyntaxError::new(
                "unterminated statement: expected `.`",
                Span::new(last.start, last.end),
            ));
        }
        units.push(build_unit(src, cur));
    }

    units
}

fn build_unit(src: &str, tokens: Vec<RawToken>) -> ParsedUnit {
    // Detect a top-level `Colon` at paren/bracket depth 0.
    let mut p_depth = 0i32;
    let mut b_depth = 0i32;
    let mut colon_idx = None;
    for (i, t) in tokens.iter().enumerate() {
        match t.kind {
            SyntaxKind::LParen => p_depth += 1,
            SyntaxKind::RParen => p_depth = (p_depth - 1).max(0),
            SyntaxKind::LBracket => b_depth += 1,
            SyntaxKind::RBracket => b_depth = (b_depth - 1).max(0),
            SyntaxKind::Colon if p_depth == 0 && b_depth == 0 => {
                colon_idx = Some(i);
                break;
            }
            _ => {}
        }
    }

    if let Some(cidx) = colon_idx {
        // Prefix significant tokens before `:`
        let prefix_sig: Vec<RawToken> = tokens[..cidx]
            .iter()
            .copied()
            .filter(|t| !t.kind.is_trivia())
            .collect();

        // Split tokens after `:` by top-level `,` up to trailing `.`
        let end_before_period = if tokens.last().is_some_and(|t| t.kind == SyntaxKind::Period) {
            tokens.len() - 1
        } else {
            tokens.len()
        };

        let mut parts = Vec::new();
        let mut part_start = cidx + 1;
        let mut pd = 0i32;
        let mut bd = 0i32;
        for i in (cidx + 1)..end_before_period {
            match tokens[i].kind {
                SyntaxKind::LParen => pd += 1,
                SyntaxKind::RParen => pd = (pd - 1).max(0),
                SyntaxKind::LBracket => bd += 1,
                SyntaxKind::RBracket => bd = (bd - 1).max(0),
                SyntaxKind::Comma if pd == 0 && bd == 0 => {
                    let kind = classify_chain_part(src, &prefix_sig, &tokens[part_start..i]);
                    parts.push((part_start, i, kind));
                    part_start = i + 1;
                }
                _ => {}
            }
        }
        let kind = classify_chain_part(src, &prefix_sig, &tokens[part_start..end_before_period]);
        parts.push((part_start, end_before_period, kind));

        return ParsedUnit::Chain {
            tokens,
            colon_idx: cidx,
            parts,
        };
    }

    let sig: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| !t.kind.is_trivia() && t.kind != SyntaxKind::Period)
        .map(|(i, _)| i)
        .collect();
    let sig_toks: Vec<RawToken> = sig.iter().map(|&i| tokens[i]).collect();
    let kind = classify_statement(src, &sig_toks);

    ParsedUnit::Single { kind, tokens, sig }
}

fn classify_chain_part(src: &str, prefix: &[RawToken], part_tokens: &[RawToken]) -> SyntaxKind {
    let mut combined = Vec::with_capacity(prefix.len() + part_tokens.len());
    combined.extend_from_slice(prefix);
    combined.extend(part_tokens.iter().copied().filter(|t| !t.kind.is_trivia()));
    classify_statement(src, &combined)
}

fn word_eq(src: &str, tok: Option<&RawToken>, kw: &str) -> bool {
    tok.is_some_and(|t| t.text(src).eq_ignore_ascii_case(kw))
}

fn contains_word(src: &str, sig: &[RawToken], kw: &str) -> bool {
    sig.iter().any(|t| t.text(src).eq_ignore_ascii_case(kw))
}

fn has_top_level_assignment(src: &str, sig: &[RawToken]) -> bool {
    let mut p = 0i32;
    let mut b = 0i32;
    for t in sig {
        match t.kind {
            SyntaxKind::LParen => p += 1,
            SyntaxKind::RParen => p = (p - 1).max(0),
            SyntaxKind::LBracket => b += 1,
            SyntaxKind::RBracket => b = (b - 1).max(0),
            SyntaxKind::Operator if p == 0 && b == 0 => {
                if matches!(t.text(src), "=" | "+=" | "-=" | "*=" | "/=" | "&&=" | "?=") {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Returns `true` if `sig` starts like an assignment LHS (`var = ...`, `var-f = ...`, `var->a = ...`, `var[ 1 ] = ...`).
fn is_assignment_lhs_start(src: &str, sig: &[RawToken]) -> bool {
    let Some(t1) = sig.get(1) else {
        return false;
    };
    if t1.kind == SyntaxKind::Operator
        && matches!(t1.text(src), "=" | "+=" | "-=" | "*=" | "/=" | "&&=" | "?=")
    {
        return true;
    }
    matches!(
        t1.kind,
        SyntaxKind::Dash | SyntaxKind::Selector | SyntaxKind::LBracket
    ) && has_top_level_assignment(src, sig)
}

/// Returns `true` if `sig` starts with a glued functional call (`name(...)`) or selector (`name->...` / `name=>...`).
fn is_call_or_member_start(first: &RawToken, sig: &[RawToken]) -> bool {
    sig.get(1).is_some_and(|t| {
        matches!(t.kind, SyntaxKind::Selector | SyntaxKind::Dash)
            || (t.kind == SyntaxKind::LParen && first.end == t.start)
    })
}

fn has_abap_memory_clause(src: &str, sig: &[RawToken], prep: &str) -> bool {
    sig.windows(2).any(|w| {
        w[0].text(src).eq_ignore_ascii_case(prep)
            && (w[1].text(src).eq_ignore_ascii_case("MEMORY")
                || w[1].text(src).eq_ignore_ascii_case("DATABASE"))
    }) || sig.windows(3).any(|w| {
        w[0].text(src).eq_ignore_ascii_case(prep)
            && w[1].text(src).eq_ignore_ascii_case("SHARED")
            && (w[2].text(src).eq_ignore_ascii_case("BUFFER")
                || w[2].text(src).eq_ignore_ascii_case("MEMORY"))
    })
}

fn classify_statement(src: &str, sig: &[RawToken]) -> SyntaxKind {
    let Some(first) = sig.first() else {
        return SyntaxKind::EmptyStmt;
    };
    let w0 = first.text(src).to_ascii_uppercase();
    let w1 = sig.get(1).map(|t| t.text(src).to_ascii_uppercase());
    let w2 = sig.get(2).map(|t| t.text(src).to_ascii_uppercase());

    // Inline declarations `DATA(lv) = ...` / `FINAL(lv) = ...` are assignments!
    if matches!(w0.as_str(), "DATA" | "FINAL")
        && sig.get(1).is_some_and(|t| t.kind == SyntaxKind::LParen)
        && has_top_level_assignment(src, sig)
    {
        return SyntaxKind::AssignmentStmt;
    }

    match w0.as_str() {
        "CLASS" => {
            if contains_word(src, sig, "DEFERRED") {
                SyntaxKind::ClassDeferredStmt
            } else if contains_word(src, sig, "FRIENDS")
                && sig.windows(2).any(|w| {
                    w[0].text(src).eq_ignore_ascii_case("LOCAL")
                        && w[1].text(src).eq_ignore_ascii_case("FRIENDS")
                })
            {
                SyntaxKind::ClassLocalFriendsStmt
            } else if contains_word(src, sig, "IMPLEMENTATION") {
                SyntaxKind::ClassImplementationStmt
            } else {
                SyntaxKind::ClassDefinitionStmt
            }
        }
        "ENDCLASS" => SyntaxKind::EndClassStmt,
        "INTERFACE" => {
            if contains_word(src, sig, "DEFERRED") {
                SyntaxKind::InterfaceDeferredStmt
            } else {
                SyntaxKind::InterfaceStmt
            }
        }
        "ENDINTERFACE" => SyntaxKind::EndInterfaceStmt,
        "PUBLIC" if w1.as_deref() == Some("SECTION") => SyntaxKind::PublicSectionStmt,
        "PROTECTED" if w1.as_deref() == Some("SECTION") => SyntaxKind::ProtectedSectionStmt,
        "PRIVATE" if w1.as_deref() == Some("SECTION") => SyntaxKind::PrivateSectionStmt,
        "INTERFACES" => SyntaxKind::InterfacesStmt,
        "ALIASES" => SyntaxKind::AliasesStmt,
        "TYPES" => SyntaxKind::TypesStmt,
        "DATA" => SyntaxKind::DataStmt,
        "CLASS-DATA" => SyntaxKind::ClassDataStmt,
        "CONSTANTS" => SyntaxKind::ConstantsStmt,
        "STATICS" => SyntaxKind::StaticsStmt,
        "FIELD-SYMBOLS" => SyntaxKind::FieldSymbolStmt,
        "METHODS" => SyntaxKind::MethodsStmt,
        "CLASS-METHODS" => SyntaxKind::ClassMethodsStmt,
        "EVENTS" => SyntaxKind::EventsStmt,
        "CLASS-EVENTS" => SyntaxKind::ClassEventsStmt,
        "METHOD" => SyntaxKind::MethodStmt,
        "ENDMETHOD" => SyntaxKind::EndMethodStmt,

        // Control flow
        "IF" => SyntaxKind::IfStmt,
        "ELSEIF" => SyntaxKind::ElseIfStmt,
        "ELSE" => SyntaxKind::ElseStmt,
        "ENDIF" => SyntaxKind::EndIfStmt,
        "CASE" => {
            if (w1.as_deref() == Some("TYPE") && w2.as_deref() == Some("OF"))
                || (w1.as_deref() == Some("DATA")
                    && w2.as_deref() == Some("TYPE")
                    && word_eq(src, sig.get(3), "OF"))
            {
                SyntaxKind::CaseTypeStmt
            } else {
                SyntaxKind::CaseStmt
            }
        }
        "WHEN" => {
            if w1.as_deref() == Some("OTHERS") {
                SyntaxKind::WhenOthersStmt
            } else {
                SyntaxKind::WhenStmt
            }
        }
        "ENDCASE" => SyntaxKind::EndCaseStmt,
        "DO" => SyntaxKind::DoStmt,
        "ENDDO" => SyntaxKind::EndDoStmt,
        "WHILE" => SyntaxKind::WhileStmt,
        "ENDWHILE" => SyntaxKind::EndWhileStmt,
        "LOOP" => SyntaxKind::LoopStmt,
        "ENDLOOP" => SyntaxKind::EndLoopStmt,
        "AT" if matches!(w1.as_deref(), Some("FIRST" | "LAST" | "NEW" | "END")) => {
            SyntaxKind::AtStmt
        }
        "ENDAT" => SyntaxKind::EndAtStmt,
        "TRY" => SyntaxKind::TryStmt,
        "CATCH" => SyntaxKind::CatchStmt,
        "CLEANUP" => SyntaxKind::CleanupStmt,
        "ENDTRY" => SyntaxKind::EndTryStmt,
        "CHECK" => SyntaxKind::CheckStmt,
        "EXIT" => SyntaxKind::ExitStmt,
        "CONTINUE" => SyntaxKind::ContinueStmt,
        "RETURN" => SyntaxKind::ReturnStmt,
        "RAISE" => {
            if w1.as_deref() == Some("EVENT") {
                SyntaxKind::RaiseEventStmt
            } else if w1.as_deref() == Some("ENTITY") && w2.as_deref() == Some("EVENT") {
                SyntaxKind::RaiseEntityEventStmt
            } else {
                SyntaxKind::RaiseExceptionStmt
            }
        }
        "RETRY" => SyntaxKind::RetryStmt,
        "RESUME" => SyntaxKind::ResumeStmt,
        "CONVERT" => SyntaxKind::ConvertStmt,
        "ASSERT" => SyntaxKind::AssertStmt,
        "BREAK-POINT" => SyntaxKind::BreakPointStmt,
        "BREAK" => SyntaxKind::BreakStmt,
        "TEST-SEAM" => SyntaxKind::TestSeamStmt,
        "END-TEST-SEAM" => SyntaxKind::EndTestSeamStmt,
        "TEST-INJECTION" => SyntaxKind::TestInjectionStmt,
        "END-TEST-INJECTION" => SyntaxKind::EndTestInjectionStmt,
        "LOG-POINT" => SyntaxKind::LogPointStmt,
        "MESSAGE" => SyntaxKind::MessageStmt,
        "WAIT" => SyntaxKind::WaitStmt,

        // OO, dynamic & memory
        "CALL" => match w1.as_deref() {
            Some("METHOD") => SyntaxKind::CallMethodStmt,
            Some("TRANSFORMATION") => SyntaxKind::CallTransformationStmt,
            Some("FUNCTION") => SyntaxKind::CallFunctionStmt,
            Some("SCREEN") => SyntaxKind::CallScreenStmt,
            Some("SELECTION-SCREEN") => SyntaxKind::CallSelectionScreenStmt,
            Some("TRANSACTION") => SyntaxKind::CallTransactionStmt,
            _ => SyntaxKind::CallStmt,
        },
        "CREATE" => match w1.as_deref() {
            Some("DATA") => SyntaxKind::CreateDataStmt,
            _ => SyntaxKind::CreateObjectStmt,
        },
        "GET" if w1.as_deref() == Some("REFERENCE") => SyntaxKind::GetReferenceStmt,
        "GET" if w1.as_deref() == Some("TIME") => SyntaxKind::GetTimeStampStmt,
        "GET" if w1.as_deref() == Some("PERMISSIONS") => SyntaxKind::GetPermissionsStmt,
        "GET" if w1.as_deref() == Some("BIT") => SyntaxKind::GetBitStmt,
        "ASSIGN" => SyntaxKind::AssignStmt,
        "UNASSIGN" => SyntaxKind::UnassignStmt,
        "CLEAR" => SyntaxKind::ClearStmt,
        "FREE" => SyntaxKind::FreeStmt,
        "REFRESH" => SyntaxKind::RefreshStmt,

        // Internal tables & strings
        "APPEND" => SyntaxKind::AppendStmt,
        "READ" => match w1.as_deref() {
            Some("ENTITIES" | "ENTITY") => SyntaxKind::ReadEntitiesStmt,
            Some("DATASET") => SyntaxKind::ReadDatasetStmt,
            Some("REPORT") => SyntaxKind::ReadReportStmt,
            _ => SyntaxKind::ReadTableStmt,
        },
        "SORT" => SyntaxKind::SortStmt,
        "COLLECT" => SyntaxKind::CollectStmt,
        "FIND" => SyntaxKind::FindStmt,
        "REPLACE" => SyntaxKind::ReplaceStmt,
        "SPLIT" => SyntaxKind::SplitStmt,
        "CONCATENATE" => SyntaxKind::ConcatenateStmt,
        "CONDENSE" => SyntaxKind::CondenseStmt,
        "SHIFT" => SyntaxKind::ShiftStmt,
        "TRANSLATE" => SyntaxKind::TranslateStmt,

        // ABAP SQL, DML & RAP EML
        "SELECT" => SyntaxKind::SelectStmt,
        "ENDSELECT" => SyntaxKind::EndSelectStmt,
        "WITH" => SyntaxKind::WithStmt,
        "ENDWITH" => SyntaxKind::EndWithStmt,
        "OPEN" if w1.as_deref() == Some("CURSOR") => SyntaxKind::OpenCursorStmt,
        "FETCH"
            if (w1.as_deref() == Some("NEXT") && w2.as_deref() == Some("CURSOR"))
                || w1.as_deref() == Some("CURSOR") =>
        {
            SyntaxKind::FetchCursorStmt
        }
        "CLOSE" if w1.as_deref() == Some("CURSOR") => SyntaxKind::CloseCursorStmt,
        "INSERT" => classify_insert(src, sig),
        "UPDATE" => SyntaxKind::UpdateDatabaseStmt,
        "MODIFY" => classify_modify(src, sig),
        "DELETE" => classify_delete(src, sig),
        "COMMIT" if matches!(w1.as_deref(), Some("ENTITIES" | "ENTITY")) => {
            SyntaxKind::CommitEntitiesStmt
        }
        "COMMIT" if w1.as_deref() == Some("WORK") => SyntaxKind::CommitWorkStmt,
        "ROLLBACK" if matches!(w1.as_deref(), Some("ENTITIES" | "ENTITY")) => {
            SyntaxKind::RollbackEntitiesStmt
        }
        "ROLLBACK" if w1.as_deref() == Some("WORK") => SyntaxKind::RollbackWorkStmt,

        // Classic R/3 statements (detected for ABAP Cloud Gatekeeper)
        "WRITE" => SyntaxKind::WriteStmt,
        "ULINE" => SyntaxKind::UlineStmt,
        "SKIP" => SyntaxKind::SkipStmt,
        "FORMAT" => SyntaxKind::FormatStmt,
        "NEW-LINE" => SyntaxKind::NewLineStmt,
        "NEW-PAGE" => SyntaxKind::NewPageStmt,
        "REPORT" => SyntaxKind::ReportStmt,
        "PROGRAM" => SyntaxKind::ProgramStmt,
        "FORM" => SyntaxKind::FormStmt,
        "ENDFORM" => SyntaxKind::EndFormStmt,
        "PERFORM" => SyntaxKind::PerformStmt,
        "TABLES" => SyntaxKind::TablesStmt,
        "NODES" => SyntaxKind::NodesStmt,
        "PARAMETERS" | "PARAMETER" => SyntaxKind::ParametersStmt,
        "SELECT-OPTIONS" => SyntaxKind::SelectOptionsStmt,
        "SELECTION-SCREEN" => SyntaxKind::SelectionScreenStmt,
        "SET" => match w1.as_deref() {
            Some("HANDLER") => SyntaxKind::SetHandlerStmt,
            Some("LOCKS") => SyntaxKind::SetLocksStmt,
            Some("BIT") => SyntaxKind::SetBitStmt,
            Some("SCREEN") => SyntaxKind::SetScreenStmt,
            Some("PF-STATUS") => SyntaxKind::SetPfStatusStmt,
            Some("TITLEBAR") => SyntaxKind::SetTitlebarStmt,
            _ => SyntaxKind::UnknownStmt,
        },
        "MOVE" => SyntaxKind::MoveStmt,
        "MOVE-CORRESPONDING" => SyntaxKind::MoveCorrespondingStmt,
        "COMPUTE" => SyntaxKind::ComputeStmt,
        "ADD" => SyntaxKind::AddStmt,
        "SUBTRACT" => SyntaxKind::SubtractStmt,
        "MULTIPLY" => SyntaxKind::MultiplyStmt,
        "DIVIDE" => SyntaxKind::DivideStmt,
        "DEFINE" => SyntaxKind::DefineStmt,
        "END-OF-DEFINITION" => SyntaxKind::EndOfDefinitionStmt,
        "EXEC" if w1.as_deref() == Some("SQL") => SyntaxKind::ExecSqlStmt,
        "ENDEXEC" => SyntaxKind::EndExecStmt,
        "SUBMIT"
            if sig.len() >= 2
                && !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig) =>
        {
            SyntaxKind::SubmitStmt
        }
        "LEAVE"
            if matches!(
                w1.as_deref(),
                Some("PROGRAM" | "LIST-PROCESSING" | "SCREEN")
            ) || (w1.as_deref() == Some("TO")
                && matches!(
                    w2.as_deref(),
                    Some("TRANSACTION" | "LIST-PROCESSING" | "SCREEN")
                )) =>
        {
            SyntaxKind::LeaveStmt
        }
        "OPEN" if w1.as_deref() == Some("DATASET") => SyntaxKind::OpenDatasetStmt,
        "CLOSE" if w1.as_deref() == Some("DATASET") => SyntaxKind::CloseDatasetStmt,
        "TRANSFER"
            if !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig)
                && contains_word(src, sig, "TO") =>
        {
            SyntaxKind::TransferStmt
        }
        "EXPORT"
            if !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig)
                && has_abap_memory_clause(src, sig, "TO") =>
        {
            SyntaxKind::ExportStmt
        }
        "IMPORT"
            if !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig)
                && has_abap_memory_clause(src, sig, "FROM") =>
        {
            SyntaxKind::ImportStmt
        }
        "FIELD-GROUPS" => SyntaxKind::FieldGroupsStmt,
        "EXTRACT"
            if sig.len() >= 2
                && !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig) =>
        {
            SyntaxKind::ExtractStmt
        }
        "ON" if w1.as_deref() == Some("CHANGE") && w2.as_deref() == Some("OF") => {
            SyntaxKind::OnChangeOfStmt
        }
        "ENDON" => SyntaxKind::EndOnStmt,
        "RANGES"
            if sig.len() >= 2
                && !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig) =>
        {
            SyntaxKind::RangesStmt
        }
        "SEARCH"
            if sig.len() >= 2
                && !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig) =>
        {
            SyntaxKind::SearchStmt
        }
        "OVERLAY"
            if sig.len() >= 2
                && !is_assignment_lhs_start(src, sig)
                && !is_call_or_member_start(first, sig) =>
        {
            SyntaxKind::OverlayStmt
        }
        "GENERATE"
            if (w1.as_deref() == Some("SUBROUTINE") && w2.as_deref() == Some("POOL"))
                || w1.as_deref() == Some("REPORT") =>
        {
            SyntaxKind::GenerateSubroutinePoolStmt
        }
        "SYSTEM-CALL" => SyntaxKind::SystemCallStmt,

        _ => {
            if has_top_level_assignment(src, sig) {
                SyntaxKind::AssignmentStmt
            } else if looks_like_functional_call(sig) {
                SyntaxKind::CallStmt
            } else {
                SyntaxKind::UnknownStmt
            }
        }
    }
}

fn classify_insert(src: &str, sig: &[RawToken]) -> SyntaxKind {
    // Classic dynamic report generation: `INSERT REPORT <prog> FROM <itab>.`
    if word_eq(src, sig.get(1), "REPORT") {
        return SyntaxKind::InsertReportStmt;
    }
    // Database INSERT forms:
    // - `INSERT INTO <dbtab> VALUES ...`
    // - `INSERT <dbtab> FROM [TABLE] ...`
    // Internal table INSERT forms:
    // - `INSERT <wa> INTO [TABLE] <itab> ...`
    // - `INSERT LINES OF ... INTO ...`
    // - `INSERT INITIAL LINE INTO ...`
    if word_eq(src, sig.get(1), "INTO") {
        return SyntaxKind::InsertDatabaseStmt;
    }
    if word_eq(src, sig.get(1), "LINES")
        || word_eq(src, sig.get(1), "INITIAL")
        || word_eq(src, sig.get(1), "VALUE")
    {
        return SyntaxKind::InsertInternalStmt;
    }
    // Check whether `FROM` appears before `INTO` at top level
    for t in sig.iter().skip(2) {
        if t.text(src).eq_ignore_ascii_case("FROM") {
            return SyntaxKind::InsertDatabaseStmt;
        }
        if t.text(src).eq_ignore_ascii_case("INTO") {
            return SyntaxKind::InsertInternalStmt;
        }
    }
    SyntaxKind::InsertInternalStmt
}

fn classify_modify(src: &str, sig: &[RawToken]) -> SyntaxKind {
    if matches!(
        sig.get(1)
            .map(|t| t.text(src).to_ascii_uppercase())
            .as_deref(),
        Some("ENTITIES" | "ENTITY" | "AUGMENTING")
    ) {
        return SyntaxKind::ModifyEntitiesStmt;
    }
    if word_eq(src, sig.get(1), "TABLE") {
        return SyntaxKind::ModifyInternalStmt;
    }
    // `MODIFY <itab> FROM ... INDEX / TRANSPORTING / WHERE` -> internal table
    if contains_word(src, sig, "INDEX")
        || contains_word(src, sig, "TRANSPORTING")
        || contains_word(src, sig, "WHERE")
    {
        return SyntaxKind::ModifyInternalStmt;
    }
    // `MODIFY <dbtab> FROM [TABLE] ...` -> database DML
    if contains_word(src, sig, "FROM") {
        return SyntaxKind::ModifyDatabaseStmt;
    }
    SyntaxKind::ModifyInternalStmt
}

fn classify_delete(src: &str, sig: &[RawToken]) -> SyntaxKind {
    // Classic dataset deletion: `DELETE DATASET <dsn>.`
    if word_eq(src, sig.get(1), "DATASET") {
        return SyntaxKind::DeleteDatasetStmt;
    }
    // `DELETE FROM <dbtab> [WHERE ...]` -> database DML
    if word_eq(src, sig.get(1), "FROM") {
        return SyntaxKind::DeleteDatabaseStmt;
    }
    // `DELETE ADJACENT DUPLICATES ...`, `DELETE DUPLICATES ...`, `DELETE TABLE <itab> ...` -> internal table
    if word_eq(src, sig.get(1), "ADJACENT")
        || word_eq(src, sig.get(1), "DUPLICATES")
        || word_eq(src, sig.get(1), "TABLE")
    {
        return SyntaxKind::DeleteInternalStmt;
    }
    // `DELETE <itab> INDEX ...` or `DELETE <itab> WHERE ...` or `DELETE <itab> FROM <n> [TO <m>]` -> internal table
    if contains_word(src, sig, "INDEX")
        || contains_word(src, sig, "WHERE")
        || contains_word(src, sig, "TO")
    {
        return SyntaxKind::DeleteInternalStmt;
    }
    // `DELETE <itab> FROM <numeric_literal_or_paren>` -> internal table range delete
    if let Some(from_idx) = sig
        .iter()
        .position(|t| t.text(src).eq_ignore_ascii_case("FROM"))
        && let Some(next_tok) = sig.get(from_idx + 1)
        && matches!(
            next_tok.kind,
            SyntaxKind::Number | SyntaxKind::LParen | SyntaxKind::Dash
        )
    {
        return SyntaxKind::DeleteInternalStmt;
    }
    // `DELETE <dbtab> FROM [TABLE] <src>` -> database DML
    if contains_word(src, sig, "FROM") {
        return SyntaxKind::DeleteDatabaseStmt;
    }
    SyntaxKind::DeleteInternalStmt
}

fn looks_like_functional_call(sig: &[RawToken]) -> bool {
    sig.iter().any(|t| t.kind == SyntaxKind::LParen)
}

/// Checks whether a `SELECT` or `WITH` statement opens a `SELECT ... ENDSELECT` / `WITH ... ENDWITH` block.
fn opens_sql_loop_block(
    src: &str,
    units: &[ParsedUnit],
    idx: usize,
    closer_kind: SyntaxKind,
) -> bool {
    let ParsedUnit::Single { tokens, sig, .. } = &units[idx] else {
        return false;
    };
    let sig_toks: Vec<RawToken> = sig.iter().map(|&i| tokens[i]).collect();

    // `SELECT SINGLE ...` and `INTO [CORRESPONDING FIELDS OF] TABLE ...` / `APPENDING ... TABLE`
    // do not loop unless `PACKAGE SIZE` is specified (`SELECT ... INTO TABLE @lt PACKAGE SIZE n ... ENDSELECT.`).
    if contains_word(src, &sig_toks, "SINGLE") {
        return false;
    }
    let has_package_size = sig_toks.windows(2).any(|w| {
        w[0].text(src).eq_ignore_ascii_case("PACKAGE")
            && w[1].text(src).eq_ignore_ascii_case("SIZE")
    });
    let has_into_table = sig_toks.windows(2).any(|w| {
        (w[0].text(src).eq_ignore_ascii_case("INTO")
            || w[0].text(src).eq_ignore_ascii_case("APPENDING"))
            && w[1].text(src).eq_ignore_ascii_case("TABLE")
    }) || sig_toks.windows(4).any(|w| {
        w[0].text(src).eq_ignore_ascii_case("CORRESPONDING")
            && w[1].text(src).eq_ignore_ascii_case("FIELDS")
            && w[2].text(src).eq_ignore_ascii_case("OF")
            && w[3].text(src).eq_ignore_ascii_case("TABLE")
    });
    if has_into_table && !has_package_size {
        return false;
    }

    // Confirm a matching `ENDSELECT` / `ENDWITH` appears later in the same enclosing method/file
    let mut depth = 0i32;
    for u in &units[idx + 1..] {
        if let ParsedUnit::Single { kind, .. } = u {
            if *kind == closer_kind {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            } else if matches!(
                kind,
                SyntaxKind::EndMethodStmt | SyntaxKind::EndClassStmt | SyntaxKind::EndInterfaceStmt
            ) {
                return false;
            } else if (*kind == SyntaxKind::SelectStmt && closer_kind == SyntaxKind::EndSelectStmt)
                || (*kind == SyntaxKind::WithStmt && closer_kind == SyntaxKind::EndWithStmt)
            {
                // Conservative: only count nested looping selects if another ENDSELECT follows
                depth += 0;
            }
        }
    }
    false
}

/// What enclosing block (if any) we are currently emitting statements inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopContext {
    ClassDef,
    ClassImpl,
    Interface,
    Method,
    If,
    Case,
    Do,
    While,
    Loop,
    At,
    Try,
    Select,
    With,
    TestSeam,
    TestInjection,
}

fn is_stop_for(kind: SyntaxKind, ctx: StopContext) -> bool {
    match ctx {
        StopContext::ClassDef | StopContext::ClassImpl => kind == SyntaxKind::EndClassStmt,
        StopContext::Interface => kind == SyntaxKind::EndInterfaceStmt,
        StopContext::Method => kind == SyntaxKind::EndMethodStmt,
        StopContext::If => matches!(
            kind,
            SyntaxKind::ElseIfStmt | SyntaxKind::ElseStmt | SyntaxKind::EndIfStmt
        ),
        StopContext::Case => matches!(
            kind,
            SyntaxKind::WhenStmt | SyntaxKind::WhenOthersStmt | SyntaxKind::EndCaseStmt
        ),
        StopContext::Do => kind == SyntaxKind::EndDoStmt,
        StopContext::While => kind == SyntaxKind::EndWhileStmt,
        StopContext::Loop => kind == SyntaxKind::EndLoopStmt,
        StopContext::At => kind == SyntaxKind::EndAtStmt,
        StopContext::Try => matches!(
            kind,
            SyntaxKind::CatchStmt | SyntaxKind::CleanupStmt | SyntaxKind::EndTryStmt
        ),
        StopContext::Select => kind == SyntaxKind::EndSelectStmt,
        StopContext::With => kind == SyntaxKind::EndWithStmt,
        StopContext::TestSeam => kind == SyntaxKind::EndTestSeamStmt,
        StopContext::TestInjection => kind == SyntaxKind::EndTestInjectionStmt,
    }
}

fn emit_sequence(
    src: &str,
    units: &[ParsedUnit],
    idx: &mut usize,
    stop: Option<StopContext>,
    builder: &mut GreenNodeBuilder<'static>,
    errors: &mut Vec<SyntaxError>,
) {
    while *idx < units.len() {
        let cur_kind = match &units[*idx] {
            ParsedUnit::Single { kind, .. } => *kind,
            ParsedUnit::Chain { .. } => SyntaxKind::ChainStmt,
        };

        if let Some(ctx) = stop
            && is_stop_for(cur_kind, ctx)
        {
            return;
        }

        match cur_kind {
            SyntaxKind::ClassDefinitionStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::ClassDefinitionBlock,
                StopContext::ClassDef,
                SyntaxKind::EndClassStmt,
                "ENDCLASS",
                builder,
                errors,
            ),
            SyntaxKind::ClassImplementationStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::ClassImplementationBlock,
                StopContext::ClassImpl,
                SyntaxKind::EndClassStmt,
                "ENDCLASS",
                builder,
                errors,
            ),
            SyntaxKind::InterfaceStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::InterfaceBlock,
                StopContext::Interface,
                SyntaxKind::EndInterfaceStmt,
                "ENDINTERFACE",
                builder,
                errors,
            ),
            SyntaxKind::MethodStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::MethodBlock,
                StopContext::Method,
                SyntaxKind::EndMethodStmt,
                "ENDMETHOD",
                builder,
                errors,
            ),
            SyntaxKind::DoStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::DoBlock,
                StopContext::Do,
                SyntaxKind::EndDoStmt,
                "ENDDO",
                builder,
                errors,
            ),
            SyntaxKind::WhileStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::WhileBlock,
                StopContext::While,
                SyntaxKind::EndWhileStmt,
                "ENDWHILE",
                builder,
                errors,
            ),
            SyntaxKind::LoopStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::LoopBlock,
                StopContext::Loop,
                SyntaxKind::EndLoopStmt,
                "ENDLOOP",
                builder,
                errors,
            ),
            SyntaxKind::AtStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::AtBlock,
                StopContext::At,
                SyntaxKind::EndAtStmt,
                "ENDAT",
                builder,
                errors,
            ),
            SyntaxKind::TestSeamStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::TestSeamBlock,
                StopContext::TestSeam,
                SyntaxKind::EndTestSeamStmt,
                "END-TEST-SEAM",
                builder,
                errors,
            ),
            SyntaxKind::TestInjectionStmt => emit_simple_block(
                src,
                units,
                idx,
                SyntaxKind::TestInjectionBlock,
                StopContext::TestInjection,
                SyntaxKind::EndTestInjectionStmt,
                "END-TEST-INJECTION",
                builder,
                errors,
            ),
            SyntaxKind::IfStmt => emit_if_block(src, units, idx, builder, errors),
            SyntaxKind::CaseStmt | SyntaxKind::CaseTypeStmt => {
                emit_case_block(src, units, idx, builder, errors)
            }
            SyntaxKind::TryStmt => emit_try_block(src, units, idx, builder, errors),
            SyntaxKind::SelectStmt
                if opens_sql_loop_block(src, units, *idx, SyntaxKind::EndSelectStmt) =>
            {
                emit_simple_block(
                    src,
                    units,
                    idx,
                    SyntaxKind::SelectBlock,
                    StopContext::Select,
                    SyntaxKind::EndSelectStmt,
                    "ENDSELECT",
                    builder,
                    errors,
                )
            }
            SyntaxKind::WithStmt
                if opens_sql_loop_block(src, units, *idx, SyntaxKind::EndWithStmt) =>
            {
                emit_simple_block(
                    src,
                    units,
                    idx,
                    SyntaxKind::WithBlock,
                    StopContext::With,
                    SyntaxKind::EndWithStmt,
                    "ENDWITH",
                    builder,
                    errors,
                )
            }
            SyntaxKind::EndClassStmt
            | SyntaxKind::EndInterfaceStmt
            | SyntaxKind::EndMethodStmt
            | SyntaxKind::EndIfStmt
            | SyntaxKind::EndCaseStmt
            | SyntaxKind::EndDoStmt
            | SyntaxKind::EndWhileStmt
            | SyntaxKind::EndLoopStmt
            | SyntaxKind::EndAtStmt
            | SyntaxKind::EndTryStmt
            | SyntaxKind::EndSelectStmt
            | SyntaxKind::EndWithStmt
            | SyntaxKind::EndTestSeamStmt
            | SyntaxKind::EndTestInjectionStmt
            | SyntaxKind::ElseIfStmt
            | SyntaxKind::ElseStmt
            | SyntaxKind::WhenStmt
            | SyntaxKind::WhenOthersStmt
            | SyntaxKind::CatchStmt
            | SyntaxKind::CleanupStmt => {
                let span = unit_span(&units[*idx]);
                errors.push(SyntaxError::new(
                    format!("unexpected block keyword (`{cur_kind:?}`) without matching opener"),
                    span,
                ));
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
            }
            _ => {
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_simple_block(
    src: &str,
    units: &[ParsedUnit],
    idx: &mut usize,
    block_kind: SyntaxKind,
    stop: StopContext,
    closer_kind: SyntaxKind,
    closer_label: &str,
    builder: &mut GreenNodeBuilder<'static>,
    errors: &mut Vec<SyntaxError>,
) {
    let opener_span = unit_span(&units[*idx]);
    builder.start_node(block_kind.into());
    emit_unit(src, &units[*idx], builder);
    *idx += 1;

    builder.start_node(SyntaxKind::Body.into());
    emit_sequence(src, units, idx, Some(stop), builder, errors);
    builder.finish_node();

    if *idx < units.len()
        && matches!(&units[*idx], ParsedUnit::Single { kind, .. } if *kind == closer_kind)
    {
        emit_unit(src, &units[*idx], builder);
        *idx += 1;
    } else {
        errors.push(SyntaxError::new(
            format!("unclosed block: expected `{closer_label}.`"),
            opener_span,
        ));
    }
    builder.finish_node();
}

fn emit_if_block(
    src: &str,
    units: &[ParsedUnit],
    idx: &mut usize,
    builder: &mut GreenNodeBuilder<'static>,
    errors: &mut Vec<SyntaxError>,
) {
    let opener_span = unit_span(&units[*idx]);
    builder.start_node(SyntaxKind::IfBlock.into());
    emit_unit(src, &units[*idx], builder);
    *idx += 1;

    builder.start_node(SyntaxKind::Body.into());
    emit_sequence(src, units, idx, Some(StopContext::If), builder, errors);
    builder.finish_node();

    while *idx < units.len() {
        let k = match &units[*idx] {
            ParsedUnit::Single { kind, .. } => *kind,
            _ => break,
        };
        match k {
            SyntaxKind::ElseIfStmt => {
                builder.start_node(SyntaxKind::ElseIfClause.into());
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.start_node(SyntaxKind::Body.into());
                emit_sequence(src, units, idx, Some(StopContext::If), builder, errors);
                builder.finish_node();
                builder.finish_node();
            }
            SyntaxKind::ElseStmt => {
                builder.start_node(SyntaxKind::ElseClause.into());
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.start_node(SyntaxKind::Body.into());
                emit_sequence(src, units, idx, Some(StopContext::If), builder, errors);
                builder.finish_node();
                builder.finish_node();
            }
            SyntaxKind::EndIfStmt => {
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.finish_node();
                return;
            }
            _ => break,
        }
    }

    errors.push(SyntaxError::new(
        "unclosed `IF` block: expected `ENDIF.`",
        opener_span,
    ));
    builder.finish_node();
}

fn emit_case_block(
    src: &str,
    units: &[ParsedUnit],
    idx: &mut usize,
    builder: &mut GreenNodeBuilder<'static>,
    errors: &mut Vec<SyntaxError>,
) {
    let opener_span = unit_span(&units[*idx]);
    builder.start_node(SyntaxKind::CaseBlock.into());
    emit_unit(src, &units[*idx], builder);
    *idx += 1;

    // Any trivia/statements before first WHEN
    builder.start_node(SyntaxKind::Body.into());
    emit_sequence(src, units, idx, Some(StopContext::Case), builder, errors);
    builder.finish_node();

    while *idx < units.len() {
        let k = match &units[*idx] {
            ParsedUnit::Single { kind, .. } => *kind,
            _ => break,
        };
        match k {
            SyntaxKind::WhenStmt | SyntaxKind::WhenOthersStmt => {
                builder.start_node(SyntaxKind::WhenClause.into());
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.start_node(SyntaxKind::Body.into());
                emit_sequence(src, units, idx, Some(StopContext::Case), builder, errors);
                builder.finish_node();
                builder.finish_node();
            }
            SyntaxKind::EndCaseStmt => {
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.finish_node();
                return;
            }
            _ => break,
        }
    }

    errors.push(SyntaxError::new(
        "unclosed `CASE` block: expected `ENDCASE.`",
        opener_span,
    ));
    builder.finish_node();
}

fn emit_try_block(
    src: &str,
    units: &[ParsedUnit],
    idx: &mut usize,
    builder: &mut GreenNodeBuilder<'static>,
    errors: &mut Vec<SyntaxError>,
) {
    let opener_span = unit_span(&units[*idx]);
    builder.start_node(SyntaxKind::TryBlock.into());
    emit_unit(src, &units[*idx], builder);
    *idx += 1;

    builder.start_node(SyntaxKind::Body.into());
    emit_sequence(src, units, idx, Some(StopContext::Try), builder, errors);
    builder.finish_node();

    while *idx < units.len() {
        let k = match &units[*idx] {
            ParsedUnit::Single { kind, .. } => *kind,
            _ => break,
        };
        match k {
            SyntaxKind::CatchStmt => {
                builder.start_node(SyntaxKind::CatchClause.into());
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.start_node(SyntaxKind::Body.into());
                emit_sequence(src, units, idx, Some(StopContext::Try), builder, errors);
                builder.finish_node();
                builder.finish_node();
            }
            SyntaxKind::CleanupStmt => {
                builder.start_node(SyntaxKind::CleanupClause.into());
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.start_node(SyntaxKind::Body.into());
                emit_sequence(src, units, idx, Some(StopContext::Try), builder, errors);
                builder.finish_node();
                builder.finish_node();
            }
            SyntaxKind::EndTryStmt => {
                emit_unit(src, &units[*idx], builder);
                *idx += 1;
                builder.finish_node();
                return;
            }
            _ => break,
        }
    }

    errors.push(SyntaxError::new(
        "unclosed `TRY` block: expected `ENDTRY.`",
        opener_span,
    ));
    builder.finish_node();
}

fn unit_span(u: &ParsedUnit) -> Span {
    let toks = match u {
        ParsedUnit::Single { tokens, .. } | ParsedUnit::Chain { tokens, .. } => tokens,
    };
    let first = toks
        .iter()
        .find(|t| !t.kind.is_trivia())
        .or_else(|| toks.first());
    let last = toks.last();
    match (first, last) {
        (Some(f), Some(l)) => Span::new(f.start, l.end),
        _ => Span::new(0, 0),
    }
}

fn emit_unit(src: &str, unit: &ParsedUnit, builder: &mut GreenNodeBuilder<'static>) {
    match unit {
        ParsedUnit::Single { kind, tokens, .. } => {
            // Pure trailing trivia with no period -> emit directly into parent without wrapping EmptyStmt
            if *kind == SyntaxKind::EmptyStmt
                && !tokens.iter().any(|t| t.kind == SyntaxKind::Period)
            {
                for &t in tokens {
                    builder.token(t.kind.into(), t.text(src));
                }
                return;
            }
            builder.start_node((*kind).into());
            emit_classified_tokens(src, *kind, tokens, true, builder);
            builder.finish_node();
        }
        ParsedUnit::Chain {
            tokens,
            colon_idx,
            parts,
        } => {
            builder.start_node(SyntaxKind::ChainStmt.into());
            // Prefix before `:`
            let first_kind = parts
                .first()
                .map_or(SyntaxKind::UnknownStmt, |(_, _, k)| *k);
            emit_classified_tokens(src, first_kind, &tokens[..*colon_idx], true, builder);
            // Colon
            let ctok = tokens[*colon_idx];
            builder.token(ctok.kind.into(), ctok.text(src));
            // Parts separated by commas
            let mut cursor = *colon_idx + 1;
            for &(p_start, p_end, p_kind) in parts {
                while cursor < p_start {
                    let t = tokens[cursor];
                    builder.token(t.kind.into(), t.text(src));
                    cursor += 1;
                }
                builder.start_node(p_kind.into());
                emit_classified_tokens(src, p_kind, &tokens[p_start..p_end], false, builder);
                builder.finish_node();
                cursor = p_end;
            }
            // Trailing period / trivia
            while cursor < tokens.len() {
                let t = tokens[cursor];
                builder.token(t.kind.into(), t.text(src));
                cursor += 1;
            }
            builder.finish_node();
        }
    }
}

/// Emits statement tokens while tagging contextual `SyntaxKind::Keyword` vs `SyntaxKind::Ident`
/// and wrapping declaration names / type names so both Pretty Printer (`format.rs`) and
/// semantic highlighting (`intel.rs`) get accurate, lossless CST roles.
fn emit_classified_tokens(
    src: &str,
    stmt_kind: SyntaxKind,
    tokens: &[RawToken],
    is_stmt_start: bool,
    builder: &mut GreenNodeBuilder<'static>,
) {
    // Collect indices of non-trivia tokens (excluding Period)
    let sig_indices: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| !t.kind.is_trivia() && t.kind != SyntaxKind::Period)
        .map(|(i, _)| i)
        .collect();

    // Determine per-significant-token role (`Keyword`, `Ident`, or wrapped `Name` / `TypeName`)
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Role {
        Keep,
        Keyword,
        Ident,
        WrapName,
        WrapTypeName,
    }

    let mut roles = vec![Role::Keep; tokens.len()];
    let mut expect_type_next = false;
    let mut expect_name_next = false;
    let mut expect_var_ident_next = false;
    let mut after_constructor_kw = false;
    let mut paren_depth: i32 = 0;

    for (sig_pos, &ti) in sig_indices.iter().enumerate() {
        let tok = tokens[ti];
        if tok.kind != SyntaxKind::Word {
            if tok.kind == SyntaxKind::LParen {
                paren_depth += 1;
                after_constructor_kw = false;
            } else if tok.kind == SyntaxKind::RParen {
                paren_depth = (paren_depth - 1).max(0);
            }
            if !matches!(tok.kind, SyntaxKind::Dash | SyntaxKind::Selector) {
                expect_name_next = false;
                expect_var_ident_next = false;
            }
            continue;
        }

        let up = tok.text(src).to_ascii_uppercase();
        let prev_tok = sig_pos.checked_sub(1).map(|p| tokens[sig_indices[p]]);
        let next_tok = sig_indices.get(sig_pos + 1).map(|&ni| tokens[ni]);

        // Glued after `-`, `->`, `=>`, `~`: always a member/field identifier, never a keyword!
        let glued_after_selector = prev_tok.is_some_and(|p| {
            matches!(p.kind, SyntaxKind::Dash | SyntaxKind::Selector) && p.end == tok.start
        });
        if glued_after_selector {
            roles[ti] = Role::Ident;
            expect_type_next = false;
            expect_name_next = false;
            expect_var_ident_next = false;
            continue;
        }

        // Glued before `(` with no whitespace (`foo(`): method/function call unless inline/constructor keyword!
        let glued_before_lparen =
            next_tok.is_some_and(|n| n.kind == SyntaxKind::LParen && tok.end == n.start);
        if glued_before_lparen {
            if matches!(
                up.as_str(),
                "DATA" | "FINAL" | "FIELD-SYMBOL" | "VALUE" | "REFERENCE" | "RESUMABLE"
            ) {
                roles[ti] = Role::Keyword;
            } else {
                roles[ti] = Role::Ident;
            }
            expect_type_next = false;
            expect_name_next = false;
            expect_var_ident_next = false;
            continue;
        }

        // First token of a keyword-led statement is always a Keyword!
        if is_stmt_start
            && sig_pos == 0
            && !matches!(
                stmt_kind,
                SyntaxKind::AssignmentStmt | SyntaxKind::CallStmt | SyntaxKind::UnknownStmt
            )
        {
            roles[ti] = Role::Keyword;
            if matches!(
                stmt_kind,
                SyntaxKind::ClassDefinitionStmt
                    | SyntaxKind::ClassImplementationStmt
                    | SyntaxKind::ClassDeferredStmt
                    | SyntaxKind::ClassLocalFriendsStmt
                    | SyntaxKind::InterfaceStmt
                    | SyntaxKind::InterfaceDeferredStmt
                    | SyntaxKind::MethodStmt
                    | SyntaxKind::MethodsStmt
                    | SyntaxKind::ClassMethodsStmt
            ) {
                expect_name_next = true;
            } else if matches!(
                stmt_kind,
                SyntaxKind::DataStmt
                    | SyntaxKind::ClassDataStmt
                    | SyntaxKind::ConstantsStmt
                    | SyntaxKind::TypesStmt
                    | SyntaxKind::StaticsStmt
            ) {
                expect_var_ident_next = true;
            }
            continue;
        }

        // First token of a chain part in declaration statements (`DATA: a TYPE i, b TYPE string.`)
        if !is_stmt_start
            && sig_pos == 0
            && matches!(
                stmt_kind,
                SyntaxKind::MethodsStmt | SyntaxKind::ClassMethodsStmt | SyntaxKind::InterfacesStmt
            )
            && !matches!(up.as_str(), "BEGIN" | "END" | "INCLUDE")
        {
            roles[ti] = Role::WrapName;
            continue;
        }
        if !is_stmt_start
            && sig_pos == 0
            && matches!(
                stmt_kind,
                SyntaxKind::DataStmt
                    | SyntaxKind::ClassDataStmt
                    | SyntaxKind::ConstantsStmt
                    | SyntaxKind::TypesStmt
                    | SyntaxKind::StaticsStmt
            )
            && !matches!(up.as_str(), "BEGIN" | "END" | "INCLUDE")
        {
            roles[ti] = Role::Ident;
            continue;
        }

        if after_constructor_kw {
            after_constructor_kw = false;
            roles[ti] = Role::WrapTypeName;
            continue;
        }

        if expect_type_next {
            expect_type_next = false;
            if matches!(
                up.as_str(),
                "STANDARD"
                    | "SORTED"
                    | "HASHED"
                    | "ANY"
                    | "INDEX"
                    | "TABLE"
                    | "REF"
                    | "RANGE"
                    | "LINE"
                    | "STRUCTURE"
                    | "REQUEST"
                    | "RESPONSE"
            ) {
                roles[ti] = Role::Keyword;
                if matches!(up.as_str(), "OF" | "TO") {
                    expect_type_next = true;
                }
                continue;
            }
            roles[ti] = Role::WrapTypeName;
            continue;
        }

        if expect_name_next {
            expect_name_next = false;
            if matches!(up.as_str(), "BEGIN" | "END" | "INCLUDE") {
                roles[ti] = Role::Keyword;
                continue;
            }
            roles[ti] = Role::WrapName;
            continue;
        }

        if expect_var_ident_next {
            expect_var_ident_next = false;
            if matches!(up.as_str(), "BEGIN" | "END" | "INCLUDE") {
                roles[ti] = Role::Keyword;
                continue;
            }
            roles[ti] = Role::Ident;
            continue;
        }

        // Constructor expression keywords followed by type or `#` (`VALUE #(`, `NEW zcl_foo(`, `CONV string(`)
        if matches!(
            up.as_str(),
            "VALUE"
                | "NEW"
                | "CONV"
                | "COND"
                | "SWITCH"
                | "REDUCE"
                | "FILTER"
                | "CORRESPONDING"
                | "CAST"
                | "EXACT"
        ) && next_tok.is_some_and(|n| {
            n.text(src) == "#"
                || (n.kind == SyntaxKind::Word
                    && !n.text(src).eq_ignore_ascii_case("IS")
                    && sig_indices
                        .get(sig_pos + 2)
                        .is_some_and(|&i2| tokens[i2].kind == SyntaxKind::LParen))
        }) {
            roles[ti] = Role::Keyword;
            if next_tok.is_some_and(|n| n.kind == SyntaxKind::Word) {
                after_constructor_kw = true;
            }
            continue;
        }

        // Words like `data`, `result`, `key` inside expressions / `IF data IS NOT INITIAL` / `out->write( data )`
        // are variable identifiers, not statement keywords!
        if paren_depth > 0
            && matches!(
                up.as_str(),
                "DATA"
                    | "TYPES"
                    | "CONSTANTS"
                    | "METHODS"
                    | "WRITE"
                    | "REPORT"
                    | "FORM"
                    | "TABLES"
                    | "MOVE"
                    | "ADD"
                    | "SUBTRACT"
                    | "MULTIPLY"
                    | "DIVIDE"
                    | "COMPUTE"
                    | "CLEAR"
                    | "APPEND"
                    | "SORT"
                    | "SPLIT"
                    | "CONDENSE"
                    | "REPLACE"
                    | "SHIFT"
                    | "TRANSLATE"
                    | "INSERT"
                    | "UPDATE"
                    | "MODIFY"
                    | "DELETE"
                    | "CALL"
                    | "CREATE"
                    | "READ"
                    | "ASSIGN"
                    | "UNASSIGN"
                    | "RAISE"
                    | "ASSERT"
                    | "CHECK"
                    | "EXIT"
                    | "CONTINUE"
                    | "RETURN"
                    | "RESULT"
                    | "VALUE"
                    | "KEY"
                    | "LINE"
                    | "INDEX"
                    | "TYPE"
                    | "TABLE"
                    | "TEXT"
                    | "SOURCE"
                    | "MESSAGE"
                    | "FORMAT"
                    | "LENGTH"
            )
            && !matches!(
                stmt_kind,
                SyntaxKind::MethodsStmt
                    | SyntaxKind::ClassMethodsStmt
                    | SyntaxKind::SelectStmt
                    | SyntaxKind::WithStmt
                    | SyntaxKind::OpenCursorStmt
                    | SyntaxKind::FetchCursorStmt
            )
        {
            roles[ti] = Role::Ident;
            continue;
        }
        if matches!(
            stmt_kind,
            SyntaxKind::IfStmt
                | SyntaxKind::ElseIfStmt
                | SyntaxKind::WhileStmt
                | SyntaxKind::CheckStmt
                | SyntaxKind::CaseStmt
                | SyntaxKind::WhenStmt
                | SyntaxKind::AssignmentStmt
                | SyntaxKind::CallStmt
        ) && matches!(
            up.as_str(),
            "DATA" | "TYPES" | "CONSTANTS" | "RESULT" | "KEY" | "LINE" | "INDEX" | "TABLE" | "TEXT"
        ) {
            roles[ti] = Role::Ident;
            continue;
        }

        if is_contextual_keyword(&up, stmt_kind, prev_tok.map(|p| p.text(src)), next_tok) {
            roles[ti] = Role::Keyword;
            if matches!(up.as_str(), "TYPE" | "OF" | "TO")
                && matches!(
                    stmt_kind,
                    SyntaxKind::DataStmt
                        | SyntaxKind::ClassDataStmt
                        | SyntaxKind::ConstantsStmt
                        | SyntaxKind::TypesStmt
                        | SyntaxKind::StaticsStmt
                        | SyntaxKind::FieldSymbolStmt
                        | SyntaxKind::MethodsStmt
                        | SyntaxKind::ClassMethodsStmt
                        | SyntaxKind::CreateObjectStmt
                        | SyntaxKind::CreateDataStmt
                        | SyntaxKind::CatchStmt
                        | SyntaxKind::RaiseExceptionStmt
                )
            {
                expect_type_next = true;
            }
            continue;
        }

        roles[ti] = Role::Ident;
    }

    for (i, &tok) in tokens.iter().enumerate() {
        match roles[i] {
            Role::Keep => builder.token(tok.kind.into(), tok.text(src)),
            Role::Keyword => builder.token(SyntaxKind::Keyword.into(), tok.text(src)),
            Role::Ident => builder.token(SyntaxKind::Ident.into(), tok.text(src)),
            Role::WrapName => {
                builder.start_node(SyntaxKind::Name.into());
                builder.token(SyntaxKind::Ident.into(), tok.text(src));
                builder.finish_node();
            }
            Role::WrapTypeName => {
                builder.start_node(SyntaxKind::TypeName.into());
                builder.token(SyntaxKind::Ident.into(), tok.text(src));
                builder.finish_node();
            }
        }
    }
}

fn is_contextual_keyword(
    up: &str,
    stmt_kind: SyntaxKind,
    prev_text: Option<&str>,
    next_tok: Option<RawToken>,
) -> bool {
    // Words immediately following `=` are usually value expressions unless they are operators/clauses
    let after_eq = prev_text.is_some_and(|p| p == "=");
    if after_eq
        && !matches!(
            up,
            "NOT"
                | "VALUE"
                | "NEW"
                | "CONV"
                | "COND"
                | "SWITCH"
                | "REDUCE"
                | "FILTER"
                | "CORRESPONDING"
                | "CAST"
                | "EXACT"
                | "LET"
                | "REF"
                | "BASE"
        )
    {
        return false;
    }
    // Identifier followed by `=` in named argument lists (`iv_x = 1`, `key = 'A'`) is a parameter/field name!
    if next_tok.is_some_and(|n| n.kind == SyntaxKind::Operator)
        && !matches!(
            up,
            "WHERE"
                | "WHEN"
                | "IF"
                | "ELSEIF"
                | "WHILE"
                | "CHECK"
                | "AND"
                | "OR"
                | "NOT"
                | "SET"
                | "LET"
                | "INIT"
                | "NEXT"
                | "FOR"
                | "WIDTH"
                | "ALIGN"
                | "PAD"
                | "CASE"
                | "DATE"
                | "TIME"
                | "TIMESTAMP"
                | "NUMBER"
                | "XSD"
                | "COUNTRY"
        )
    {
        // Only reject as keyword if the operator is `=` (we don't have src here, so keep common named-param words as Ident when followed by Operator if they are ambiguous)
        if matches!(
            up,
            "DATA"
                | "RESULT"
                | "KEY"
                | "VALUE"
                | "LINE"
                | "INDEX"
                | "TYPE"
                | "NAME"
                | "COUNT"
                | "TEXT"
                | "SOURCE"
                | "TARGET"
                | "TABLE"
                | "FIELD"
                | "FIELDS"
                | "STATUS"
                | "MESSAGE"
                | "FORMAT"
                | "MODE"
                | "LENGTH"
                | "DECIMALS"
                | "DEFAULT"
                | "OPTION"
                | "OPTIONS"
                | "ROWS"
                | "SIZE"
                | "STEP"
                | "FROM"
                | "TO"
                | "IN"
                | "BASE"
        ) {
            return false;
        }
    }

    // Core ABAP Cloud keywords
    if up == "NEW"
        && prev_text.is_some_and(|p| {
            p.eq_ignore_ascii_case("AT")
                || p.eq_ignore_ascii_case("INTO")
                || p.eq_ignore_ascii_case("TABLE")
        })
    {
        return true;
    }
    matches!(
        up,
        // Declarations & OO
        "CLASS" | "ENDCLASS" | "DEFINITION" | "IMPLEMENTATION" | "DEFERRED" | "PUBLIC"
            | "PROTECTED" | "PRIVATE" | "SECTION" | "FINAL" | "ABSTRACT" | "CREATE"
            | "INHERITING" | "FROM" | "FRIENDS" | "LOCAL" | "GLOBAL" | "FOR" | "BEHAVIOR"
            | "TESTING" | "RISK" | "LEVEL" | "HARMLESS" | "DANGEROUS" | "CRITICAL" | "DURATION"
            | "SHORT" | "MEDIUM" | "LONG" | "INTERFACE" | "ENDINTERFACE" | "INTERFACES"
            | "ALIASES" | "METHOD" | "ENDMETHOD" | "METHODS" | "CLASS-METHODS" | "EVENTS"
            | "CLASS-EVENTS" | "IMPORTING" | "EXPORTING" | "CHANGING" | "RETURNING"
            | "RAISING" | "EXCEPTIONS" | "REDEFINITION" | "OPTIONAL" | "DEFAULT" | "REFERENCE"
            | "VALUE" | "PREFERRED" | "PARAMETER" | "RESUMABLE" | "IGNORE" | "FAIL"
            | "DATA" | "CLASS-DATA" | "CONSTANTS" | "TYPES" | "STATICS" | "FIELD-SYMBOLS"
            | "FIELD-SYMBOL" | "TYPE" | "LIKE" | "REF" | "TO" | "OF" | "STANDARD" | "SORTED"
            | "HASHED" | "ANY" | "INDEX" | "TABLE" | "WITH" | "WITHOUT" | "UNIQUE"
            | "NON-UNIQUE" | "KEY" | "EMPTY" | "COMPONENTS" | "SECONDARY" | "FURTHER"
            | "RANGE" | "LINE" | "STRUCTURE" | "CONTAINING" | "LENGTH" | "DECIMALS"
            | "READ-ONLY" | "BEGIN" | "END" | "INCLUDE" | "RENAMING" | "SUFFIX" | "ENUM" | "BASE" | "BOXED"
            | "INITIAL" | "IS" | "NOT" | "COMPATIBLE" | "BOUND" | "ASSIGNED" | "SUPPLIED"
            | "INSTANCE" | "REQUESTED"
        // Control flow & boolean ops
            | "IF" | "ELSEIF" | "ELSE" | "ENDIF" | "CASE" | "WHEN" | "OTHERS" | "ENDCASE"
            | "DO" | "TIMES" | "ENDDO" | "WHILE" | "ENDWHILE" | "LOOP" | "AT" | "ENDLOOP"
            | "ENDAT" | "GROUP" | "GROUPS" | "BY" | "ASCENDING" | "DESCENDING" | "MEMBERS" | "TRY"
            | "CATCH" | "BEFORE" | "UNWIND" | "CLEANUP" | "ENDTRY" | "CHECK" | "EXIT" | "CONTINUE" | "RETURN"
            | "RAISE" | "EXCEPTION" | "SHORTDUMP" | "THROW" | "RESUME" | "RETRY" | "MESSAGE" | "ASSERT" | "BREAK-POINT" | "LOG-POINT" | "WAIT" | "SECONDS" | "CONDITION"
            | "AND" | "OR" | "EQUIV" | "EQ" | "NE" | "LT" | "LE" | "GT" | "GE" | "BETWEEN"
            | "IN" | "CS" | "NS" | "CP" | "NP" | "CA" | "NA" | "CO" | "CN"
            | "BYTE-CS" | "BYTE-NS" | "BYTE-CA" | "BYTE-NA" | "BYTE-CO" | "BYTE-CN"
            | "DIV" | "MOD" | "BIT" | "MESH" | "ASSOCIATION"
            | "BIT-AND" | "BIT-OR" | "BIT-XOR" | "BIT-NOT"
        // Expressions & comprehensions
            | "LET" | "THEN" | "INIT" | "NEXT" | "UNTIL" | "WHERE" | "EXCEPT" | "MAPPING"
            | "DISCARDING" | "DUPLICATES" | "USING" | "LINES"
        // Statements & table ops
            | "APPEND" | "INSERT" | "MODIFY" | "DELETE" | "READ" | "SORT" | "COLLECT" | "CLEAR" | "FREE"
            | "REFRESH" | "ASSIGN" | "UNASSIGN" | "ASSIGNING" | "INTO" | "TRANSPORTING"
            | "NO" | "FIELDS" | "COMPARING" | "ALL" | "ADJACENT" | "BINARY" | "SEARCH"
            | "AS" | "TEXT" | "STABLE" | "FIND" | "FIRST" | "LAST" | "OCCURRENCE" | "OCCURRENCES"
            | "REPLACE" | "REGEX" | "PCRE" | "SPLIT" | "CONCATENATE" | "SEPARATED"
            | "RESPECTING" | "BLANKS" | "CONDENSE" | "NO-GAPS" | "SHIFT" | "LEFT" | "RIGHT"
            | "CIRCULAR" | "DELETING" | "LEADING" | "TRAILING" | "PLACES" | "TRANSLATE"
            | "UPPER" | "LOWER" | "CALL" | "TRANSFORMATION" | "SOURCE" | "RESULT" | "OPTIONS"
            | "GET" | "OBJECT" | "CASTING" | "COMPONENT" | "PARAMETER-TABLE" | "EXCEPTION-TABLE"
        // ABAP SQL
            | "SELECT" | "ENDSELECT" | "ENDWITH" | "SINGLE" | "DISTINCT" | "INNER" | "OUTER"
            | "JOIN" | "ON" | "APPENDING" | "CORRESPONDING" | "UP" | "ROWS" | "OFFSET"
            | "ORDER" | "HAVING" | "UNION" | "INTERSECT" | "EXISTS" | "ESCAPE"
            | "NULL" | "ENTRIES" | "SET" | "VALUES" | "UPDATE" | "OVER" | "PARTITION"
            | "ACCEPTING" | "CLIENT" | "SPECIFIED" | "PRIVILEGED" | "ACCESS"
            | "OPEN" | "FETCH" | "CLOSE" | "CURSOR" | "HOLD" | "PACKAGE" | "SIZE"
            | "HIERARCHY" | "SIBLINGS" | "ORPHANS" | "ROOT" | "CHILD" | "PARENT"
            | "START"
        // RAP EML & Behavior handlers
            | "ENTITIES" | "ENTITY" | "COMMIT" | "ROLLBACK" | "EXECUTE" | "MAPPED" | "FAILED"
            | "REPORTED" | "LINK" | "FULL" | "REQUEST" | "RESPONSE" | "LOCK"
            | "AUTHORIZATION" | "FEATURES" | "NUMBERING" | "DETERMINE" | "VALIDATE"
            | "PRECHECK" | "SAVE" | "EARLY" | "LATE" | "DRAFT" | "ACTION" | "FUNCTION"
            | "CHANGES" | "CHANGE" | "PERMISSIONS" | "AUGMENT" | "AUGMENTING" | "RELATING" | "OPERATIONS" | "AUTO"
            | "FILL" | "CID" | "ONLY"
        // Classic R/3 keywords (for clean Gatekeeper Quick Fixes on MOVE/ADD/SUBTRACT/etc.)
            | "MOVE" | "MOVE-CORRESPONDING" | "COMPUTE" | "ADD" | "SUBTRACT" | "MULTIPLY"
            | "DIVIDE" | "WRITE" | "REPORT" | "PROGRAM" | "FORM" | "ENDFORM" | "PERFORM"
            | "TABLES" | "OCCURS" | "HEADER" | "DEFINE" | "END-OF-DEFINITION" | "EXEC"
            | "SQL" | "ENDEXEC" | "SCREEN" | "TRANSACTION" | "PARAMETERS" | "SELECT-OPTIONS"
            | "SELECTION-SCREEN" | "PF-STATUS" | "TITLEBAR" | "ULINE" | "SKIP" | "FORMAT"
            | "NEW-LINE" | "NEW-PAGE"
    ) || (stmt_kind == SyntaxKind::SelectStmt
        && matches!(
            up,
            "COUNT" | "SUM" | "AVG" | "MIN" | "MAX" | "COALESCE" | "CAST"
        ))
        || (matches!(
            stmt_kind,
            SyntaxKind::OpenDatasetStmt
                | SyntaxKind::ReadDatasetStmt
                | SyntaxKind::CloseDatasetStmt
                | SyntaxKind::DeleteDatasetStmt
        ) && up == "DATASET")
        || (stmt_kind == SyntaxKind::LeaveStmt && up == "LIST-PROCESSING")
        || (stmt_kind == SyntaxKind::GenerateSubroutinePoolStmt
            && matches!(up, "SUBROUTINE" | "POOL"))
        || (matches!(stmt_kind, SyntaxKind::ExportStmt | SyntaxKind::ImportStmt)
            && matches!(up, "MEMORY" | "DATABASE" | "SHARED" | "BUFFER"))
}
