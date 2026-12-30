//! Comprehensive clean-room ABAP Cloud syntax test battery:
//! 1. Lossless round-trip, Unicode/CRLF, and truncated-prefix fuzz sweep
//! 2. Lexer & token-boundary disambiguation matrix
//! 3. Statement classification & chained-statement matrix
//! 4. Contextual keyword vs. identifier tagging
//! 5. Syntax error detection, recovery, and exact UTF-16 line/column spans

use abap_cloud_syntax::abap::ast::AstNode;
use abap_cloud_syntax::abap::{SyntaxKind as K, parse};
use abap_cloud_syntax::{LineIndex, Position, SourceText};
use rowan::NodeOrToken;

fn all_tokens(src: &str) -> Vec<(K, String)> {
    let parsed = parse(&SourceText::from_normalized(src));
    parsed
        .syntax()
        .descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .map(|t| (t.kind(), t.text().to_string()))
        .collect()
}

fn non_trivia_tokens(src: &str) -> Vec<(K, String)> {
    all_tokens(src)
        .into_iter()
        .filter(|(k, _)| !k.is_trivia())
        .collect()
}

// ── Layer 1: Lossless Round-Trip, Unicode/CRLF & Truncated-Prefix Sweep ──────

#[test]
fn lossless_round_trip_edge_cases_unicode_crlf_and_empty() {
    let cases = [
        "",
        "   \t  \n\r\n",
        "* column-1 comment only — Grüß Gott 🚀\n",
        "\"! ABAP Doc comment with 日本語\r\n\" regular comment\r\n",
        "\u{FEFF}DATA(lv_bom) = 1.\n",
        "DATA(lv_crlf) = |ÄÖÜ { lv_x } 😀|.\r\nDATA(lv_next) = 'O''Brien'.\r\n",
        "\" unclosed comment at eof without newline",
    ];

    for raw in cases {
        let src = SourceText::from_normalized(raw);
        let parsed = parse(&src);
        assert_eq!(
            parsed.syntax().text().to_string(),
            raw,
            "round-trip failed for: {raw:?}"
        );
    }
}

#[test]
fn truncated_prefix_sweep_never_panics_and_preserves_every_byte() {
    let realistic_abap = "\
* Full ABAP Cloud class with RAP EML, ABAP SQL CTE, 2611 syntax, templates & chains
CLASS zcl_syntax_sweep DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
    TYPES: BEGIN OF ty_item,
             id    TYPE i,
             price TYPE p LENGTH 8 DECIMALS 2,
             data  TYPE string,
           END OF ty_item,
           ty_items TYPE SORTED TABLE OF ty_item WITH UNIQUE KEY id.
ENDCLASS.

CLASS zcl_syntax_sweep IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    FINAL(lt_items) = VALUE ty_items(
      ( id = 1 price = p`19.99` data = |item { |nested { 1 + 2 WIDTH = 4 PAD = '0' }| }!| )
    ).
    WITH +top AS (
      SELECT FROM /dmo/flight FIELDS carrier_id, price WHERE price > 100
    )
    SELECT FROM +top FIELDS carrier_id, SUM( price ) AS total
      GROUP BY carrier_id
      INTO TABLE @FINAL(lt_totals).
    TRY.
        LOOP AT lt_items ASSIGNING FIELD-SYMBOL(<ls_item>).
          CASE DATA TYPE OF <ls_item>.
            WHEN COMPATIBLE WITH ANY STRUCTURE CONTAINING id TYPE i.
              out->write( <ls_item>-data ).
            WHEN OTHERS.
              CONTINUE.
          ENDCASE.
        ENDLOOP.
      CATCH cx_root INTO FINAL(lx_err).
        out->write( lx_err->get_text( ) ).
      CLEANUP.
        CLEAR lt_totals.
    ENDTRY.
  ENDMETHOD.
ENDCLASS.
";

    for (byte_idx, _) in realistic_abap.char_indices() {
        let prefix = &realistic_abap[..byte_idx];
        let parsed = parse(&SourceText::from_normalized(prefix));
        assert_eq!(
            parsed.syntax().text().to_string(),
            prefix,
            "lossless round-trip failed at prefix byte {byte_idx}"
        );
    }
    let full = parse(&SourceText::from_normalized(realistic_abap));
    assert!(
        full.errors().is_empty(),
        "valid ABAP produced errors: {:?}",
        full.errors()
    );
}

// ── Layer 2: Lexer & Token-Boundary Disambiguation Matrix ────────────────────

#[test]
fn lexes_comments_pragmas_and_quotes_inside_literals() {
    let code = concat!(
        "* col-1 star comment\n",
        "\"! ABAP Doc\n",
        "\"#EC NEEDED\n",
        "\" regular quote comment\n",
        "DATA(lv_a) = 2 * 3 ##NO_TEXT.\n",
        "DATA(lv_q) = 'not \" a comment''s end'.\n",
        "DATA(lv_s) = `backtick `` and \" quote`.\n",
    );
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    assert_eq!(parsed.syntax().text().to_string(), code);

    let toks = all_tokens(code);
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::StarComment && t.starts_with("* col-1"))
    );
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::DocComment && t.starts_with("\"! ABAP Doc"))
    );
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::PseudoComment && t.starts_with("\"#EC"))
    );
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::QuoteComment && t.starts_with("\" regular"))
    );
    assert!(toks.iter().any(|(k, t)| *k == K::Operator && t == "*"));
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::Pragma && t == "##NO_TEXT")
    );
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::CharLiteral && t == "'not \" a comment''s end'")
    );
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::StringLiteral && t == "`backtick `` and \" quote`")
    );
}

#[test]
fn lexes_nested_string_templates_and_typed_literals() {
    let code = "\
DATA(lv_plain) = |hello \\| \\{ world \\}|.
DATA(lv_nested) = |a { |b { lv_n WIDTH = 5 PAD = '0' } c| } d|.
DATA(lv_typed) = d`20271231`.
DATA(lv_bool) = b`true`.
";
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    assert_eq!(parsed.syntax().text().to_string(), code);

    let toks = non_trivia_tokens(code);
    assert!(toks.iter().any(|(k, _)| *k == K::TemplateFull));
    assert_eq!(
        toks.iter().filter(|(k, _)| *k == K::TemplateHead).count(),
        2
    );
    assert_eq!(
        toks.iter().filter(|(k, _)| *k == K::TemplateTail).count(),
        2
    );
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::StringLiteral && t == "`20271231`")
    );
    assert!(
        toks.iter()
            .any(|(k, t)| *k == K::StringLiteral && t == "`true`")
    );
}

#[test]
fn disambiguates_selectors_dashes_namespaces_field_symbols_and_hyphens() {
    let code = "\
DATA(lv_diff) = ls_row-price - ls_row-read-only.
DATA(lv_deref) = lr_data->*.
DATA(lv_json) = /ui2/cl_json=>serialize( data = lv_diff / 2 ).
ASSIGN lt_tab[ 1 ] TO <lfs_row>.
IF lv_diff < 10 AND lv_diff <= 20 AND lv_diff <> 0.
  MODIFY ENTITIES OF ZI_Root ENTITY Root CREATE BY \\_Booking FROM lt_cba.
ENDIF.
";
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    assert_eq!(parsed.syntax().text().to_string(), code);

    let toks = non_trivia_tokens(code);
    // `ls_row-read-only` MUST keep `-` separate (NOT merge `read-only` into a hyphenated keyword!)
    assert!(
        !toks
            .iter()
            .any(|(_, t)| t.eq_ignore_ascii_case("read-only"))
    );
    // `->*` is Selector("->") + Operator("*")
    assert!(
        toks.windows(2)
            .any(|w| w[0] == (K::Selector, "->".into()) && w[1] == (K::Operator, "*".into()))
    );
    // `/ui2/cl_json` is a single namespaced token while `/` in `lv_diff / 2` is Operator("/")
    assert!(toks.iter().any(|(_, t)| t == "/ui2/cl_json"));
    assert!(toks.iter().any(|(k, t)| *k == K::Operator && t == "/"));
    // `<lfs_row>` is Ident, while `<`, `<=`, `<>` are Operators
    assert!(toks.iter().any(|(k, t)| *k == K::Ident && t == "<lfs_row>"));
    assert!(toks.iter().any(|(k, t)| *k == K::Operator && t == "<"));
    assert!(toks.iter().any(|(k, t)| *k == K::Operator && t == "<="));
    assert!(toks.iter().any(|(k, t)| *k == K::Operator && t == "<>"));
    // Standalone `\_Booking` is a single token
    assert!(toks.iter().any(|(_, t)| t == "\\_Booking"));
}

#[test]
fn preserves_qualified_rap_entity_backslash_separate_from_standalone_assoc() {
    let code = "DATA lt_cba TYPE TABLE FOR CREATE ZI_Travel\\_Booking.\n";
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    let stmt = parsed.source_file().statements().next().unwrap();
    let toks = stmt.tokens();
    let texts: Vec<&str> = toks.iter().map(|t| t.text()).collect();
    assert!(texts.contains(&"ZI_Travel"));
    assert!(texts.contains(&"\\"));
    assert!(texts.contains(&"_Booking"));
}

// ── Layer 3: Statement Classification & Disambiguation Matrix ────────────────

#[test]
fn classifies_declarations_vs_inline_assignments_and_chains() {
    let code = "\
DATA lv_a TYPE i.
DATA(lv_b) = 42.
FINAL(lv_c) = VALUE string( ).
DATA: lv_d TYPE i VALUE 1,
      lv_e TYPE p LENGTH 8 DECIMALS 2 VALUE '12.34'.
TYPES: BEGIN OF ty_s,
         a TYPE i,
         b TYPE string,
       END OF ty_s.
";
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    let stmts: Vec<_> = parsed.source_file().statements().collect();
    let kinds: Vec<K> = stmts.iter().map(AstNode::kind).collect();
    assert_eq!(
        kinds,
        vec![
            K::DataStmt,
            K::AssignmentStmt,
            K::AssignmentStmt,
            K::DataStmt,
            K::DataStmt,
            K::TypesStmt,
            K::TypesStmt,
            K::TypesStmt,
            K::TypesStmt,
        ]
    );
    // Chained parts inherit prefix `DATA` / `TYPES` and report their parent chain
    assert!(stmts[3].chain().is_some());
    assert!(stmts[4].chain().is_some());
    assert_eq!(stmts[4].tokens()[0].text(), "DATA");
    assert_eq!(stmts[4].tokens()[1].text(), "lv_e");
    assert_eq!(stmts[7].tokens()[0].text(), "TYPES");
    assert_eq!(stmts[7].tokens()[1].text(), "b");
}

#[test]
fn classifies_all_dml_vs_internal_table_and_sql_block_variants() {
    let code = "\
INSERT ztab FROM @ls_row.
INSERT INTO ztab VALUES @ls_row.
INSERT ztab FROM ( SELECT * FROM /dmo/travel ).
INSERT ls_row INTO TABLE lt_rows.
INSERT LINES OF lt_a INTO TABLE lt_b.
INSERT INITIAL LINE INTO lt_b INDEX 1.
MODIFY ztab FROM @ls_row.
MODIFY ztab FROM TABLE @lt_rows.
MODIFY TABLE lt_rows FROM ls_row.
MODIFY lt_rows FROM ls_row INDEX 1.
MODIFY lt_rows FROM ls_row TRANSPORTING price WHERE id = 1.
MODIFY ENTITIES OF ZI_Travel ENTITY Travel UPDATE FIELDS ( Description ) WITH lt_upd.
DELETE FROM ztab WHERE id = '1'.
DELETE ztab FROM TABLE @lt_rows.
DELETE lt_rows WHERE id = '1'.
DELETE lt_rows INDEX 1.
DELETE TABLE lt_rows WITH TABLE KEY id = '1'.
DELETE ADJACENT DUPLICATES FROM lt_rows COMPARING id.
DELETE DUPLICATES FROM lt_rows.
SELECT SINGLE * FROM /dmo/travel INTO @DATA(ls_one).
SELECT * FROM /dmo/travel INTO TABLE @DATA(lt_all).
SELECT * FROM /dmo/travel INTO @DATA(ls_loop).
  out->write( ls_loop-travel_id ).
ENDSELECT.
";
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    let sf = parsed.source_file();

    let kinds: Vec<K> = sf.statements().map(|s| s.kind()).collect();
    assert_eq!(
        kinds,
        vec![
            K::InsertDatabaseStmt,
            K::InsertDatabaseStmt,
            K::InsertDatabaseStmt,
            K::InsertInternalStmt,
            K::InsertInternalStmt,
            K::InsertInternalStmt,
            K::ModifyDatabaseStmt,
            K::ModifyDatabaseStmt,
            K::ModifyInternalStmt,
            K::ModifyInternalStmt,
            K::ModifyInternalStmt,
            K::ModifyEntitiesStmt,
            K::DeleteDatabaseStmt,
            K::DeleteDatabaseStmt,
            K::DeleteInternalStmt,
            K::DeleteInternalStmt,
            K::DeleteInternalStmt,
            K::DeleteInternalStmt,
            K::DeleteInternalStmt,
            K::SelectStmt,
            K::SelectStmt,
            K::SelectStmt,
            K::CallStmt,
            K::EndSelectStmt,
        ]
    );
    let blocks: Vec<K> = sf.blocks().map(|b| b.kind()).collect();
    assert_eq!(blocks, vec![K::SelectBlock]);
}

#[test]
fn classifies_class_interface_headers_case_type_and_classic_gatekeeper_stmts() {
    let code = "\
CLASS lcl_fwd DEFINITION DEFERRED.
INTERFACE lif_fwd DEFERRED.
CLASS lcl_a DEFINITION LOCAL FRIENDS lcl_fwd.
CASE TYPE OF lo_obj.
  WHEN TYPE zcl_sub INTO DATA(lo_sub).
  WHEN OTHERS.
ENDCASE.
CASE DATA TYPE OF ls_any.
  WHEN COMPATIBLE WITH ANY STRUCTURE CONTAINING a TYPE i.
  WHEN OTHERS.
ENDCASE.
WRITE: 'a', 'b'.
REPORT z_old.
PERFORM old_sub.
TABLES sflight.
CALL TRANSACTION 'SE80'.
COMPUTE lv_x = 1 + 2.
MOVE-CORRESPONDING ls_a TO ls_b.
EXEC SQL.
ENDEXEC.
";
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());
    let sf = parsed.source_file();
    let kinds: Vec<K> = sf.statements().map(|s| s.kind()).collect();

    assert!(kinds.contains(&K::ClassDeferredStmt));
    assert!(kinds.contains(&K::InterfaceDeferredStmt));
    assert!(kinds.contains(&K::ClassLocalFriendsStmt));
    assert_eq!(kinds.iter().filter(|&&k| k == K::CaseTypeStmt).count(), 2);
    assert_eq!(kinds.iter().filter(|&&k| k == K::WriteStmt).count(), 2);
    assert!(kinds.contains(&K::ReportStmt));
    assert!(kinds.contains(&K::PerformStmt));
    assert!(kinds.contains(&K::TablesStmt));
    assert!(kinds.contains(&K::CallTransactionStmt));
    assert!(kinds.contains(&K::ComputeStmt));
    assert!(kinds.contains(&K::MoveCorrespondingStmt));
    assert!(kinds.contains(&K::ExecSqlStmt));
}

// ── Layer 4: Contextual Keyword vs. Identifier Tagging ───────────────────────

#[test]
fn distinguishes_contextual_keywords_from_keyword_named_variables_and_fields() {
    let code = "\
DATA data TYPE string.
DATA result TYPE i.
DATA key TYPE c LENGTH 4.
IF data IS NOT INITIAL.
  out->write( data ).
  ls_row-data = result.
  ls_row-type = key.
  lo_svc->run( data = data result = result key = key ).
ENDIF.
";
    let parsed = parse(&SourceText::from_normalized(code));
    assert!(parsed.errors().is_empty(), "{:?}", parsed.errors());

    let toks = non_trivia_tokens(code);
    // Statement-leading `DATA` is Keyword (3 times)
    let data_kws = toks
        .iter()
        .filter(|(k, t)| *k == K::Keyword && t == "DATA")
        .count();
    assert_eq!(data_kws, 3);

    // Every lowercase `data`, `result`, `key`, `type` variable/field/param MUST be Ident, never Keyword!
    for &(k, ref txt) in &toks {
        if matches!(txt.as_str(), "data" | "result" | "key" | "type") {
            assert_eq!(
                k,
                K::Ident,
                "identifier `{txt}` was mistakenly tagged as {k:?}"
            );
        }
    }
}

// ── Layer 5: Syntax Error Detection, Recovery & UTF-16 Span Accuracy ─────────

#[test]
fn detects_syntax_errors_with_accurate_lf_and_crlf_spans() {
    // 1. Missing period
    let p1 = parse(&SourceText::from_normalized("DATA lv_x TYPE i"));
    assert!(
        p1.errors()
            .iter()
            .any(|e| e.message.contains("unterminated statement"))
    );

    // 2. Unbalanced delimiters
    let p2 = parse(&SourceText::from_normalized("DATA(lv) = foo( 1, 2.\n"));
    assert!(
        p2.errors()
            .iter()
            .any(|e| e.message.contains("unclosed delimiter `(`"))
    );

    let p3 = parse(&SourceText::from_normalized("DATA(lv) = lt_tab[ 1 ] ].\n"));
    assert!(
        p3.errors()
            .iter()
            .any(|e| e.message.contains("unmatched closing `]`"))
    );

    // 3. Unclosed block & stray closer
    let p4 = parse(&SourceText::from_normalized(
        "IF lv_a = 1.\n  CLEAR lv_a.\n",
    ));
    assert!(
        p4.errors()
            .iter()
            .any(|e| e.message.contains("unclosed `IF`"))
    );

    let p5 = parse(&SourceText::from_normalized("CLEAR lv_a.\nENDIF.\n"));
    assert!(
        p5.errors()
            .iter()
            .any(|e| e.message.contains("without matching opener"))
    );

    let p6 = parse(&SourceText::from_normalized("ELSE.\n"));
    assert!(
        p6.errors()
            .iter()
            .any(|e| e.message.contains("without matching opener"))
    );

    // 4. Exact CRLF + Unicode UTF-16 position of an error on line 2
    let crlf_src = "\" Grüß 😀\r\nENDIF.\r\n";
    let src = SourceText::from_normalized(crlf_src);
    let parsed = parse(&src);
    assert_eq!(parsed.syntax().text().to_string(), crlf_src);
    let err = parsed.errors().first().expect("stray ENDIF error");
    let li = LineIndex::new(src.text());
    assert_eq!(li.position(err.span.start), Position { line: 2, column: 1 });
}
