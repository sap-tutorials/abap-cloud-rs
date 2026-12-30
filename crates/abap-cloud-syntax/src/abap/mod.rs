//! Clean-room ABAP Cloud lossless lexer, parser, and typed CST API.

pub mod ast;
mod kind;
mod lexer;
mod parser;

pub use kind::SyntaxKind;

use rowan::GreenNode;

use crate::{SourceText, SyntaxError};

/// Rowan language tag for ABAP Cloud syntax trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AbapLanguage {}

impl rowan::Language for AbapLanguage {
    type Kind = SyntaxKind;

    fn kind_from_raw(raw: rowan::SyntaxKind) -> Self::Kind {
        SyntaxKind::from(raw)
    }

    fn kind_to_raw(kind: Self::Kind) -> rowan::SyntaxKind {
        kind.into()
    }
}

pub type SyntaxNode = rowan::SyntaxNode<AbapLanguage>;
pub type SyntaxToken = rowan::SyntaxToken<AbapLanguage>;
pub type SyntaxElement = rowan::SyntaxElement<AbapLanguage>;

/// Parsed ABAP Cloud syntax tree together with syntax diagnostics.
#[derive(Debug, Clone)]
pub struct Parse {
    green: GreenNode,
    errors: Vec<SyntaxError>,
}

impl Parse {
    #[must_use]
    pub fn syntax(&self) -> SyntaxNode {
        SyntaxNode::new_root(self.green.clone())
    }

    #[must_use]
    pub fn source_file(&self) -> ast::SourceFile {
        use ast::AstNode;
        ast::SourceFile::cast(self.syntax()).expect("ABAP parse root is always SourceFile")
    }

    #[must_use]
    pub fn errors(&self) -> &[SyntaxError] {
        &self.errors
    }
}

/// Parse an LF-normalized ABAP Cloud [`SourceText`] into a lossless CST.
#[must_use]
pub fn parse(src: &SourceText) -> Parse {
    let raw = parser::parse_tokens(src.text());
    Parse {
        green: raw.green,
        errors: raw.errors,
    }
}

#[cfg(test)]
mod tests {
    use super::ast::AstNode;
    use super::*;

    #[test]
    fn parses_class_and_chained_declarations_losslessly() {
        let code = "\
CLASS zcl_demo DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS zcl_demo IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    DATA: lv_a TYPE i VALUE 1,
          lv_b TYPE string VALUE `hi`.
    IF lv_a = 1.
      out->write( lv_b ).
    ELSE.
      out->write( 'nope' ).
    ENDIF.
  ENDMETHOD.
ENDCLASS.
";
        let src = SourceText::from_normalized(code);
        let parsed = parse(&src);
        assert!(parsed.errors().is_empty(), "errors: {:?}", parsed.errors());
        assert_eq!(parsed.syntax().text().to_string(), code);

        let sf = parsed.source_file();
        let blocks: Vec<_> = sf.blocks().collect();
        assert!(
            blocks
                .iter()
                .any(|b| b.kind() == SyntaxKind::ClassDefinitionBlock
                    && b.name().as_deref() == Some("zcl_demo"))
        );
        assert!(blocks.iter().any(|b| b.kind() == SyntaxKind::MethodBlock
            && b.name().as_deref() == Some("if_oo_adt_classrun~main")));

        let data_stmts: Vec<_> = sf
            .statements()
            .filter(|s| s.kind() == SyntaxKind::DataStmt)
            .collect();
        assert_eq!(data_stmts.len(), 2);
        assert_eq!(data_stmts[0].tokens()[0].text(), "DATA");
        assert_eq!(data_stmts[0].tokens()[1].text(), "lv_a");
        assert_eq!(data_stmts[1].tokens()[0].text(), "DATA");
        assert_eq!(data_stmts[1].tokens()[1].text(), "lv_b");
    }

    #[test]
    fn parses_nested_templates_control_blocks_and_try_catch_losslessly() {
        let code = "\
TRY.
    LOOP AT lt_items ASSIGNING FIELD-SYMBOL(<ls_item>).
      CASE <ls_item>-kind.
        WHEN 'A'.
          DATA(lv_s) = |outer { |inner { <ls_item>-id }| } done|.
        WHEN OTHERS.
          CONTINUE.
      ENDCASE.
    ENDLOOP.
  CATCH cx_root INTO FINAL(lx_err).
    out->write( lx_err->get_text( ) ).
  CLEANUP.
    CLEAR lv_s.
ENDTRY.
";
        let src = SourceText::from_normalized(code);
        let parsed = parse(&src);
        assert!(parsed.errors().is_empty(), "errors: {:?}", parsed.errors());
        assert_eq!(parsed.syntax().text().to_string(), code);

        let sf = parsed.source_file();
        let try_blk = sf
            .blocks()
            .find(|b| b.kind() == SyntaxKind::TryBlock)
            .expect("TryBlock");
        let clauses: Vec<_> = try_blk.clauses().collect();
        assert_eq!(clauses.len(), 2);
        assert_eq!(clauses[0].kind(), SyntaxKind::CatchClause);
        assert_eq!(clauses[1].kind(), SyntaxKind::CleanupClause);
    }

    #[test]
    fn reports_unclosed_blocks_and_unterminated_literals_without_losing_bytes() {
        let code = "IF lv_x = 'unterminated\n  out->write( 1 ).\n";
        let src = SourceText::from_normalized(code);
        let parsed = parse(&src);
        assert!(!parsed.errors().is_empty());
        assert_eq!(parsed.syntax().text().to_string(), code);
    }

    #[test]
    fn classifies_database_dml_vs_internal_table_and_classic_r3_statements() {
        let code = "\
INSERT ztab FROM @ls_row.
INSERT ls_row INTO TABLE lt_rows.
MODIFY ztab FROM TABLE @lt_rows.
MODIFY lt_rows FROM ls_row INDEX 1.
DELETE FROM ztab WHERE id = '1'.
DELETE lt_rows WHERE id = '1'.
WRITE 'classic'.
MOVE lv_a TO lv_b.
ADD 1 TO lv_a.
";
        let src = SourceText::from_normalized(code);
        let parsed = parse(&src);
        assert!(parsed.errors().is_empty(), "errors: {:?}", parsed.errors());
        let kinds: Vec<_> = parsed
            .source_file()
            .statements()
            .map(|s| s.kind())
            .collect();
        assert_eq!(
            kinds,
            vec![
                SyntaxKind::InsertDatabaseStmt,
                SyntaxKind::InsertInternalStmt,
                SyntaxKind::ModifyDatabaseStmt,
                SyntaxKind::ModifyInternalStmt,
                SyntaxKind::DeleteDatabaseStmt,
                SyntaxKind::DeleteInternalStmt,
                SyntaxKind::WriteStmt,
                SyntaxKind::MoveStmt,
                SyntaxKind::AddStmt,
            ]
        );
    }
}
