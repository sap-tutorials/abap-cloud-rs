//! Clean-room hand-written recursive-descent parser for all 5 ABAP CDS dialects:
//! `DDLS`, `DDLX`, `DCL`, `BDEF`, and `SRVD`.

use rowan::{GreenNode, GreenNodeBuilder};

use super::Dialect;
use super::kind::SyntaxKind;
use super::lexer::{RawCdsToken, lex};
use crate::{Span, SyntaxError};

pub(crate) struct RawCdsParse {
    pub green: GreenNode,
    pub errors: Vec<SyntaxError>,
}

pub(crate) fn parse_cds(src: &str, dialect: Dialect) -> RawCdsParse {
    let (tokens, errors) = lex(src);
    let mut p = CdsParser {
        src,
        dialect,
        tokens,
        pos: 0,
        builder: GreenNodeBuilder::new(),
        errors,
    };
    p.parse_file();
    RawCdsParse {
        green: p.builder.finish(),
        errors: p.errors,
    }
}

struct CdsParser<'a> {
    src: &'a str,
    dialect: Dialect,
    tokens: Vec<RawCdsToken>,
    pos: usize,
    builder: GreenNodeBuilder<'static>,
    errors: Vec<SyntaxError>,
}

impl<'a> CdsParser<'a> {
    // ── Low-level cursor & lossless emission ─────────────────────────────

    fn is_eof(&self) -> bool {
        self.peek_sig(0).is_none()
    }

    fn peek_sig_idx(&self, mut nth: usize) -> Option<usize> {
        let mut i = self.pos;
        while i < self.tokens.len() {
            if !self.tokens[i].kind.is_trivia() {
                if nth == 0 {
                    return Some(i);
                }
                nth -= 1;
            }
            i += 1;
        }
        None
    }

    fn peek_sig(&self, nth: usize) -> Option<RawCdsToken> {
        self.peek_sig_idx(nth).map(|i| self.tokens[i])
    }

    fn peek_text(&self, nth: usize) -> Option<&'a str> {
        self.peek_sig(nth).map(|t| t.text(self.src))
    }

    fn at_kw(&self, kw: &str) -> bool {
        self.peek_sig(0).is_some_and(|t| {
            t.kind == SyntaxKind::Ident && t.text(self.src).eq_ignore_ascii_case(kw)
        })
    }

    fn at_kw_n(&self, nth: usize, kw: &str) -> bool {
        self.peek_sig(nth).is_some_and(|t| {
            t.kind == SyntaxKind::Ident && t.text(self.src).eq_ignore_ascii_case(kw)
        })
    }

    fn at_punct(&self, text: &str) -> bool {
        self.peek_sig(0)
            .is_some_and(|t| t.kind == SyntaxKind::Punct && t.text(self.src) == text)
    }

    fn at_kind(&self, kind: SyntaxKind) -> bool {
        self.peek_sig(0).is_some_and(|t| t.kind == kind)
    }

    fn emit_trivia(&mut self) {
        while self.pos < self.tokens.len() && self.tokens[self.pos].kind.is_trivia() {
            let t = self.tokens[self.pos];
            self.builder.token(t.kind.into(), t.text(self.src));
            self.pos += 1;
        }
    }

    fn bump(&mut self) {
        self.emit_trivia();
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos];
            self.builder.token(t.kind.into(), t.text(self.src));
            self.pos += 1;
        }
    }

    fn bump_as(&mut self, kind: SyntaxKind) {
        self.emit_trivia();
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos];
            self.builder.token(kind.into(), t.text(self.src));
            self.pos += 1;
        }
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.at_kw(kw) {
            self.bump_as(SyntaxKind::Keyword);
            true
        } else {
            false
        }
    }

    fn eat_punct(&mut self, text: &str) -> bool {
        if self.at_punct(text) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, text: &str) {
        if !self.eat_punct(text) {
            let span = self.current_span();
            self.errors
                .push(SyntaxError::new(format!("expected `{text}`"), span));
        }
    }

    fn current_span(&self) -> Span {
        if let Some(t) = self.peek_sig(0) {
            Span::new(t.start, t.end)
        } else if let Some(last) = self.tokens.last() {
            Span::new(last.end, last.end)
        } else {
            Span::new(0, 0)
        }
    }

    // ── File Root ────────────────────────────────────────────────────────

    fn parse_file(&mut self) {
        self.builder.start_node(SyntaxKind::SourceFile.into());

        // Leading file-level annotations
        while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
            self.parse_annotation();
        }

        match self.dialect {
            Dialect::Bdef => self.parse_bdef_file(),
            Dialect::Ddlx => self.parse_ddlx_file(),
            Dialect::Srvd => self.parse_srvd_file(),
            Dialect::Dcl => self.parse_dcl_file(),
            Dialect::Ddls => self.parse_ddls_file(),
        }

        // Flush any remaining tokens so the CST is guaranteed 100% lossless
        while self.pos < self.tokens.len() {
            let t = self.tokens[self.pos];
            self.builder.token(t.kind.into(), t.text(self.src));
            self.pos += 1;
        }
        self.builder.finish_node();
    }

    // ── Annotations ──────────────────────────────────────────────────────

    fn parse_annotation(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Annotation.into());
        self.bump(); // `@` or `@<`

        self.emit_trivia();
        self.builder.start_node(SyntaxKind::AnnotationName.into());
        if self.at_kind(SyntaxKind::Ident) {
            self.bump();
            while self.at_punct(".") {
                self.bump();
                if self.at_kind(SyntaxKind::Ident) {
                    self.bump();
                }
            }
        }
        self.builder.finish_node();

        if self.eat_punct(":") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::AnnotationValue.into());
            self.parse_annotation_value();
            self.builder.finish_node();
        }

        self.builder.finish_node();
    }

    fn parse_annotation_value(&mut self) {
        if self.at_punct("{") {
            self.bump();
            while !self.is_eof() && !self.at_punct("}") {
                // `key : value` (where key may be dotted `a.b`)
                if self.at_kind(SyntaxKind::Ident) {
                    self.bump();
                    while self.at_punct(".") {
                        self.bump();
                        if self.at_kind(SyntaxKind::Ident) {
                            self.bump();
                        }
                    }
                    if self.eat_punct(":") {
                        self.parse_annotation_value();
                    }
                } else {
                    self.bump();
                }
                let _ = self.eat_punct(",");
            }
            self.expect_punct("}");
        } else if self.at_punct("[") {
            self.bump();
            while !self.is_eof() && !self.at_punct("]") {
                self.parse_annotation_value();
                if !self.eat_punct(",") {
                    break;
                }
            }
            self.expect_punct("]");
        } else if self.at_punct("-") || self.at_punct("+") {
            self.bump();
            if self.at_kind(SyntaxKind::Number) {
                self.bump();
            }
        } else if self.at_kind(SyntaxKind::String)
            || self.at_kind(SyntaxKind::Number)
            || self.at_kind(SyntaxKind::EnumValue)
            || self.at_kind(SyntaxKind::DollarIdent)
        {
            self.bump();
        } else if self.at_kw("true") || self.at_kw("false") || self.at_kw("null") {
            self.bump_as(SyntaxKind::Keyword);
        } else if self.at_kind(SyntaxKind::Ident) {
            self.bump();
        }
    }

    // ── DDLS: Views, View Entities & Abstract Entities ───────────────────

    fn parse_ddls_file(&mut self) {
        while !self.is_eof() {
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if self.is_eof() {
                break;
            }
            if self.at_kw("define") {
                self.parse_ddls_definition();
            } else if self.at_kw("extend") {
                self.parse_extend_view_def();
            } else if self.at_kw("annotate") {
                self.parse_annotate_def();
            } else {
                self.bump();
            }
        }
    }

    fn parse_ddls_definition(&mut self) {
        // Peek ahead to classify ViewEntityDef / ViewDef / AbstractEntityDef / ServiceDef / RoleDef / BehaviorDef
        let def_kind = self.classify_define_kind();
        self.emit_trivia();
        self.builder.start_node(def_kind.into());

        self.eat_kw("define");
        let _ = self.eat_kw("root");
        let _ = self.eat_kw("custom");
        let _ = self.eat_kw("transient");

        match def_kind {
            SyntaxKind::AbstractEntityDef => {
                let _ = self.eat_kw("abstract");
                let _ = self.eat_kw("entity");
                self.parse_name_node();
                if self.at_kw("with") && self.at_kw_n(1, "parameters") {
                    self.parse_param_list();
                }
                self.parse_abstract_entity_block();
                let _ = self.eat_punct(";");
            }
            SyntaxKind::CustomEntityDef => {
                let _ = self.eat_kw("entity");
                self.parse_name_node();
                if self.at_kw("with") && self.at_kw_n(1, "parameters") {
                    self.parse_param_list();
                }
                self.parse_abstract_entity_block();
                let _ = self.eat_punct(";");
            }
            SyntaxKind::TableEntityDef => {
                let _ = self.eat_kw("table");
                let _ = self.eat_kw("entity");
                self.parse_name_node();
                if self.at_kw("with") && self.at_kw_n(1, "parameters") {
                    self.parse_param_list();
                }
                self.parse_abstract_entity_block();
                let _ = self.eat_punct(";");
            }
            SyntaxKind::TypeDef => {
                let _ = self.eat_kw("type");
                self.parse_name_node();
                if self.eat_punct(":") {
                    self.parse_type_ref();
                    if self.eat_kw("enum") {
                        self.parse_enum_block();
                    }
                } else if self.at_punct("{") {
                    self.parse_abstract_entity_block();
                }
                let _ = self.eat_punct(";");
            }
            SyntaxKind::HierarchyDef => {
                let _ = self.eat_kw("hierarchy");
                self.parse_name_node();
                if self.at_kw("with") && self.at_kw_n(1, "parameters") {
                    self.parse_param_list();
                }
                self.parse_hierarchy_header();
                if self.at_punct("{") {
                    self.parse_element_block();
                }
                let _ = self.eat_punct(";");
            }
            SyntaxKind::TableFunctionDef => {
                let _ = self.eat_kw("table");
                let _ = self.eat_kw("function");
                self.parse_name_node();
                if self.at_kw("with") && self.at_kw_n(1, "parameters") {
                    self.parse_param_list();
                }
                let _ = self.eat_kw("returns");
                self.parse_abstract_entity_block();
                if self.at_kw("implemented") {
                    self.eat_kw("implemented");
                    let _ = self.eat_kw("by");
                    let _ = self.eat_kw("method");
                    while !self.is_eof() && !self.at_punct(";") {
                        self.bump();
                    }
                }
                let _ = self.eat_punct(";");
            }
            SyntaxKind::ScalarFunctionDef => {
                let _ = self.eat_kw("scalar");
                let _ = self.eat_kw("function");
                self.parse_name_node();
                if self.at_kw("with") && self.at_kw_n(1, "parameters") {
                    self.parse_param_list();
                }
                if self.eat_kw("returns") {
                    if self.at_kw("type") && self.at_kw_n(1, "of") {
                        self.eat_kw("type");
                        self.eat_kw("of");
                        if self.at_kind(SyntaxKind::Ident) {
                            self.bump();
                        }
                    } else {
                        self.parse_type_ref();
                    }
                }
                if self.at_kw("implemented") {
                    self.eat_kw("implemented");
                    let _ = self.eat_kw("by");
                    while !self.is_eof() && !self.at_punct(";") {
                        self.bump();
                    }
                }
                let _ = self.eat_punct(";");
            }
            SyntaxKind::ViewEntityDef | SyntaxKind::ViewDef => {
                let _ = self.eat_kw("view");
                let _ = self.eat_kw("entity");
                self.parse_name_node();

                if self.at_kw("with") && self.at_kw_n(1, "parameters") {
                    self.parse_param_list();
                }

                // Optional `provider contract transactional_query` before `as projection on`
                if self.at_kw("provider") {
                    self.eat_kw("provider");
                    let _ = self.eat_kw("contract");
                    if self.at_kind(SyntaxKind::Ident) {
                        self.bump();
                    }
                }

                // `as select [distinct] from <ds>` or `as projection on <ds>`
                if self.at_kw("as") {
                    if self.at_kw_n(1, "projection") {
                        self.parse_projection_source();
                    } else {
                        self.parse_select_source();
                    }
                } else if self.at_kw("select") {
                    self.parse_select_source();
                }

                // Optional `provider contract transactional_query` (projection views)
                if self.at_kw("provider") {
                    self.eat_kw("provider");
                    let _ = self.eat_kw("contract");
                    if self.at_kind(SyntaxKind::Ident) {
                        self.bump();
                    }
                }

                // Header joins & associations/compositions before `{`
                self.parse_joins_and_associations();

                // Element list `{ ... }`
                if self.at_punct("{") {
                    self.parse_element_block();
                }

                // Trailing clauses: WHERE, GROUP BY, HAVING, UNION [ALL] / INTERSECT / EXCEPT
                self.parse_query_tail_clauses();
                let _ = self.eat_punct(";");
            }
            _ => {
                // Fallback consume until `;` or EOF
                while !self.is_eof() && !self.at_punct(";") {
                    self.bump();
                }
                let _ = self.eat_punct(";");
            }
        }

        self.builder.finish_node();
    }

    fn parse_extend_view_def(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::ExtendViewDef.into());
        self.eat_kw("extend");
        let is_entity_block = self.eat_kw("abstract") || self.eat_kw("custom");
        if !is_entity_block {
            let _ = self.eat_kw("view");
        }
        let _ = self.eat_kw("entity");
        self.parse_name_node();
        let _ = self.eat_kw("with");
        // Optional classic extension name (`extend view ZV with ZV_EXT { ... }`)
        if !is_entity_block
            && self.at_kind(SyntaxKind::Ident)
            && !self.at_kw("association")
            && !self.at_kw("composition")
            && !self.at_join_start()
        {
            self.bump();
        }
        self.parse_joins_and_associations();
        if self.at_punct("{") {
            if is_entity_block {
                self.parse_abstract_entity_block();
            } else {
                self.parse_element_block();
            }
        }
        let _ = self.eat_punct(";");
        self.builder.finish_node();
    }

    fn parse_hierarchy_header(&mut self) {
        let _ = self.eat_kw("as");
        let _ = self.eat_kw("parent");
        let _ = self.eat_kw("child");
        let _ = self.eat_kw("hierarchy");
        if !self.at_punct("(") {
            return;
        }
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Group.into());
        self.bump(); // `(`
        while !self.is_eof() && !self.at_punct(")") {
            if self.at_kw("source") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::SelectSource.into());
                self.eat_kw("source");
                self.parse_data_source();
                self.builder.finish_node();
            } else if self.at_kw("child")
                && self.at_kw_n(1, "to")
                && self.at_kw_n(2, "parent")
                && self.at_kw_n(3, "association")
            {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::AssociationDef.into());
                self.eat_kw("child");
                self.eat_kw("to");
                self.eat_kw("parent");
                self.eat_kw("association");
                self.parse_data_source();
                self.builder.finish_node();
            } else if self.at_kw("start") && self.at_kw_n(1, "where") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::WhereClause.into());
                self.eat_kw("start");
                self.eat_kw("where");
                self.parse_cond();
                self.builder.finish_node();
            } else if self.at_kw("siblings") && self.at_kw_n(1, "order") && self.at_kw_n(2, "by") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::GroupByClause.into());
                self.eat_kw("siblings");
                self.eat_kw("order");
                self.eat_kw("by");
                while !self.is_eof() && !self.at_punct(")") {
                    self.parse_expr();
                    let _ = self.eat_kw("ascending") || self.eat_kw("descending");
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                self.builder.finish_node();
            } else if self.at_kw("directory")
                || self.at_kw("filter")
                || self.at_kw("by")
                || self.at_kw("depth")
                || self.at_kw("multiple")
                || self.at_kw("parents")
                || self.at_kw("not")
                || self.at_kw("allowed")
                || self.at_kw("orphans")
                || self.at_kw("ignore")
                || self.at_kw("root")
                || self.at_kw("error")
                || self.at_kw("cycles")
                || self.at_kw("breakup")
                || self.at_kw("generate")
                || self.at_kw("spantree")
                || self.at_kw("cache")
                || self.at_kw("on")
                || self.at_kw("off")
                || self.at_kw("force")
            {
                self.bump_as(SyntaxKind::Keyword);
            } else {
                self.bump();
            }
        }
        self.expect_punct(")");
        self.builder.finish_node();
    }

    fn classify_define_kind(&self) -> SyntaxKind {
        let mut i = 1; // after `define`
        while let Some(w) = self.peek_text(i) {
            let low = w.to_ascii_lowercase();
            match low.as_str() {
                "root" | "transient" | "external" => i += 1,
                "custom" => return SyntaxKind::CustomEntityDef,
                "abstract" => return SyntaxKind::AbstractEntityDef,
                "hierarchy" => return SyntaxKind::HierarchyDef,
                "table" if self.at_kw_n(i + 1, "function") => return SyntaxKind::TableFunctionDef,
                "table" if self.at_kw_n(i + 1, "entity") => return SyntaxKind::TableEntityDef,
                "type" => return SyntaxKind::TypeDef,
                "scalar" if self.at_kw_n(i + 1, "function") => {
                    return SyntaxKind::ScalarFunctionDef;
                }
                "view" => {
                    return if self.at_kw_n(i + 1, "entity") {
                        SyntaxKind::ViewEntityDef
                    } else {
                        SyntaxKind::ViewDef
                    };
                }
                "behavior" => return SyntaxKind::BehaviorDef,
                "service" => return SyntaxKind::ServiceDef,
                "role" | "accesspolicy" => return SyntaxKind::RoleDef,
                _ => break,
            }
        }
        SyntaxKind::ViewEntityDef
    }

    fn parse_name_node(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Name.into());
        if self.at_kind(SyntaxKind::Ident) {
            self.bump();
        }
        self.builder.finish_node();
    }

    fn parse_alias_node(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Alias.into());
        if self.at_kw("as") || self.at_kw("alias") {
            self.bump_as(SyntaxKind::Keyword);
        }
        if self.at_kind(SyntaxKind::Ident) {
            self.bump();
        }
        self.builder.finish_node();
    }

    fn parse_param_list(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::ParamList.into());
        self.eat_kw("with");
        self.eat_kw("parameters");
        loop {
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if !self.at_kind(SyntaxKind::Ident)
                || self.at_kw("as")
                || self.at_kw("select")
                || self.at_kw("returns")
                || self.at_punct("{")
            {
                break;
            }
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Param.into());
            self.bump(); // parameter name
            if self.eat_punct(":") {
                self.parse_type_ref();
            }
            self.builder.finish_node();
            if !self.eat_punct(",") {
                break;
            }
        }
        self.builder.finish_node();
    }

    fn parse_type_ref(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::TypeRef.into());
        // e.g. `abap.char( 10 )`, `abap.dec( 16, 2 )`, `/dmo/currency_code`, `abap.dats`
        if self.at_kind(SyntaxKind::Ident) {
            self.bump();
            while self.at_punct(".") {
                self.bump();
                if self.at_kind(SyntaxKind::Ident) {
                    self.bump();
                }
            }
            if self.at_punct("(") {
                self.bump();
                while !self.is_eof() && !self.at_punct(")") {
                    self.bump();
                }
                self.expect_punct(")");
            }
        }
        self.builder.finish_node();
    }

    fn parse_select_source(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::SelectSource.into());
        let _ = self.eat_kw("as");
        let _ = self.eat_kw("select");
        let _ = self.eat_kw("distinct");
        let _ = self.eat_kw("from");
        self.parse_data_source();
        self.builder.finish_node();
    }

    fn parse_projection_source(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::ProjectionSource.into());
        let _ = self.eat_kw("as");
        let _ = self.eat_kw("projection");
        let _ = self.eat_kw("on");
        self.parse_data_source();
        self.builder.finish_node();
    }

    fn parse_data_source(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::DataSource.into());
        if self.at_kind(SyntaxKind::Ident) {
            self.bump();
        }
        // Optional parameterized view arguments `( p1 : expr, p2 : expr )`
        if self.at_punct("(") {
            self.parse_arg_list();
        }
        if self.at_kw("as") {
            self.parse_alias_node();
        }
        self.builder.finish_node();
    }

    fn parse_joins_and_associations(&mut self) {
        loop {
            if self.at_join_start() {
                self.parse_join_clause();
            } else if self.at_kw("association") || self.at_kw("composition") {
                self.parse_association_def();
            } else if self.at_kw("provider") {
                self.eat_kw("provider");
                let _ = self.eat_kw("contract");
                if self.at_kind(SyntaxKind::Ident) {
                    self.bump();
                }
            } else {
                break;
            }
        }
    }

    fn at_join_start(&self) -> bool {
        self.at_kw("join")
            || (self.at_kw("inner") && self.at_kw_n(1, "join"))
            || (self.at_kw("cross") && self.at_kw_n(1, "join"))
            || ((self.at_kw("left") || self.at_kw("right"))
                && (self.at_kw_n(1, "join")
                    || (self.at_kw_n(1, "outer") && self.at_kw_n(2, "join"))))
    }

    fn parse_join_clause(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::JoinClause.into());
        let _ = self.eat_kw("inner")
            || self.eat_kw("left")
            || self.eat_kw("right")
            || self.eat_kw("cross");
        let _ = self.eat_kw("outer");
        let _ = self.eat_kw("join");
        if self.eat_kw("to") {
            if self.eat_kw("exact") {
                let _ = self.eat_kw("one");
            } else {
                let _ = self.eat_kw("one") || self.eat_kw("many");
            }
        }
        self.parse_data_source();
        if self.at_kw("on") {
            self.parse_on_clause();
        }
        self.builder.finish_node();
    }

    fn parse_on_clause(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::OnClause.into());
        self.eat_kw("on");
        self.parse_cond();
        self.builder.finish_node();
    }

    fn parse_association_def(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::AssociationDef.into());
        let _ = self.eat_kw("association") || self.eat_kw("composition");

        // Optional cardinality `[0..*]` / `[1..1]` / `of exact one to many`
        if self.at_punct("[") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Cardinality.into());
            self.bump();
            while !self.is_eof() && !self.at_punct("]") {
                self.bump();
            }
            self.expect_punct("]");
            self.builder.finish_node();
        } else if (self.at_kw("of") || self.at_kw("to"))
            && (self.at_kw_n(1, "one") || self.at_kw_n(1, "exact") || self.at_kw_n(1, "many"))
        {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Cardinality.into());
            let _ = self.eat_kw("of") || self.eat_kw("to");
            while self.at_kw("exact") || self.at_kw("one") || self.at_kw("many") || self.at_kw("to")
            {
                self.bump_as(SyntaxKind::Keyword);
            }
            self.builder.finish_node();
        }

        let _ = self.eat_kw("to") || self.eat_kw("of");
        let _ = self.eat_kw("parent");

        // Target entity
        self.parse_data_source();

        // Optional `as _Assoc` (may already be consumed by `parse_data_source` as `Alias`, or here)
        if self.at_kw("as") {
            self.parse_alias_node();
        }

        if self.at_kw("on") {
            self.parse_on_clause();
        }

        if (self.at_kw("with") && self.at_kw_n(1, "default") && self.at_kw_n(2, "filter"))
            || (self.at_kw("default") && self.at_kw_n(1, "filter"))
        {
            self.emit_trivia();
            self.builder
                .start_node(SyntaxKind::DefaultFilterClause.into());
            let _ = self.eat_kw("with");
            self.eat_kw("default");
            self.eat_kw("filter");
            self.parse_cond();
            self.builder.finish_node();
        }

        if self.at_kw("on") {
            self.parse_on_clause();
        }

        self.builder.finish_node();
    }

    fn parse_enum_block(&mut self) {
        if !self.at_punct("{") {
            return;
        }
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Block.into());
        self.bump(); // `{`
        while !self.is_eof() && !self.at_punct("}") {
            let before = self.pos;
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Element.into());
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if !self.is_eof() && !self.at_punct("}") {
                if self.at_kind(SyntaxKind::Ident) {
                    self.bump();
                }
                if self.eat_punct("=") {
                    if self.at_kw("initial") {
                        self.bump_as(SyntaxKind::Keyword);
                    } else {
                        self.parse_expr();
                    }
                }
                while self.at_kind(SyntaxKind::AtLt) {
                    self.parse_annotation();
                }
                let _ = self.eat_punct(";") || self.eat_punct(",");
            }
            self.builder.finish_node();
            if self.pos == before && !self.is_eof() && !self.at_punct("}") {
                self.bump();
            }
        }
        self.expect_punct("}");
        self.builder.finish_node();
    }

    fn parse_abstract_entity_block(&mut self) {
        if !self.at_punct("{") {
            return;
        }
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Block.into());
        self.bump(); // `{`
        while !self.is_eof() && !self.at_punct("}") {
            let before = self.pos;
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Element.into());
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if !self.is_eof() && !self.at_punct("}") {
                if self.at_kw("include") {
                    self.eat_kw("include");
                    while !self.is_eof()
                        && !self.at_punct(";")
                        && !self.at_punct(",")
                        && !self.at_punct("}")
                    {
                        if self.at_kw("with") || self.at_kw("suffix") || self.at_kw("as") {
                            self.bump_as(SyntaxKind::Keyword);
                        } else {
                            self.bump();
                        }
                    }
                } else {
                    let _ = self.eat_kw("key");
                    let _ = self.eat_kw("virtual");
                    if self.at_kind(SyntaxKind::Ident) {
                        self.bump();
                    }
                    if self.eat_punct(":") {
                        if self.at_kw("association") || self.at_kw("composition") {
                            self.parse_association_def();
                        } else {
                            self.parse_type_ref();
                            if self.at_kw("not") && self.at_kw_n(1, "null") {
                                self.eat_kw("not");
                                self.eat_kw("null");
                            } else {
                                let _ = self.eat_kw("null");
                            }
                            if self.at_kw("with") {
                                while !self.is_eof()
                                    && !self.at_punct(";")
                                    && !self.at_punct(",")
                                    && !self.at_punct("}")
                                    && !self.at_kind(SyntaxKind::AtLt)
                                {
                                    self.bump();
                                }
                            }
                        }
                    }
                }
                while self.at_kind(SyntaxKind::AtLt) {
                    self.parse_annotation();
                }
                let _ = self.eat_punct(";") || self.eat_punct(",");
            }
            self.builder.finish_node();
            if self.pos == before && !self.is_eof() && !self.at_punct("}") {
                self.bump();
            }
        }
        self.expect_punct("}");
        self.builder.finish_node();
    }

    fn parse_element_block(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Block.into());
        self.expect_punct("{");

        while !self.is_eof() && !self.at_punct("}") {
            self.parse_select_element();
        }

        self.expect_punct("}");
        self.builder.finish_node();
    }

    fn parse_select_element(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Element.into());

        while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
            self.parse_annotation();
        }

        if self.at_punct("}") || self.is_eof() {
            self.builder.finish_node();
            return;
        }

        if self.at_kw("association") || self.at_kw("composition") {
            self.parse_association_def();
            let _ = self.eat_punct(",") || self.eat_punct(";");
            self.builder.finish_node();
            return;
        }

        let _ = self.eat_kw("key");
        let _ = self.eat_kw("virtual");
        if self.at_kw("localized")
            && self.peek_sig(1).is_some_and(|t| {
                matches!(t.kind, SyntaxKind::Ident | SyntaxKind::DollarIdent)
                    && !self.at_kw_n(1, "as")
            })
        {
            self.eat_kw("localized");
        }

        // Element expression
        self.parse_expr();

        // Optional `: type_ref` / `: localized` / `: redirected to ...`
        if self.eat_punct(":") {
            if self.at_kw("redirected") {
                self.eat_kw("redirected");
                let _ = self.eat_kw("to");
                let _ = self.eat_kw("parent") || self.eat_kw("composition");
                let _ = self.eat_kw("child");
                if self.at_kind(SyntaxKind::Ident) {
                    self.bump();
                }
            } else if self.at_kw("localized") {
                self.eat_kw("localized");
            } else {
                self.parse_type_ref();
            }
        }

        // Optional `as <Alias>`
        if self.at_kw("as") {
            self.parse_alias_node();
        }

        // Optional `: redirected to [parent | composition child] <Entity>` or `: localized` after alias
        if self.eat_punct(":") {
            if self.at_kw("localized") {
                self.eat_kw("localized");
            } else {
                let _ = self.eat_kw("redirected");
                let _ = self.eat_kw("to");
                let _ = self.eat_kw("parent") || self.eat_kw("composition");
                let _ = self.eat_kw("child");
                if self.at_kind(SyntaxKind::Ident) {
                    self.bump();
                }
            }
        }

        // Trailing `@<` post-element annotations
        while self.at_kind(SyntaxKind::AtLt) {
            self.parse_annotation();
        }

        let _ = self.eat_punct(",") || self.eat_punct(";");
        self.builder.finish_node();
    }

    fn parse_query_tail_clauses(&mut self) {
        if self.at_kw("where") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::WhereClause.into());
            self.eat_kw("where");
            self.parse_cond();
            self.builder.finish_node();
        }

        if self.at_kw("group") && self.at_kw_n(1, "by") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::GroupByClause.into());
            self.eat_kw("group");
            self.eat_kw("by");
            loop {
                self.parse_expr();
                if !self.eat_punct(",") {
                    break;
                }
            }
            self.builder.finish_node();
        }

        if self.at_kw("having") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::HavingClause.into());
            self.eat_kw("having");
            self.parse_cond();
            self.builder.finish_node();
        }

        while self.at_kw("union") || self.at_kw("intersect") || self.at_kw("except") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::UnionClause.into());
            let _ = self.eat_kw("union") || self.eat_kw("intersect") || self.eat_kw("except");
            let _ = self.eat_kw("all");
            if self.at_kw("select") {
                self.parse_select_source();
            }
            self.parse_joins_and_associations();
            if self.at_punct("{") {
                self.parse_element_block();
            }
            if self.at_kw("where") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::WhereClause.into());
                self.eat_kw("where");
                self.parse_cond();
                self.builder.finish_node();
            }
            if self.at_kw("group") && self.at_kw_n(1, "by") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::GroupByClause.into());
                self.eat_kw("group");
                self.eat_kw("by");
                loop {
                    self.parse_expr();
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                self.builder.finish_node();
            }
            if self.at_kw("having") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::HavingClause.into());
                self.eat_kw("having");
                self.parse_cond();
                self.builder.finish_node();
            }
            self.builder.finish_node();
        }
    }

    // ── DDLS Expressions & Conditions ────────────────────────────────────

    fn parse_cond(&mut self) {
        self.parse_cond_or();
    }

    fn parse_cond_or(&mut self) {
        self.emit_trivia();
        let cp = self.builder.checkpoint();
        self.parse_cond_and();
        while self.at_kw("or") {
            self.builder
                .start_node_at(cp, SyntaxKind::LogicalExpr.into());
            self.eat_kw("or");
            self.parse_cond_and();
            self.builder.finish_node();
        }
    }

    fn parse_cond_and(&mut self) {
        self.emit_trivia();
        let cp = self.builder.checkpoint();
        self.parse_cond_not();
        while self.at_kw("and") {
            self.builder
                .start_node_at(cp, SyntaxKind::LogicalExpr.into());
            self.eat_kw("and");
            self.parse_cond_not();
            self.builder.finish_node();
        }
    }

    fn parse_cond_not(&mut self) {
        if self.at_kw("not") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::NotExpr.into());
            self.eat_kw("not");
            self.parse_cond_not();
            self.builder.finish_node();
            return;
        }
        if self.at_punct("(") && self.looks_like_paren_cond() {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::ParenExpr.into());
            self.bump();
            self.parse_cond();
            self.expect_punct(")");
            self.builder.finish_node();
            return;
        }
        self.parse_comparison();
    }

    fn looks_like_paren_cond(&self) -> bool {
        // Scan inside matching `(` ... `)` at depth 1 for boolean/comparison keywords or operators.
        let mut depth = 0i32;
        let mut n = 0usize;
        while let Some(tok) = self.peek_sig(n) {
            let txt = tok.text(self.src);
            if tok.kind == SyntaxKind::Punct && txt == "(" {
                depth += 1;
            } else if tok.kind == SyntaxKind::Punct && txt == ")" {
                depth -= 1;
                if depth == 0 {
                    return false;
                }
            } else if depth == 1 {
                if tok.kind == SyntaxKind::Punct
                    && matches!(txt, "=" | "<>" | "!=" | "<" | "<=" | ">" | ">=")
                {
                    return true;
                }
                if tok.kind == SyntaxKind::Ident
                    && matches!(
                        txt.to_ascii_lowercase().as_str(),
                        "and" | "or" | "not" | "is" | "like" | "between" | "in"
                    )
                {
                    return true;
                }
            }
            n += 1;
        }
        false
    }

    fn parse_comparison(&mut self) {
        self.emit_trivia();
        let cp = self.builder.checkpoint();
        self.parse_expr();

        // `IS [NOT] NULL` / `IS [NOT] INITIAL`
        if self.at_kw("is") {
            self.builder
                .start_node_at(cp, SyntaxKind::ComparisonExpr.into());
            self.eat_kw("is");
            let _ = self.eat_kw("not");
            let _ = self.eat_kw("null") || self.eat_kw("initial");
            self.builder.finish_node();
            return;
        }

        // `[NOT] BETWEEN a AND b` / `[NOT] LIKE pat` / `[NOT] IN ( ... )`
        let has_not = self.at_kw("not")
            && (self.at_kw_n(1, "between") || self.at_kw_n(1, "like") || self.at_kw_n(1, "in"));
        if has_not || self.at_kw("between") || self.at_kw("like") || self.at_kw("in") {
            self.builder
                .start_node_at(cp, SyntaxKind::ComparisonExpr.into());
            let _ = self.eat_kw("not");
            if self.eat_kw("between") {
                self.parse_expr();
                let _ = self.eat_kw("and");
                self.parse_expr();
            } else if self.eat_kw("like") {
                self.parse_expr();
                if self.eat_kw("escape") {
                    self.parse_expr();
                }
            } else if self.eat_kw("in") && self.eat_punct("(") {
                while !self.is_eof() && !self.at_punct(")") {
                    self.parse_expr();
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                self.expect_punct(")");
            }
            self.builder.finish_node();
            return;
        }

        // Binary comparison `=`, `<>`, `!=`, `<`, `<=`, `>`, `>=`
        if self.peek_sig(0).is_some_and(|t| {
            t.kind == SyntaxKind::Punct
                && matches!(
                    t.text(self.src),
                    "=" | "<>" | "!=" | "<" | "<=" | ">" | ">="
                )
        }) {
            self.builder
                .start_node_at(cp, SyntaxKind::ComparisonExpr.into());
            self.bump();
            self.parse_expr();
            self.builder.finish_node();
        }
    }

    fn parse_expr(&mut self) {
        self.parse_expr_add();
    }

    fn parse_expr_add(&mut self) {
        self.emit_trivia();
        let cp = self.builder.checkpoint();
        self.parse_expr_mul();
        while self.at_punct("+") || self.at_punct("-") {
            self.builder
                .start_node_at(cp, SyntaxKind::BinaryExpr.into());
            self.bump();
            self.parse_expr_mul();
            self.builder.finish_node();
        }
    }

    fn parse_expr_mul(&mut self) {
        self.emit_trivia();
        let cp = self.builder.checkpoint();
        self.parse_expr_unary();
        while self.at_punct("*") || self.at_punct("/") {
            self.builder
                .start_node_at(cp, SyntaxKind::BinaryExpr.into());
            self.bump();
            self.parse_expr_unary();
            self.builder.finish_node();
        }
    }

    fn parse_expr_unary(&mut self) {
        if self.at_punct("-") || self.at_punct("+") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::UnaryExpr.into());
            self.bump();
            self.parse_expr_unary();
            self.builder.finish_node();
            return;
        }
        self.parse_expr_primary();
    }

    fn parse_expr_primary(&mut self) {
        // Parenthesized expression
        if self.at_punct("(") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::ParenExpr.into());
            self.bump();
            self.parse_expr();
            self.expect_punct(")");
            self.builder.finish_node();
            return;
        }

        // `cast( expr as type_ref [preserving type] )`
        if self.at_kw("cast") && self.peek_text(1) == Some("(") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::CastExpr.into());
            self.eat_kw("cast");
            self.expect_punct("(");
            self.parse_expr();
            let _ = self.eat_kw("as");
            self.parse_type_ref();
            if self.eat_kw("preserving") {
                let _ = self.eat_kw("type");
            }
            self.expect_punct(")");
            self.builder.finish_node();
            return;
        }

        // `case [operand] when ... then ... [else ...] end`
        if self.at_kw("case") {
            self.parse_case_expr();
            return;
        }

        // Parameter shorthand `:p_name`
        if self.at_punct(":")
            && self
                .peek_sig(1)
                .is_some_and(|t| t.kind == SyntaxKind::Ident)
        {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::ParamRef.into());
            self.bump(); // `:`
            self.bump(); // ident
            self.builder.finish_node();
            return;
        }

        // Literals: string, number, true/false/null, or typed literal `abap.dats'20261227'`
        if self.at_kind(SyntaxKind::String)
            || self.at_kind(SyntaxKind::Number)
            || self.at_kw("true")
            || self.at_kw("false")
            || self.at_kw("null")
        {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Literal.into());
            if self.at_kind(SyntaxKind::Ident) {
                self.bump_as(SyntaxKind::Keyword);
            } else {
                self.bump();
            }
            self.builder.finish_node();
            return;
        }

        // Typed CDS literal `abap.<type>'...'` or `abap.<type>(len[,dec])'...'`
        // (e.g. `abap.dats'20261231'`, `abap.dec(10,2)'12.34'`, `abap.char'X'`, `abap.curr'EUR'`)
        if let Some(tok_count) = self.typed_cds_literal_len() {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Literal.into());
            for _ in 0..tok_count {
                self.bump();
            }
            self.builder.finish_node();
            return;
        }

        // Function / aggregate / window call: `ident ( ... ) [OVER ( ... )]`
        if self.at_kind(SyntaxKind::Ident) && self.peek_text(1) == Some("(") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::CallExpr.into());
            self.bump();
            self.parse_arg_list();
            if self.at_kw("over") && self.peek_text(1) == Some("(") {
                self.parse_window_spec();
            }
            self.builder.finish_node();
            return;
        }

        // Bare wildcard `*` in CDS select list
        if self.at_punct("*") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::WildcardExpr.into());
            self.bump();
            self.builder.finish_node();
            return;
        }

        // Path expression: `ident` / `$projection.field` / `_Assoc[ 1: cond ].field` / `alias.*`
        if self.at_kind(SyntaxKind::Ident) || self.at_kind(SyntaxKind::DollarIdent) {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::PathExpr.into());
            self.bump();
            loop {
                if self.at_punct("[") {
                    self.parse_path_filter();
                }
                if self.at_punct(".") {
                    self.bump();
                    if self.at_punct("*") {
                        self.bump();
                        break;
                    }
                    if self.at_kind(SyntaxKind::Ident) || self.at_kind(SyntaxKind::DollarIdent) {
                        self.bump();
                    }
                } else {
                    break;
                }
            }
            self.builder.finish_node();
            return;
        }

        // Fallback token
        if !self.is_eof() {
            self.bump();
        }
    }

    fn parse_window_spec(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::WindowSpec.into());
        self.eat_kw("over");
        self.expect_punct("(");

        if self.at_kw("partition") && self.at_kw_n(1, "by") {
            self.emit_trivia();
            self.builder
                .start_node(SyntaxKind::PartitionByClause.into());
            self.eat_kw("partition");
            self.eat_kw("by");
            loop {
                if self.is_eof() || self.at_punct(")") {
                    break;
                }
                self.parse_expr();
                if !self.eat_punct(",") {
                    break;
                }
            }
            self.builder.finish_node();
        }

        if self.at_kw("order") && self.at_kw_n(1, "by") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::OrderByClause.into());
            self.eat_kw("order");
            self.eat_kw("by");
            loop {
                if self.is_eof() || self.at_punct(")") {
                    break;
                }
                self.parse_expr();
                let _ = self.eat_kw("ascending")
                    || self.eat_kw("asc")
                    || self.eat_kw("descending")
                    || self.eat_kw("desc");
                if !self.eat_punct(",") {
                    break;
                }
            }
            self.builder.finish_node();
        }

        if self.at_kw("rows") || self.at_kw("range") {
            self.emit_trivia();
            self.builder
                .start_node(SyntaxKind::WindowFrameClause.into());
            let _ = self.eat_kw("rows") || self.eat_kw("range");
            while !self.is_eof() && !self.at_punct(")") {
                if self.at_kw("between")
                    || self.at_kw("and")
                    || self.at_kw("unbounded")
                    || self.at_kw("preceding")
                    || self.at_kw("following")
                    || self.at_kw("current")
                    || self.at_kw("row")
                {
                    self.bump_as(SyntaxKind::Keyword);
                } else {
                    self.bump();
                }
            }
            self.builder.finish_node();
        }

        self.expect_punct(")");
        self.builder.finish_node();
    }

    fn typed_cds_literal_len(&self) -> Option<usize> {
        if !self.at_kw("abap")
            || self.peek_text(1) != Some(".")
            || !self
                .peek_sig(2)
                .is_some_and(|t| t.kind == SyntaxKind::Ident)
        {
            return None;
        }
        let mut i = 3;
        if self.peek_text(i) == Some("(") {
            i += 1;
            let mut depth = 1i32;
            while let Some(tok) = self.peek_sig(i) {
                let txt = tok.text(self.src);
                if tok.kind == SyntaxKind::Punct && txt == "(" {
                    depth += 1;
                } else if tok.kind == SyntaxKind::Punct && txt == ")" {
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                i += 1;
            }
            if depth != 0 {
                return None;
            }
        }
        if self
            .peek_sig(i)
            .is_some_and(|t| t.kind == SyntaxKind::String)
        {
            Some(i + 1)
        } else {
            None
        }
    }

    fn parse_path_filter(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::PathFilter.into());
        self.bump(); // `[`
        // Optional cardinality / join hints like `1:`, `inner:`, `left outer:`, `right outer:`,
        // `1, left outer: cond`, or standalone `[ left outer ]` / `[ right outer ]` before condition.
        if !self.at_punct("]") {
            loop {
                if self.at_kind(SyntaxKind::Number)
                    && matches!(self.peek_text(1), Some(":" | "," | "]"))
                {
                    self.bump();
                    if self.eat_punct(",") {
                        continue;
                    }
                    let _ = self.eat_punct(":");
                    break;
                }
                if (self.at_kw("inner") || self.at_kw("left") || self.at_kw("right"))
                    && (matches!(self.peek_text(1), Some(":" | "," | "]"))
                        || (self.at_kw_n(1, "outer")
                            && matches!(self.peek_text(2), Some(":" | "," | "]"))))
                {
                    let _ = self.eat_kw("inner") || self.eat_kw("left") || self.eat_kw("right");
                    let _ = self.eat_kw("outer");
                    if self.eat_punct(",") {
                        continue;
                    }
                    let _ = self.eat_punct(":");
                    break;
                }
                break;
            }
            if !self.at_punct("]") {
                self.parse_cond();
            }
        }
        self.expect_punct("]");
        self.builder.finish_node();
    }

    fn parse_arg_list(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::ArgList.into());
        self.expect_punct("(");

        let _ = self.eat_kw("distinct");

        while !self.is_eof() && !self.at_punct(")") {
            if self.at_punct("*") {
                self.bump();
            } else if self.at_kind(SyntaxKind::Ident)
                && matches!(self.peek_text(1), Some(":" | "=>"))
            {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::NamedArg.into());
                self.bump(); // param name
                self.bump(); // `:` or `=>`
                self.parse_expr();
                self.builder.finish_node();
            } else if self.at_kind(SyntaxKind::Ident)
                && self.peek_text(1) == Some("=")
                && self.peek_text(2) == Some(">")
            {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::NamedArg.into());
                self.bump();
                self.bump();
                self.bump();
                self.parse_expr();
                self.builder.finish_node();
            } else {
                self.parse_expr();
            }
            if !self.eat_punct(",") {
                break;
            }
        }

        self.expect_punct(")");
        self.builder.finish_node();
    }

    fn parse_case_expr(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::CaseExpr.into());
        self.eat_kw("case");

        let is_searched = self.at_kw("when");
        if !is_searched {
            self.parse_expr();
        }

        while self.at_kw("when") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::WhenClause.into());
            self.eat_kw("when");
            if is_searched {
                self.parse_cond();
            } else {
                self.parse_expr();
            }
            let _ = self.eat_kw("then");
            self.parse_expr();
            self.builder.finish_node();
        }

        if self.at_kw("else") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::ElseClause.into());
            self.eat_kw("else");
            self.parse_expr();
            self.builder.finish_node();
        }

        let _ = self.eat_kw("end");
        self.builder.finish_node();
    }

    // ── DDLX: Metadata Extensions (`ANNOTATE VIEW / ENTITY ...`) ─────────

    fn parse_ddlx_file(&mut self) {
        while !self.is_eof() {
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if self.is_eof() {
                break;
            }
            if self.at_kw("annotate") {
                self.parse_annotate_def();
            } else {
                self.bump();
            }
        }
    }

    fn parse_annotate_def(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::AnnotateDef.into());
        self.eat_kw("annotate");
        let _ = self.eat_kw("view") || self.eat_kw("entity");
        self.parse_name_node();
        let _ = self.eat_kw("with");

        if self.at_punct("{") {
            self.emit_trivia();
            self.builder.start_node(SyntaxKind::Block.into());
            self.bump(); // `{`
            while !self.is_eof() && !self.at_punct("}") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::Element.into());
                while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                    self.parse_annotation();
                }
                if !self.at_punct("}") && !self.is_eof() {
                    if !self.at_punct(";") {
                        self.bump();
                    }
                    let _ = self.eat_punct(";") || self.eat_punct(",");
                }
                self.builder.finish_node();
            }
            self.expect_punct("}");
            self.builder.finish_node();
        }
        let _ = self.eat_punct(";");
        self.builder.finish_node();
    }

    // ── BDEF: RAP Behavior Definitions ───────────────────────────────────

    fn parse_bdef_file(&mut self) {
        while !self.is_eof() {
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if self.is_eof() {
                break;
            }
            if (self.at_kw("define") || self.at_kw("extend")) && self.at_kw_n(1, "behavior") {
                self.parse_behavior_def();
            } else {
                self.parse_bdef_stmt();
            }
        }
    }

    fn parse_behavior_def(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::BehaviorDef.into());
        if !self.eat_kw("define") {
            let _ = self.eat_kw("extend");
        }
        self.eat_kw("behavior");
        let _ = self.eat_kw("for");
        self.parse_name_node();

        // Header clauses until `{` or `;` (abstract BDEFs may terminate with `;`)
        while !self.is_eof() && !self.at_punct("{") && !self.at_punct(";") {
            if self.at_kw("alias") {
                self.parse_alias_node();
            } else if self.at_kind(SyntaxKind::Ident)
                && is_bdef_keyword(self.peek_text(0).unwrap_or(""))
            {
                self.bump_as(SyntaxKind::Keyword);
            } else {
                self.bump();
            }
        }

        if self.at_punct("{") {
            self.parse_bdef_block();
        } else {
            let _ = self.eat_punct(";");
        }

        self.builder.finish_node();
    }

    fn parse_bdef_block(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Block.into());
        self.expect_punct("{");
        while !self.is_eof() && !self.at_punct("}") {
            self.parse_bdef_stmt();
        }
        self.expect_punct("}");
        self.builder.finish_node();
    }

    fn parse_bdef_stmt(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Stmt.into());
        while !self.is_eof() && !self.at_punct("}") {
            if self.at_punct(";") {
                self.bump();
                break;
            }
            if self.at_punct("{") {
                self.parse_bdef_block();
                // Optional trailing `;` after `{ ... }`
                let _ = self.eat_punct(";");
                break;
            }
            if self.at_punct("(") {
                self.parse_bdef_group();
                continue;
            }
            // Stop before a top-level `define behavior` / `extend behavior` if a header statement omitted `;`
            if (self.at_kw("define") || self.at_kw("extend")) && self.at_kw_n(1, "behavior") {
                break;
            }
            if self.at_kind(SyntaxKind::Ident) && is_bdef_keyword(self.peek_text(0).unwrap_or("")) {
                self.bump_as(SyntaxKind::Keyword);
            } else {
                self.bump();
            }
        }
        self.builder.finish_node();
    }

    fn parse_bdef_group(&mut self) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Group.into());
        self.expect_punct("(");
        while !self.is_eof() && !self.at_punct(")") {
            if self.at_punct("(") {
                self.parse_bdef_group();
            } else if self.at_kind(SyntaxKind::Ident)
                && is_bdef_keyword(self.peek_text(0).unwrap_or(""))
            {
                self.bump_as(SyntaxKind::Keyword);
            } else {
                self.bump();
            }
        }
        self.expect_punct(")");
        self.builder.finish_node();
    }

    // ── SRVD: Service Definitions ────────────────────────────────────────

    fn parse_srvd_file(&mut self) {
        while !self.is_eof() {
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if self.is_eof() {
                break;
            }
            if self.at_kw("define") && self.at_kw_n(1, "service") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::ServiceDef.into());
                self.eat_kw("define");
                self.eat_kw("service");
                self.parse_name_node();
                while !self.is_eof() && !self.at_punct("{") && !self.at_punct(";") {
                    if self.at_kw("provider")
                        || self.at_kw("contracts")
                        || self.at_kw("leading")
                        || self.at_kw("entity")
                    {
                        self.bump_as(SyntaxKind::Keyword);
                    } else {
                        self.bump();
                    }
                }
                if self.at_punct("{") {
                    self.parse_brace_block_with_keywords(&["expose", "as", "leading", "entity"]);
                }
                let _ = self.eat_punct(";");
                self.builder.finish_node();
            } else {
                self.bump();
            }
        }
    }

    // ── DCL: Access Control Roles ────────────────────────────────────────

    fn parse_dcl_file(&mut self) {
        while !self.is_eof() {
            while self.at_kind(SyntaxKind::At) || self.at_kind(SyntaxKind::AtLt) {
                self.parse_annotation();
            }
            if self.is_eof() {
                break;
            }
            if self.at_kw("define") && (self.at_kw_n(1, "role") || self.at_kw_n(1, "accesspolicy"))
            {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::RoleDef.into());
                self.eat_kw("define");
                let _ = self.eat_kw("role") || self.eat_kw("accesspolicy");
                self.parse_name_node();
                if self.at_punct("{") {
                    self.parse_brace_block_with_keywords(&[
                        "grant",
                        "select",
                        "on",
                        "where",
                        "and",
                        "or",
                        "not",
                        "is",
                        "null",
                        "initial",
                        "true",
                        "false",
                        "aspect",
                        "user",
                        "pfcg_auth",
                        "inheriting",
                        "conditions",
                        "from",
                        "entity",
                        "like",
                        "default",
                        "replacing",
                        "root",
                        "with",
                        "element",
                    ]);
                }
                let _ = self.eat_punct(";");
                self.builder.finish_node();
            } else if self.at_kw("define") && self.at_kw_n(1, "aspect") {
                self.emit_trivia();
                self.builder.start_node(SyntaxKind::AspectDef.into());
                self.eat_kw("define");
                self.eat_kw("aspect");
                self.parse_name_node();
                while !self.is_eof() && !self.at_punct("{") && !self.at_punct(";") {
                    if self.at_kind(SyntaxKind::Ident)
                        && let Some(txt) = self.peek_text(0)
                        && matches!(
                            txt.to_ascii_lowercase().as_str(),
                            "as" | "select"
                                | "from"
                                | "with"
                                | "user"
                                | "element"
                                | "where"
                                | "and"
                                | "or"
                                | "not"
                                | "is"
                                | "null"
                                | "initial"
                                | "true"
                                | "false"
                                | "filter"
                                | "by"
                        )
                    {
                        self.bump_as(SyntaxKind::Keyword);
                    } else {
                        self.bump();
                    }
                }
                if self.at_punct("{") {
                    self.parse_brace_block_with_keywords(&[
                        "as", "where", "and", "or", "not", "is", "null", "initial", "true",
                        "false", "filter", "by",
                    ]);
                }
                if self.at_kw("where") {
                    while !self.is_eof()
                        && !self.at_punct(";")
                        && !self.at_kw("define")
                        && !self.at_kind(SyntaxKind::At)
                        && !self.at_kind(SyntaxKind::AtLt)
                    {
                        if self.at_kind(SyntaxKind::Ident)
                            && let Some(txt) = self.peek_text(0)
                            && matches!(
                                txt.to_ascii_lowercase().as_str(),
                                "where"
                                    | "and"
                                    | "or"
                                    | "not"
                                    | "is"
                                    | "null"
                                    | "initial"
                                    | "true"
                                    | "false"
                                    | "like"
                                    | "aspect"
                                    | "user"
                            )
                        {
                            self.bump_as(SyntaxKind::Keyword);
                        } else {
                            self.bump();
                        }
                    }
                }
                let _ = self.eat_punct(";");
                self.builder.finish_node();
            } else {
                self.bump();
            }
        }
    }

    fn parse_brace_block_with_keywords(&mut self, keywords: &[&str]) {
        self.emit_trivia();
        self.builder.start_node(SyntaxKind::Block.into());
        self.expect_punct("{");
        let mut depth = 1i32;
        while !self.is_eof() && depth > 0 {
            if self.at_punct("{") {
                depth += 1;
                self.bump();
            } else if self.at_punct("}") {
                depth -= 1;
                if depth == 0 {
                    self.bump();
                    break;
                }
                self.bump();
            } else if self.at_kind(SyntaxKind::Ident)
                && let Some(txt) = self.peek_text(0)
                && keywords.iter().any(|kw| kw.eq_ignore_ascii_case(txt))
            {
                self.bump_as(SyntaxKind::Keyword);
            } else {
                self.bump();
            }
        }
        if depth > 0 {
            let span = self.current_span();
            self.errors.push(SyntaxError::new("expected `}`", span));
        }
        self.builder.finish_node();
    }
}

fn is_bdef_keyword(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "managed"
            | "unmanaged"
            | "projection"
            | "abstract"
            | "interface"
            | "strict"
            | "implementation"
            | "in"
            | "class"
            | "unique"
            | "with"
            | "draft"
            | "use"
            | "define"
            | "behavior"
            | "for"
            | "alias"
            | "persistent"
            | "table"
            | "lock"
            | "master"
            | "dependent"
            | "by"
            | "authorization"
            | "global"
            | "instance"
            | "etag"
            | "early"
            | "late"
            | "numbering"
            | "create"
            | "update"
            | "delete"
            | "field"
            | "readonly"
            | "mandatory"
            | "features"
            | "suppress"
            | "action"
            | "function"
            | "factory"
            | "internal"
            | "static"
            | "parameter"
            | "result"
            | "determination"
            | "validation"
            | "on"
            | "modify"
            | "save"
            | "association"
            | "mapping"
            | "corresponding"
            | "determine"
            | "side"
            | "effects"
            | "event"
            | "extensible"
            | "total"
            | "external"
            | "deep"
            | "additional"
            | "full"
            | "data"
            | "precheck"
            | "augment"
            | "extend"
            | "extension"
            | "affects"
            | "permissions"
            | "entity"
            | "hierarchy"
            | "messages"
    )
}
