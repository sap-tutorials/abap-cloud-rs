//! Recursive-descent ABAP Cloud expression, constructor-expression, string-template,
//! and place-expression parser over `abap-cloud-syntax` token slices.

use std::rc::Rc;

use abap_cloud_syntax::abap::SyntaxKind as K;
use abap_cloud_syntax::abap::SyntaxToken;
use abap_cloud_value::{
    AbapType, AbapValue, DecFloat, DecFloatKind, PackedDecimal, types::GenericKind,
};

use crate::model::{
    BinOp, CallReceiver, CompatibleTarget, CorrespondingMapping, HirCallArg, HirExpr, HirForClause,
    HirPlace, HirTemplatePart, HirValueRow, RaiseMessageSpec, TableLookup, TemplateAlign,
    TemplateAlpha, TemplateCase, TemplateDateFormat, TemplateExtraOptions, TemplateNumberFormat,
    TemplateSign, TemplateTimeFormat, TemplateTimestampFormat, UnaryOp,
};
use crate::types_lower::{TypeScope, kw_at, parse_type_spec_tokens, read_qualified_name};

const BUILTIN_FUNCTIONS: &[&str] = &[
    "LINES",
    "STRLEN",
    "NUMOFCHAR",
    "CHARLEN",
    "DBMAXLEN",
    "TO_UPPER",
    "TO_LOWER",
    "CONDENSE",
    "SUBSTRING",
    "SUBSTRING_AFTER",
    "SUBSTRING_BEFORE",
    "SUBSTRING_FROM",
    "SUBSTRING_TO",
    "CHAR_OFF",
    "REPLACE",
    "REVERSE",
    "REPEAT",
    "CONCAT_LINES_OF",
    "CONTAINS",
    "FIND",
    "FIND_ANY_OF",
    "FIND_ANY_NOT_OF",
    "FIND_END",
    "COUNT",
    "COUNT_ANY_OF",
    "COUNT_ANY_NOT_OF",
    "ABS",
    "SIGN",
    "CEIL",
    "FLOOR",
    "TRUNC",
    "FRAC",
    "ROUND",
    "RESCALE",
    "IPOW",
    "SQRT",
    "SIN",
    "COS",
    "TAN",
    "ASIN",
    "ACOS",
    "ATAN",
    "EXP",
    "LOG",
    "LOG10",
    "COSH",
    "SINH",
    "TANH",
    "NMAX",
    "NMIN",
    "XSDBOOL",
    "BOOLC",
    "LINE_EXISTS",
    "LINE_INDEX",
    "MATCHES",
    "MATCH",
    "SEGMENT",
    "SHIFT_LEFT",
    "SHIFT_RIGHT",
    "TO_MIXED",
    "FROM_MIXED",
    "DISTANCE",
    "CONTAINS_ANY_OF",
    "CONTAINS_ANY_NOT_OF",
    "CMAX",
    "CMIN",
    "XSTRLEN",
    "BIT-SET",
    "BIT_SET",
    "ESCAPE",
    "UTCLONG_CURRENT",
    "UTCLONG_ADD",
    "UTCLONG_DIFF",
];

pub struct ExprParser<'a, 's> {
    toks: &'a [SyntaxToken],
    pos: usize,
    scope: &'s TypeScope<'s>,
}

impl<'a, 's> ExprParser<'a, 's> {
    #[must_use]
    pub fn new(toks: &'a [SyntaxToken], scope: &'s TypeScope<'s>) -> Self {
        Self {
            toks,
            pos: 0,
            scope,
        }
    }

    #[must_use]
    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
    }

    #[must_use]
    pub fn is_eof(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn peek(&self) -> Option<&'a SyntaxToken> {
        self.toks.get(self.pos)
    }

    fn peek_n(&self, offset: usize) -> Option<&'a SyntaxToken> {
        self.toks.get(self.pos + offset)
    }

    fn bump(&mut self) -> Option<&'a SyntaxToken> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn at_kw(&self, kw: &str) -> bool {
        kw_at(self.toks, self.pos, kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.at_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn at_kind(&self, k: K) -> bool {
        self.peek().is_some_and(|t| t.kind() == k)
    }

    fn eat_kind(&mut self, k: K) -> bool {
        if self.at_kind(k) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Logical `OR` (lowest precedence).
    pub fn parse_cond(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("OR") {
            let rhs = self.parse_and()?;
            lhs = HirExpr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_not()?;
        while self.eat_kw("AND") {
            let rhs = self.parse_not()?;
            lhs = HirExpr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<HirExpr, String> {
        if self.eat_kw("NOT") {
            let inner = self.parse_not()?;
            return Ok(HirExpr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(inner),
            });
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> Result<HirExpr, String> {
        let lhs = self.parse_concat()?;

        // `IS [NOT] INITIAL | BOUND | ASSIGNED | COMPATIBLE WITH <spec>`
        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            if self.eat_kw("INITIAL") {
                return Ok(HirExpr::IsInitial {
                    expr: Box::new(lhs),
                    negated,
                });
            }
            if self.eat_kw("BOUND") {
                return Ok(HirExpr::IsBound {
                    expr: Box::new(lhs),
                    negated,
                });
            }
            if self.eat_kw("ASSIGNED") {
                let fs_name = match &lhs {
                    HirExpr::Var(n) => n.clone(),
                    _ => String::new(),
                };
                return Ok(HirExpr::IsAssigned { fs_name, negated });
            }
            if self.eat_kw("SUPPLIED") {
                let param_name = match &lhs {
                    HirExpr::Var(n) => n.clone(),
                    _ => String::new(),
                };
                return Ok(HirExpr::IsSupplied {
                    param_name,
                    negated,
                });
            }
            if self.eat_kw("INSTANCE") && self.eat_kw("OF") {
                let (cls_raw, next_i) = read_qualified_name(self.toks, self.pos);
                self.pos = next_i;
                return Ok(HirExpr::IsInstanceOf {
                    expr: Box::new(lhs),
                    class_name: cls_raw.to_ascii_uppercase(),
                    negated,
                });
            }
            if self.eat_kw("COMPATIBLE") && self.eat_kw("WITH") {
                let target = self.parse_compatible_target()?;
                return Ok(HirExpr::IsCompatibleWith {
                    expr: Box::new(lhs),
                    target,
                    negated,
                });
            }
            return Err(
                "expected INITIAL, BOUND, ASSIGNED, SUPPLIED, INSTANCE OF, or COMPATIBLE WITH after IS".into(),
            );
        }

        // `[NOT] BETWEEN low AND high`
        let neg_between = if self.at_kw("NOT")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("BETWEEN"))
        {
            self.pos += 1;
            true
        } else {
            false
        };
        if self.eat_kw("BETWEEN") {
            let low = self.parse_concat()?;
            if !self.eat_kw("AND") {
                return Err("expected AND in BETWEEN condition".into());
            }
            let high = self.parse_concat()?;
            return Ok(HirExpr::Between {
                expr: Box::new(lhs),
                low: Box::new(low),
                high: Box::new(high),
                negated: neg_between,
            });
        }

        // `[NOT] IN lt_range`
        let neg_in = if self.at_kw("NOT")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("IN"))
        {
            self.pos += 1;
            true
        } else {
            false
        };
        if self.eat_kw("IN") {
            let rhs = self.parse_concat()?;
            return Ok(HirExpr::Binary {
                op: if neg_in {
                    BinOp::NotInRange
                } else {
                    BinOp::InRange
                },
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            });
        }

        if let Some(op) = self.try_eat_cmp_op() {
            let rhs = self.parse_concat()?;
            return Ok(HirExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            });
        }

        Ok(lhs)
    }

    pub fn parse_compatible_target(&mut self) -> Result<CompatibleTarget, String> {
        if self.at_kw("TYPE")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
        {
            self.pos += 2;
            let e = self.parse_postfix()?;
            return Ok(CompatibleTarget::TypeOf(Box::new(e)));
        }
        if self.at_kw("LINE")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("TYPE"))
            && self
                .peek_n(2)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
        {
            self.pos += 3;
            let e = self.parse_postfix()?;
            return Ok(CompatibleTarget::LineTypeOf(Box::new(e)));
        }
        if self.at_kw("REF")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("TYPE"))
            && self
                .peek_n(2)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
        {
            self.pos += 3;
            let e = self.parse_postfix()?;
            return Ok(CompatibleTarget::RefTypeOf(Box::new(e)));
        }
        if self.at_kw("LINE")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
        {
            self.pos += 2;
            let (tname, next_i) = read_qualified_name(self.toks, self.pos);
            self.pos = next_i;
            return Ok(CompatibleTarget::LineOf(tname.to_ascii_uppercase()));
        }
        if self.at_kw("ANY")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("TABLE"))
        {
            self.pos += 2;
            return Ok(CompatibleTarget::Type(AbapType::Generic(
                GenericKind::AnyTable,
            )));
        }
        if self.at_kw("INDEX")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("TABLE"))
        {
            self.pos += 2;
            return Ok(CompatibleTarget::Type(AbapType::Generic(
                GenericKind::IndexTable,
            )));
        }
        if (self.at_kw("SORTED") || self.at_kw("HASHED") || self.at_kw("STANDARD"))
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("TABLE"))
            && !self
                .peek_n(2)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
        {
            let gk = if self.at_kw("SORTED") {
                GenericKind::SortedTable
            } else if self.at_kw("HASHED") {
                GenericKind::HashedTable
            } else {
                GenericKind::StandardTable
            };
            self.pos += 2;
            return Ok(CompatibleTarget::Type(AbapType::Generic(gk)));
        }
        if self.at_kw("TABLE")
            && !self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
        {
            self.pos += 1;
            return Ok(CompatibleTarget::Type(AbapType::Generic(
                GenericKind::StandardTable,
            )));
        }

        let start_pos = self.pos;
        let (ty, next_i) = parse_type_spec_tokens(self.toks, self.pos, self.scope);
        if ty == AbapType::Any
            && next_i > start_pos
            && !self.toks[start_pos].text().eq_ignore_ascii_case("ANY")
            && !self.toks[start_pos].text().eq_ignore_ascii_case("DATA")
        {
            // Unresolved named local/global type -> resolve dynamically at VM runtime!
            let (raw_n, after_n) = read_qualified_name(self.toks, start_pos);
            self.pos = after_n;
            return Ok(CompatibleTarget::Named(raw_n.to_ascii_uppercase()));
        }
        self.pos = next_i;
        Ok(CompatibleTarget::Type(ty))
    }

    fn try_eat_cmp_op(&mut self) -> Option<BinOp> {
        let t = self.peek()?;
        let txt = t.text();
        // `<` followed immediately by `>` (`<>`) or `=` (`<=` / `>=`) if split or combined
        if txt == "<"
            && let Some(n) = self.peek_n(1)
            && n.text_range().start() == t.text_range().end()
        {
            if n.text() == ">" {
                self.pos += 2;
                return Some(BinOp::Ne);
            }
            if n.text() == "=" {
                self.pos += 2;
                return Some(BinOp::Le);
            }
        }
        if txt == ">"
            && let Some(n) = self.peek_n(1)
            && n.text_range().start() == t.text_range().end()
            && n.text() == "="
        {
            self.pos += 2;
            return Some(BinOp::Ge);
        }
        let op = match txt.to_ascii_uppercase().as_str() {
            "=" | "EQ" => BinOp::Eq,
            "<>" | "NE" => BinOp::Ne,
            "<" | "LT" => BinOp::Lt,
            "<=" | "LE" => BinOp::Le,
            ">" | "GT" => BinOp::Gt,
            ">=" | "GE" => BinOp::Ge,
            "CO" => BinOp::Co,
            "CN" => BinOp::Cn,
            "CA" => BinOp::Ca,
            "NA" => BinOp::Na,
            "CS" => BinOp::Cs,
            "NS" => BinOp::Ns,
            "CP" => BinOp::Cp,
            "NP" => BinOp::Np,
            "BYTE-CO" => BinOp::ByteCo,
            "BYTE-CN" => BinOp::ByteCn,
            "BYTE-CA" => BinOp::ByteCa,
            "BYTE-NA" => BinOp::ByteNa,
            "BYTE-CS" => BinOp::ByteCs,
            "BYTE-NS" => BinOp::ByteNs,
            "O" | "Z" | "M" if self.looks_like_bit_cmp_rhs() => {
                match txt.to_ascii_uppercase().as_str() {
                    "O" => BinOp::BitO,
                    "Z" => BinOp::BitZ,
                    "M" => BinOp::BitM,
                    _ => unreachable!(),
                }
            }
            _ => return None,
        };
        self.pos += 1;
        Some(op)
    }

    /// Guard single-letter bit comparison operators `O` / `Z` / `M` so identifiers named `o`/`z`/`m`
    /// in named-argument lists, VALUE/LET bindings, or statement clauses are never mistaken for operators.
    fn looks_like_bit_cmp_rhs(&self) -> bool {
        let Some(next) = self.peek_n(1) else {
            return false;
        };
        if matches!(
            next.kind(),
            K::RParen | K::RBracket | K::Comma | K::Period | K::Colon | K::Selector | K::Dash
        ) {
            return false;
        }
        let next_txt = next.text();
        if matches!(
            next_txt,
            "=" | "+=" | "-=" | "*=" | "/=" | "&&=" | "?=" | "<>" | "<" | "<=" | ">" | ">="
        ) {
            return false;
        }
        let next_up = next_txt.to_ascii_uppercase();
        if matches!(
            next_up.as_str(),
            "THEN"
                | "ELSE"
                | "WHEN"
                | "AND"
                | "OR"
                | "IN"
                | "INTO"
                | "TO"
                | "FROM"
                | "WHERE"
                | "WITH"
                | "END"
                | "OF"
                | "BY"
                | "ON"
                | "UP"
                | "USING"
                | "EXCEPT"
                | "MAPPING"
                | "DISCARDING"
                | "DEFAULT"
                | "OPTIONAL"
                | "NEXT"
                | "FOR"
                | "GROUP"
                | "GROUPS"
                | "INDEX"
                | "EXPORTING"
                | "IMPORTING"
                | "CHANGING"
                | "RECEIVING"
                | "RETURNING"
                | "RAISING"
                | "SECONDS"
        ) {
            return false;
        }
        // Reject `a = 1 o = 2` where `next` is the RHS variable of a subsequent named assignment
        if self.peek_n(2).is_some_and(|t| t.text() == "=") {
            return false;
        }
        true
    }

    /// Parse general ABAP 2611/2702 value expression (supports `LET ... IN`, first-class Boolean
    /// Value Expressions `OR` / `AND` / `NOT` / comparisons, `&&`, arithmetic, and postfix chains!).
    pub fn parse_expr(&mut self) -> Result<HirExpr, String> {
        if self.at_kw("LET") {
            return self.parse_let_expr();
        }
        self.parse_cond()
    }

    fn parse_let_expr(&mut self) -> Result<HirExpr, String> {
        let _ = self.eat_kw("LET");
        let mut bindings = Vec::new();
        while !self.is_eof() && !self.at_kw("IN") {
            let vname = self
                .bump()
                .ok_or("expected variable name in LET")?
                .text()
                .to_ascii_uppercase();
            if self.eat_kw("TYPE") {
                let (_, next_i) = parse_type_spec_tokens(self.toks, self.pos, self.scope);
                self.pos = next_i;
            }
            if !self.eat_eq() {
                return Err(format!("expected `=` after `{vname}` in LET"));
            }
            let rhs = self.parse_concat()?;
            bindings.push((vname, rhs));
        }
        if !self.eat_kw("IN") {
            return Err("expected `IN` closing LET bindings".into());
        }
        let body = self.parse_expr()?;
        Ok(HirExpr::Let {
            bindings,
            body: Box::new(body),
        })
    }

    fn parse_concat(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_bit_or()?;
        while self.peek().is_some_and(|t| t.text() == "&&") {
            self.pos += 1;
            let rhs = self.parse_bit_or()?;
            lhs = HirExpr::Binary {
                op: BinOp::Concat,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bit_or(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_bit_xor()?;
        while self.at_kw("BIT-OR") {
            self.pos += 1;
            let rhs = self.parse_bit_xor()?;
            lhs = HirExpr::Binary {
                op: BinOp::BitOr,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bit_xor(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_bit_and()?;
        while self.at_kw("BIT-XOR") {
            self.pos += 1;
            let rhs = self.parse_bit_and()?;
            lhs = HirExpr::Binary {
                op: BinOp::BitXor,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_bit_and(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_additive()?;
        while self.at_kw("BIT-AND") {
            self.pos += 1;
            let rhs = self.parse_additive()?;
            lhs = HirExpr::Binary {
                op: BinOp::BitAnd,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_additive(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_multiplicative()?;
        while let Some(t) = self.peek() {
            // Only treat `-` as binary subtraction if NOT glued directly to previous identifier (`ls-comp` is handled in postfix!)
            let op = if t.text() == "+" {
                BinOp::Add
            } else if t.text() == "-" {
                BinOp::Sub
            } else {
                break;
            };
            self.pos += 1;
            let rhs = self.parse_multiplicative()?;
            lhs = HirExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> Result<HirExpr, String> {
        let mut lhs = self.parse_power()?;
        while let Some(t) = self.peek() {
            let up = t.text().to_ascii_uppercase();
            let op = match up.as_str() {
                "*" => BinOp::Mul,
                "/" => BinOp::Div,
                "DIV" => BinOp::IntDiv,
                "MOD" => BinOp::Mod,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_power()?;
            lhs = HirExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_power(&mut self) -> Result<HirExpr, String> {
        let lhs = self.parse_unary()?;
        if self.peek().is_some_and(|t| t.text() == "**") {
            self.pos += 1;
            let rhs = self.parse_power()?;
            return Ok(HirExpr::Binary {
                op: BinOp::Pow,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            });
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<HirExpr, String> {
        if let Some(t) = self.peek() {
            if t.text().eq_ignore_ascii_case("BIT-NOT") {
                self.pos += 1;
                let inner = self.parse_unary()?;
                return Ok(HirExpr::Unary {
                    op: UnaryOp::BitNot,
                    expr: Box::new(inner),
                });
            }
            if t.text() == "-" {
                self.pos += 1;
                let inner = self.parse_unary()?;
                return Ok(HirExpr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(inner),
                });
            }
            if t.text() == "+" {
                self.pos += 1;
                return self.parse_unary();
            }
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<HirExpr, String> {
        let mut expr = self.parse_primary()?;

        loop {
            // Glued component selector `-field`: in ABAP, `ls_row-price` or `lt_tab[ 1 ]-price`
            // has `Dash` glued to the following field name (`dash.end == next.start`)!
            if let Some(dash) = self.peek()
                && dash.kind() == K::Dash
                && let Some(next_tok) = self.peek_n(1)
                && next_tok.text_range().start() == dash.text_range().end()
                && matches!(next_tok.kind(), K::Ident | K::Keyword | K::Word)
            {
                let field = next_tok.text().to_ascii_uppercase();
                self.pos += 2;
                expr = HirExpr::Field {
                    base: Box::new(expr),
                    field,
                };
                continue;
            }

            // Instance selector `->` (`obj->attr` or `obj->meth( ... )`)
            if let Some(sel) = self.peek()
                && sel.kind() == K::Selector
                && sel.text() == "->"
                && let Some(member_tok) = self.peek_n(1)
            {
                let mut member = member_tok.text().to_ascii_uppercase();
                self.pos += 2;
                // Interface-qualified method `obj->if_oo_adt_classrun~main( ... )`
                if let Some(tilde) = self.peek()
                    && tilde.kind() == K::Selector
                    && tilde.text() == "~"
                    && let Some(rhs) = self.peek_n(1)
                {
                    member.push('~');
                    member.push_str(&rhs.text().to_ascii_uppercase());
                    self.pos += 2;
                }
                if self.at_kind(K::LParen) {
                    let receiver = match &expr {
                        HirExpr::Var(v) if v == "SUPER" => CallReceiver::Super,
                        _ => CallReceiver::Expr(Box::new(expr)),
                    };
                    let args = self.parse_call_parens()?;
                    expr = HirExpr::MethodCall {
                        receiver,
                        method: member,
                        args,
                    };
                } else {
                    expr = HirExpr::Field {
                        base: Box::new(expr),
                        field: member,
                    };
                }
                continue;
            }

            // ABAP Mesh path step: `ls_mesh-node1\_to_n2[ ls_row [k = v ...] ]`
            if let Some((assoc_name, consume_count)) = self.peek_mesh_assoc()
                && self
                    .peek_n(consume_count)
                    .is_some_and(|t| t.kind() == K::LBracket)
            {
                self.pos += consume_count + 1; // consume `\assoc` and `[`
                let mut source_row = None;
                let mut extra_keys = Vec::new();
                if !self.is_eof()
                    && !self.at_kind(K::RBracket)
                    && !self.looks_like_named_field_assign()
                {
                    source_row = Some(Box::new(self.parse_expr()?));
                }
                while !self.is_eof() && !self.at_kind(K::RBracket) {
                    let _ = self.eat_kw("AND");
                    if self.looks_like_named_field_assign() {
                        let k = self.read_field_lhs()?;
                        let v = self.parse_expr()?;
                        extra_keys.push((k, v));
                    } else {
                        break;
                    }
                }
                if !self.eat_kind(K::RBracket) {
                    return Err("expected `]` closing mesh path expression".into());
                }
                expr = HirExpr::MeshPath {
                    base: Box::new(expr),
                    assoc: assoc_name,
                    source_row,
                    extra_keys,
                    optional: false,
                    default: None,
                };
                continue;
            }

            // Table expression `itab[ ... ]` (must have `LBracket`)
            if self.at_kind(K::LBracket) {
                self.pos += 1;
                let lookup = self.parse_table_bracket_lookup()?;
                if !self.eat_kind(K::RBracket) {
                    return Err("expected `]` closing table expression".into());
                }
                expr = HirExpr::TableExpr {
                    table: Box::new(expr),
                    lookup,
                    optional: false,
                    default: None,
                };
                continue;
            }

            // ABAP offset / length substring slice: `base+off(len)` or `base+off`
            // Disambiguated from binary `+` because `+` is glued to the preceding token with zero whitespace!
            if self.pos > 0
                && let Some(plus_tok) = self.peek()
                && plus_tok.text() == "+"
                && plus_tok.text_range().start() == self.toks[self.pos - 1].text_range().end()
                && let Some(off_tok) = self.peek_n(1)
                && off_tok.text_range().start() == plus_tok.text_range().end()
            {
                self.pos += 1; // consume glued `+`
                let offset_expr = if off_tok.kind() == K::Number {
                    let n = off_tok.text().parse::<i32>().unwrap_or(0);
                    self.pos += 1;
                    HirExpr::Literal(AbapValue::Int4(n))
                } else if matches!(off_tok.kind(), K::Ident | K::Keyword | K::Word) {
                    let v = off_tok.text().to_ascii_uppercase();
                    self.pos += 1;
                    HirExpr::Var(v)
                } else if off_tok.kind() == K::LParen {
                    self.pos += 1;
                    let inner = self.parse_expr()?;
                    if !self.eat_kind(K::RParen) {
                        return Err("expected `)` closing offset expression".into());
                    }
                    inner
                } else {
                    break;
                };

                // Optional glued `(len)` immediately following offset
                let length_expr = if let Some(lp) = self.peek()
                    && lp.kind() == K::LParen
                    && lp.text_range().start() == self.toks[self.pos - 1].text_range().end()
                {
                    self.pos += 1;
                    let len_e = self.parse_expr()?;
                    if !self.eat_kind(K::RParen) {
                        return Err("expected `)` closing substring length".into());
                    }
                    Some(Box::new(len_e))
                } else {
                    None
                };

                expr = HirExpr::Substring {
                    base: Box::new(expr),
                    offset: Some(Box::new(offset_expr)),
                    length: length_expr,
                };
                continue;
            }

            break;
        }

        Ok(expr)
    }

    fn peek_mesh_assoc(&self) -> Option<(String, usize)> {
        let tok = self.peek()?;
        if tok.text() == "\\" {
            let next = self.peek_n(1)?;
            if matches!(next.kind(), K::Ident | K::Keyword | K::Word) {
                return Some((next.text().to_ascii_uppercase(), 2));
            }
            return None;
        }
        if tok.text().starts_with('\\') && tok.text().len() > 1 {
            return Some((tok.text()[1..].to_ascii_uppercase(), 1));
        }
        None
    }

    fn parse_primary(&mut self) -> Result<HirExpr, String> {
        let Some(tok) = self.peek() else {
            return Err("unexpected end of expression".into());
        };

        // Parenthesized expression or sub-condition `( ... )`
        if tok.kind() == K::LParen {
            self.pos += 1;
            let inner = self.parse_cond()?;
            if !self.eat_kind(K::RParen) {
                return Err("expected `)`".into());
            }
            return Ok(inner);
        }

        // Host variable escape `@expr` (used in `INTO @DATA(...)` / `FROM @lt_tab`)
        if tok.kind() == K::At {
            self.pos += 1;
            return self.parse_primary();
        }

        // Numeric literal
        if tok.kind() == K::Number {
            let txt = tok.text();
            self.pos += 1;
            if let Ok(v) = txt.parse::<i32>() {
                return Ok(HirExpr::Literal(AbapValue::Int4(v)));
            }
            if let Ok(v) = txt.parse::<i64>() {
                return Ok(HirExpr::Literal(AbapValue::Int8(v)));
            }
            if let Ok(v) = txt.parse::<f64>() {
                return Ok(HirExpr::Literal(AbapValue::Float(v)));
            }
            return Err(format!("invalid numeric literal `{txt}`"));
        }

        // Single-quoted `'...'` CHAR literal
        if tok.kind() == K::CharLiteral {
            let raw = unquote(tok.text(), '\'');
            let len = raw.chars().count().max(1);
            self.pos += 1;
            return Ok(HirExpr::Literal(AbapValue::Char {
                value: raw.trim_end_matches(' ').to_string(),
                len,
            }));
        }

        // Backtick `` `...` `` STRING literal
        if tok.kind() == K::StringLiteral {
            let raw = unquote(tok.text(), '`');
            self.pos += 1;
            return Ok(HirExpr::Literal(AbapValue::Str(Rc::from(raw))));
        }

        // String template `|hello|` or `|hello { expr }!|`
        if tok.kind() == K::TemplateFull {
            let text = decode_template_text(tok.text(), '|', '|');
            self.pos += 1;
            return Ok(HirExpr::Template(vec![HirTemplatePart::Text(text)]));
        }
        if tok.kind() == K::TemplateHead {
            return self.parse_string_template();
        }

        // ABAP 2611+ Typed Literal: `string`mystring``, `d`20271231``, `t`1253``, `b`true``, `i`42``, etc.
        if matches!(tok.kind(), K::Ident | K::Keyword | K::Word)
            && let Some(lit_tok) = self.peek_n(1)
            && lit_tok.text_range().start() == tok.text_range().end()
            && lit_tok.kind() == K::StringLiteral
        {
            let prefix = tok.text();
            let raw_content = unquote(lit_tok.text(), '`');
            self.pos += 2;
            let val = parse_typed_literal_value(prefix, &raw_content, '`')?;
            return Ok(HirExpr::Literal(val));
        }

        // Identifiers starting with `/` (`/ui2/cl_json=>serialize( ... )` or `/dmo/flight`)
        // Note: `abap-cloud-syntax` lexes `/ui2/cl_json` as a single `K::Word` token!
        let word_up = tok.text().to_ascii_uppercase();
        if word_up == "THROW" && self.looks_like_throw_expr() {
            return self.parse_throw_expr();
        }

        if matches!(
            word_up.as_str(),
            "VALUE"
                | "NEW"
                | "CONV"
                | "EXACT"
                | "REF"
                | "CORRESPONDING"
                | "COND"
                | "SWITCH"
                | "REDUCE"
                | "FILTER"
                | "CAST"
        ) && self.looks_like_constructor_expr()
        {
            return self.parse_constructor_expr(&word_up);
        }

        // Identifier / Builtin / Static `cls=>member` / Implicit `meth( ... )` / Field-Symbol `<fs>`
        if matches!(tok.kind(), K::Ident | K::Keyword | K::Word | K::Operator) {
            // Field symbol `<fs>` can be tokenized either as single `Word`/`Ident` `"<fs>"` OR `<` `fs` `>`!
            if tok.text() == "<"
                && let Some(mid) = self.peek_n(1)
                && let Some(gt) = self.peek_n(2)
                && gt.text() == ">"
            {
                let fs = format!("<{}>", mid.text().to_ascii_uppercase());
                self.pos += 3;
                return Ok(HirExpr::Var(fs));
            }

            let ident = tok.text().to_ascii_uppercase();
            self.pos += 1;

            // Built-in constants
            match ident.as_str() {
                "ABAP_TRUE" => return Ok(HirExpr::Literal(AbapValue::Bool(true))),
                "ABAP_FALSE" => return Ok(HirExpr::Literal(AbapValue::Bool(false))),
                "SPACE" => {
                    return Ok(HirExpr::Literal(AbapValue::Char {
                        value: String::new(),
                        len: 1,
                    }));
                }
                _ => {}
            }

            // Static selector `cls=>member` or `cls=>meth( ... )`
            if let Some(sel) = self.peek()
                && sel.kind() == K::Selector
                && sel.text() == "=>"
                && let Some(rhs) = self.peek_n(1)
            {
                let mut member = rhs.text().to_ascii_uppercase();
                self.pos += 2;
                if let Some(tilde) = self.peek()
                    && tilde.kind() == K::Selector
                    && tilde.text() == "~"
                    && let Some(trhs) = self.peek_n(1)
                {
                    member.push('~');
                    member.push_str(&trhs.text().to_ascii_uppercase());
                    self.pos += 2;
                }
                if self.at_kind(K::LParen) {
                    let args = self.parse_call_parens()?;
                    return Ok(HirExpr::MethodCall {
                        receiver: CallReceiver::Static(ident),
                        method: member,
                        args,
                    });
                }
                return Ok(HirExpr::StaticMember {
                    class_name: ident,
                    member,
                });
            }

            // Hyphenated built-in function `bit-set( n )` (lexed as `bit`, `-`, `set`, `(`)
            if ident == "BIT"
                && let Some(dash) = self.peek()
                && dash.kind() == K::Dash
                && dash.text_range().start() == self.toks[self.pos - 1].text_range().end()
                && let Some(rhs) = self.peek_n(1)
                && rhs.text_range().start() == dash.text_range().end()
                && rhs.text().eq_ignore_ascii_case("SET")
                && let Some(lp) = self.peek_n(2)
                && lp.kind() == K::LParen
                && lp.text_range().start() == rhs.text_range().end()
            {
                self.pos += 2; // consume `-` and `SET`
                let args = self.parse_call_parens()?;
                return Ok(HirExpr::BuiltinCall {
                    name: "BIT-SET".into(),
                    args,
                });
            }

            // Interface-qualified local call/attr `if_foo~bar`
            let mut full_ident = ident;
            if let Some(tilde) = self.peek()
                && tilde.kind() == K::Selector
                && tilde.text() == "~"
                && let Some(rhs) = self.peek_n(1)
            {
                full_ident.push('~');
                full_ident.push_str(&rhs.text().to_ascii_uppercase());
                self.pos += 2;
            }

            // Call `func_or_method( ... )` — in ABAP, `(` is always glued directly to the
            // identifier (`meth( ... )`), whereas `FOR k IN keys ( ... )` has whitespace before `(`!
            let ident_end = self.toks[self.pos - 1].text_range().end();
            if self
                .peek()
                .is_some_and(|lp| lp.kind() == K::LParen && lp.text_range().start() == ident_end)
            {
                // Special handling for `line_exists( itab[ ... ] )` and `line_index( itab[ ... ] )`
                // and `xsdbool( cond )` / `boolc( cond )` which take logical conditions inside `( ... )`!
                if matches!(full_ident.as_str(), "XSDBOOL" | "BOOLC") {
                    self.pos += 1;
                    let cond = self.parse_cond()?;
                    if !self.eat_kind(K::RParen) {
                        return Err(format!("expected `)` closing {full_ident}"));
                    }
                    return Ok(HirExpr::BuiltinCall {
                        name: full_ident,
                        args: vec![HirCallArg {
                            name: None,
                            expr: cond,
                            target_place: None,
                        }],
                    });
                }

                let args = self.parse_call_parens()?;
                if BUILTIN_FUNCTIONS.contains(&full_ident.as_str()) {
                    return Ok(HirExpr::BuiltinCall {
                        name: full_ident,
                        args,
                    });
                }
                return Ok(HirExpr::MethodCall {
                    receiver: CallReceiver::ImplicitMe,
                    method: full_ident,
                    args,
                });
            }

            return Ok(HirExpr::Var(full_ident));
        }

        Err(format!("unexpected token `{}` in expression", tok.text()))
    }

    fn looks_like_throw_expr(&self) -> bool {
        let mut p = self.pos + 1;
        while kw_at(self.toks, p, "RESUMABLE") || kw_at(self.toks, p, "SHORTDUMP") {
            p += 1;
        }
        let (_, after_name) = read_qualified_name(self.toks, p);
        after_name > p
            && self
                .toks
                .get(after_name)
                .is_some_and(|t| t.kind() == K::LParen)
    }

    fn parse_throw_expr(&mut self) -> Result<HirExpr, String> {
        let _ = self.eat_kw("THROW");
        let mut is_resumable = false;
        let mut is_shortdump = false;
        loop {
            if self.eat_kw("RESUMABLE") {
                is_resumable = true;
            } else if self.eat_kw("SHORTDUMP") {
                is_shortdump = true;
            } else {
                break;
            }
        }
        let (name, next_i) = read_qualified_name(self.toks, self.pos);
        self.pos = next_i;
        let class_name = name.to_ascii_uppercase();
        if !self.eat_kind(K::LParen) {
            return Err(format!("expected `(` after THROW `{class_name}`"));
        }
        let (args, message) = self.parse_exception_args_and_message()?;
        if !self.eat_kind(K::RParen) {
            return Err(format!("expected `)` closing THROW `{class_name}`"));
        }
        Ok(HirExpr::Throw {
            class_name,
            args,
            is_shortdump,
            is_resumable,
            message: message.map(Box::new),
        })
    }

    /// Parse exception constructor arguments interleaved with optional `MESSAGE ...` / `USING MESSAGE`.
    pub fn parse_exception_args_and_message(
        &mut self,
    ) -> Result<(Vec<HirCallArg>, Option<RaiseMessageSpec>), String> {
        let mut args = Vec::new();
        let mut message = None;
        while !self.is_eof() && !self.at_kind(K::RParen) {
            if self.at_kw("MESSAGE")
                || (self.at_kw("USING") && kw_at(self.toks, self.pos + 1, "MESSAGE"))
            {
                message = Some(self.parse_raise_message_spec()?);
                continue;
            }
            if self.eat_kw("EXPORTING") {
                continue;
            }
            if self.looks_like_named_field_assign() {
                let pname = self.read_field_lhs()?;
                let val = self.parse_expr()?;
                args.push(HirCallArg {
                    name: Some(pname),
                    expr: val,
                    target_place: None,
                });
            } else {
                let val = self.parse_expr()?;
                args.push(HirCallArg {
                    name: None,
                    expr: val,
                    target_place: None,
                });
            }
        }
        Ok((args, message))
    }

    pub fn parse_raise_message_spec(&mut self) -> Result<RaiseMessageSpec, String> {
        if self.eat_kw("USING") {
            if !self.eat_kw("MESSAGE") {
                return Err("expected MESSAGE after USING".into());
            }
            return Ok(RaiseMessageSpec::UsingMessage);
        }
        if !self.eat_kw("MESSAGE") {
            return Err("expected MESSAGE".into());
        }
        let (msg_id, msg_ty, msg_no) =
            if self.at_kw("ID") && !self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
                self.pos += 1; // consume `ID`
                let id_e = self.parse_expr()?;
                if !self.eat_kw("TYPE") {
                    return Err("expected TYPE in MESSAGE ID ... TYPE ... NUMBER ...".into());
                }
                let ty_e = self.parse_expr()?;
                if !self.eat_kw("NUMBER") {
                    return Err("expected NUMBER in MESSAGE ID ... TYPE ... NUMBER ...".into());
                }
                let no_e = self.parse_expr()?;
                (id_e, ty_e, no_e)
            } else {
                // Short form `MESSAGE e001(zmsg)` (type char + 3-digit number + `(msgid)`)
                let code_tok = self
                    .bump()
                    .ok_or("expected message code like `e001(zmsg)` after MESSAGE")?;
                let code = code_tok.text().to_ascii_uppercase();
                let mut chars = code.chars();
                let ty_ch = chars.next().unwrap_or('E').to_string();
                let num_str: String = chars.collect();
                let msgid_str = if self.eat_kind(K::LParen) {
                    let (qn, next_i) = read_qualified_name(self.toks, self.pos);
                    self.pos = next_i;
                    if !self.eat_kind(K::RParen) {
                        return Err("expected `)` closing message class in MESSAGE".into());
                    }
                    qn.to_ascii_uppercase()
                } else {
                    String::new()
                };
                (
                    HirExpr::Literal(AbapValue::Str(Rc::from(msgid_str))),
                    HirExpr::Literal(AbapValue::Str(Rc::from(ty_ch))),
                    HirExpr::Literal(AbapValue::Str(Rc::from(num_str))),
                )
            };

        let mut with_args = Vec::new();
        if self.eat_kw("WITH") {
            while with_args.len() < 4
                && !self.is_eof()
                && !self.at_kind(K::RParen)
                && !self.at_kw("EXPORTING")
                && !self.at_kw("INTO")
            {
                with_args.push(self.parse_expr()?);
            }
        }
        Ok(RaiseMessageSpec::Explicit {
            msg_id: Box::new(msg_id),
            msg_ty: Box::new(msg_ty),
            msg_no: Box::new(msg_no),
            with_args,
        })
    }

    fn looks_like_constructor_expr(&self) -> bool {
        // `KEYWORD #( ... )`, `KEYWORD ty_name( ... )`, or `CAST REF TO ty( ... )`
        let Some(next) = self.peek_n(1) else {
            return false;
        };
        if next.text() == "#" {
            return self.peek_n(2).is_some_and(|t| t.kind() == K::LParen);
        }
        if next.text().eq_ignore_ascii_case("REF")
            && self
                .peek_n(2)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("TO"))
        {
            let (_, after_name) = read_qualified_name(self.toks, self.pos + 3);
            return after_name > self.pos + 3
                && self
                    .toks
                    .get(after_name)
                    .is_some_and(|t| t.kind() == K::LParen);
        }
        let (_, after_name) = read_qualified_name(self.toks, self.pos + 1);
        after_name > self.pos + 1
            && self
                .toks
                .get(after_name)
                .is_some_and(|t| t.kind() == K::LParen)
    }

    fn parse_constructor_type_head(
        &mut self,
    ) -> Result<(Option<String>, Option<abap_cloud_value::AbapType>), String> {
        self.pos += 1; // consume constructor keyword
        if self.peek().is_some_and(|t| t.text() == "#") {
            self.pos += 1;
            return Ok((None, None));
        }
        if self.at_kw("REF")
            && self
                .peek_n(1)
                .is_some_and(|t| t.text().eq_ignore_ascii_case("TO"))
        {
            let (ty, next_i) = parse_type_spec_tokens(self.toks, self.pos, self.scope);
            let name = match &ty {
                AbapType::ObjRef(c) => c.clone(),
                AbapType::DataRef(inner) => inner.label().to_ascii_uppercase(),
                other => other.label().to_ascii_uppercase(),
            };
            self.pos = next_i;
            return Ok((Some(name), Some(ty)));
        }
        let (name, next_i) = read_qualified_name(self.toks, self.pos);
        self.pos = next_i;
        let up = name.to_ascii_uppercase();
        let resolved = self.scope.resolve_named(&up);
        Ok((Some(up), resolved))
    }

    fn parse_constructor_expr(&mut self, kw: &str) -> Result<HirExpr, String> {
        let (type_name, type_spec) = self.parse_constructor_type_head()?;
        if !self.eat_kind(K::LParen) {
            return Err(format!("expected `(` after `{kw}` type specifier"));
        }

        let res = match kw {
            "NEW" => {
                let args = self.parse_call_args_until_rparen()?;
                HirExpr::ConstructorNew { type_name, args }
            }
            "CONV" => {
                let inner = self.parse_expr()?;
                HirExpr::ConstructorConv {
                    type_spec,
                    type_name,
                    expr: Box::new(inner),
                }
            }
            "EXACT" => {
                let inner = self.parse_expr()?;
                HirExpr::ConstructorExact {
                    type_spec,
                    type_name,
                    expr: Box::new(inner),
                }
            }
            "REF" => {
                let inner = self.parse_expr()?;
                HirExpr::ConstructorRef {
                    type_spec,
                    type_name,
                    expr: Box::new(inner),
                }
            }
            "CAST" => {
                let inner = self.parse_expr()?;
                HirExpr::Cast {
                    type_name: type_name.unwrap_or_else(|| "#".into()),
                    type_spec,
                    expr: Box::new(inner),
                }
            }
            "COND" => {
                let opt_let = if self.at_kw("LET") {
                    Some(self.parse_let_bindings_head()?)
                } else {
                    None
                };
                let mut branches = Vec::new();
                while self.eat_kw("WHEN") {
                    let cond = self.parse_cond()?;
                    if !self.eat_kw("THEN") {
                        return Err("expected THEN after WHEN in COND".into());
                    }
                    let val = self.parse_expr()?;
                    branches.push((cond, val));
                }
                let else_expr = if self.eat_kw("ELSE") {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                let c = HirExpr::ConstructorCond {
                    type_spec,
                    type_name,
                    branches,
                    else_expr,
                };
                wrap_optional_let(opt_let, c)
            }
            "SWITCH" => {
                let opt_let = if self.at_kw("LET") {
                    Some(self.parse_let_bindings_head()?)
                } else {
                    None
                };
                let operand = self.parse_expr()?;
                let mut branches = Vec::new();
                while self.eat_kw("WHEN") {
                    let val_match = self.parse_expr()?;
                    if !self.eat_kw("THEN") {
                        return Err("expected THEN after WHEN in SWITCH".into());
                    }
                    let res_expr = self.parse_expr()?;
                    branches.push((val_match, res_expr));
                }
                let else_expr = if self.eat_kw("ELSE") {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                let sw = HirExpr::ConstructorSwitch {
                    type_spec,
                    type_name,
                    operand: Box::new(operand),
                    branches,
                    else_expr,
                };
                wrap_optional_let(opt_let, sw)
            }
            "CORRESPONDING" => {
                // Optional `DEEP` modifier (`CORRESPONDING #( DEEP update_reported )`)
                let mut is_deep = self.eat_kw("DEEP");
                let base = if self.eat_kw("BASE") {
                    if !self.eat_kind(K::LParen) {
                        return Err("expected `(` after BASE".into());
                    }
                    let b = self.parse_expr()?;
                    if !self.eat_kind(K::RParen) {
                        return Err("expected `)` after BASE expression".into());
                    }
                    Some(Box::new(b))
                } else {
                    None
                };
                if self.eat_kw("DEEP") {
                    is_deep = true;
                }
                let source = self.parse_expr()?;
                // Optional lookup-table form: `FROM <lt_b> USING [KEY <k>] k1 = k2 [AND k3 = k4 ...]`
                let mut lookup_from = None;
                let mut using_keys = Vec::new();
                if self.eat_kw("FROM") {
                    let lf = self.parse_expr()?;
                    lookup_from = Some(Box::new(lf));
                    if self.eat_kw("USING") {
                        if self.eat_kw("KEY") {
                            let _ = self.bump();
                        }
                        while !self.is_eof()
                            && !self.at_kind(K::RParen)
                            && !self.at_kw("MAPPING")
                            && !self.at_kw("EXCEPT")
                            && !self.at_kw("DISCARDING")
                        {
                            if self.eat_kw("AND") {
                                continue;
                            }
                            let k1 = self
                                .bump()
                                .ok_or("expected key field in CORRESPONDING ... USING")?
                                .text()
                                .to_ascii_uppercase();
                            if !self.peek().is_some_and(|t| t.text() == "=") {
                                return Err("expected `=` in CORRESPONDING ... USING".into());
                            }
                            self.pos += 1;
                            let k2 = self
                                .bump()
                                .ok_or("expected RHS key field in CORRESPONDING ... USING")?
                                .text()
                                .to_ascii_uppercase();
                            using_keys.push((k1, k2));
                        }
                    }
                }
                // Optional `DISCARDING DUPLICATES`
                let discarding_duplicates = if self.eat_kw("DISCARDING") {
                    let _ = self.eat_kw("DUPLICATES");
                    true
                } else {
                    false
                };
                let mappings = if self.eat_kw("MAPPING") {
                    self.parse_corresponding_mappings()?
                } else {
                    Vec::new()
                };
                let mut except_all = false;
                let mut except_fields = Vec::new();
                if self.eat_kw("EXCEPT") {
                    while !self.is_eof() && !self.at_kind(K::RParen) {
                        if let Some(tok) = self.bump() {
                            let t = tok.text().trim();
                            if t == "*" {
                                except_all = true;
                            } else if !t.is_empty() && t != "," {
                                except_fields.push(t.to_ascii_uppercase());
                            }
                        }
                    }
                }
                HirExpr::ConstructorCorresponding {
                    type_spec,
                    type_name,
                    base,
                    source: Box::new(source),
                    lookup_from,
                    using_keys,
                    mappings,
                    except_all,
                    except_fields,
                    discarding_duplicates,
                    is_deep,
                }
            }
            "FILTER" => {
                let table = self.parse_postfix()?;
                if self.eat_kw("USING") && self.eat_kw("KEY") {
                    let _ = self.bump();
                }
                let except = self.eat_kw("EXCEPT");
                let filter_table = if self.eat_kw("IN") {
                    let ft = self.parse_postfix()?;
                    if self.eat_kw("USING") && self.eat_kw("KEY") {
                        let _ = self.bump();
                    }
                    Some(Box::new(ft))
                } else {
                    None
                };
                if !self.eat_kw("WHERE") {
                    return Err("expected WHERE in FILTER expression".into());
                }
                let where_cond = self.parse_cond()?;
                HirExpr::ConstructorFilter {
                    type_spec,
                    type_name,
                    table: Box::new(table),
                    except,
                    filter_table,
                    where_cond: Box::new(where_cond),
                }
            }
            "REDUCE" => {
                if !self.eat_kw("INIT") {
                    return Err("expected INIT in REDUCE expression".into());
                }
                let mut inits = Vec::new();
                while !self.is_eof() && !self.at_kw("FOR") {
                    let var_name = self
                        .bump()
                        .ok_or("expected accumulator name in INIT")?
                        .text()
                        .to_ascii_uppercase();
                    if self.eat_kw("TYPE") {
                        let (explicit_ty, next_i) =
                            parse_type_spec_tokens(self.toks, self.pos, self.scope);
                        self.pos = next_i;
                        let init_e = if self.peek().is_some_and(|t| t.text() == "=") {
                            self.pos += 1;
                            self.parse_expr()?
                        } else {
                            HirExpr::Literal(AbapValue::initial_for(&explicit_ty))
                        };
                        inits.push((var_name, Some(explicit_ty), init_e));
                    } else if self.peek().is_some_and(|t| t.text() == "=") {
                        self.pos += 1;
                        let init_e = self.parse_expr()?;
                        inits.push((var_name, None, init_e));
                    } else {
                        return Err("expected `=` or `TYPE` after INIT variable".into());
                    }
                }
                let mut for_clauses = Vec::new();
                while self.at_kw("FOR") {
                    for_clauses.push(self.parse_for_clause()?);
                }
                if !self.eat_kw("NEXT") {
                    return Err("expected NEXT in REDUCE expression".into());
                }
                let mut nexts = Vec::new();
                while !self.is_eof() && !self.at_kind(K::RParen) {
                    let acc = self
                        .bump()
                        .ok_or("expected accumulator in NEXT")?
                        .text()
                        .to_ascii_uppercase();
                    let op_tok = self.bump().ok_or("expected assignment operator in NEXT")?;
                    let rhs = self.parse_expr()?;
                    let combined = match op_tok.text() {
                        "=" => rhs,
                        "+=" => HirExpr::Binary {
                            op: BinOp::Add,
                            lhs: Box::new(HirExpr::Var(acc.clone())),
                            rhs: Box::new(rhs),
                        },
                        "-=" => HirExpr::Binary {
                            op: BinOp::Sub,
                            lhs: Box::new(HirExpr::Var(acc.clone())),
                            rhs: Box::new(rhs),
                        },
                        "*=" => HirExpr::Binary {
                            op: BinOp::Mul,
                            lhs: Box::new(HirExpr::Var(acc.clone())),
                            rhs: Box::new(rhs),
                        },
                        "&&=" => HirExpr::Binary {
                            op: BinOp::Concat,
                            lhs: Box::new(HirExpr::Var(acc.clone())),
                            rhs: Box::new(rhs),
                        },
                        other => return Err(format!("unsupported operator `{other}` in NEXT")),
                    };
                    nexts.push((acc, combined));
                }
                HirExpr::ConstructorReduce {
                    type_spec,
                    type_name,
                    inits,
                    for_clauses,
                    nexts,
                }
            }
            "VALUE" => self.parse_value_body(type_name, type_spec)?,
            _ => return Err(format!("unsupported constructor `{kw}`")),
        };

        if !self.eat_kind(K::RParen) {
            return Err(format!("expected `)` closing `{kw}` expression"));
        }
        Ok(res)
    }

    fn parse_let_bindings_head(&mut self) -> Result<Vec<(String, HirExpr)>, String> {
        let _ = self.eat_kw("LET");
        let mut bindings = Vec::new();
        while !self.is_eof() && !self.at_kw("IN") {
            let vname = self
                .bump()
                .ok_or("expected variable name in LET")?
                .text()
                .to_ascii_uppercase();
            if self.eat_kw("TYPE") {
                let (_, next_i) = parse_type_spec_tokens(self.toks, self.pos, self.scope);
                self.pos = next_i;
            }
            if !self.eat_eq() {
                return Err(format!("expected `=` after `{vname}` in LET"));
            }
            let rhs = self.parse_concat()?;
            bindings.push((vname, rhs));
        }
        if !self.eat_kw("IN") {
            return Err("expected `IN` closing LET".into());
        }
        Ok(bindings)
    }

    fn parse_corresponding_mappings(&mut self) -> Result<Vec<CorrespondingMapping>, String> {
        let mut mappings = Vec::new();
        while !self.is_eof() && !self.at_kind(K::RParen) && !self.at_kw("EXCEPT") {
            if self.eat_kind(K::LParen) {
                let inner = self.parse_corresponding_mappings()?;
                if !self.eat_kind(K::RParen) {
                    return Err("expected `)` closing nested MAPPING group".into());
                }
                mappings.extend(inner);
                continue;
            }
            let dst = self
                .bump()
                .ok_or("expected target field in MAPPING")?
                .text()
                .to_ascii_uppercase();
            if !self.peek().is_some_and(|t| t.text() == "=") {
                return Err(format!("expected `=` after `{dst}` in MAPPING"));
            }
            self.pos += 1;

            // Form 1: `sub = ( a = b [DEFAULT ...] ... )`
            if self.eat_kind(K::LParen) {
                let nested = self.parse_corresponding_mappings()?;
                let mut nested_except_all = false;
                let mut nested_except_fields = Vec::new();
                if self.eat_kw("EXCEPT") {
                    while !self.is_eof() && !self.at_kind(K::RParen) {
                        if let Some(tok) = self.bump() {
                            let t = tok.text().trim();
                            if t == "*" {
                                nested_except_all = true;
                            } else if !t.is_empty() && t != "," {
                                nested_except_fields.push(t.to_ascii_uppercase());
                            }
                        }
                    }
                }
                if !self.eat_kind(K::RParen) {
                    return Err(format!("expected `)` closing sub-mapping for `{dst}`"));
                }
                mappings.push(CorrespondingMapping {
                    target_field: dst.clone(),
                    source_field: Some(dst),
                    default_expr: None,
                    nested,
                    nested_except_all,
                    nested_except_fields,
                });
                continue;
            }

            // Form 2: `dst = DEFAULT <expr>`
            if self.eat_kw("DEFAULT") {
                let def = self.parse_concat()?;
                mappings.push(CorrespondingMapping {
                    target_field: dst,
                    source_field: None,
                    default_expr: Some(def),
                    nested: Vec::new(),
                    nested_except_all: false,
                    nested_except_fields: Vec::new(),
                });
                continue;
            }

            // Form 3: `dst = src [DEFAULT <expr> | MAPPING ...]`
            let src_f = self
                .bump()
                .ok_or("expected source field in MAPPING")?
                .text()
                .to_ascii_uppercase();
            if self.eat_kw("DEFAULT") {
                let def = self.parse_concat()?;
                mappings.push(CorrespondingMapping {
                    target_field: dst,
                    source_field: Some(src_f),
                    default_expr: Some(def),
                    nested: Vec::new(),
                    nested_except_all: false,
                    nested_except_fields: Vec::new(),
                });
            } else if self.eat_kw("MAPPING") {
                let nested = self.parse_corresponding_mappings()?;
                let mut nested_except_all = false;
                let mut nested_except_fields = Vec::new();
                if self.eat_kw("EXCEPT") {
                    while !self.is_eof() && !self.at_kind(K::RParen) {
                        if let Some(tok) = self.bump() {
                            let t = tok.text().trim();
                            if t == "*" {
                                nested_except_all = true;
                            } else if !t.is_empty() && t != "," {
                                nested_except_fields.push(t.to_ascii_uppercase());
                            }
                        }
                    }
                }
                mappings.push(CorrespondingMapping {
                    target_field: dst,
                    source_field: Some(src_f),
                    default_expr: None,
                    nested,
                    nested_except_all,
                    nested_except_fields,
                });
            } else {
                mappings.push(CorrespondingMapping {
                    target_field: dst,
                    source_field: Some(src_f),
                    default_expr: None,
                    nested: Vec::new(),
                    nested_except_all: false,
                    nested_except_fields: Vec::new(),
                });
            }
        }
        Ok(mappings)
    }

    fn parse_value_body(
        &mut self,
        type_name: Option<String>,
        type_spec: Option<abap_cloud_value::AbapType>,
    ) -> Result<HirExpr, String> {
        // Optional leading `LET ... IN` inside `VALUE #( LET x = 1 IN ... )`
        let opt_let = if self.at_kw("LET") {
            Some(self.parse_let_bindings_head()?)
        } else {
            None
        };

        // Empty `VALUE #( )`
        if self.at_kind(K::RParen) {
            return Ok(wrap_optional_let(
                opt_let,
                HirExpr::ConstructorValue {
                    type_spec,
                    type_name,
                    base: None,
                    fields: Vec::new(),
                    rows: Vec::new(),
                    for_clauses: Vec::new(),
                },
            ));
        }

        // Optional `BASE itab_or_struct`
        let base = if self.eat_kw("BASE") {
            Some(Box::new(self.parse_expr()?))
        } else {
            None
        };

        // Optional `FOR ...` table comprehension clauses!
        let mut for_clauses = Vec::new();
        while self.at_kw("FOR") {
            for_clauses.push(self.parse_for_clause()?);
        }

        // Check for `VALUE #( itab[ ... ] OPTIONAL | DEFAULT expr )`!
        if base.is_none()
            && for_clauses.is_empty()
            && !self.at_kind(K::LParen)
            && !self.looks_like_named_field_assign()
        {
            let inner = self.parse_expr()?;
            if let HirExpr::TableExpr { table, lookup, .. } = inner {
                let optional = self.eat_kw("OPTIONAL");
                let default = if self.eat_kw("DEFAULT") {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                return Ok(wrap_optional_let(
                    opt_let,
                    HirExpr::TableExpr {
                        table,
                        lookup,
                        optional,
                        default,
                    },
                ));
            }
            if let HirExpr::MeshPath {
                base,
                assoc,
                source_row,
                extra_keys,
                ..
            } = inner
            {
                let optional = self.eat_kw("OPTIONAL");
                let default = if self.eat_kw("DEFAULT") {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                return Ok(wrap_optional_let(
                    opt_let,
                    HirExpr::MeshPath {
                        base,
                        assoc,
                        source_row,
                        extra_keys,
                        optional,
                        default,
                    },
                ));
            }
            return Ok(wrap_optional_let(
                opt_let,
                HirExpr::ConstructorConv {
                    type_spec,
                    type_name,
                    expr: Box::new(inner),
                },
            ));
        }

        // Table rows `( ... ) ( ... )` vs flat structure `comp1 = v1 comp2 = v2`
        let mut fields = Vec::new();
        let mut rows = Vec::new();

        // In `VALUE ty_tab( comp_shared = 'X' ( a = 1 ) ( a = 2 ) )`, shared field defaults can precede rows!
        while !self.is_eof() && !self.at_kind(K::RParen) {
            if self.eat_kind(K::LParen) {
                if self.at_kind(K::RParen) {
                    self.pos += 1;
                    rows.push(HirValueRow::Fields(Vec::new()));
                } else if self.at_kw("LINES")
                    && self
                        .peek_n(1)
                        .is_some_and(|t| t.text().eq_ignore_ascii_case("OF"))
                {
                    self.pos += 2; // consume `LINES OF`
                    let source = self.parse_expr()?;
                    let from_idx = if self.eat_kw("FROM") {
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    let to_idx = if self.eat_kw("TO") {
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    if !self.eat_kind(K::RParen) {
                        return Err("expected `)` closing LINES OF in VALUE".into());
                    }
                    rows.push(HirValueRow::LinesOf {
                        source: Box::new(source),
                        from_idx: from_idx.map(Box::new),
                        to_idx: to_idx.map(Box::new),
                    });
                } else if self.looks_like_named_field_assign() {
                    let mut rfields = fields.clone();
                    while !self.is_eof() && !self.at_kind(K::RParen) {
                        let fname = self.read_field_lhs()?;
                        let fval = self.parse_expr()?;
                        if let Some(existing) = rfields.iter_mut().find(|(k, _)| k == &fname) {
                            existing.1 = fval;
                        } else {
                            rfields.push((fname, fval));
                        }
                    }
                    if !self.eat_kind(K::RParen) {
                        return Err("expected `)` closing table row in VALUE".into());
                    }
                    rows.push(HirValueRow::Fields(rfields));
                } else {
                    let line_expr = self.parse_expr()?;
                    if !self.eat_kind(K::RParen) {
                        return Err("expected `)` closing scalar row in VALUE".into());
                    }
                    rows.push(HirValueRow::Expr(line_expr));
                }
            } else if self.looks_like_named_field_assign() {
                let fname = self.read_field_lhs()?;
                let fval = self.parse_expr()?;
                fields.push((fname, fval));
            } else {
                break;
            }
        }

        // If `rows` were parsed, `fields` acted only as shared row defaults, so clear top-level `fields`
        if !rows.is_empty() {
            fields.clear();
        }

        Ok(wrap_optional_let(
            opt_let,
            HirExpr::ConstructorValue {
                type_spec,
                type_name,
                base,
                fields,
                rows,
                for_clauses,
            },
        ))
    }

    fn parse_for_clause(&mut self) -> Result<HirForClause, String> {
        if !self.eat_kw("FOR") {
            return Err("expected FOR".into());
        }

        // Variant 0: `FOR GROUPS <grp> OF <wa> IN <itab> [INDEX INTO <lv_idx>] [WHERE ( <cond> )] GROUP BY ...`
        if self.eat_kw("GROUPS") {
            let group_var = if self.peek().is_some_and(|t| t.text().starts_with('<')) {
                self.read_fs_name()?
            } else {
                self.bump()
                    .ok_or("expected group variable after FOR GROUPS")?
                    .text()
                    .to_ascii_uppercase()
            };
            if !self.eat_kw("OF") {
                return Err("expected OF after FOR GROUPS <grp>".into());
            }
            let row_var = if self.peek().is_some_and(|t| t.text().starts_with('<')) {
                self.read_fs_name()?
            } else {
                self.bump()
                    .ok_or("expected row variable after FOR GROUPS ... OF")?
                    .text()
                    .to_ascii_uppercase()
            };
            if !self.eat_kw("IN") {
                return Err("expected IN in FOR GROUPS".into());
            }
            let table_expr = self.parse_expr()?;
            let mut index_into = None;
            let mut where_cond = None;
            loop {
                if self.eat_kw("INDEX") && self.eat_kw("INTO") {
                    index_into = Some(
                        self.bump()
                            .ok_or("expected variable after INDEX INTO")?
                            .text()
                            .to_ascii_uppercase(),
                    );
                } else if self.eat_kw("WHERE") {
                    let has_paren = self.eat_kind(K::LParen);
                    let c = self.parse_cond()?;
                    if has_paren {
                        let _ = self.eat_kind(K::RParen);
                    }
                    where_cond = Some(c);
                } else {
                    break;
                }
            }
            if !(self.eat_kw("GROUP") && self.eat_kw("BY")) {
                return Err("expected GROUP BY in FOR GROUPS".into());
            }
            let mut key_fields = Vec::new();
            if self.eat_kind(K::LParen) {
                while !self.is_eof() && !self.at_kind(K::RParen) {
                    let kname = self
                        .bump()
                        .ok_or("expected key field in GROUP BY")?
                        .text()
                        .to_ascii_uppercase();
                    if self.eat_eq() {
                        if self.at_kw("GROUP") && kw_at(self.toks, self.pos + 1, "SIZE") {
                            self.pos += 2;
                            key_fields.push((kname, HirExpr::Var("__GROUP_SIZE".into())));
                        } else if self.at_kw("GROUP") && kw_at(self.toks, self.pos + 1, "INDEX") {
                            self.pos += 2;
                            key_fields.push((kname, HirExpr::Var("__GROUP_INDEX".into())));
                        } else {
                            let ke = self.parse_expr()?;
                            key_fields.push((kname, ke));
                        }
                    }
                }
                let _ = self.eat_kind(K::RParen);
            } else {
                let ke = self.parse_expr()?;
                key_fields.push((String::new(), ke));
            }
            let mut without_members = false;
            loop {
                if self.eat_kw("ASCENDING") || self.eat_kw("DESCENDING") {
                    continue;
                }
                if self.eat_kw("WITHOUT") && self.eat_kw("MEMBERS") {
                    without_members = true;
                    continue;
                }
                break;
            }
            return Ok(HirForClause::Groups {
                group_var,
                row_var,
                table_expr,
                index_into,
                where_cond,
                key_fields,
                without_members,
            });
        }

        let var_name = if self.peek().is_some_and(|t| t.text().starts_with('<')) {
            self.read_fs_name()?
        } else {
            self.bump()
                .ok_or("expected loop variable after FOR")?
                .text()
                .to_ascii_uppercase()
        };

        // Variant 1: `FOR row IN [GROUP] itab_or_group [INDEX INTO lv_idx] [FROM i] [TO j] [STEP n] [WHERE ( cond )]`
        if self.eat_kw("IN") {
            let is_in_group = self.eat_kw("GROUP");
            let raw_table_expr = self.parse_expr()?;
            let table_expr = if is_in_group {
                match raw_table_expr {
                    HirExpr::Var(g) => HirExpr::Var(format!("__GROUP_MEMBERS_{g}")),
                    other => other,
                }
            } else {
                raw_table_expr
            };
            let mut index_into = None;
            let mut from_idx = None;
            let mut to_idx = None;
            let mut step = None;
            let mut where_cond = None;
            loop {
                if self.eat_kw("INDEX") && self.eat_kw("INTO") {
                    index_into = Some(
                        self.bump()
                            .ok_or("expected variable after INDEX INTO")?
                            .text()
                            .to_ascii_uppercase(),
                    );
                } else if self.eat_kw("FROM") {
                    from_idx = Some(Box::new(self.parse_expr()?));
                } else if self.eat_kw("TO") {
                    to_idx = Some(Box::new(self.parse_expr()?));
                } else if self.eat_kw("STEP") {
                    step = Some(Box::new(self.parse_expr()?));
                } else if self.eat_kw("WHERE") {
                    let has_paren = self.eat_kind(K::LParen);
                    let c = self.parse_cond()?;
                    if has_paren {
                        let _ = self.eat_kind(K::RParen);
                    }
                    where_cond = Some(c);
                } else {
                    break;
                }
            }
            return Ok(HirForClause::InTable {
                var_name,
                index_into,
                table_expr,
                from_idx,
                to_idx,
                step,
                where_cond,
            });
        }

        // Variant 2: `FOR i = init [THEN step] UNTIL|WHILE cond`
        if !self.peek().is_some_and(|t| t.text() == "=") {
            return Err("expected `IN` or `=` after FOR variable".into());
        }
        self.pos += 1;
        let init_expr = self.parse_expr()?;
        let step_expr = if self.eat_kw("THEN") {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let until = if self.eat_kw("UNTIL") {
            true
        } else if self.eat_kw("WHILE") {
            false
        } else {
            return Err("expected UNTIL or WHILE in conditional FOR".into());
        };
        let cond_expr = self.parse_cond()?;
        Ok(HirForClause::IterCond {
            var_name,
            init_expr,
            step_expr,
            until,
            cond_expr,
        })
    }

    fn looks_like_named_field_assign(&self) -> bool {
        // `<ident> =` (where `=` is NOT `=>`)
        let Some(t0) = self.peek() else {
            return false;
        };
        if !matches!(t0.kind(), K::Ident | K::Keyword | K::Word) {
            return false;
        }
        // Handle hyphenated field name `a-b =` as well
        let mut k = self.pos + 1;
        while k + 1 < self.toks.len() && self.toks[k].kind() == K::Dash {
            k += 2;
        }
        self.toks.get(k).is_some_and(|t| t.text() == "=")
    }

    fn read_field_lhs(&mut self) -> Result<String, String> {
        let first = self.bump().ok_or("expected field name")?;
        let mut name = first.text().to_ascii_uppercase();
        while self.at_kind(K::Dash) && self.peek_n(1).is_some() {
            self.pos += 1;
            name.push('-');
            name.push_str(&self.bump().unwrap().text().to_ascii_uppercase());
        }
        if !self.peek().is_some_and(|t| t.text() == "=") {
            return Err(format!("expected `=` after `{name}`"));
        }
        self.pos += 1;
        Ok(name)
    }

    fn parse_string_template(&mut self) -> Result<HirExpr, String> {
        let head = self.bump().ok_or("expected template head")?;
        let mut parts = Vec::new();
        let head_txt = decode_template_text(head.text(), '|', '{');
        if !head_txt.is_empty() {
            parts.push(HirTemplatePart::Text(head_txt));
        }

        loop {
            let embed_expr = self.parse_expr()?;
            let mut width = None;
            let mut align = TemplateAlign::Left;
            let mut pad = ' ';
            let mut case = None;
            let mut date = None;
            let mut time = None;
            let mut timestamp = None;
            let mut number = None;
            let mut xsd = None;
            let mut country = None;
            let mut decimals = None;
            let mut sign = None;
            let mut zero = None;
            let mut alpha = None;
            let mut exponent = None;
            let mut style = None;
            let mut currency = None;
            let mut timezone = None;
            let mut unknown_options = Vec::new();

            // Optional embedded formatting options before closing segment:
            // `WIDTH`, `ALIGN`, `PAD`, `CASE`, `SIGN`, `EXPONENT`, `DECIMALS`, `ZERO`, `STYLE`,
            // `CURRENCY`, `NUMBER`, `DATE`, `TIME`, `TIMESTAMP`, `TIMEZONE`, `COUNTRY`, `ALPHA`,
            // `XSD`, `RAW`, `ENVIRONMENT`.
            while !self.is_eof()
                && !matches!(
                    self.peek().map(SyntaxToken::kind),
                    Some(K::TemplateMiddle | K::TemplateTail)
                )
            {
                if self.eat_kw("WIDTH") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        width = t.text().parse::<usize>().ok();
                    }
                } else if self.eat_kw("ALIGN") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        align = match t.text().to_ascii_uppercase().as_str() {
                            "RIGHT" => TemplateAlign::Right,
                            "CENTER" => TemplateAlign::Center,
                            _ => TemplateAlign::Left,
                        };
                    }
                } else if self.eat_kw("PAD") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        let u = unquote(t.text(), '\'');
                        if let Some(ch) = u.chars().next() {
                            pad = ch;
                        }
                    }
                } else if self.eat_kw("CASE") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        case = match t.text().to_ascii_uppercase().as_str() {
                            "UPPER" => Some(TemplateCase::Upper),
                            "LOWER" => Some(TemplateCase::Lower),
                            _ => None,
                        };
                    }
                } else if self.eat_kw("SIGN") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        sign = Some(match t.text().to_ascii_uppercase().as_str() {
                            "LEFTPLUS" => TemplateSign::LeftPlus,
                            "LEFTSPACE" => TemplateSign::LeftSpace,
                            "RIGHT" => TemplateSign::Right,
                            "RIGHTPLUS" => TemplateSign::RightPlus,
                            "RIGHTSPACE" => TemplateSign::RightSpace,
                            _ => TemplateSign::Left,
                        });
                    }
                } else if self.eat_kw("EXPONENT") && self.eat_eq() {
                    let neg = self.peek().is_some_and(|t| t.text() == "-");
                    if neg {
                        self.pos += 1;
                    }
                    if let Some(t) = self.bump()
                        && let Ok(n) = t.text().parse::<i32>()
                    {
                        exponent = Some(if neg { -n } else { n });
                    }
                } else if self.eat_kw("DECIMALS") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        decimals = t.text().parse::<usize>().ok();
                    }
                } else if self.eat_kw("ZERO") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        zero = Some(!t.text().eq_ignore_ascii_case("NO"));
                    }
                } else if self.eat_kw("STYLE") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        style = Some(t.text().to_ascii_uppercase());
                    }
                } else if self.eat_kw("CURRENCY") && self.eat_eq() {
                    if let Ok(c_expr) = self.parse_expr() {
                        currency = Some(Box::new(c_expr));
                    }
                } else if self.eat_kw("DATE") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        date = Some(match t.text().to_ascii_uppercase().as_str() {
                            "ISO" => TemplateDateFormat::Iso,
                            "USER" => TemplateDateFormat::User,
                            "ENVIRONMENT" => TemplateDateFormat::Environment,
                            _ => TemplateDateFormat::Raw,
                        });
                    }
                } else if self.eat_kw("TIME") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        time = Some(match t.text().to_ascii_uppercase().as_str() {
                            "ISO" => TemplateTimeFormat::Iso,
                            "USER" => TemplateTimeFormat::User,
                            "ENVIRONMENT" => TemplateTimeFormat::Environment,
                            _ => TemplateTimeFormat::Raw,
                        });
                    }
                } else if self.eat_kw("TIMESTAMP") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        timestamp = Some(match t.text().to_ascii_uppercase().as_str() {
                            "ISO" => TemplateTimestampFormat::Iso,
                            "USER" => TemplateTimestampFormat::User,
                            "ENVIRONMENT" => TemplateTimestampFormat::Environment,
                            _ => TemplateTimestampFormat::Space,
                        });
                    }
                } else if self.eat_kw("TIMEZONE") && self.eat_eq() {
                    if let Ok(tz_expr) = self.parse_expr() {
                        timezone = Some(Box::new(tz_expr));
                    }
                } else if self.eat_kw("NUMBER") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        number = Some(match t.text().to_ascii_uppercase().as_str() {
                            "USER" => TemplateNumberFormat::User,
                            "ENVIRONMENT" => TemplateNumberFormat::Environment,
                            _ => TemplateNumberFormat::Raw,
                        });
                    }
                } else if self.eat_kw("ALPHA") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        alpha = Some(match t.text().to_ascii_uppercase().as_str() {
                            "IN" => TemplateAlpha::In,
                            "OUT" => TemplateAlpha::Out,
                            _ => TemplateAlpha::Raw,
                        });
                    }
                } else if self.eat_kw("XSD") && self.eat_eq() {
                    if let Some(t) = self.bump() {
                        xsd = Some(t.text().eq_ignore_ascii_case("YES"));
                    }
                } else if self.eat_kw("COUNTRY") && self.eat_eq() {
                    if let Ok(c_expr) = self.parse_expr() {
                        country = Some(Box::new(c_expr));
                    }
                } else if self.eat_kw("RAW") {
                    if self.eat_eq() {
                        let _ = self.bump();
                    }
                    date.get_or_insert(TemplateDateFormat::Raw);
                    time.get_or_insert(TemplateTimeFormat::Raw);
                    number.get_or_insert(TemplateNumberFormat::Raw);
                } else if self.eat_kw("ENVIRONMENT") {
                    if self.eat_eq() {
                        let _ = self.bump();
                    }
                    date.get_or_insert(TemplateDateFormat::Environment);
                    time.get_or_insert(TemplateTimeFormat::Environment);
                    number.get_or_insert(TemplateNumberFormat::Environment);
                } else {
                    // Record unknown formatting option for structured CloudDiagnostic reporting
                    let bad_opt = self
                        .bump()
                        .map(|t| t.text().to_ascii_uppercase())
                        .unwrap_or_default();
                    if !bad_opt.is_empty() {
                        unknown_options.push(bad_opt);
                    }
                    if self.eat_eq()
                        && !self.is_eof()
                        && !matches!(
                            self.peek().map(SyntaxToken::kind),
                            Some(K::TemplateMiddle | K::TemplateTail)
                        )
                    {
                        self.pos += 1;
                    }
                }
            }

            let extra_opts = TemplateExtraOptions {
                decimals,
                sign,
                zero,
                alpha,
                exponent,
                style,
                currency,
                timezone,
                unknown_options,
            };
            parts.push(HirTemplatePart::Embed {
                expr: Box::new(embed_expr),
                width,
                align,
                pad,
                case,
                date,
                time,
                timestamp,
                number,
                xsd,
                country,
                extra: (!extra_opts.is_empty()).then(|| Box::new(extra_opts)),
            });

            let Some(seg) = self.bump() else {
                break;
            };
            match seg.kind() {
                K::TemplateMiddle => {
                    let mid_txt = decode_template_text(seg.text(), '}', '{');
                    if !mid_txt.is_empty() {
                        parts.push(HirTemplatePart::Text(mid_txt));
                    }
                }
                K::TemplateTail => {
                    let tail_txt = decode_template_text(seg.text(), '}', '|');
                    if !tail_txt.is_empty() {
                        parts.push(HirTemplatePart::Text(tail_txt));
                    }
                    break;
                }
                _ => break,
            }
        }

        Ok(HirExpr::Template(parts))
    }

    fn eat_eq(&mut self) -> bool {
        if self.peek().is_some_and(|t| t.text() == "=") {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    pub fn parse_call_parens(&mut self) -> Result<Vec<HirCallArg>, String> {
        if !self.eat_kind(K::LParen) {
            return Err("expected `(`".into());
        }
        let args = self.parse_call_args_until_rparen()?;
        if !self.eat_kind(K::RParen) {
            return Err("expected `)` closing argument list".into());
        }
        Ok(args)
    }

    pub fn parse_call_args_until_rparen(&mut self) -> Result<Vec<HirCallArg>, String> {
        let mut args = Vec::new();
        // Track current caller section (`EXPORTING` = pass into callee IMPORTING,
        // `IMPORTING` / `CHANGING` / `RECEIVING` = write back to caller `target_place`!)
        let mut writeback_section = false;

        while !self.is_eof() && !self.at_kind(K::RParen) {
            if self.eat_kw("EXPORTING") {
                writeback_section = false;
                continue;
            }
            if self.eat_kw("IMPORTING") || self.eat_kw("CHANGING") || self.eat_kw("RECEIVING") {
                writeback_section = true;
                continue;
            }
            if self.eat_kw("EXCEPTIONS") {
                // Classic exceptions mapping `others = 1` — consume until `)`
                while !self.is_eof() && !self.at_kind(K::RParen) {
                    self.pos += 1;
                }
                break;
            }

            if self.looks_like_named_field_assign() {
                let pname = self.read_field_lhs()?;
                if writeback_section {
                    let place = self.parse_place()?;
                    args.push(HirCallArg {
                        name: Some(pname),
                        expr: HirExpr::Literal(AbapValue::Int4(0)),
                        target_place: Some(place),
                    });
                } else {
                    let val = self.parse_expr()?;
                    args.push(HirCallArg {
                        name: Some(pname),
                        expr: val,
                        target_place: None,
                    });
                }
            } else {
                let val = self.parse_expr()?;
                args.push(HirCallArg {
                    name: None,
                    expr: val,
                    target_place: None,
                });
            }
        }
        Ok(args)
    }

    pub fn parse_table_bracket_lookup(&mut self) -> Result<TableLookup, String> {
        // Optional `KEY <sec_key_name> [COMPONENTS]`
        let mut using_key = None;
        if self.eat_kw("KEY") {
            if let Some(kt) = self.bump() {
                using_key = Some(kt.text().to_ascii_uppercase());
            }
            let _ = self.eat_kw("COMPONENTS");
        }
        if self.eat_kw("INDEX") {
            let idx_expr = self.parse_expr()?;
            return Ok(TableLookup::Index {
                index: Box::new(idx_expr),
                using_key,
            });
        }
        if self.looks_like_named_field_assign() {
            let mut keys = Vec::new();
            while !self.is_eof() && !self.at_kind(K::RBracket) {
                let kname = self.read_field_lhs()?;
                let kval = self.parse_expr()?;
                keys.push((kname, kval));
            }
            Ok(TableLookup::Keys { keys, using_key })
        } else {
            let idx_expr = self.parse_expr()?;
            Ok(TableLookup::Index {
                index: Box::new(idx_expr),
                using_key,
            })
        }
    }

    /// Parse an assignable LHS target (`DATA(lv)`, `FINAL(lv)`, `<fs>`, `ls-comp`, `me->attr`, `itab[ 1 ]-comp`).
    pub fn parse_place(&mut self) -> Result<HirPlace, String> {
        let _ = self.eat_kind(K::At);

        // `DATA(lv_x)` or `FINAL(lv_x)` inline declaration!
        if (self.at_kw("DATA") || self.at_kw("FINAL"))
            && self.peek_n(1).is_some_and(|t| t.kind() == K::LParen)
        {
            let is_final = self.at_kw("FINAL");
            self.pos += 2; // keyword + `(`
            let var_tok = self
                .bump()
                .ok_or("expected variable name inside inline declaration")?;
            let name = var_tok.text().to_ascii_uppercase();
            if !self.eat_kind(K::RParen) {
                return Err("expected `)` after inline declaration".into());
            }
            return Ok(HirPlace::Ident {
                name,
                inline_decl: true,
                is_final,
            });
        }

        // `FIELD-SYMBOL(<fs>)` inline field-symbol declaration!
        if self.at_kw("FIELD-SYMBOL") && self.peek_n(1).is_some_and(|t| t.kind() == K::LParen) {
            self.pos += 2;
            let fs = self.read_fs_name()?;
            if !self.eat_kind(K::RParen) {
                return Err("expected `)` after FIELD-SYMBOL(...)".into());
            }
            return Ok(HirPlace::Ident {
                name: fs,
                inline_decl: true,
                is_final: false,
            });
        }

        // `<fs>`
        if self.peek().is_some_and(|t| t.text().starts_with('<')) {
            let fs = self.read_fs_name()?;
            return self.parse_place_suffix(HirPlace::Ident {
                name: fs,
                inline_decl: false,
                is_final: false,
            });
        }

        let mut first = self
            .bump()
            .ok_or("expected target variable")?
            .text()
            .to_ascii_uppercase();

        // `cls=>attr[~member]`
        if let Some(sel) = self.peek()
            && sel.kind() == K::Selector
            && sel.text() == "=>"
            && let Some(rhs) = self.peek_n(1)
        {
            let mut attr = rhs.text().to_ascii_uppercase();
            self.pos += 2;
            if let Some(tilde) = self.peek()
                && tilde.kind() == K::Selector
                && tilde.text() == "~"
                && let Some(trhs) = self.peek_n(1)
            {
                attr.push('~');
                attr.push_str(&trhs.text().to_ascii_uppercase());
                self.pos += 2;
            }
            return self.parse_place_suffix(HirPlace::StaticAttr {
                class_name: first,
                attr,
            });
        }

        // `obj->attr[~member]`
        if let Some(sel) = self.peek()
            && sel.kind() == K::Selector
            && sel.text() == "->"
            && let Some(rhs) = self.peek_n(1)
        {
            let mut attr = rhs.text().to_ascii_uppercase();
            self.pos += 2;
            if let Some(tilde) = self.peek()
                && tilde.kind() == K::Selector
                && tilde.text() == "~"
                && let Some(trhs) = self.peek_n(1)
            {
                attr.push('~');
                attr.push_str(&trhs.text().to_ascii_uppercase());
                self.pos += 2;
            }
            return self.parse_place_suffix(HirPlace::Attr {
                receiver: Box::new(HirExpr::Var(first)),
                attr,
            });
        }

        // Interface-qualified local attribute `zif_x~mv_attr` / `zif_x~sv_attr`
        if let Some(tilde) = self.peek()
            && tilde.kind() == K::Selector
            && tilde.text() == "~"
            && let Some(trhs) = self.peek_n(1)
        {
            first.push('~');
            first.push_str(&trhs.text().to_ascii_uppercase());
            self.pos += 2;
        }

        let base = HirPlace::Ident {
            name: first,
            inline_decl: false,
            is_final: false,
        };
        self.parse_place_suffix(base)
    }

    fn parse_place_suffix(&mut self, mut place: HirPlace) -> Result<HirPlace, String> {
        loop {
            if let Some(dash) = self.peek()
                && dash.kind() == K::Dash
                && let Some(next_t) = self.peek_n(1)
                && next_t.text_range().start() == dash.text_range().end()
            {
                let field = next_t.text().to_ascii_uppercase();
                self.pos += 2;
                place = HirPlace::Field {
                    base: Box::new(place),
                    field,
                };
                continue;
            }
            if let Some(sel) = self.peek()
                && sel.kind() == K::Selector
                && sel.text() == "->"
                && let Some(rhs) = self.peek_n(1)
            {
                let mut attr = rhs.text().to_ascii_uppercase();
                self.pos += 2;
                if let Some(tilde) = self.peek()
                    && tilde.kind() == K::Selector
                    && tilde.text() == "~"
                    && let Some(trhs) = self.peek_n(1)
                {
                    attr.push('~');
                    attr.push_str(&trhs.text().to_ascii_uppercase());
                    self.pos += 2;
                }
                let recv_expr = place_to_expr(&place);
                place = HirPlace::Attr {
                    receiver: Box::new(recv_expr),
                    attr,
                };
                continue;
            }
            if self.at_kind(K::LBracket) {
                self.pos += 1;
                let lookup = self.parse_table_bracket_lookup()?;
                if !self.eat_kind(K::RBracket) {
                    return Err("expected `]` in target table expression".into());
                }
                place = HirPlace::TableRow {
                    table: Box::new(place),
                    lookup,
                };
                continue;
            }
            break;
        }
        Ok(place)
    }

    pub fn read_fs_name(&mut self) -> Result<String, String> {
        let t = self.peek().ok_or("expected field-symbol `<...>`")?;
        if t.text() == "<" {
            self.pos += 1;
            let inner = self
                .bump()
                .ok_or("expected field-symbol identifier")?
                .text()
                .to_ascii_uppercase();
            if !self.peek().is_some_and(|gt| gt.text() == ">") {
                return Err("expected `>` closing field-symbol".into());
            }
            self.pos += 1;
            return Ok(format!("<{inner}>"));
        }
        if t.text().starts_with('<') && t.text().ends_with('>') {
            let up = t.text().to_ascii_uppercase();
            self.pos += 1;
            return Ok(up);
        }
        Err(format!(
            "expected field-symbol `<...>`, found `{}`",
            t.text()
        ))
    }
}

fn wrap_optional_let(opt_let: Option<Vec<(String, HirExpr)>>, body: HirExpr) -> HirExpr {
    match opt_let {
        Some(bindings) if !bindings.is_empty() => HirExpr::Let {
            bindings,
            body: Box::new(body),
        },
        _ => body,
    }
}

fn place_to_expr(place: &HirPlace) -> HirExpr {
    match place {
        HirPlace::Ident { name, .. } => HirExpr::Var(name.clone()),
        HirPlace::Field { base, field } => HirExpr::Field {
            base: Box::new(place_to_expr(base)),
            field: field.clone(),
        },
        HirPlace::Attr { receiver, attr } => HirExpr::Field {
            base: receiver.clone(),
            field: attr.clone(),
        },
        HirPlace::StaticAttr { class_name, attr } => HirExpr::StaticMember {
            class_name: class_name.clone(),
            member: attr.clone(),
        },
        HirPlace::TableRow { table, lookup } => HirExpr::TableExpr {
            table: Box::new(place_to_expr(table)),
            lookup: lookup.clone(),
            optional: false,
            default: None,
        },
    }
}

/// Parses an ABAP 2611 / 2702 Typed Literal (`string`mystring``, `d`9991231``, `t`1253``,
/// `b`true``, `i`42``, `int8`9000000000``, `p`19.95``, `f`3.14``, `xstring`4869``, `utclong`...``).
pub fn parse_typed_literal_value(
    prefix_raw: &str,
    content_raw: &str,
    _quote: char,
) -> Result<AbapValue, String> {
    let up = prefix_raw.to_ascii_uppercase();
    match up.as_str() {
        "STRING" | "SSTRING" | "UTCLONG" => Ok(AbapValue::Str(Rc::from(content_raw))),
        "C" | "CHAR" | "CLNT" | "LANG" | "CUKY" | "UNIT" => {
            let len = content_raw.chars().count().max(1);
            Ok(AbapValue::Char {
                value: content_raw.trim_end_matches(' ').to_string(),
                len,
            })
        }
        "N" | "NUMC" => {
            let len = content_raw.chars().count().max(1);
            AbapValue::Str(Rc::from(content_raw))
                .convert_to(&AbapType::Numc(len))
                .map_err(|e| e.to_string())
        }
        "D" | "DATS" | "DATN" => {
            let digits: String = content_raw.chars().filter(char::is_ascii_digit).collect();
            let padded = if digits.len() >= 8 {
                digits[..8].to_string()
            } else {
                format!("{digits:0>8}")
            };
            let mut b = *b"00000000";
            b.copy_from_slice(padded.as_bytes());
            Ok(AbapValue::Date(b))
        }
        "T" | "TIMS" | "TIMN" => {
            let digits: String = content_raw.chars().filter(char::is_ascii_digit).collect();
            // e.g. `t`1253`` -> `125300` (HHMM -> HHMM00), `t`125345`` -> `125345`
            let padded = if digits.len() >= 6 {
                digits[..6].to_string()
            } else {
                format!("{digits:0<6}")
            };
            let mut b = *b"000000";
            b.copy_from_slice(padded.as_bytes());
            Ok(AbapValue::Time(b))
        }
        "I" | "INT4" | "INT2" | "INT1" => content_raw
            .trim()
            .parse::<i32>()
            .map(AbapValue::Int4)
            .map_err(|_| format!("invalid `{prefix_raw}` integer literal `{content_raw}`")),
        "INT8" => content_raw
            .trim()
            .parse::<i64>()
            .map(AbapValue::Int8)
            .map_err(|_| format!("invalid `int8` literal `{content_raw}`")),
        "F" | "FLTP" => content_raw
            .trim()
            .parse::<f64>()
            .map(AbapValue::Float)
            .map_err(|_| format!("invalid float typed literal `{content_raw}`")),
        "DECFLOAT16" => DecFloat::parse_str(content_raw.trim(), DecFloatKind::DecFloat16)
            .map(AbapValue::DecFloat)
            .map_err(|e| e.to_string()),
        "DECFLOAT34" => DecFloat::parse_str(content_raw.trim(), DecFloatKind::DecFloat34)
            .map(AbapValue::DecFloat)
            .map_err(|e| e.to_string()),
        "P" | "DEC" | "CURR" | "QUAN" => {
            let trimmed = content_raw.trim();
            let dec = trimmed
                .split_once('.')
                .map_or(0, |(_, frac)| frac.len().min(14) as u8);
            PackedDecimal::parse_str(trimmed, 16, dec)
                .map(AbapValue::Packed)
                .map_err(|e| e.to_string())
        }
        "B" | "BOOL" | "BOOLEAN" | "ABAP_BOOL" => {
            let s = content_raw.trim();
            let truthy = s.eq_ignore_ascii_case("true") || s == "1" || s.eq_ignore_ascii_case("X");
            Ok(AbapValue::Bool(truthy))
        }
        "X" | "RAW" | "XSTRING" => AbapValue::Str(Rc::from(content_raw.trim()))
            .convert_to(&AbapType::XString)
            .map_err(|e| e.to_string()),
        _ => Ok(AbapValue::Str(Rc::from(content_raw))),
    }
}

fn unquote(raw: &str, quote: char) -> String {
    let mut s = raw;
    if let Some(rest) = s.strip_prefix(quote) {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix(quote) {
        s = rest;
    }
    let doubled = format!("{quote}{quote}");
    s.replace(&doubled, &quote.to_string())
}

fn decode_template_text(raw: &str, open: char, close: char) -> String {
    let mut s = raw;
    if let Some(r) = s.strip_prefix(open) {
        s = r;
    }
    if let Some(r) = s.strip_suffix(close) {
        s = r;
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}
