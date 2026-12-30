//! Typed lossless AST wrappers over `rowan` ABAP Cloud syntax nodes.

use rowan::{NodeOrToken, TextRange};

use super::kind::SyntaxKind;
use super::{SyntaxNode, SyntaxToken};

/// Common trait implemented by typed ABAP CST node wrappers.
pub trait AstNode: Sized {
    fn can_cast(kind: SyntaxKind) -> bool;
    fn cast(node: SyntaxNode) -> Option<Self>;
    fn syntax(&self) -> &SyntaxNode;

    #[must_use]
    fn kind(&self) -> SyntaxKind {
        self.syntax().kind()
    }
}

/// Root ABAP source file node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceFile(SyntaxNode);

impl AstNode for SourceFile {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind == SyntaxKind::SourceFile
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl SourceFile {
    /// All descendant blocks in the file (depth-first).
    pub fn blocks(&self) -> impl Iterator<Item = Block> + '_ {
        self.0.descendants().filter_map(Block::cast)
    }

    /// All descendant statements in the file (including parts of chained statements).
    pub fn statements(&self) -> impl Iterator<Item = Statement> + '_ {
        self.0.descendants().filter_map(Statement::cast)
    }
}

/// A structured ABAP block (`CLASS ... ENDCLASS`, `METHOD ... ENDMETHOD`, `IF ... ENDIF`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Block(SyntaxNode);

impl AstNode for Block {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind.is_block()
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Block {
    /// The opening statement of the block (e.g., `CLASS zcl_foo DEFINITION.`, `IF a = b.`).
    #[must_use]
    pub fn opener(&self) -> Option<Statement> {
        self.0.children().find_map(Statement::cast)
    }

    /// The closing statement of the block (e.g., `ENDCLASS.`, `ENDIF.`).
    #[must_use]
    pub fn closer(&self) -> Option<Statement> {
        let mut stmts = self.0.children().filter_map(Statement::cast);
        let first = stmts.next()?;
        let last = stmts.last()?;
        if last.syntax() == first.syntax() {
            None
        } else {
            Some(last)
        }
    }

    /// Primary body container node (`SyntaxKind::Body`), if present.
    #[must_use]
    pub fn body(&self) -> Option<SyntaxNode> {
        self.0.children().find(|n| n.kind() == SyntaxKind::Body)
    }

    /// Direct statements inside the primary `Body` (expanding any `ChainStmt` parts).
    #[must_use]
    pub fn body_statements(&self) -> Vec<Statement> {
        self.body()
            .map(|b| collect_direct_statements(&b))
            .unwrap_or_default()
    }

    /// Direct sub-clauses of the block (`ELSEIF`, `ELSE`, `WHEN`, `CATCH`, `CLEANUP`).
    pub fn clauses(&self) -> impl Iterator<Item = Clause> + '_ {
        self.0.children().filter_map(Clause::cast)
    }

    /// Declared name for named blocks (`CLASS <name>`, `INTERFACE <name>`, `METHOD <name>`).
    #[must_use]
    pub fn name(&self) -> Option<String> {
        let opener = self.opener()?;
        let toks = opener.tokens();
        let raw = toks.get(1)?.text();
        // Support interface-qualified method names like `if_oo_adt_classrun~main`
        if toks
            .get(2)
            .is_some_and(|t| t.kind() == SyntaxKind::Selector && t.text() == "~")
            && let Some(rhs) = toks.get(3)
        {
            return Some(format!("{raw}~{}", rhs.text()));
        }
        Some(raw.to_string())
    }
}

/// A sub-clause inside a block (`ELSEIF`, `ELSE`, `WHEN`, `CATCH`, `CLEANUP`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Clause(SyntaxNode);

impl AstNode for Clause {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind.is_clause()
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Clause {
    #[must_use]
    pub fn opener(&self) -> Option<Statement> {
        self.0.children().find_map(Statement::cast)
    }

    #[must_use]
    pub fn body(&self) -> Option<SyntaxNode> {
        self.0.children().find(|n| n.kind() == SyntaxKind::Body)
    }

    #[must_use]
    pub fn body_statements(&self) -> Vec<Statement> {
        self.body()
            .map(|b| collect_direct_statements(&b))
            .unwrap_or_default()
    }
}

/// A chained ABAP statement (`DATA: a TYPE i, b TYPE string.`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChainStmt(SyntaxNode);

impl AstNode for ChainStmt {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind == SyntaxKind::ChainStmt
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl ChainStmt {
    /// Non-trivia prefix tokens appearing before the `:`.
    #[must_use]
    pub fn prefix_tokens(&self) -> Vec<SyntaxToken> {
        let mut out = Vec::new();
        for elem in self.0.children_with_tokens() {
            match elem {
                NodeOrToken::Token(t) if t.kind() == SyntaxKind::Colon => break,
                NodeOrToken::Token(t) if !t.kind().is_trivia() => out.push(t),
                NodeOrToken::Node(n) => {
                    for dt in n
                        .descendants_with_tokens()
                        .filter_map(NodeOrToken::into_token)
                    {
                        if !dt.kind().is_trivia() {
                            out.push(dt);
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Individual comma-separated statement parts of this chain.
    pub fn parts(&self) -> impl Iterator<Item = Statement> + '_ {
        self.0.children().filter_map(Statement::cast)
    }

    /// Closing period token of the chained statement, if present.
    #[must_use]
    pub fn period(&self) -> Option<SyntaxToken> {
        self.0
            .children_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .filter(|t| t.kind() == SyntaxKind::Period)
            .last()
    }
}

/// An individual ABAP statement (standalone or one part of a [`ChainStmt`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Statement(SyntaxNode);

impl AstNode for Statement {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind.is_statement()
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Statement {
    /// Enclosing [`ChainStmt`], if this statement is part of a chained statement.
    #[must_use]
    pub fn chain(&self) -> Option<ChainStmt> {
        self.0.parent().and_then(ChainStmt::cast)
    }

    /// All non-trivia tokens belonging to this statement (excluding trailing `.`),
    /// prepending the chain prefix tokens when this statement belongs to a [`ChainStmt`].
    #[must_use]
    pub fn tokens(&self) -> Vec<SyntaxToken> {
        let mut out = if let Some(chain) = self.chain() {
            chain.prefix_tokens()
        } else {
            Vec::new()
        };
        for elem in self.0.descendants_with_tokens() {
            if let NodeOrToken::Token(t) = elem
                && !t.kind().is_trivia()
                && t.kind() != SyntaxKind::Period
            {
                out.push(t);
            }
        }
        out
    }

    /// Terminating `.` token of this statement (or its enclosing [`ChainStmt`]).
    #[must_use]
    pub fn period(&self) -> Option<SyntaxToken> {
        if let Some(p) = self
            .0
            .children_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .filter(|t| t.kind() == SyntaxKind::Period)
            .last()
        {
            return Some(p);
        }
        self.chain().and_then(|c| c.period())
    }

    /// Byte range covering only the non-trivia tokens of this statement (excluding leading/trailing trivia).
    #[must_use]
    pub fn trimmed_range(&self) -> TextRange {
        let mut first: Option<TextRange> = None;
        let mut last: Option<TextRange> = None;
        for elem in self.0.descendants_with_tokens() {
            if let NodeOrToken::Token(t) = elem
                && !t.kind().is_trivia()
            {
                let r = t.text_range();
                if first.is_none() {
                    first = Some(r);
                }
                last = Some(r);
            }
        }
        match (first, last) {
            (Some(f), Some(l)) => TextRange::new(f.start(), l.end()),
            _ => self.0.text_range(),
        }
    }

    /// Returns `true` if this statement is unrecognized or contains a syntax error node.
    #[must_use]
    pub fn has_error(&self) -> bool {
        self.kind() == SyntaxKind::UnknownStmt
            || self.0.descendants().any(|n| n.kind() == SyntaxKind::Error)
    }

    /// Leading keyword(s) of this statement in uppercase (e.g. `"WRITE"`, `"CALL TRANSACTION"`).
    #[must_use]
    pub fn keywords(&self) -> String {
        let toks = self.tokens();
        let mut kws = Vec::new();
        for t in &toks {
            if t.kind() == SyntaxKind::Keyword {
                kws.push(t.text().to_ascii_uppercase());
                if kws.len() >= 2 {
                    break;
                }
            } else {
                break;
            }
        }
        if kws.is_empty()
            && let Some(first) = toks.first()
        {
            return first.text().to_ascii_uppercase();
        }
        kws.join(" ")
    }
}

fn collect_direct_statements(container: &SyntaxNode) -> Vec<Statement> {
    let mut out = Vec::new();
    for child in container.children() {
        if let Some(s) = Statement::cast(child.clone()) {
            out.push(s);
        } else if let Some(chain) = ChainStmt::cast(child) {
            out.extend(chain.parts());
        }
    }
    out
}
