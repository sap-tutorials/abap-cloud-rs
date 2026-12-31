//! Typed lossless AST wrappers over `rowan` ABAP CDS syntax nodes.

use rowan::NodeOrToken;

use super::kind::SyntaxKind;
use super::{SyntaxNode, SyntaxToken};

/// Common trait implemented by typed CDS CST node wrappers.
pub trait AstNode: Sized {
    fn can_cast(kind: SyntaxKind) -> bool;
    fn cast(node: SyntaxNode) -> Option<Self>;
    fn syntax(&self) -> &SyntaxNode;

    #[must_use]
    fn kind(&self) -> SyntaxKind {
        self.syntax().kind()
    }
}

/// Root CDS source file node.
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
    /// File-level annotations appearing as direct children of the source file.
    pub fn annotations(&self) -> impl Iterator<Item = Annotation> + '_ {
        self.0.children().filter_map(Annotation::cast)
    }

    /// Top-level CDS definitions (`ViewEntityDef`, `ViewDef`, `AbstractEntityDef`, `AnnotateDef`, `BehaviorDef`, `ServiceDef`, `RoleDef`).
    pub fn definitions(&self) -> impl Iterator<Item = Definition> + '_ {
        self.0.children().filter_map(Definition::cast)
    }

    /// Top-level statements (primarily BDEF header statements like `managed implementation in class ...;`).
    pub fn statements(&self) -> impl Iterator<Item = Stmt> + '_ {
        self.0.children().filter_map(Stmt::cast)
    }
}

/// A CDS `@Annotation` or `@<Annotation`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Annotation(SyntaxNode);

impl AstNode for Annotation {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind == SyntaxKind::Annotation
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Annotation {
    /// Dotted annotation name without leading `@` (e.g., `"EndUserText.label"`).
    #[must_use]
    pub fn name(&self) -> String {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::AnnotationName)
            .map_or_else(String::new, |n| n.text().to_string().trim().to_string())
    }

    /// Value node following `:`, if present.
    #[must_use]
    pub fn value(&self) -> Option<SyntaxNode> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::AnnotationValue)
    }
}

/// A top-level CDS definition (`ViewEntityDef`, `ViewDef`, `AbstractEntityDef`, `AnnotateDef`, `BehaviorDef`, `ServiceDef`, `RoleDef`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Definition(SyntaxNode);

impl AstNode for Definition {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind.is_definition()
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Definition {
    /// Declared object or target entity name.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::Name)
            .map(|n| n.text().to_string().trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Optional alias (`alias Travel` in BDEF or `as ...`).
    #[must_use]
    pub fn alias(&self) -> Option<String> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::Alias)
            .and_then(|a| {
                non_trivia_tokens(&a)
                    .into_iter()
                    .rfind(|t| t.kind() == SyntaxKind::Ident)
                    .map(|t| t.text().to_string())
            })
    }

    /// Returns `true` if declared with the `root` keyword (`define root view entity ...`).
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0
            .children_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .any(|t| t.kind() == SyntaxKind::Keyword && t.text().eq_ignore_ascii_case("root"))
    }

    /// All association/composition definitions in the header or inside the `{ ... }` block.
    pub fn associations(&self) -> impl Iterator<Item = Association> + '_ {
        self.0.descendants().filter_map(Association::cast)
    }

    /// Direct elements inside the primary `{ ... }` [`SyntaxKind::Block`].
    pub fn elements(&self) -> impl Iterator<Item = Element> + '_ {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::Block)
            .into_iter()
            .flat_map(|b| b.children().filter_map(Element::cast))
    }

    /// Direct statements inside the primary `{ ... }` [`SyntaxKind::Block`] (for BDEF).
    pub fn statements(&self) -> impl Iterator<Item = Stmt> + '_ {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::Block)
            .into_iter()
            .flat_map(|b| b.children().filter_map(Stmt::cast))
    }
}

/// A CDS `association` or `composition` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Association(SyntaxNode);

impl AstNode for Association {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind == SyntaxKind::AssociationDef
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Association {
    /// Target entity name.
    #[must_use]
    pub fn target(&self) -> Option<String> {
        let ds = self
            .0
            .children()
            .find(|n| n.kind() == SyntaxKind::DataSource)?;
        non_trivia_tokens(&ds)
            .into_iter()
            .find(|t| t.kind() == SyntaxKind::Ident)
            .map(|t| t.text().to_string())
    }

    /// Association alias (e.g., `_Booking`, `_Customer`).
    #[must_use]
    pub fn name(&self) -> Option<String> {
        // Alias may be direct child of `AssociationDef` or inside its `DataSource`
        if let Some(alias_node) = self
            .0
            .children()
            .find(|n| n.kind() == SyntaxKind::Alias)
            .or_else(|| {
                self.0
                    .children()
                    .find(|n| n.kind() == SyntaxKind::DataSource)
                    .and_then(|ds| ds.children().find(|n| n.kind() == SyntaxKind::Alias))
            })
        {
            return non_trivia_tokens(&alias_node)
                .into_iter()
                .rfind(|t| t.kind() == SyntaxKind::Ident)
                .map(|t| t.text().to_string());
        }
        // Fallback for element-style declarations (`_Booking : composition [0..*] of ZChild;`)
        if let Some(parent) = self.0.parent()
            && parent.kind() == SyntaxKind::Element
        {
            return non_trivia_tokens(&parent)
                .into_iter()
                .find(|t| t.kind() == SyntaxKind::Ident)
                .map(|t| t.text().to_string());
        }
        None
    }

    /// Returns `true` if declared with the `composition` keyword.
    #[must_use]
    pub fn is_composition(&self) -> bool {
        non_trivia_tokens(&self.0)
            .into_iter()
            .next()
            .is_some_and(|t| {
                t.kind() == SyntaxKind::Keyword && t.text().eq_ignore_ascii_case("composition")
            })
    }

    /// Returns `true` if declared with `association to parent ...`.
    #[must_use]
    pub fn is_to_parent(&self) -> bool {
        non_trivia_tokens(&self.0)
            .into_iter()
            .any(|t| t.kind() == SyntaxKind::Keyword && t.text().eq_ignore_ascii_case("parent"))
    }

    /// Cardinality text (e.g., `"[0..1]"`, `"[1..*]"` or `"of exact one to many"`).
    #[must_use]
    pub fn cardinality(&self) -> Option<String> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::Cardinality)
            .map(|n| n.text().to_string().trim().to_string())
    }

    /// Condition child node inside `ON <cond>`, if present.
    #[must_use]
    pub fn condition(&self) -> Option<SyntaxNode> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::OnClause)
            .and_then(|on| on.children().next())
    }

    /// Condition child node inside `[WITH] DEFAULT FILTER <cond>`, if present.
    #[must_use]
    pub fn default_filter(&self) -> Option<SyntaxNode> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::DefaultFilterClause)
            .and_then(|df| df.children().next())
    }
}

/// An element inside a CDS view, abstract entity, or DDLX `{ ... }` block.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Element(SyntaxNode);

impl AstNode for Element {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind == SyntaxKind::Element
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Element {
    pub fn annotations(&self) -> impl Iterator<Item = Annotation> + '_ {
        self.0.children().filter_map(Annotation::cast)
    }

    #[must_use]
    pub fn is_key(&self) -> bool {
        self.0
            .children_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .any(|t| t.kind() == SyntaxKind::Keyword && t.text().eq_ignore_ascii_case("key"))
    }

    #[must_use]
    pub fn is_localized(&self) -> bool {
        self.0
            .children_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .any(|t| t.kind() == SyntaxKind::Keyword && t.text().eq_ignore_ascii_case("localized"))
    }

    #[must_use]
    pub fn is_not_null(&self) -> bool {
        let toks = non_trivia_tokens(&self.0);
        toks.windows(2).any(|w| {
            w[0].kind() == SyntaxKind::Keyword
                && w[0].text().eq_ignore_ascii_case("not")
                && w[1].kind() == SyntaxKind::Keyword
                && w[1].text().eq_ignore_ascii_case("null")
        })
    }

    #[must_use]
    pub fn alias(&self) -> Option<String> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::Alias)
            .and_then(|a| {
                non_trivia_tokens(&a)
                    .into_iter()
                    .rfind(|t| t.kind() == SyntaxKind::Ident)
                    .map(|t| t.text().to_string())
            })
    }

    /// Primary expression child node of this element (excluding annotations, alias, type ref, association).
    #[must_use]
    pub fn expression(&self) -> Option<SyntaxNode> {
        self.0.children().find(|n| {
            !matches!(
                n.kind(),
                SyntaxKind::Annotation
                    | SyntaxKind::Alias
                    | SyntaxKind::TypeRef
                    | SyntaxKind::AssociationDef
            )
        })
    }

    /// Default field name inferred from `alias` or the last segment of a `PathExpr`.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        if let Some(a) = self.alias() {
            return Some(a);
        }
        if let Some(expr) = self.expression()
            && expr.kind() == SyntaxKind::PathExpr
        {
            return non_trivia_tokens(&expr)
                .into_iter()
                .rfind(|t| matches!(t.kind(), SyntaxKind::Ident | SyntaxKind::Keyword))
                .map(|t| t.text().to_string());
        }
        // Fallback for abstract entity / DDLX elements where identifier is a direct token
        self.0
            .children_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .find(|t| t.kind() == SyntaxKind::Ident)
            .map(|t| t.text().to_string())
    }
}

/// A BDEF statement node (either file-level or inside a `{ ... }` block).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stmt(SyntaxNode);

impl AstNode for Stmt {
    fn can_cast(kind: SyntaxKind) -> bool {
        kind == SyntaxKind::Stmt
    }

    fn cast(node: SyntaxNode) -> Option<Self> {
        Self::can_cast(node.kind()).then_some(Self(node))
    }

    fn syntax(&self) -> &SyntaxNode {
        &self.0
    }
}

impl Stmt {
    /// Leading space-separated lowercase words of this statement (stopping at punctuation/blocks).
    #[must_use]
    pub fn words(&self) -> String {
        let mut out = Vec::new();
        for elem in self.0.children_with_tokens() {
            match elem {
                NodeOrToken::Node(n) if n.kind() == SyntaxKind::Block => break,
                NodeOrToken::Token(t) if t.kind().is_trivia() => {}
                NodeOrToken::Token(t)
                    if matches!(t.kind(), SyntaxKind::Keyword | SyntaxKind::Ident) =>
                {
                    out.push(t.text().to_ascii_lowercase());
                }
                _ => break,
            }
        }
        out.join(" ")
    }

    /// Direct nested statements inside this statement's `{ ... }` [`SyntaxKind::Block`].
    #[must_use]
    pub fn statements(&self) -> Vec<Stmt> {
        self.0
            .children()
            .find(|n| n.kind() == SyntaxKind::Block)
            .map(|b| b.children().filter_map(Stmt::cast).collect())
            .unwrap_or_default()
    }
}

fn non_trivia_tokens(node: &SyntaxNode) -> Vec<SyntaxToken> {
    node.children_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| !t.kind().is_trivia())
        .collect()
}
