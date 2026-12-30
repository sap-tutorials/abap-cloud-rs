//! Syntax kinds for the lossless ABAP CDS family CST (`DDLS`, `DDLX`, `DCL`, `BDEF`, `SRVD`).

/// Token and composite node kinds in the ABAP CDS syntax tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum SyntaxKind {
    // ── Trivia ────────────────────────────────────────────────────────────
    Whitespace = 0,
    Newline,
    LineComment,
    BlockComment,

    // ── Leaf Tokens ───────────────────────────────────────────────────────
    Keyword,
    Ident,
    DollarIdent,
    Number,
    String,
    EnumValue,
    At,
    AtLt,
    Punct,
    UnknownToken,

    // ── Composite Nodes ───────────────────────────────────────────────────
    SourceFile,
    Annotation,
    AnnotationName,
    AnnotationValue,
    Name,
    Alias,
    TypeRef,
    ParamList,
    Param,
    ArgList,
    NamedArg,
    Block,
    Group,
    Element,
    Stmt,
    Error,

    // Top-level Definitions
    ViewEntityDef,
    ViewDef,
    AbstractEntityDef,
    AnnotateDef,
    BehaviorDef,
    ServiceDef,
    RoleDef,

    // Query & Association Clauses
    SelectSource,
    ProjectionSource,
    DataSource,
    JoinClause,
    OnClause,
    AssociationDef,
    Cardinality,
    WhereClause,
    GroupByClause,
    HavingClause,
    UnionClause,

    // Expressions & Conditions
    ParenExpr,
    Literal,
    ParamRef,
    PathExpr,
    PathFilter,
    UnaryExpr,
    BinaryExpr,
    CallExpr,
    CastExpr,
    CaseExpr,
    WhenClause,
    ElseClause,
    NotExpr,
    LogicalExpr,
    ComparisonExpr,

    #[doc(hidden)]
    __Last,
}

impl SyntaxKind {
    #[must_use]
    pub const fn is_trivia(self) -> bool {
        matches!(
            self,
            Self::Whitespace | Self::Newline | Self::LineComment | Self::BlockComment
        )
    }

    #[must_use]
    pub const fn is_definition(self) -> bool {
        matches!(
            self,
            Self::ViewEntityDef
                | Self::ViewDef
                | Self::AbstractEntityDef
                | Self::AnnotateDef
                | Self::BehaviorDef
                | Self::ServiceDef
                | Self::RoleDef
        )
    }
}

impl From<SyntaxKind> for rowan::SyntaxKind {
    fn from(kind: SyntaxKind) -> Self {
        Self(kind as u16)
    }
}

impl From<rowan::SyntaxKind> for SyntaxKind {
    fn from(raw: rowan::SyntaxKind) -> Self {
        assert!(
            raw.0 < SyntaxKind::__Last as u16,
            "invalid CDS SyntaxKind raw value: {}",
            raw.0
        );
        kind_from_u16(raw.0)
    }
}

const fn kind_from_u16(v: u16) -> SyntaxKind {
    match v {
        0 => SyntaxKind::Whitespace,
        1 => SyntaxKind::Newline,
        2 => SyntaxKind::LineComment,
        3 => SyntaxKind::BlockComment,
        4 => SyntaxKind::Keyword,
        5 => SyntaxKind::Ident,
        6 => SyntaxKind::DollarIdent,
        7 => SyntaxKind::Number,
        8 => SyntaxKind::String,
        9 => SyntaxKind::EnumValue,
        10 => SyntaxKind::At,
        11 => SyntaxKind::AtLt,
        12 => SyntaxKind::Punct,
        13 => SyntaxKind::UnknownToken,
        14 => SyntaxKind::SourceFile,
        15 => SyntaxKind::Annotation,
        16 => SyntaxKind::AnnotationName,
        17 => SyntaxKind::AnnotationValue,
        18 => SyntaxKind::Name,
        19 => SyntaxKind::Alias,
        20 => SyntaxKind::TypeRef,
        21 => SyntaxKind::ParamList,
        22 => SyntaxKind::Param,
        23 => SyntaxKind::ArgList,
        24 => SyntaxKind::NamedArg,
        25 => SyntaxKind::Block,
        26 => SyntaxKind::Group,
        27 => SyntaxKind::Element,
        28 => SyntaxKind::Stmt,
        29 => SyntaxKind::Error,
        30 => SyntaxKind::ViewEntityDef,
        31 => SyntaxKind::ViewDef,
        32 => SyntaxKind::AbstractEntityDef,
        33 => SyntaxKind::AnnotateDef,
        34 => SyntaxKind::BehaviorDef,
        35 => SyntaxKind::ServiceDef,
        36 => SyntaxKind::RoleDef,
        37 => SyntaxKind::SelectSource,
        38 => SyntaxKind::ProjectionSource,
        39 => SyntaxKind::DataSource,
        40 => SyntaxKind::JoinClause,
        41 => SyntaxKind::OnClause,
        42 => SyntaxKind::AssociationDef,
        43 => SyntaxKind::Cardinality,
        44 => SyntaxKind::WhereClause,
        45 => SyntaxKind::GroupByClause,
        46 => SyntaxKind::HavingClause,
        47 => SyntaxKind::UnionClause,
        48 => SyntaxKind::ParenExpr,
        49 => SyntaxKind::Literal,
        50 => SyntaxKind::ParamRef,
        51 => SyntaxKind::PathExpr,
        52 => SyntaxKind::PathFilter,
        53 => SyntaxKind::UnaryExpr,
        54 => SyntaxKind::BinaryExpr,
        55 => SyntaxKind::CallExpr,
        56 => SyntaxKind::CastExpr,
        57 => SyntaxKind::CaseExpr,
        58 => SyntaxKind::WhenClause,
        59 => SyntaxKind::ElseClause,
        60 => SyntaxKind::NotExpr,
        61 => SyntaxKind::LogicalExpr,
        62 => SyntaxKind::ComparisonExpr,
        _ => SyntaxKind::UnknownToken,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cds_syntax_kind_round_trips() {
        for raw in 0..(SyntaxKind::__Last as u16) {
            let k = SyntaxKind::from(rowan::SyntaxKind(raw));
            assert_eq!(rowan::SyntaxKind::from(k).0, raw);
        }
    }
}
