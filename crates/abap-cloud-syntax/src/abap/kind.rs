//! Syntax kinds for the lossless ABAP Cloud CST.

/// Token and composite node kinds in the ABAP Cloud syntax tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum SyntaxKind {
    // ── Trivia ────────────────────────────────────────────────────────────
    Whitespace = 0,
    Newline,
    StarComment,
    QuoteComment,
    DocComment,
    PseudoComment,
    Pragma,

    // ── Leaf Tokens ───────────────────────────────────────────────────────
    Keyword,
    Ident,
    Word,
    Number,
    CharLiteral,
    StringLiteral,
    TemplateFull,
    TemplateHead,
    TemplateMiddle,
    TemplateTail,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Period,
    Dash,
    At,
    Selector,
    Operator,
    UnknownToken,

    // ── Composite Nodes: File & Structural Containers ─────────────────────
    SourceFile,
    Body,
    ChainStmt,
    Name,
    TypeName,
    TypeSpec,
    ConstructorExpr,
    Error,

    // ── Blocks & Clauses ──────────────────────────────────────────────────
    ClassDefinitionBlock,
    ClassImplementationBlock,
    InterfaceBlock,
    MethodBlock,
    IfBlock,
    ElseIfClause,
    ElseClause,
    CaseBlock,
    WhenClause,
    DoBlock,
    WhileBlock,
    LoopBlock,
    TryBlock,
    CatchClause,
    CleanupClause,
    SelectBlock,
    WithBlock,

    // ── Statements (ABAP Cloud LV5 + Classic R/3 for Gatekeeper) ──────────
    EmptyStmt,
    UnknownStmt,
    ClassDefinitionStmt,
    ClassImplementationStmt,
    ClassDeferredStmt,
    ClassLocalFriendsStmt,
    EndClassStmt,
    InterfaceStmt,
    InterfaceDeferredStmt,
    EndInterfaceStmt,
    PublicSectionStmt,
    ProtectedSectionStmt,
    PrivateSectionStmt,
    InterfacesStmt,
    AliasesStmt,
    TypesStmt,
    DataStmt,
    ClassDataStmt,
    ConstantsStmt,
    StaticsStmt,
    FieldSymbolStmt,
    MethodsStmt,
    ClassMethodsStmt,
    EventsStmt,
    ClassEventsStmt,
    MethodStmt,
    EndMethodStmt,

    // Control flow
    IfStmt,
    ElseIfStmt,
    ElseStmt,
    EndIfStmt,
    CaseStmt,
    CaseTypeStmt,
    WhenStmt,
    WhenOthersStmt,
    EndCaseStmt,
    DoStmt,
    EndDoStmt,
    WhileStmt,
    EndWhileStmt,
    LoopStmt,
    EndLoopStmt,
    TryStmt,
    CatchStmt,
    CleanupStmt,
    EndTryStmt,
    CheckStmt,
    ExitStmt,
    ContinueStmt,
    ReturnStmt,
    RaiseExceptionStmt,
    RaiseEventStmt,
    SetHandlerStmt,
    RetryStmt,
    ResumeStmt,
    GetTimeStampStmt,
    ConvertStmt,
    AssertStmt,
    BreakPointStmt,
    BreakStmt,

    // Assignment, OO, dynamic & memory
    AssignmentStmt,
    CallMethodStmt,
    CallStmt,
    CreateObjectStmt,
    CreateDataStmt,
    GetReferenceStmt,
    AssignStmt,
    UnassignStmt,
    ClearStmt,
    FreeStmt,
    RefreshStmt,

    // Internal tables & strings
    AppendStmt,
    InsertInternalStmt,
    ModifyInternalStmt,
    DeleteInternalStmt,
    ReadTableStmt,
    SortStmt,
    FindStmt,
    ReplaceStmt,
    SplitStmt,
    ConcatenateStmt,
    CondenseStmt,
    ShiftStmt,
    TranslateStmt,
    CallTransformationStmt,

    // ABAP SQL & RAP EML
    SelectStmt,
    EndSelectStmt,
    WithStmt,
    EndWithStmt,
    InsertDatabaseStmt,
    UpdateDatabaseStmt,
    ModifyDatabaseStmt,
    DeleteDatabaseStmt,
    ModifyEntitiesStmt,
    ReadEntitiesStmt,
    CommitEntitiesStmt,
    RollbackEntitiesStmt,
    CommitWorkStmt,
    RollbackWorkStmt,

    // Classic R/3 statements recognized specifically for ABAP Cloud Gatekeeper diagnostics
    WriteStmt,
    UlineStmt,
    SkipStmt,
    FormatStmt,
    NewLineStmt,
    NewPageStmt,
    ReportStmt,
    ProgramStmt,
    FormStmt,
    FormDefinitionStmt,
    EndFormStmt,
    PerformStmt,
    TablesStmt,
    NodesStmt,
    ParametersStmt,
    SelectOptionsStmt,
    SelectionScreenStmt,
    CallScreenStmt,
    CallSelectionScreenStmt,
    CallTransactionStmt,
    SetScreenStmt,
    SetPfStatusStmt,
    SetTitlebarStmt,
    MoveStmt,
    MoveCorrespondingStmt,
    ComputeStmt,
    AddStmt,
    SubtractStmt,
    MultiplyStmt,
    DivideStmt,
    DefineStmt,
    EndOfDefinitionStmt,
    MacroCallStmt,
    ExecSqlStmt,
    EndExecStmt,

    // Extended RAP EML statements
    RaiseEntityEventStmt,
    SetLocksStmt,
    GetPermissionsStmt,

    #[doc(hidden)]
    __Last,
}

impl SyntaxKind {
    #[must_use]
    pub const fn is_trivia(self) -> bool {
        matches!(
            self,
            Self::Whitespace
                | Self::Newline
                | Self::StarComment
                | Self::QuoteComment
                | Self::DocComment
                | Self::PseudoComment
                | Self::Pragma
        )
    }

    #[must_use]
    pub const fn is_block(self) -> bool {
        matches!(
            self,
            Self::ClassDefinitionBlock
                | Self::ClassImplementationBlock
                | Self::InterfaceBlock
                | Self::MethodBlock
                | Self::IfBlock
                | Self::CaseBlock
                | Self::DoBlock
                | Self::WhileBlock
                | Self::LoopBlock
                | Self::TryBlock
                | Self::SelectBlock
                | Self::WithBlock
        )
    }

    #[must_use]
    pub const fn is_clause(self) -> bool {
        matches!(
            self,
            Self::ElseIfClause
                | Self::ElseClause
                | Self::WhenClause
                | Self::CatchClause
                | Self::CleanupClause
        )
    }

    #[must_use]
    pub const fn is_statement(self) -> bool {
        (self as u16) >= (Self::EmptyStmt as u16) && (self as u16) < (Self::__Last as u16)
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
            "invalid ABAP SyntaxKind raw value: {}",
            raw.0
        );
        // Safe explicit lookup via match-free table? No unsafe_code is forbidden, so use a clean match!
        kind_from_u16(raw.0)
    }
}

const fn kind_from_u16(v: u16) -> SyntaxKind {
    match v {
        0 => SyntaxKind::Whitespace,
        1 => SyntaxKind::Newline,
        2 => SyntaxKind::StarComment,
        3 => SyntaxKind::QuoteComment,
        4 => SyntaxKind::DocComment,
        5 => SyntaxKind::PseudoComment,
        6 => SyntaxKind::Pragma,
        7 => SyntaxKind::Keyword,
        8 => SyntaxKind::Ident,
        9 => SyntaxKind::Word,
        10 => SyntaxKind::Number,
        11 => SyntaxKind::CharLiteral,
        12 => SyntaxKind::StringLiteral,
        13 => SyntaxKind::TemplateFull,
        14 => SyntaxKind::TemplateHead,
        15 => SyntaxKind::TemplateMiddle,
        16 => SyntaxKind::TemplateTail,
        17 => SyntaxKind::LParen,
        18 => SyntaxKind::RParen,
        19 => SyntaxKind::LBracket,
        20 => SyntaxKind::RBracket,
        21 => SyntaxKind::Comma,
        22 => SyntaxKind::Colon,
        23 => SyntaxKind::Period,
        24 => SyntaxKind::Dash,
        25 => SyntaxKind::At,
        26 => SyntaxKind::Selector,
        27 => SyntaxKind::Operator,
        28 => SyntaxKind::UnknownToken,
        29 => SyntaxKind::SourceFile,
        30 => SyntaxKind::Body,
        31 => SyntaxKind::ChainStmt,
        32 => SyntaxKind::Name,
        33 => SyntaxKind::TypeName,
        34 => SyntaxKind::TypeSpec,
        35 => SyntaxKind::ConstructorExpr,
        36 => SyntaxKind::Error,
        37 => SyntaxKind::ClassDefinitionBlock,
        38 => SyntaxKind::ClassImplementationBlock,
        39 => SyntaxKind::InterfaceBlock,
        40 => SyntaxKind::MethodBlock,
        41 => SyntaxKind::IfBlock,
        42 => SyntaxKind::ElseIfClause,
        43 => SyntaxKind::ElseClause,
        44 => SyntaxKind::CaseBlock,
        45 => SyntaxKind::WhenClause,
        46 => SyntaxKind::DoBlock,
        47 => SyntaxKind::WhileBlock,
        48 => SyntaxKind::LoopBlock,
        49 => SyntaxKind::TryBlock,
        50 => SyntaxKind::CatchClause,
        51 => SyntaxKind::CleanupClause,
        52 => SyntaxKind::SelectBlock,
        53 => SyntaxKind::WithBlock,
        54 => SyntaxKind::EmptyStmt,
        55 => SyntaxKind::UnknownStmt,
        56 => SyntaxKind::ClassDefinitionStmt,
        57 => SyntaxKind::ClassImplementationStmt,
        58 => SyntaxKind::ClassDeferredStmt,
        59 => SyntaxKind::ClassLocalFriendsStmt,
        60 => SyntaxKind::EndClassStmt,
        61 => SyntaxKind::InterfaceStmt,
        62 => SyntaxKind::InterfaceDeferredStmt,
        63 => SyntaxKind::EndInterfaceStmt,
        64 => SyntaxKind::PublicSectionStmt,
        65 => SyntaxKind::ProtectedSectionStmt,
        66 => SyntaxKind::PrivateSectionStmt,
        67 => SyntaxKind::InterfacesStmt,
        68 => SyntaxKind::AliasesStmt,
        69 => SyntaxKind::TypesStmt,
        70 => SyntaxKind::DataStmt,
        71 => SyntaxKind::ClassDataStmt,
        72 => SyntaxKind::ConstantsStmt,
        73 => SyntaxKind::StaticsStmt,
        74 => SyntaxKind::FieldSymbolStmt,
        75 => SyntaxKind::MethodsStmt,
        76 => SyntaxKind::ClassMethodsStmt,
        77 => SyntaxKind::EventsStmt,
        78 => SyntaxKind::ClassEventsStmt,
        79 => SyntaxKind::MethodStmt,
        80 => SyntaxKind::EndMethodStmt,
        81 => SyntaxKind::IfStmt,
        82 => SyntaxKind::ElseIfStmt,
        83 => SyntaxKind::ElseStmt,
        84 => SyntaxKind::EndIfStmt,
        85 => SyntaxKind::CaseStmt,
        86 => SyntaxKind::CaseTypeStmt,
        87 => SyntaxKind::WhenStmt,
        88 => SyntaxKind::WhenOthersStmt,
        89 => SyntaxKind::EndCaseStmt,
        90 => SyntaxKind::DoStmt,
        91 => SyntaxKind::EndDoStmt,
        92 => SyntaxKind::WhileStmt,
        93 => SyntaxKind::EndWhileStmt,
        94 => SyntaxKind::LoopStmt,
        95 => SyntaxKind::EndLoopStmt,
        96 => SyntaxKind::TryStmt,
        97 => SyntaxKind::CatchStmt,
        98 => SyntaxKind::CleanupStmt,
        99 => SyntaxKind::EndTryStmt,
        100 => SyntaxKind::CheckStmt,
        101 => SyntaxKind::ExitStmt,
        102 => SyntaxKind::ContinueStmt,
        103 => SyntaxKind::ReturnStmt,
        104 => SyntaxKind::RaiseExceptionStmt,
        105 => SyntaxKind::RaiseEventStmt,
        106 => SyntaxKind::SetHandlerStmt,
        107 => SyntaxKind::RetryStmt,
        108 => SyntaxKind::ResumeStmt,
        109 => SyntaxKind::GetTimeStampStmt,
        110 => SyntaxKind::ConvertStmt,
        111 => SyntaxKind::AssertStmt,
        112 => SyntaxKind::BreakPointStmt,
        113 => SyntaxKind::BreakStmt,
        114 => SyntaxKind::AssignmentStmt,
        115 => SyntaxKind::CallMethodStmt,
        116 => SyntaxKind::CallStmt,
        117 => SyntaxKind::CreateObjectStmt,
        118 => SyntaxKind::CreateDataStmt,
        119 => SyntaxKind::GetReferenceStmt,
        120 => SyntaxKind::AssignStmt,
        121 => SyntaxKind::UnassignStmt,
        122 => SyntaxKind::ClearStmt,
        123 => SyntaxKind::FreeStmt,
        124 => SyntaxKind::RefreshStmt,
        125 => SyntaxKind::AppendStmt,
        126 => SyntaxKind::InsertInternalStmt,
        127 => SyntaxKind::ModifyInternalStmt,
        128 => SyntaxKind::DeleteInternalStmt,
        129 => SyntaxKind::ReadTableStmt,
        130 => SyntaxKind::SortStmt,
        131 => SyntaxKind::FindStmt,
        132 => SyntaxKind::ReplaceStmt,
        133 => SyntaxKind::SplitStmt,
        134 => SyntaxKind::ConcatenateStmt,
        135 => SyntaxKind::CondenseStmt,
        136 => SyntaxKind::ShiftStmt,
        137 => SyntaxKind::TranslateStmt,
        138 => SyntaxKind::CallTransformationStmt,
        139 => SyntaxKind::SelectStmt,
        140 => SyntaxKind::EndSelectStmt,
        141 => SyntaxKind::WithStmt,
        142 => SyntaxKind::EndWithStmt,
        143 => SyntaxKind::InsertDatabaseStmt,
        144 => SyntaxKind::UpdateDatabaseStmt,
        145 => SyntaxKind::ModifyDatabaseStmt,
        146 => SyntaxKind::DeleteDatabaseStmt,
        147 => SyntaxKind::ModifyEntitiesStmt,
        148 => SyntaxKind::ReadEntitiesStmt,
        149 => SyntaxKind::CommitEntitiesStmt,
        150 => SyntaxKind::RollbackEntitiesStmt,
        151 => SyntaxKind::CommitWorkStmt,
        152 => SyntaxKind::RollbackWorkStmt,
        153 => SyntaxKind::WriteStmt,
        154 => SyntaxKind::UlineStmt,
        155 => SyntaxKind::SkipStmt,
        156 => SyntaxKind::FormatStmt,
        157 => SyntaxKind::NewLineStmt,
        158 => SyntaxKind::NewPageStmt,
        159 => SyntaxKind::ReportStmt,
        160 => SyntaxKind::ProgramStmt,
        161 => SyntaxKind::FormStmt,
        162 => SyntaxKind::FormDefinitionStmt,
        163 => SyntaxKind::EndFormStmt,
        164 => SyntaxKind::PerformStmt,
        165 => SyntaxKind::TablesStmt,
        166 => SyntaxKind::NodesStmt,
        167 => SyntaxKind::ParametersStmt,
        168 => SyntaxKind::SelectOptionsStmt,
        169 => SyntaxKind::SelectionScreenStmt,
        170 => SyntaxKind::CallScreenStmt,
        171 => SyntaxKind::CallSelectionScreenStmt,
        172 => SyntaxKind::CallTransactionStmt,
        173 => SyntaxKind::SetScreenStmt,
        174 => SyntaxKind::SetPfStatusStmt,
        175 => SyntaxKind::SetTitlebarStmt,
        176 => SyntaxKind::MoveStmt,
        177 => SyntaxKind::MoveCorrespondingStmt,
        178 => SyntaxKind::ComputeStmt,
        179 => SyntaxKind::AddStmt,
        180 => SyntaxKind::SubtractStmt,
        181 => SyntaxKind::MultiplyStmt,
        182 => SyntaxKind::DivideStmt,
        183 => SyntaxKind::DefineStmt,
        184 => SyntaxKind::EndOfDefinitionStmt,
        185 => SyntaxKind::MacroCallStmt,
        186 => SyntaxKind::ExecSqlStmt,
        187 => SyntaxKind::EndExecStmt,
        188 => SyntaxKind::RaiseEntityEventStmt,
        189 => SyntaxKind::SetLocksStmt,
        190 => SyntaxKind::GetPermissionsStmt,
        _ => SyntaxKind::UnknownToken,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_kind_round_trips() {
        for raw in 0..(SyntaxKind::__Last as u16) {
            let k = SyntaxKind::from(rowan::SyntaxKind(raw));
            assert_eq!(rowan::SyntaxKind::from(k).0, raw);
        }
    }
}
