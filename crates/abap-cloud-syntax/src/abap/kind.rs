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
    AtBlock,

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
    AtStmt,
    EndAtStmt,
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
    CollectStmt,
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

    // Additional Classic R/3 statements recognized for ABAP Cloud LV5 Gatekeeper diagnostics
    CallFunctionStmt,
    SubmitStmt,
    LeaveStmt,
    OpenDatasetStmt,
    ReadDatasetStmt,
    TransferStmt,
    CloseDatasetStmt,
    DeleteDatasetStmt,
    ExportStmt,
    ImportStmt,
    FieldGroupsStmt,
    ExtractStmt,
    OnChangeOfStmt,
    EndOnStmt,
    RangesStmt,
    SearchStmt,
    OverlayStmt,
    GenerateSubroutinePoolStmt,
    InsertReportStmt,
    ReadReportStmt,
    SystemCallStmt,

    // ABAP SQL cursor statements
    OpenCursorStmt,
    FetchCursorStmt,
    CloseCursorStmt,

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
                | Self::AtBlock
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
        54 => SyntaxKind::AtBlock,
        55 => SyntaxKind::EmptyStmt,
        56 => SyntaxKind::UnknownStmt,
        57 => SyntaxKind::ClassDefinitionStmt,
        58 => SyntaxKind::ClassImplementationStmt,
        59 => SyntaxKind::ClassDeferredStmt,
        60 => SyntaxKind::ClassLocalFriendsStmt,
        61 => SyntaxKind::EndClassStmt,
        62 => SyntaxKind::InterfaceStmt,
        63 => SyntaxKind::InterfaceDeferredStmt,
        64 => SyntaxKind::EndInterfaceStmt,
        65 => SyntaxKind::PublicSectionStmt,
        66 => SyntaxKind::ProtectedSectionStmt,
        67 => SyntaxKind::PrivateSectionStmt,
        68 => SyntaxKind::InterfacesStmt,
        69 => SyntaxKind::AliasesStmt,
        70 => SyntaxKind::TypesStmt,
        71 => SyntaxKind::DataStmt,
        72 => SyntaxKind::ClassDataStmt,
        73 => SyntaxKind::ConstantsStmt,
        74 => SyntaxKind::StaticsStmt,
        75 => SyntaxKind::FieldSymbolStmt,
        76 => SyntaxKind::MethodsStmt,
        77 => SyntaxKind::ClassMethodsStmt,
        78 => SyntaxKind::EventsStmt,
        79 => SyntaxKind::ClassEventsStmt,
        80 => SyntaxKind::MethodStmt,
        81 => SyntaxKind::EndMethodStmt,
        82 => SyntaxKind::IfStmt,
        83 => SyntaxKind::ElseIfStmt,
        84 => SyntaxKind::ElseStmt,
        85 => SyntaxKind::EndIfStmt,
        86 => SyntaxKind::CaseStmt,
        87 => SyntaxKind::CaseTypeStmt,
        88 => SyntaxKind::WhenStmt,
        89 => SyntaxKind::WhenOthersStmt,
        90 => SyntaxKind::EndCaseStmt,
        91 => SyntaxKind::DoStmt,
        92 => SyntaxKind::EndDoStmt,
        93 => SyntaxKind::WhileStmt,
        94 => SyntaxKind::EndWhileStmt,
        95 => SyntaxKind::LoopStmt,
        96 => SyntaxKind::EndLoopStmt,
        97 => SyntaxKind::AtStmt,
        98 => SyntaxKind::EndAtStmt,
        99 => SyntaxKind::TryStmt,
        100 => SyntaxKind::CatchStmt,
        101 => SyntaxKind::CleanupStmt,
        102 => SyntaxKind::EndTryStmt,
        103 => SyntaxKind::CheckStmt,
        104 => SyntaxKind::ExitStmt,
        105 => SyntaxKind::ContinueStmt,
        106 => SyntaxKind::ReturnStmt,
        107 => SyntaxKind::RaiseExceptionStmt,
        108 => SyntaxKind::RaiseEventStmt,
        109 => SyntaxKind::SetHandlerStmt,
        110 => SyntaxKind::RetryStmt,
        111 => SyntaxKind::ResumeStmt,
        112 => SyntaxKind::GetTimeStampStmt,
        113 => SyntaxKind::ConvertStmt,
        114 => SyntaxKind::AssertStmt,
        115 => SyntaxKind::BreakPointStmt,
        116 => SyntaxKind::BreakStmt,
        117 => SyntaxKind::AssignmentStmt,
        118 => SyntaxKind::CallMethodStmt,
        119 => SyntaxKind::CallStmt,
        120 => SyntaxKind::CreateObjectStmt,
        121 => SyntaxKind::CreateDataStmt,
        122 => SyntaxKind::GetReferenceStmt,
        123 => SyntaxKind::AssignStmt,
        124 => SyntaxKind::UnassignStmt,
        125 => SyntaxKind::ClearStmt,
        126 => SyntaxKind::FreeStmt,
        127 => SyntaxKind::RefreshStmt,
        128 => SyntaxKind::AppendStmt,
        129 => SyntaxKind::InsertInternalStmt,
        130 => SyntaxKind::ModifyInternalStmt,
        131 => SyntaxKind::DeleteInternalStmt,
        132 => SyntaxKind::ReadTableStmt,
        133 => SyntaxKind::SortStmt,
        134 => SyntaxKind::CollectStmt,
        135 => SyntaxKind::FindStmt,
        136 => SyntaxKind::ReplaceStmt,
        137 => SyntaxKind::SplitStmt,
        138 => SyntaxKind::ConcatenateStmt,
        139 => SyntaxKind::CondenseStmt,
        140 => SyntaxKind::ShiftStmt,
        141 => SyntaxKind::TranslateStmt,
        142 => SyntaxKind::CallTransformationStmt,
        143 => SyntaxKind::SelectStmt,
        144 => SyntaxKind::EndSelectStmt,
        145 => SyntaxKind::WithStmt,
        146 => SyntaxKind::EndWithStmt,
        147 => SyntaxKind::InsertDatabaseStmt,
        148 => SyntaxKind::UpdateDatabaseStmt,
        149 => SyntaxKind::ModifyDatabaseStmt,
        150 => SyntaxKind::DeleteDatabaseStmt,
        151 => SyntaxKind::ModifyEntitiesStmt,
        152 => SyntaxKind::ReadEntitiesStmt,
        153 => SyntaxKind::CommitEntitiesStmt,
        154 => SyntaxKind::RollbackEntitiesStmt,
        155 => SyntaxKind::CommitWorkStmt,
        156 => SyntaxKind::RollbackWorkStmt,
        157 => SyntaxKind::WriteStmt,
        158 => SyntaxKind::UlineStmt,
        159 => SyntaxKind::SkipStmt,
        160 => SyntaxKind::FormatStmt,
        161 => SyntaxKind::NewLineStmt,
        162 => SyntaxKind::NewPageStmt,
        163 => SyntaxKind::ReportStmt,
        164 => SyntaxKind::ProgramStmt,
        165 => SyntaxKind::FormStmt,
        166 => SyntaxKind::FormDefinitionStmt,
        167 => SyntaxKind::EndFormStmt,
        168 => SyntaxKind::PerformStmt,
        169 => SyntaxKind::TablesStmt,
        170 => SyntaxKind::NodesStmt,
        171 => SyntaxKind::ParametersStmt,
        172 => SyntaxKind::SelectOptionsStmt,
        173 => SyntaxKind::SelectionScreenStmt,
        174 => SyntaxKind::CallScreenStmt,
        175 => SyntaxKind::CallSelectionScreenStmt,
        176 => SyntaxKind::CallTransactionStmt,
        177 => SyntaxKind::SetScreenStmt,
        178 => SyntaxKind::SetPfStatusStmt,
        179 => SyntaxKind::SetTitlebarStmt,
        180 => SyntaxKind::MoveStmt,
        181 => SyntaxKind::MoveCorrespondingStmt,
        182 => SyntaxKind::ComputeStmt,
        183 => SyntaxKind::AddStmt,
        184 => SyntaxKind::SubtractStmt,
        185 => SyntaxKind::MultiplyStmt,
        186 => SyntaxKind::DivideStmt,
        187 => SyntaxKind::DefineStmt,
        188 => SyntaxKind::EndOfDefinitionStmt,
        189 => SyntaxKind::MacroCallStmt,
        190 => SyntaxKind::ExecSqlStmt,
        191 => SyntaxKind::EndExecStmt,
        192 => SyntaxKind::RaiseEntityEventStmt,
        193 => SyntaxKind::SetLocksStmt,
        194 => SyntaxKind::GetPermissionsStmt,
        195 => SyntaxKind::CallFunctionStmt,
        196 => SyntaxKind::SubmitStmt,
        197 => SyntaxKind::LeaveStmt,
        198 => SyntaxKind::OpenDatasetStmt,
        199 => SyntaxKind::ReadDatasetStmt,
        200 => SyntaxKind::TransferStmt,
        201 => SyntaxKind::CloseDatasetStmt,
        202 => SyntaxKind::DeleteDatasetStmt,
        203 => SyntaxKind::ExportStmt,
        204 => SyntaxKind::ImportStmt,
        205 => SyntaxKind::FieldGroupsStmt,
        206 => SyntaxKind::ExtractStmt,
        207 => SyntaxKind::OnChangeOfStmt,
        208 => SyntaxKind::EndOnStmt,
        209 => SyntaxKind::RangesStmt,
        210 => SyntaxKind::SearchStmt,
        211 => SyntaxKind::OverlayStmt,
        212 => SyntaxKind::GenerateSubroutinePoolStmt,
        213 => SyntaxKind::InsertReportStmt,
        214 => SyntaxKind::ReadReportStmt,
        215 => SyntaxKind::SystemCallStmt,
        216 => SyntaxKind::OpenCursorStmt,
        217 => SyntaxKind::FetchCursorStmt,
        218 => SyntaxKind::CloseCursorStmt,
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
