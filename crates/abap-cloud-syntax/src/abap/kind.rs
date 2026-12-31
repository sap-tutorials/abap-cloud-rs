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
    TestSeamBlock,
    TestInjectionBlock,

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

    // ABAP Unit Test Seam / Test Injection statements
    TestSeamStmt,
    EndTestSeamStmt,
    TestInjectionStmt,
    EndTestInjectionStmt,

    // Bit, Message, Wait & Checkpoint statements
    GetBitStmt,
    SetBitStmt,
    MessageStmt,
    WaitStmt,
    LogPointStmt,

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
                | Self::TestSeamBlock
                | Self::TestInjectionBlock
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
        55 => SyntaxKind::TestSeamBlock,
        56 => SyntaxKind::TestInjectionBlock,
        57 => SyntaxKind::EmptyStmt,
        58 => SyntaxKind::UnknownStmt,
        59 => SyntaxKind::ClassDefinitionStmt,
        60 => SyntaxKind::ClassImplementationStmt,
        61 => SyntaxKind::ClassDeferredStmt,
        62 => SyntaxKind::ClassLocalFriendsStmt,
        63 => SyntaxKind::EndClassStmt,
        64 => SyntaxKind::InterfaceStmt,
        65 => SyntaxKind::InterfaceDeferredStmt,
        66 => SyntaxKind::EndInterfaceStmt,
        67 => SyntaxKind::PublicSectionStmt,
        68 => SyntaxKind::ProtectedSectionStmt,
        69 => SyntaxKind::PrivateSectionStmt,
        70 => SyntaxKind::InterfacesStmt,
        71 => SyntaxKind::AliasesStmt,
        72 => SyntaxKind::TypesStmt,
        73 => SyntaxKind::DataStmt,
        74 => SyntaxKind::ClassDataStmt,
        75 => SyntaxKind::ConstantsStmt,
        76 => SyntaxKind::StaticsStmt,
        77 => SyntaxKind::FieldSymbolStmt,
        78 => SyntaxKind::MethodsStmt,
        79 => SyntaxKind::ClassMethodsStmt,
        80 => SyntaxKind::EventsStmt,
        81 => SyntaxKind::ClassEventsStmt,
        82 => SyntaxKind::MethodStmt,
        83 => SyntaxKind::EndMethodStmt,
        84 => SyntaxKind::IfStmt,
        85 => SyntaxKind::ElseIfStmt,
        86 => SyntaxKind::ElseStmt,
        87 => SyntaxKind::EndIfStmt,
        88 => SyntaxKind::CaseStmt,
        89 => SyntaxKind::CaseTypeStmt,
        90 => SyntaxKind::WhenStmt,
        91 => SyntaxKind::WhenOthersStmt,
        92 => SyntaxKind::EndCaseStmt,
        93 => SyntaxKind::DoStmt,
        94 => SyntaxKind::EndDoStmt,
        95 => SyntaxKind::WhileStmt,
        96 => SyntaxKind::EndWhileStmt,
        97 => SyntaxKind::LoopStmt,
        98 => SyntaxKind::EndLoopStmt,
        99 => SyntaxKind::AtStmt,
        100 => SyntaxKind::EndAtStmt,
        101 => SyntaxKind::TryStmt,
        102 => SyntaxKind::CatchStmt,
        103 => SyntaxKind::CleanupStmt,
        104 => SyntaxKind::EndTryStmt,
        105 => SyntaxKind::CheckStmt,
        106 => SyntaxKind::ExitStmt,
        107 => SyntaxKind::ContinueStmt,
        108 => SyntaxKind::ReturnStmt,
        109 => SyntaxKind::RaiseExceptionStmt,
        110 => SyntaxKind::RaiseEventStmt,
        111 => SyntaxKind::SetHandlerStmt,
        112 => SyntaxKind::RetryStmt,
        113 => SyntaxKind::ResumeStmt,
        114 => SyntaxKind::GetTimeStampStmt,
        115 => SyntaxKind::ConvertStmt,
        116 => SyntaxKind::AssertStmt,
        117 => SyntaxKind::BreakPointStmt,
        118 => SyntaxKind::BreakStmt,
        119 => SyntaxKind::AssignmentStmt,
        120 => SyntaxKind::CallMethodStmt,
        121 => SyntaxKind::CallStmt,
        122 => SyntaxKind::CreateObjectStmt,
        123 => SyntaxKind::CreateDataStmt,
        124 => SyntaxKind::GetReferenceStmt,
        125 => SyntaxKind::AssignStmt,
        126 => SyntaxKind::UnassignStmt,
        127 => SyntaxKind::ClearStmt,
        128 => SyntaxKind::FreeStmt,
        129 => SyntaxKind::RefreshStmt,
        130 => SyntaxKind::AppendStmt,
        131 => SyntaxKind::InsertInternalStmt,
        132 => SyntaxKind::ModifyInternalStmt,
        133 => SyntaxKind::DeleteInternalStmt,
        134 => SyntaxKind::ReadTableStmt,
        135 => SyntaxKind::SortStmt,
        136 => SyntaxKind::CollectStmt,
        137 => SyntaxKind::FindStmt,
        138 => SyntaxKind::ReplaceStmt,
        139 => SyntaxKind::SplitStmt,
        140 => SyntaxKind::ConcatenateStmt,
        141 => SyntaxKind::CondenseStmt,
        142 => SyntaxKind::ShiftStmt,
        143 => SyntaxKind::TranslateStmt,
        144 => SyntaxKind::CallTransformationStmt,
        145 => SyntaxKind::SelectStmt,
        146 => SyntaxKind::EndSelectStmt,
        147 => SyntaxKind::WithStmt,
        148 => SyntaxKind::EndWithStmt,
        149 => SyntaxKind::InsertDatabaseStmt,
        150 => SyntaxKind::UpdateDatabaseStmt,
        151 => SyntaxKind::ModifyDatabaseStmt,
        152 => SyntaxKind::DeleteDatabaseStmt,
        153 => SyntaxKind::ModifyEntitiesStmt,
        154 => SyntaxKind::ReadEntitiesStmt,
        155 => SyntaxKind::CommitEntitiesStmt,
        156 => SyntaxKind::RollbackEntitiesStmt,
        157 => SyntaxKind::CommitWorkStmt,
        158 => SyntaxKind::RollbackWorkStmt,
        159 => SyntaxKind::WriteStmt,
        160 => SyntaxKind::UlineStmt,
        161 => SyntaxKind::SkipStmt,
        162 => SyntaxKind::FormatStmt,
        163 => SyntaxKind::NewLineStmt,
        164 => SyntaxKind::NewPageStmt,
        165 => SyntaxKind::ReportStmt,
        166 => SyntaxKind::ProgramStmt,
        167 => SyntaxKind::FormStmt,
        168 => SyntaxKind::FormDefinitionStmt,
        169 => SyntaxKind::EndFormStmt,
        170 => SyntaxKind::PerformStmt,
        171 => SyntaxKind::TablesStmt,
        172 => SyntaxKind::NodesStmt,
        173 => SyntaxKind::ParametersStmt,
        174 => SyntaxKind::SelectOptionsStmt,
        175 => SyntaxKind::SelectionScreenStmt,
        176 => SyntaxKind::CallScreenStmt,
        177 => SyntaxKind::CallSelectionScreenStmt,
        178 => SyntaxKind::CallTransactionStmt,
        179 => SyntaxKind::SetScreenStmt,
        180 => SyntaxKind::SetPfStatusStmt,
        181 => SyntaxKind::SetTitlebarStmt,
        182 => SyntaxKind::MoveStmt,
        183 => SyntaxKind::MoveCorrespondingStmt,
        184 => SyntaxKind::ComputeStmt,
        185 => SyntaxKind::AddStmt,
        186 => SyntaxKind::SubtractStmt,
        187 => SyntaxKind::MultiplyStmt,
        188 => SyntaxKind::DivideStmt,
        189 => SyntaxKind::DefineStmt,
        190 => SyntaxKind::EndOfDefinitionStmt,
        191 => SyntaxKind::MacroCallStmt,
        192 => SyntaxKind::ExecSqlStmt,
        193 => SyntaxKind::EndExecStmt,
        194 => SyntaxKind::RaiseEntityEventStmt,
        195 => SyntaxKind::SetLocksStmt,
        196 => SyntaxKind::GetPermissionsStmt,
        197 => SyntaxKind::CallFunctionStmt,
        198 => SyntaxKind::SubmitStmt,
        199 => SyntaxKind::LeaveStmt,
        200 => SyntaxKind::OpenDatasetStmt,
        201 => SyntaxKind::ReadDatasetStmt,
        202 => SyntaxKind::TransferStmt,
        203 => SyntaxKind::CloseDatasetStmt,
        204 => SyntaxKind::DeleteDatasetStmt,
        205 => SyntaxKind::ExportStmt,
        206 => SyntaxKind::ImportStmt,
        207 => SyntaxKind::FieldGroupsStmt,
        208 => SyntaxKind::ExtractStmt,
        209 => SyntaxKind::OnChangeOfStmt,
        210 => SyntaxKind::EndOnStmt,
        211 => SyntaxKind::RangesStmt,
        212 => SyntaxKind::SearchStmt,
        213 => SyntaxKind::OverlayStmt,
        214 => SyntaxKind::GenerateSubroutinePoolStmt,
        215 => SyntaxKind::InsertReportStmt,
        216 => SyntaxKind::ReadReportStmt,
        217 => SyntaxKind::SystemCallStmt,
        218 => SyntaxKind::OpenCursorStmt,
        219 => SyntaxKind::FetchCursorStmt,
        220 => SyntaxKind::CloseCursorStmt,
        221 => SyntaxKind::TestSeamStmt,
        222 => SyntaxKind::EndTestSeamStmt,
        223 => SyntaxKind::TestInjectionStmt,
        224 => SyntaxKind::EndTestInjectionStmt,
        225 => SyntaxKind::GetBitStmt,
        226 => SyntaxKind::SetBitStmt,
        227 => SyntaxKind::MessageStmt,
        228 => SyntaxKind::WaitStmt,
        229 => SyntaxKind::LogPointStmt,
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
