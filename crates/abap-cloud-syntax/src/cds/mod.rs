//! Clean-room ABAP CDS family (`DDLS`, `DDLX`, `DCL`, `BDEF`, `SRVD`) lossless lexer,
//! recursive-descent parser, and typed CST API.

pub mod ast;
mod kind;
mod lexer;
mod parser;

pub use kind::SyntaxKind;

use rowan::GreenNode;

use crate::{SourceText, SyntaxError};

/// Supported ABAP CDS dialect files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dialect {
    /// Data Definition Language Source (`.ddls.asddls`, `.asddls`, `.ddls`, `.acds`).
    Ddls,
    /// Metadata Extension (`.ddlx.asddlxs`, `.asddlx`, `.ddlx`).
    Ddlx,
    /// Access Control / Data Control Language (`.dcls.asdcls`, `.asdcls`, `.dcls`).
    Dcl,
    /// RAP Behavior Definition (`.bdef.asbdef`, `.asbdef`, `.bdef`).
    Bdef,
    /// Service Definition (`.srvd.srvdsrv`, `.assrvd`, `.srvd`).
    Srvd,
}

/// Rowan language tag for ABAP CDS syntax trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CdsLanguage {}

impl rowan::Language for CdsLanguage {
    type Kind = SyntaxKind;

    fn kind_from_raw(raw: rowan::SyntaxKind) -> Self::Kind {
        SyntaxKind::from(raw)
    }

    fn kind_to_raw(kind: Self::Kind) -> rowan::SyntaxKind {
        kind.into()
    }
}

pub type SyntaxNode = rowan::SyntaxNode<CdsLanguage>;
pub type SyntaxToken = rowan::SyntaxToken<CdsLanguage>;
pub type SyntaxElement = rowan::SyntaxElement<CdsLanguage>;

/// Parsed CDS syntax tree together with syntax diagnostics.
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
    pub fn errors(&self) -> &[SyntaxError] {
        &self.errors
    }
}

/// Parse an LF-normalized CDS [`SourceText`] using the specified [`Dialect`].
#[must_use]
pub fn parse(src: &SourceText, dialect: Dialect) -> Parse {
    let raw = parser::parse_cds(src.text(), dialect);
    Parse {
        green: raw.green,
        errors: raw.errors,
    }
}

#[cfg(test)]
mod tests {
    use super::ast::{AstNode, SourceFile};
    use super::*;

    #[test]
    fn parses_ddls_view_entity_losslessly() {
        let code = "\
@EndUserText.label: 'Travel View'
define root view entity ZI_TRAVEL
  as select from /dmo/travel as Travel
  association [0..*] to /dmo/booking as _Booking on $projection.TravelId = _Booking.travel_id
{
  key travel_id   as TravelId,
      total_price as TotalPrice,
      _Booking
}
where total_price > 100
";
        let src = SourceText::from_normalized(code);
        let parsed = parse(&src, Dialect::Ddls);
        assert!(parsed.errors().is_empty(), "errors: {:?}", parsed.errors());
        assert_eq!(parsed.syntax().text().to_string(), code);

        let sf = SourceFile::cast(parsed.syntax()).unwrap();
        let def = sf.definitions().next().unwrap();
        assert_eq!(def.kind(), SyntaxKind::ViewEntityDef);
        assert!(def.is_root());
        assert_eq!(def.name().as_deref(), Some("ZI_TRAVEL"));
        assert_eq!(def.associations().count(), 1);
        assert_eq!(def.elements().count(), 3);
    }

    #[test]
    fn parses_bdef_losslessly() {
        let code = "\
managed implementation in class zbp_i_travel unique;
strict ( 2 );
with draft;

define behavior for ZI_TRAVEL alias Travel
persistent table /dmo/travel
draft table ztravel_d
early numbering
{
  create;
  update ( features : instance );
  delete;
  field ( readonly ) TravelId;
  action acceptTravel result [1] $self;
  validation validateDates on save { create; field BeginDate, EndDate; }
  mapping for /dmo/travel {
    TravelId = travel_id;
  }
}
";
        let src = SourceText::from_normalized(code);
        let parsed = parse(&src, Dialect::Bdef);
        assert!(parsed.errors().is_empty(), "errors: {:?}", parsed.errors());
        assert_eq!(parsed.syntax().text().to_string(), code);

        let sf = SourceFile::cast(parsed.syntax()).unwrap();
        assert_eq!(sf.statements().count(), 3);
        let def = sf.definitions().next().unwrap();
        assert_eq!(def.kind(), SyntaxKind::BehaviorDef);
        assert_eq!(def.name().as_deref(), Some("ZI_TRAVEL"));
        assert_eq!(def.alias().as_deref(), Some("Travel"));
        assert!(def.statements().count() >= 7);
    }

    #[test]
    fn parses_ddlx_srvd_and_dcl_losslessly() {
        let ddlx = "\
@Metadata.layer: #CUSTOMER
annotate view ZC_TRAVEL with {
  @UI.lineItem: [{ position: 10, importance: #HIGH }]
  TravelId;
}
";
        let p_ddlx = parse(&SourceText::from_normalized(ddlx), Dialect::Ddlx);
        assert!(p_ddlx.errors().is_empty());
        assert_eq!(p_ddlx.syntax().text().to_string(), ddlx);
        let sf_ddlx = SourceFile::cast(p_ddlx.syntax()).unwrap();
        let def_ddlx = sf_ddlx.definitions().next().unwrap();
        assert_eq!(def_ddlx.kind(), SyntaxKind::AnnotateDef);
        assert_eq!(def_ddlx.name().as_deref(), Some("ZC_TRAVEL"));
        assert_eq!(def_ddlx.elements().count(), 1);

        let srvd = "@EndUserText.label: 'Svc'\ndefine service ZUI_TRAVEL {\n  expose ZC_TRAVEL as Travel;\n}\n";
        let p_srvd = parse(&SourceText::from_normalized(srvd), Dialect::Srvd);
        assert!(p_srvd.errors().is_empty());
        assert_eq!(p_srvd.syntax().text().to_string(), srvd);
        let def_srvd = SourceFile::cast(p_srvd.syntax())
            .unwrap()
            .definitions()
            .next()
            .unwrap();
        assert_eq!(def_srvd.kind(), SyntaxKind::ServiceDef);
        assert_eq!(def_srvd.name().as_deref(), Some("ZUI_TRAVEL"));

        let dcl = "@MappingRole: true\ndefine role ZR_TRAVEL {\n  grant select on ZI_TRAVEL where CreatedBy = aspect user;\n}\n";
        let p_dcl = parse(&SourceText::from_normalized(dcl), Dialect::Dcl);
        assert!(p_dcl.errors().is_empty());
        assert_eq!(p_dcl.syntax().text().to_string(), dcl);
        let def_dcl = SourceFile::cast(p_dcl.syntax())
            .unwrap()
            .definitions()
            .next()
            .unwrap();
        assert_eq!(def_dcl.kind(), SyntaxKind::RoleDef);
        assert_eq!(def_dcl.name().as_deref(), Some("ZR_TRAVEL"));
    }
}
