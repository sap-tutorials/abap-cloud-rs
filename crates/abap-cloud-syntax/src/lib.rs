//! Clean-room lossless syntax infrastructure for ABAP Cloud (`abap_for_cloud_development`)
//! and the ABAP CDS family (`DDLS`, `DDLX`, `DCL`, `BDEF`, `SRVD`).

pub mod abap;
pub mod cds;
mod source;

pub use source::{LineIndex, Position, SourceText, Span, SyntaxError};
