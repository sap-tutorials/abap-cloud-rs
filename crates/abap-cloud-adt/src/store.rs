//! Per-session isolated ADT object repository + optional local AFF workspace backing.
//!
//! Enforces all `abap-cloud-rs` compile-time sandbox ceilings (`MAX_WORKSPACE_FILES`,
//! `MAX_WORKSPACE_SOURCE_BYTES`, `CLOUD_SAP_NAMESPACE`), active/inactive source buffers,
//! ETag versioning, and ADT edit lock handles.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use abap_cloud_aff::{AffObjectType, parse_aff_file_name, scaffold_object};
use abap_cloud_hir::{
    MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, SourceFileInput,
    is_allowed_playground_object_name,
};
use uuid::Uuid;

use crate::hmac::sha256_hex;
use crate::remote::{
    RemoteCapBackend, RemoteCapConfig, RemoteFetchError, RemoteFlushError, RemoteWorkspaceFile,
};
use crate::starter::{STARTER_FLIGHT_DDLS, STARTER_HELLO_CLASS_MAIN, STARTER_HELLO_CLASS_TESTS};

pub const DEFAULT_SYSTEM_ID: &str = "PLG";
pub const DEFAULT_CLIENT: &str = "100";
pub const DEFAULT_USER: &str = "DEVELOPER";
pub const DEFAULT_USER_FULL_NAME: &str = "ABAP Playground Developer";
pub const DEFAULT_PACKAGE: &str = "ZPLAYGROUND";
pub const DEFAULT_LANGUAGE: &str = "EN";

/// Maximum concurrent ephemeral cloud ADT sessions held in memory.
pub const MAX_EPHEMERAL_SESSIONS: usize = 256;

/// Idle TTL for ephemeral cloud ADT sessions (30 minutes).
pub const SESSION_IDLE_TTL: Duration = Duration::from_secs(1800);

/// Supported ABAP Cloud Playground ADT repository object types (all 13 AFF types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdtObjectType {
    Clas,
    Intf,
    Ddls,
    Bdef,
    Srvd,
    Ddlx,
    Dcls,
    Tabl,
    Dtel,
    Doma,
    Stru,
    Msag,
    Srvb,
}

impl AdtObjectType {
    /// All 13 ABAP Cloud AFF object types supported by the ADT server.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Clas,
            Self::Intf,
            Self::Ddls,
            Self::Bdef,
            Self::Srvd,
            Self::Ddlx,
            Self::Dcls,
            Self::Tabl,
            Self::Dtel,
            Self::Doma,
            Self::Stru,
            Self::Msag,
            Self::Srvb,
        ]
    }

    /// Convert to the corresponding [`abap_cloud_aff::AffObjectType`].
    #[must_use]
    pub const fn to_aff_type(self) -> AffObjectType {
        match self {
            Self::Clas => AffObjectType::Clas,
            Self::Intf => AffObjectType::Intf,
            Self::Ddls => AffObjectType::Ddls,
            Self::Bdef => AffObjectType::Bdef,
            Self::Srvd => AffObjectType::Srvd,
            Self::Ddlx => AffObjectType::Ddlx,
            Self::Dcls => AffObjectType::Dcls,
            Self::Tabl => AffObjectType::Tabl,
            Self::Dtel => AffObjectType::Dtel,
            Self::Doma => AffObjectType::Doma,
            Self::Stru => AffObjectType::Stru,
            Self::Msag => AffObjectType::Msag,
            Self::Srvb => AffObjectType::Srvb,
        }
    }

    /// Convert from [`abap_cloud_aff::AffObjectType`].
    #[must_use]
    pub const fn from_aff_type(aff: AffObjectType) -> Self {
        match aff {
            AffObjectType::Clas => Self::Clas,
            AffObjectType::Intf => Self::Intf,
            AffObjectType::Ddls => Self::Ddls,
            AffObjectType::Bdef => Self::Bdef,
            AffObjectType::Srvd => Self::Srvd,
            AffObjectType::Ddlx => Self::Ddlx,
            AffObjectType::Dcls => Self::Dcls,
            AffObjectType::Tabl => Self::Tabl,
            AffObjectType::Dtel => Self::Dtel,
            AffObjectType::Doma => Self::Doma,
            AffObjectType::Stru => Self::Stru,
            AffObjectType::Msag => Self::Msag,
            AffObjectType::Srvb => Self::Srvb,
        }
    }

    /// Full ADT subtype code (e.g. `CLAS/OC`, `DDLS/DF`, `TABL/DT`, `TABL/DS`, `SRVB/SVB`).
    #[must_use]
    pub const fn adt_type(self) -> &'static str {
        match self {
            Self::Clas => "CLAS/OC",
            Self::Intf => "INTF/OI",
            Self::Ddls => "DDLS/DF",
            Self::Bdef => "BDEF/BDO",
            Self::Srvd => "SRVD/SRV",
            Self::Ddlx => "DDLX/EX",
            Self::Dcls => "DCLS/DL",
            Self::Tabl => "TABL/DT",
            Self::Dtel => "DTEL/DE",
            Self::Doma => "DOMA/DO",
            Self::Stru => "TABL/DS",
            Self::Msag => "MSAG/N",
            Self::Srvb => "SRVB/SVB",
        }
    }

    /// 4-character R3TR object type code.
    #[must_use]
    pub const fn short_type(self) -> &'static str {
        match self {
            Self::Clas => "CLAS",
            Self::Intf => "INTF",
            Self::Ddls => "DDLS",
            Self::Bdef => "BDEF",
            Self::Srvd => "SRVD",
            Self::Ddlx => "DDLX",
            Self::Dcls => "DCLS",
            Self::Tabl => "TABL",
            Self::Dtel => "DTEL",
            Self::Doma => "DOMA",
            Self::Stru => "STRU",
            Self::Msag => "MSAG",
            Self::Srvb => "SRVB",
        }
    }

    #[must_use]
    pub const fn category_tag(self) -> &'static str {
        match self {
            Self::Clas | Self::Intf => "source_library",
            Self::Ddls | Self::Bdef | Self::Ddlx | Self::Dcls => "core_data_services",
            Self::Srvd | Self::Srvb => "business_services",
            Self::Tabl | Self::Dtel | Self::Doma | Self::Stru => "dictionary",
            Self::Msag => "texts",
        }
    }

    #[must_use]
    pub const fn category_label(self) -> &'static str {
        match self {
            Self::Clas | Self::Intf => "Source Code Library",
            Self::Ddls | Self::Bdef | Self::Ddlx | Self::Dcls => "Core Data Services",
            Self::Srvd | Self::Srvb => "Business Services",
            Self::Tabl | Self::Dtel | Self::Doma | Self::Stru => "Dictionary",
            Self::Msag => "Texts",
        }
    }

    #[must_use]
    pub const fn singular_label(self) -> &'static str {
        match self {
            Self::Clas => "Class",
            Self::Intf => "Interface",
            Self::Ddls => "Data Definition",
            Self::Bdef => "Behavior Definition",
            Self::Srvd => "Service Definition",
            Self::Ddlx => "Metadata Extension",
            Self::Dcls => "Access Control",
            Self::Tabl => "Database Table",
            Self::Dtel => "Data Element",
            Self::Doma => "Domain",
            Self::Stru => "Structure",
            Self::Msag => "Message Class",
            Self::Srvb => "Service Binding",
        }
    }

    #[must_use]
    pub const fn type_label(self) -> &'static str {
        match self {
            Self::Clas => "Classes",
            Self::Intf => "Interfaces",
            Self::Ddls => "Data Definitions",
            Self::Bdef => "Behavior Definitions",
            Self::Srvd => "Service Definitions",
            Self::Ddlx => "Metadata Extensions",
            Self::Dcls => "Access Controls",
            Self::Tabl => "Database Tables",
            Self::Dtel => "Data Elements",
            Self::Doma => "Domains",
            Self::Stru => "Structures",
            Self::Msag => "Message Classes",
            Self::Srvb => "Service Bindings",
        }
    }

    #[must_use]
    pub const fn node_id(self) -> &'static str {
        match self {
            Self::Clas => "000001",
            Self::Intf => "000002",
            Self::Ddls => "000003",
            Self::Bdef => "000004",
            Self::Srvd => "000005",
            Self::Ddlx => "000006",
            Self::Dcls => "000007",
            Self::Tabl => "000010",
            Self::Dtel => "000011",
            Self::Doma => "000012",
            Self::Stru => "000013",
            Self::Msag => "000014",
            Self::Srvb => "000015",
        }
    }

    #[must_use]
    pub const fn uri_template(self) -> &'static str {
        match self {
            Self::Clas => "/sap/bc/adt/oo/classes/{name}",
            Self::Intf => "/sap/bc/adt/oo/interfaces/{name}",
            Self::Ddls => "/sap/bc/adt/ddic/ddl/sources/{name}",
            Self::Bdef => "/sap/bc/adt/bo/behaviordefinitions/{name}",
            Self::Srvd => "/sap/bc/adt/ddic/srvd/sources/{name}",
            Self::Ddlx => "/sap/bc/adt/ddic/ddlx/sources/{name}",
            Self::Dcls => "/sap/bc/adt/acm/dcl/sources/{name}",
            Self::Tabl => "/sap/bc/adt/ddic/tables/{name}",
            Self::Dtel => "/sap/bc/adt/ddic/dataelements/{name}",
            Self::Doma => "/sap/bc/adt/ddic/domains/{name}",
            Self::Stru => "/sap/bc/adt/ddic/structures/{name}",
            Self::Msag => "/sap/bc/adt/messageclass/{name}",
            Self::Srvb => "/sap/bc/adt/businessservices/bindings/{name}",
        }
    }

    #[must_use]
    pub fn object_uri(self, name: &str) -> String {
        let encoded = name.trim().to_ascii_lowercase().replace('/', "%2f");
        self.uri_template().replace("{name}", &encoded)
    }

    #[must_use]
    pub fn aff_main_filename(self, name: &str) -> String {
        self.to_aff_type().main_file_name(name, false)
    }

    #[must_use]
    pub fn from_type_str(raw: &str) -> Option<Self> {
        AffObjectType::parse(raw).map(Self::from_aff_type)
    }

    /// Generate a clean ABAP Cloud AFF skeleton using [`abap_cloud_aff::scaffold_object`].
    #[must_use]
    pub fn default_template(self, name: &str) -> String {
        let up = name.trim().to_ascii_uppercase();
        scaffold_object(self.to_aff_type(), &up, None, &[], false, false)
            .into_iter()
            .next()
            .map(|f| f.content)
            .unwrap_or_default()
    }
}

/// Source include kind for ABAP classes (main + optional AFF includes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IncludeKind {
    Main,
    TestClasses,
    LocalsDef,
    LocalsImp,
}

impl IncludeKind {
    #[must_use]
    pub fn from_adt_segment(seg: &str) -> Option<Self> {
        match seg.trim().to_ascii_lowercase().as_str() {
            "main" => Some(Self::Main),
            "testclasses" => Some(Self::TestClasses),
            "definitions" | "locals_def" => Some(Self::LocalsDef),
            "implementations" | "locals_imp" => Some(Self::LocalsImp),
            _ => None,
        }
    }

    #[must_use]
    pub fn aff_filename(self, obj_type: AdtObjectType, name: &str) -> String {
        let low = name.trim().to_ascii_lowercase();
        match self {
            Self::Main => obj_type.aff_main_filename(name),
            Self::TestClasses => format!("{low}.clas.testclasses.abap"),
            Self::LocalsDef => format!("{low}.clas.locals_def.abap"),
            Self::LocalsImp => format!("{low}.clas.locals_imp.abap"),
        }
    }
}

/// Result of verifying an incoming ADT `lockHandle` against an object's active lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockCheckError {
    /// Object holds an active lock, and the request omitted `lockHandle`.
    Missing { object_name: String },
    /// Object holds an active lock, and the request supplied a different `lockHandle`.
    Mismatch { object_name: String },
}

impl LockCheckError {
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Missing { object_name } => format!(
                "Object `{object_name}` is currently locked; a valid `lockHandle` query parameter is required."
            ),
            Self::Mismatch { object_name } => format!(
                "Invalid lock handle for object `{object_name}`: object is locked with a different handle."
            ),
        }
    }
}

/// In-memory ADT repository object with active/inactive buffers, ETag, and edit lock.
#[derive(Debug, Clone)]
pub struct AdtObject {
    pub obj_type: AdtObjectType,
    pub name: String,
    pub package: String,
    pub description: String,
    pub active_main: String,
    pub inactive_main: Option<String>,
    pub active_testclasses: Option<String>,
    pub inactive_testclasses: Option<String>,
    pub active_locals_def: Option<String>,
    pub inactive_locals_def: Option<String>,
    pub active_locals_imp: Option<String>,
    pub inactive_locals_imp: Option<String>,
    pub etag_seq: u64,
    pub lock_handle: Option<String>,
}

impl AdtObject {
    #[must_use]
    pub fn new(
        obj_type: AdtObjectType,
        name: &str,
        package: &str,
        description: &str,
        source: String,
    ) -> Self {
        Self {
            obj_type,
            name: name.trim().to_ascii_uppercase(),
            package: normalize_package(package),
            description: description.to_owned(),
            active_main: source,
            inactive_main: None,
            active_testclasses: None,
            inactive_testclasses: None,
            active_locals_def: None,
            inactive_locals_def: None,
            active_locals_imp: None,
            inactive_locals_imp: None,
            etag_seq: 1,
            lock_handle: None,
        }
    }

    #[must_use]
    pub fn is_inactive(&self) -> bool {
        self.inactive_main.is_some()
            || self.inactive_testclasses.is_some()
            || self.inactive_locals_def.is_some()
            || self.inactive_locals_imp.is_some()
    }

    #[must_use]
    pub fn version_str(&self) -> &'static str {
        if self.is_inactive() {
            "inactive"
        } else {
            "active"
        }
    }

    #[must_use]
    pub fn etag(&self) -> String {
        format!("\"{}\"", self.etag_seq)
    }

    #[must_use]
    pub fn uri(&self) -> String {
        self.obj_type.object_uri(&self.name)
    }

    /// Enforce an active ADT lock handle on mutating operations (`PUT`, `DELETE`).
    ///
    /// - When the object is unlocked (`lock_handle == None`), mutations succeed (preserving
    ///   compatibility with direct `PUT`/`DELETE` clients that do not acquire a lock first).
    /// - When the object holds an active lock handle, callers MUST supply the exact matching
    ///   `lockHandle`; missing or mismatched handles return [`LockCheckError`].
    pub fn verify_lock_handle(&self, provided: Option<&str>) -> Result<(), LockCheckError> {
        let Some(ref active) = self.lock_handle else {
            return Ok(());
        };
        match provided.map(str::trim).filter(|s| !s.is_empty()) {
            Some(h) if h == active => Ok(()),
            Some(_) => Err(LockCheckError::Mismatch {
                object_name: self.name.clone(),
            }),
            None => Err(LockCheckError::Missing {
                object_name: self.name.clone(),
            }),
        }
    }

    /// Read an include buffer (`prefer_inactive = true` returns the working/inactive version if present).
    #[must_use]
    pub fn read_include(&self, kind: IncludeKind, prefer_inactive: bool) -> String {
        match kind {
            IncludeKind::Main => {
                if prefer_inactive {
                    self.inactive_main
                        .clone()
                        .unwrap_or_else(|| self.active_main.clone())
                } else {
                    self.active_main.clone()
                }
            }
            IncludeKind::TestClasses => {
                if prefer_inactive {
                    self.inactive_testclasses
                        .clone()
                        .or_else(|| self.active_testclasses.clone())
                        .unwrap_or_default()
                } else {
                    self.active_testclasses.clone().unwrap_or_default()
                }
            }
            IncludeKind::LocalsDef => {
                if prefer_inactive {
                    self.inactive_locals_def
                        .clone()
                        .or_else(|| self.active_locals_def.clone())
                        .unwrap_or_default()
                } else {
                    self.active_locals_def.clone().unwrap_or_default()
                }
            }
            IncludeKind::LocalsImp => {
                if prefer_inactive {
                    self.inactive_locals_imp
                        .clone()
                        .or_else(|| self.active_locals_imp.clone())
                        .unwrap_or_default()
                } else {
                    self.active_locals_imp.clone().unwrap_or_default()
                }
            }
        }
    }

    pub fn write_include(&mut self, kind: IncludeKind, content: String) {
        match kind {
            IncludeKind::Main => self.inactive_main = Some(content),
            IncludeKind::TestClasses => self.inactive_testclasses = Some(content),
            IncludeKind::LocalsDef => self.inactive_locals_def = Some(content),
            IncludeKind::LocalsImp => self.inactive_locals_imp = Some(content),
        }
        self.etag_seq += 1;
    }

    pub fn promote_to_active(&mut self) {
        if let Some(s) = self.inactive_main.take() {
            self.active_main = s;
        }
        if let Some(s) = self.inactive_testclasses.take() {
            self.active_testclasses = Some(s);
        }
        if let Some(s) = self.inactive_locals_def.take() {
            self.active_locals_def = Some(s);
        }
        if let Some(s) = self.inactive_locals_imp.take() {
            self.active_locals_imp = Some(s);
        }
        self.etag_seq += 1;
    }

    /// Collect all AFF `SourceFileInput`s for this object (`use_inactive` controls active vs working copy).
    pub fn push_source_files(&self, out: &mut Vec<SourceFileInput>, use_inactive: bool) {
        out.push(SourceFileInput {
            name: IncludeKind::Main.aff_filename(self.obj_type, &self.name),
            content: self.read_include(IncludeKind::Main, use_inactive),
        });
        if self.obj_type == AdtObjectType::Clas {
            for inc in [
                IncludeKind::LocalsDef,
                IncludeKind::LocalsImp,
                IncludeKind::TestClasses,
            ] {
                let text = self.read_include(inc, use_inactive);
                if !text.trim().is_empty() {
                    out.push(SourceFileInput {
                        name: inc.aff_filename(self.obj_type, &self.name),
                        content: text,
                    });
                }
            }
        }
    }
}

/// Normalize package names (`$TMP` or `ZPLAYGROUND`).
#[must_use]
pub fn normalize_package(raw: &str) -> String {
    let up = raw.trim().to_ascii_uppercase();
    if up.is_empty() || up == "$TMP" {
        DEFAULT_PACKAGE.to_owned()
    } else {
        up
    }
}

/// Stored ATC finding derived from an ABAP Cloud Gatekeeper v5 diagnostic.
#[derive(Debug, Clone)]
pub struct AtcStoredFinding {
    pub object_type: String,
    pub object_name: String,
    pub package: String,
    pub location_uri: String,
    pub priority: u8,
    pub code: String,
    pub message: String,
    pub has_quick_fix: bool,
}

/// Per-session workspace state.
#[derive(Debug)]
pub struct AdtSession {
    pub id: String,
    pub csrf_token: String,
    pub last_touched: Instant,
    /// Map keyed by `(AdtObjectType, UPPERCASE_NAME)`.
    pub objects: BTreeMap<(String, String), AdtObject>,
    /// Cached ATC worklists (bounded to 16 per session).
    pub atc_worklists: HashMap<String, Vec<AtcStoredFinding>>,
    pub pretty_printer_indentation: bool,
    pub pretty_printer_style: String,
    /// Authenticated user ID (`None` for anonymous sessions).
    pub user_id: Option<String>,
    /// Whether this session is permitted to flush mutations back to CAP.
    ///
    /// Remains `false` when CAP hydration fails due to a transient `5xx`/network error
    /// so degraded fallback sessions never overwrite a persisted remote workspace with rev `0`.
    pub remote_sync_enabled: bool,
    /// Last known optimistic-concurrency revision stored in CAP.
    pub remote_revision: Option<i64>,
    /// SHA-256 hex digest of the last serialized workspace payload flushed to (or hydrated from) CAP.
    pub last_flushed_sha256: Option<String>,
    /// Whether the session has unsaved mutations pending flush to CAP.
    pub dirty: bool,
    /// Monotonically increasing counter for coalescing debounced write-behind flushes.
    pub flush_generation: u64,
    /// Optional per-session debounce override returned by CAP `limits.debounceMs`.
    pub remote_debounce_ms: Option<u64>,
    /// Relative paths inside a local `--workspace` directory for loaded AFF files (e.g. `src/zcl_foo.clas.abap`).
    local_paths: HashMap<String, PathBuf>,
    /// Relative AFF file paths currently synced on disk for local workspace deletion cleanup.
    synced_local_files: HashSet<PathBuf>,
}

impl AdtSession {
    #[must_use]
    pub fn new_empty(id: String) -> Self {
        Self {
            id,
            csrf_token: format!("ADT_CSRF_{}", Uuid::new_v4().simple()),
            last_touched: Instant::now(),
            objects: BTreeMap::new(),
            atc_worklists: HashMap::new(),
            pretty_printer_indentation: true,
            pretty_printer_style: "keywordUpper".to_owned(),
            user_id: None,
            remote_sync_enabled: false,
            remote_revision: None,
            last_flushed_sha256: None,
            dirty: false,
            flush_generation: 0,
            remote_debounce_ms: None,
            local_paths: HashMap::new(),
            synced_local_files: HashSet::new(),
        }
    }

    /// Effective ABAP `sy-uname` for this session (authenticated user ID, or `DEFAULT_USER`).
    #[must_use]
    pub fn effective_uname(&self) -> String {
        self.user_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_USER)
            .to_owned()
    }

    /// Returns `true` when this session has an authenticated remote user AND healthy CAP hydration.
    #[must_use]
    pub fn can_flush_remote(&self) -> bool {
        self.remote_sync_enabled && self.user_id.is_some()
    }

    #[must_use]
    pub fn new_seeded(id: String) -> Self {
        let mut s = Self::new_empty(id);

        let mut hello = AdtObject::new(
            AdtObjectType::Clas,
            "ZCL_DEMO_HELLO",
            DEFAULT_PACKAGE,
            "Demo ABAP Cloud ClassRun & /DMO/FLIGHT query",
            STARTER_HELLO_CLASS_MAIN.to_owned(),
        );
        hello.active_testclasses = Some(STARTER_HELLO_CLASS_TESTS.to_owned());
        s.insert_object(hello);

        let flight_view = AdtObject::new(
            AdtObjectType::Ddls,
            "ZI_DEMO_FLIGHT",
            DEFAULT_PACKAGE,
            "Demo Flight CDS View Entity",
            STARTER_FLIGHT_DDLS.to_owned(),
        );
        s.insert_object(flight_view);

        s
    }

    /// Hydrate an `AdtSession` from AFF files returned by CAP, preserving active/inactive buffers
    /// and class includes while enforcing sandbox ceilings and `CLOUD_SAP_NAMESPACE`.
    #[must_use]
    pub fn from_remote_files(
        id: String,
        user_id: String,
        revision: Option<i64>,
        files: &[RemoteWorkspaceFile],
        remote_debounce_ms: Option<u64>,
    ) -> Self {
        let mut session = Self::new_empty(id);
        session.user_id = Some(user_id);
        session.remote_sync_enabled = true;
        session.remote_revision = revision;
        session.remote_debounce_ms = remote_debounce_ms;

        let mut loaded_files = 0usize;
        let mut loaded_bytes = 0usize;

        // Pass 1: main object files
        for file in files {
            let Some((obj_type, name, IncludeKind::Main)) = parse_aff_filename(&file.name) else {
                continue;
            };
            if validate_object_name(&name).is_err() {
                eprintln!(
                    "[abap-cloud-adt] skipping remote file `{}` outside allowed namespace",
                    file.name
                );
                continue;
            }
            if loaded_files + 1 > MAX_WORKSPACE_FILES
                || loaded_bytes + file.content.len() > MAX_WORKSPACE_SOURCE_BYTES
            {
                eprintln!(
                    "[abap-cloud-adt] skipping remote file `{}`: workspace sandbox ceiling reached",
                    file.name
                );
                continue;
            }
            let (active_main, inactive_main) = if file.inactive == Some(true) {
                let active = file
                    .active_content
                    .clone()
                    .unwrap_or_else(|| file.content.clone());
                (active, Some(file.content.clone()))
            } else {
                (file.content.clone(), None)
            };
            let mut obj = AdtObject::new(
                obj_type,
                &name,
                DEFAULT_PACKAGE,
                &format!("{} {name}", obj_type.type_label()),
                active_main,
            );
            obj.inactive_main = inactive_main;
            session.insert_object(obj);
            loaded_files += 1;
            loaded_bytes += file.content.len();
        }

        // Pass 2: class includes (.clas.testclasses.abap, .clas.locals_def.abap, .clas.locals_imp.abap)
        for file in files {
            let Some((AdtObjectType::Clas, name, kind)) = parse_aff_filename(&file.name) else {
                continue;
            };
            if kind == IncludeKind::Main {
                continue;
            }
            if loaded_files + 1 > MAX_WORKSPACE_FILES
                || loaded_bytes + file.content.len() > MAX_WORKSPACE_SOURCE_BYTES
            {
                eprintln!(
                    "[abap-cloud-adt] skipping remote include `{}`: workspace sandbox ceiling reached",
                    file.name
                );
                continue;
            }
            let Some(obj) = session.get_object_mut(AdtObjectType::Clas, &name) else {
                continue;
            };
            let (active_val, inactive_val) = if file.inactive == Some(true) {
                (file.active_content.clone(), Some(file.content.clone()))
            } else {
                (Some(file.content.clone()), None)
            };
            match kind {
                IncludeKind::TestClasses => {
                    obj.active_testclasses = active_val;
                    obj.inactive_testclasses = inactive_val;
                }
                IncludeKind::LocalsDef => {
                    obj.active_locals_def = active_val;
                    obj.inactive_locals_def = inactive_val;
                }
                IncludeKind::LocalsImp => {
                    obj.active_locals_imp = active_val;
                    obj.inactive_locals_imp = inactive_val;
                }
                IncludeKind::Main => {}
            }
            loaded_files += 1;
            loaded_bytes += file.content.len();
        }

        let (_, digest) = session.remote_files_and_hash();
        session.last_flushed_sha256 = Some(digest);
        session.dirty = false;
        session
    }

    /// Mark the session dirty and increment its debounced flush generation counter.
    pub fn mark_dirty(&mut self) -> u64 {
        self.dirty = true;
        self.flush_generation = self.flush_generation.wrapping_add(1);
        self.flush_generation
    }

    /// Serialize all workspace objects (and class includes) into deterministic CAP wire files,
    /// preserving active and inactive buffers.
    #[must_use]
    pub fn serialize_remote_files(&self) -> Vec<RemoteWorkspaceFile> {
        let mut files = Vec::new();
        for obj in self.objects.values() {
            let main_name = IncludeKind::Main.aff_filename(obj.obj_type, &obj.name);
            if let Some(ref inact) = obj.inactive_main {
                files.push(RemoteWorkspaceFile {
                    name: main_name,
                    content: inact.clone(),
                    active_content: Some(obj.active_main.clone()),
                    inactive: Some(true),
                });
            } else {
                files.push(RemoteWorkspaceFile {
                    name: main_name,
                    content: obj.active_main.clone(),
                    active_content: None,
                    inactive: None,
                });
            }

            if obj.obj_type == AdtObjectType::Clas {
                let includes = [
                    (
                        IncludeKind::LocalsDef,
                        &obj.active_locals_def,
                        &obj.inactive_locals_def,
                    ),
                    (
                        IncludeKind::LocalsImp,
                        &obj.active_locals_imp,
                        &obj.inactive_locals_imp,
                    ),
                    (
                        IncludeKind::TestClasses,
                        &obj.active_testclasses,
                        &obj.inactive_testclasses,
                    ),
                ];
                for (kind, active_opt, inactive_opt) in includes {
                    let inc_name = kind.aff_filename(obj.obj_type, &obj.name);
                    if let Some(inact) = inactive_opt {
                        files.push(RemoteWorkspaceFile {
                            name: inc_name,
                            content: inact.clone(),
                            active_content: active_opt.clone(),
                            inactive: Some(true),
                        });
                    } else if let Some(act) = active_opt
                        && !act.trim().is_empty()
                    {
                        files.push(RemoteWorkspaceFile {
                            name: inc_name,
                            content: act.clone(),
                            active_content: None,
                            inactive: None,
                        });
                    }
                }
            }
        }
        files.sort_by(|a, b| a.name.cmp(&b.name));
        files
    }

    /// Serialize workspace files and compute their deterministic SHA-256 hex digest.
    #[must_use]
    pub fn remote_files_and_hash(&self) -> (Vec<RemoteWorkspaceFile>, String) {
        let files = self.serialize_remote_files();
        let json_bytes = serde_json::to_vec(&files).unwrap_or_default();
        let digest = sha256_hex(&json_bytes);
        (files, digest)
    }

    pub fn insert_object(&mut self, obj: AdtObject) {
        let key = object_key(obj.obj_type, &obj.name);
        self.objects.insert(key, obj);
    }

    #[must_use]
    pub fn get_object(&self, obj_type: AdtObjectType, name: &str) -> Option<&AdtObject> {
        self.objects.get(&object_key(obj_type, name))
    }

    pub fn get_object_mut(
        &mut self,
        obj_type: AdtObjectType,
        name: &str,
    ) -> Option<&mut AdtObject> {
        self.objects.get_mut(&object_key(obj_type, name))
    }

    pub fn remove_object(&mut self, obj_type: AdtObjectType, name: &str) -> Option<AdtObject> {
        self.objects.remove(&object_key(obj_type, name))
    }

    #[must_use]
    pub fn find_by_uri(&self, uri: &str) -> Option<&AdtObject> {
        let low = uri.trim().to_ascii_lowercase();
        self.objects.values().find(|o| {
            let base = o.uri();
            low == base || low.starts_with(&format!("{base}/"))
        })
    }

    pub fn find_by_uri_mut(&mut self, uri: &str) -> Option<&mut AdtObject> {
        let low = uri.trim().to_ascii_lowercase();
        self.objects.values_mut().find(|o| {
            let base = o.uri();
            low == base || low.starts_with(&format!("{base}/"))
        })
    }

    /// Collect all workspace files for HIR lowering / VM compilation.
    #[must_use]
    pub fn collect_source_files(&self, use_inactive: bool) -> Vec<SourceFileInput> {
        let mut files = Vec::new();
        for obj in self.objects.values() {
            obj.push_source_files(&mut files, use_inactive);
        }
        files
    }

    /// Enforce `MAX_WORKSPACE_FILES` and `MAX_WORKSPACE_SOURCE_BYTES`.
    pub fn check_sandbox_limits(
        &self,
        extra_files: usize,
        extra_bytes: usize,
    ) -> Result<(), String> {
        let existing = self.collect_source_files(true);
        let file_count = existing.len() + extra_files;
        if file_count > MAX_WORKSPACE_FILES {
            return Err(format!(
                "Sandbox limit exceeded: maximum {MAX_WORKSPACE_FILES} files per workspace (SANDBOX_LIMIT_FILES)."
            ));
        }
        let total_bytes: usize =
            existing.iter().map(|f| f.content.len()).sum::<usize>() + extra_bytes;
        if total_bytes > MAX_WORKSPACE_SOURCE_BYTES {
            return Err(format!(
                "Sandbox limit exceeded: maximum {MAX_WORKSPACE_SOURCE_BYTES} bytes total source (SANDBOX_LIMIT_SIZE)."
            ));
        }
        Ok(())
    }
}

#[must_use]
pub fn object_key(obj_type: AdtObjectType, name: &str) -> (String, String) {
    (
        obj_type.short_type().to_owned(),
        name.trim().to_ascii_uppercase(),
    )
}

/// Validate object name against `CLOUD_SAP_NAMESPACE` rules.
pub fn validate_object_name(name: &str) -> Result<String, String> {
    let up = name.trim().to_ascii_uppercase();
    if up.is_empty() || up.len() > 30 {
        return Err("Object name must be 1..30 characters.".to_owned());
    }
    if !up
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '/')
    {
        return Err(format!("Invalid characters in object name `{up}`."));
    }
    if !is_allowed_playground_object_name(&up) {
        return Err(format!(
            "Object `{up}` is in an SAP-reserved namespace (CLOUD_SAP_NAMESPACE). Use Z* or Y*."
        ));
    }
    Ok(up)
}

#[derive(Debug, Clone)]
struct IssuedTicket {
    session_id: String,
    user_id: Option<String>,
    issued_at: Instant,
}

struct FlushSnapshot {
    sid: String,
    user_id: String,
    files: Vec<RemoteWorkspaceFile>,
    sha256: String,
    expected_revision: Option<i64>,
    generation: u64,
}

fn snapshot_if_dirty(session: &mut AdtSession) -> Option<FlushSnapshot> {
    if !session.dirty || !session.remote_sync_enabled {
        return None;
    }
    let user_id = session.user_id.clone()?;
    let (files, sha256) = session.remote_files_and_hash();
    if session.last_flushed_sha256.as_deref() == Some(sha256.as_str()) {
        session.dirty = false;
        return None;
    }
    Some(FlushSnapshot {
        sid: session.id.clone(),
        user_id,
        files,
        sha256,
        expected_revision: session.remote_revision,
        generation: session.flush_generation,
    })
}

/// Thread-safe ADT session manager supporting ephemeral cloud sessions, local AFF directory
/// persistence, and optional remote CAP per-user workspace persistence.
pub struct SessionStore {
    local_dir: Option<PathBuf>,
    remote: Option<Arc<RemoteCapBackend>>,
    sessions: Mutex<HashMap<String, AdtSession>>,
    tickets: Mutex<HashMap<String, IssuedTicket>>,
}

impl SessionStore {
    /// Ephemeral cloud mode — isolated per-cookie in-memory sandboxes with TTL eviction.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            local_dir: None,
            remote: None,
            sessions: Mutex::new(HashMap::new()),
            tickets: Mutex::new(HashMap::new()),
        }
    }

    /// Local workspace mode — syncs objects to/from an AFF directory on disk.
    pub fn local(dir: PathBuf) -> Result<Self, String> {
        if !dir.exists() {
            fs::create_dir_all(&dir).map_err(|e| {
                format!(
                    "failed to create ADT workspace dir `{}`: {e}",
                    dir.display()
                )
            })?;
        }
        let canon = fs::canonicalize(&dir).map_err(|e| {
            format!(
                "failed to canonicalize ADT workspace dir `{}`: {e}",
                dir.display()
            )
        })?;
        Ok(Self {
            local_dir: Some(canon),
            remote: None,
            sessions: Mutex::new(HashMap::new()),
            tickets: Mutex::new(HashMap::new()),
        })
    }

    /// Remote CAP workspace persistence mode — authenticated users hydrate/flush via CAP while
    /// anonymous sessions remain isolated ephemeral sandboxes.
    #[must_use]
    pub fn remote(cfg: RemoteCapConfig) -> Self {
        Self {
            local_dir: None,
            remote: Some(Arc::new(RemoteCapBackend::new(cfg))),
            sessions: Mutex::new(HashMap::new()),
            tickets: Mutex::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn is_local(&self) -> bool {
        self.local_dir.is_some()
    }

    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    #[must_use]
    pub fn remote_backend(&self) -> Option<&Arc<RemoteCapBackend>> {
        self.remote.as_ref()
    }

    /// Total number of in-memory ADT sessions currently held.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Number of in-memory ADT sessions currently held for a specific `user_id`.
    #[must_use]
    pub fn session_count_for_user(&self, user_id: &str) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|s| s.user_id.as_deref() == Some(user_id))
            .count()
    }

    /// Issue a short-lived single-use anonymous reentrance ticket bound to a fresh session ID.
    #[must_use]
    pub fn issue_reentrance_ticket(&self) -> String {
        self.issue_reentrance_ticket_for_user(None)
    }

    /// Issue a short-lived single-use reentrance ticket optionally bound to an authenticated `user_id`.
    #[must_use]
    pub fn issue_reentrance_ticket_for_user(&self, user_id: Option<String>) -> String {
        let ticket = format!("PLG_RT_{}", Uuid::new_v4().simple());
        let session_id = format!("PLG_{}", Uuid::new_v4().simple());
        let now = Instant::now();
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Prune stale tickets older than 5 minutes.
        tickets.retain(|_, t| now.duration_since(t.issued_at) < Duration::from_secs(300));
        if tickets.len() >= MAX_EPHEMERAL_SESSIONS * 2 {
            tickets.clear();
        }
        tickets.insert(
            ticket.clone(),
            IssuedTicket {
                session_id,
                user_id,
                issued_at: now,
            },
        );
        ticket
    }

    /// Resolve a `mysapsso2` ticket or existing session cookie to a session ID, creating and
    /// hydrating the session asynchronously (without holding `sessions` across network I/O).
    pub async fn ensure_session_async(
        &self,
        ticket: Option<&str>,
        cookie_sid: Option<&str>,
    ) -> (String, String) {
        // 1. Check existing cookie session and collect any idle-TTL expired sessions.
        let (existing, expired) = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let expired = self.evict_expired_locked(&mut sessions);
            let existing = if let Some(sid) = cookie_sid
                && let Some(s) = sessions.get_mut(sid)
            {
                s.last_touched = Instant::now();
                Some((s.id.clone(), s.csrf_token.clone()))
            } else {
                None
            };
            (existing, expired)
        };

        self.flush_evicted_sessions_async(expired).await;
        if let Some(hit) = existing {
            return hit;
        }

        // 2. Redeem reentrance ticket (if present) or synthesize a session ID.
        let (sid, user_id) = self.resolve_new_session_id(ticket, cookie_sid);

        // 3. Authenticated remote session: enforce per-user cap, flush evicted, hydrate outside lock.
        if let (Some(uid), Some(remote)) = (user_id.clone(), self.remote.clone()) {
            let evicted_for_user = {
                let mut sessions = self
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self.evict_excess_user_sessions_locked(
                    &mut sessions,
                    &uid,
                    remote.max_sessions_per_user(),
                )
            };
            // Flush evicted sessions for this user BEFORE hydrating so CAP has their latest state.
            self.flush_evicted_sessions_async(evicted_for_user).await;

            let uid_fetch = uid.clone();
            let remote_fetch = Arc::clone(&remote);
            let fetch_res =
                tokio::task::spawn_blocking(move || remote_fetch.fetch_workspace(&uid_fetch)).await;

            let session = build_hydrated_session(sid.clone(), uid, fetch_res);
            let csrf = session.csrf_token.clone();
            let overflow = {
                let mut sessions = self
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let overflow = self.evict_expired_locked(&mut sessions);
                sessions.insert(sid.clone(), session);
                overflow
            };
            self.flush_evicted_sessions_async(overflow).await;
            return (sid, csrf);
        }

        // 4. Local or anonymous ephemeral session (still preserves ticket-bound `user_id` for `sy-uname`).
        let mut session = if let Some(ref dir) = self.local_dir {
            load_local_workspace_session(sid.clone(), dir)
        } else {
            AdtSession::new_seeded(sid.clone())
        };
        session.user_id = user_id;
        let csrf = session.csrf_token.clone();
        let overflow = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let overflow = self.evict_expired_locked(&mut sessions);
            sessions.insert(sid.clone(), session);
            overflow
        };
        self.flush_evicted_sessions_async(overflow).await;
        (sid, csrf)
    }

    /// Synchronous session resolution (for non-async callers and existing cookie hits).
    /// Network I/O (if any) never holds the `sessions` mutex.
    #[must_use]
    pub fn ensure_session(
        &self,
        ticket: Option<&str>,
        cookie_sid: Option<&str>,
    ) -> (String, String) {
        let (existing, expired) = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let expired = self.evict_expired_locked(&mut sessions);
            let existing = if let Some(sid) = cookie_sid
                && let Some(s) = sessions.get_mut(sid)
            {
                s.last_touched = Instant::now();
                Some((s.id.clone(), s.csrf_token.clone()))
            } else {
                None
            };
            (existing, expired)
        };

        self.spawn_or_run_evicted_flushes(expired);
        if let Some(hit) = existing {
            return hit;
        }

        let (sid, user_id) = self.resolve_new_session_id(ticket, cookie_sid);

        if let (Some(uid), Some(remote)) = (user_id.clone(), self.remote.clone()) {
            let evicted_for_user = {
                let mut sessions = self
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self.evict_excess_user_sessions_locked(
                    &mut sessions,
                    &uid,
                    remote.max_sessions_per_user(),
                )
            };
            for mut ev in evicted_for_user {
                if let Some(snap) = snapshot_if_dirty(&mut ev)
                    && let Err(err) =
                        remote.put_workspace(&snap.user_id, &snap.files, snap.expected_revision)
                {
                    eprintln!(
                        "[abap-cloud-adt] sync cap-evicted flush failed for user {}: {err}",
                        snap.user_id
                    );
                }
            }
            let fetch_res = Ok(remote.fetch_workspace(&uid));
            let session = build_hydrated_session(sid.clone(), uid, fetch_res);
            let csrf = session.csrf_token.clone();
            let overflow = {
                let mut sessions = self
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let overflow = self.evict_expired_locked(&mut sessions);
                sessions.insert(sid.clone(), session);
                overflow
            };
            self.spawn_or_run_evicted_flushes(overflow);
            return (sid, csrf);
        }

        let mut session = if let Some(ref dir) = self.local_dir {
            load_local_workspace_session(sid.clone(), dir)
        } else {
            AdtSession::new_seeded(sid.clone())
        };
        session.user_id = user_id;
        let csrf = session.csrf_token.clone();
        let overflow = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let overflow = self.evict_expired_locked(&mut sessions);
            sessions.insert(sid.clone(), session);
            overflow
        };
        self.spawn_or_run_evicted_flushes(overflow);
        (sid, csrf)
    }

    fn resolve_new_session_id(
        &self,
        ticket: Option<&str>,
        cookie_sid: Option<&str>,
    ) -> (String, Option<String>) {
        if let Some(t) = ticket {
            let mut tickets = self
                .tickets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(issued) = tickets.remove(t) {
                return (issued.session_id, issued.user_id);
            }
            return (format!("PLG_{}", Uuid::new_v4().simple()), None);
        }
        if let Some(c) = cookie_sid
            && !c.is_empty()
        {
            return (c.to_owned(), None);
        }
        (format!("PLG_{}", Uuid::new_v4().simple()), None)
    }

    /// Execute a closure with mutable access to the caller's session (auto-creating if needed).
    ///
    /// In local `--workspace` mode, syncs live AFF files and cleans up deleted AFF files on disk,
    /// logging any I/O failure to stderr instead of silently swallowing it.
    pub fn with_session<F, R>(&self, cookie_sid: Option<&str>, f: F) -> R
    where
        F: FnOnce(&mut AdtSession) -> R,
    {
        let (sid, _) = self.ensure_session(None, cookie_sid);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = sessions.get_mut(&sid).expect("session just ensured");
        session.last_touched = Instant::now();
        let result = f(session);
        if let Some(ref dir) = self.local_dir
            && let Err(err) = sync_session_to_local_dir(session, dir)
        {
            eprintln!(
                "[abap-cloud-adt] failed to sync local workspace `{}`: {err}",
                dir.display()
            );
        }
        result
    }

    /// Explicitly sync a local workspace session to disk and return any I/O error to the caller.
    pub fn try_sync_local(&self, cookie_sid: Option<&str>) -> std::io::Result<()> {
        let Some(ref dir) = self.local_dir else {
            return Ok(());
        };
        let (sid, _) = self.ensure_session(None, cookie_sid);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(session) = sessions.get_mut(&sid) {
            sync_session_to_local_dir(session, dir)?;
        }
        Ok(())
    }

    /// Schedule a debounced write-behind flush for `sid` if its `flush_generation` still matches
    /// after the debounce window elapses.
    pub fn schedule_debounced_flush(
        self: &Arc<Self>,
        sid: String,
        expected_generation: u64,
        debounce_override_ms: Option<u64>,
    ) {
        let Some(ref remote) = self.remote else {
            return;
        };
        let delay = debounce_override_ms
            .map(|ms| Duration::from_millis(ms.min(60_000)))
            .unwrap_or_else(|| remote.debounce_duration());
        let store = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            store
                .flush_if_generation_matches(&sid, expected_generation)
                .await;
        });
    }

    /// Flush `sid` to CAP only if it still exists, is dirty, and matches `expected_generation`.
    pub async fn flush_if_generation_matches(&self, sid: &str, expected_generation: u64) {
        if self.remote.is_none() {
            return;
        }
        let snap = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(session) = sessions.get_mut(sid) else {
                return;
            };
            if session.flush_generation != expected_generation {
                return;
            }
            snapshot_if_dirty(session)
        };
        if let Some(snap) = snap {
            self.execute_flush_snapshot(snap).await;
        }
    }

    /// Flush `sid` to CAP immediately (used on activation and explicit flushes).
    pub async fn flush_session_now(&self, sid: &str) {
        if self.remote.is_none() {
            return;
        }
        let snap = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(session) = sessions.get_mut(sid) else {
                return;
            };
            snapshot_if_dirty(session)
        };
        if let Some(snap) = snap {
            self.execute_flush_snapshot(snap).await;
        }
    }

    async fn execute_flush_snapshot(&self, snap: FlushSnapshot) {
        let Some(remote) = self.remote.clone() else {
            return;
        };
        let uid = snap.user_id.clone();
        let files = snap.files;
        let expected_rev = snap.expected_revision;
        let res =
            tokio::task::spawn_blocking(move || remote.put_workspace(&uid, &files, expected_rev))
                .await;

        match res {
            Ok(Ok(new_rev)) => {
                let mut sessions = self
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(session) = sessions.get_mut(&snap.sid) {
                    session.remote_revision = Some(new_rev);
                    session.last_flushed_sha256 = Some(snap.sha256);
                    if session.flush_generation == snap.generation {
                        session.dirty = false;
                    }
                }
            }
            Ok(Err(RemoteFlushError::Conflict(current_rev))) => {
                eprintln!(
                    "[abap-cloud-adt] skipping remote workspace overwrite after 409 Conflict for user {} (remote currentRevision={current_rev})",
                    snap.user_id
                );
            }
            Ok(Err(RemoteFlushError::Rejected { status, message })) => {
                eprintln!(
                    "[abap-cloud-adt] remote workspace flush rejected for user {} (HTTP {status}): {message}",
                    snap.user_id
                );
            }
            Ok(Err(RemoteFlushError::Transport(err))) => {
                eprintln!(
                    "[abap-cloud-adt] remote workspace flush failed for user {}: {err}",
                    snap.user_id
                );
            }
            Err(join_err) => {
                eprintln!(
                    "[abap-cloud-adt] remote workspace flush task failed for user {}: {join_err}",
                    snap.user_id
                );
            }
        }
    }

    /// End a session and immediately flush any dirty remote workspace state to CAP.
    pub async fn end_session_async(&self, sid: &str) {
        let removed = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions.remove(sid)
        };
        if let Some(session) = removed {
            self.flush_evicted_sessions_async(vec![session]).await;
        }
    }

    /// Synchronously end a session (spawning a background flush on Tokio if needed).
    pub fn end_session(&self, sid: &str) {
        let removed = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions.remove(sid)
        };
        if let Some(session) = removed {
            self.spawn_or_run_evicted_flushes(vec![session]);
        }
    }

    /// Immediately drop all in-RAM sessions belonging to `user_id` **without** flushing
    /// stale buffers back to CAP (invoked by `POST /internal/adt/evict-user`).
    #[must_use]
    pub fn evict_user_sessions_without_flush(&self, user_id: &str) -> usize {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = sessions.len();
        sessions.retain(|_, s| s.user_id.as_deref() != Some(user_id));
        before - sessions.len()
    }

    /// Evict all sessions idle for at least `ttl` and flush any dirty remote sessions via `spawn_blocking`.
    pub async fn evict_idle_sessions_now(&self, ttl: Duration) -> usize {
        let evicted = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            let keys: Vec<String> = sessions
                .iter()
                .filter(|(_, s)| now.duration_since(s.last_touched) >= ttl)
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(s) = sessions.remove(&k) {
                    out.push(s);
                }
            }
            out
        };
        let count = evicted.len();
        self.flush_evicted_sessions_async(evicted).await;
        count
    }

    async fn flush_evicted_sessions_async(&self, evicted: Vec<AdtSession>) {
        let Some(remote) = self.remote.clone() else {
            return;
        };
        for mut session in evicted {
            let Some(snap) = snapshot_if_dirty(&mut session) else {
                continue;
            };
            let remote_clone = Arc::clone(&remote);
            let uid = snap.user_id.clone();
            let files = snap.files;
            let expected_rev = snap.expected_revision;
            let res = tokio::task::spawn_blocking(move || {
                remote_clone.put_workspace(&uid, &files, expected_rev)
            })
            .await;
            match res {
                Ok(Ok(_))
                | Ok(Err(RemoteFlushError::Conflict(_) | RemoteFlushError::Rejected { .. })) => {}
                Ok(Err(RemoteFlushError::Transport(err))) => {
                    eprintln!(
                        "[abap-cloud-adt] evicted session flush failed for user {}: {err}",
                        snap.user_id
                    );
                }
                Err(join_err) => {
                    eprintln!(
                        "[abap-cloud-adt] evicted session flush task failed for user {}: {join_err}",
                        snap.user_id
                    );
                }
            }
        }
    }

    fn spawn_or_run_evicted_flushes(&self, evicted: Vec<AdtSession>) {
        let Some(remote) = self.remote.clone() else {
            return;
        };
        let mut snaps = Vec::new();
        for mut session in evicted {
            if let Some(snap) = snapshot_if_dirty(&mut session) {
                snaps.push(snap);
            }
        }
        if snaps.is_empty() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                for snap in snaps {
                    if let Err(RemoteFlushError::Transport(err)) =
                        remote.put_workspace(&snap.user_id, &snap.files, snap.expected_revision)
                    {
                        eprintln!(
                            "[abap-cloud-adt] background evicted flush failed for user {}: {err}",
                            snap.user_id
                        );
                    }
                }
            });
        } else {
            for snap in snaps {
                if let Err(RemoteFlushError::Transport(err)) =
                    remote.put_workspace(&snap.user_id, &snap.files, snap.expected_revision)
                {
                    eprintln!(
                        "[abap-cloud-adt] sync evicted flush failed for user {}: {err}",
                        snap.user_id
                    );
                }
            }
        }
    }

    fn evict_expired_locked(&self, sessions: &mut HashMap<String, AdtSession>) -> Vec<AdtSession> {
        let now = Instant::now();
        let expired_keys: Vec<String> = sessions
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_touched) >= SESSION_IDLE_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        let mut evicted = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(s) = sessions.remove(&k) {
                evicted.push(s);
            }
        }
        while sessions.len() >= MAX_EPHEMERAL_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, s)| s.last_touched)
                .map(|(k, _)| k.clone())
            {
                if let Some(s) = sessions.remove(&oldest_key) {
                    evicted.push(s);
                }
            } else {
                break;
            }
        }
        evicted
    }

    fn evict_excess_user_sessions_locked(
        &self,
        sessions: &mut HashMap<String, AdtSession>,
        user_id: &str,
        max_per_user: usize,
    ) -> Vec<AdtSession> {
        let cap = max_per_user.max(1);
        let mut evicted = Vec::new();
        loop {
            let mut oldest: Option<(String, Instant)> = None;
            let mut count = 0usize;
            for (k, s) in sessions.iter() {
                if s.user_id.as_deref() == Some(user_id) {
                    count += 1;
                    if oldest.as_ref().is_none_or(|(_, ts)| s.last_touched < *ts) {
                        oldest = Some((k.clone(), s.last_touched));
                    }
                }
            }
            if count < cap {
                break;
            }
            let Some((oldest_key, _)) = oldest else {
                break;
            };
            if let Some(s) = sessions.remove(&oldest_key) {
                evicted.push(s);
            }
        }
        evicted
    }
}

fn build_hydrated_session(
    sid: String,
    user_id: String,
    fetch_res: Result<
        Result<crate::remote::RemoteWorkspaceFetchResponse, RemoteFetchError>,
        tokio::task::JoinError,
    >,
) -> AdtSession {
    match fetch_res {
        Ok(Ok(resp)) if !resp.enabled => {
            // CAP persistence disabled via feature flag: fall back to non-syncing starter session.
            let mut s = AdtSession::new_seeded(sid);
            s.user_id = Some(user_id);
            s.remote_sync_enabled = false;
            s
        }
        Ok(Ok(resp)) if resp.exists => {
            let files = resp.files.unwrap_or_default();
            let debounce_override = resp.limits.and_then(|l| l.debounce_ms);
            AdtSession::from_remote_files(sid, user_id, resp.revision, &files, debounce_override)
        }
        Ok(Ok(resp)) => {
            // Genuine empty workspace (`exists: false`): seed starter objects at revision 0 and allow syncing.
            let mut s = AdtSession::new_seeded(sid);
            s.user_id = Some(user_id);
            s.remote_sync_enabled = true;
            s.remote_revision = Some(resp.revision.unwrap_or(0));
            s.remote_debounce_ms = resp.limits.and_then(|l| l.debounce_ms);
            s
        }
        Ok(Err(RemoteFetchError::NotFound)) => {
            // Genuine empty workspace (HTTP 404): seed starter objects at revision 0 and allow syncing.
            let mut s = AdtSession::new_seeded(sid);
            s.user_id = Some(user_id);
            s.remote_sync_enabled = true;
            s.remote_revision = Some(0);
            s
        }
        Ok(Err(err)) => {
            // Transient 5xx / network / non-404 rejection: fail open with a local starter workspace,
            // but DISABLE remote flushing for this session so we never overwrite an existing remote
            // workspace with revision 0!
            eprintln!(
                "[abap-cloud-adt] remote workspace fetch failed for user {user_id}: {err}; seeding read-local starter workspace (remote flush suspended to prevent revision-0 overwrite)"
            );
            let mut s = AdtSession::new_seeded(sid);
            s.user_id = Some(user_id);
            s.remote_sync_enabled = false;
            s.remote_revision = None;
            s
        }
        Err(join_err) => {
            eprintln!(
                "[abap-cloud-adt] remote workspace fetch task failed for user {user_id}: {join_err}; seeding read-local starter workspace (remote flush suspended)"
            );
            let mut s = AdtSession::new_seeded(sid);
            s.user_id = Some(user_id);
            s.remote_sync_enabled = false;
            s.remote_revision = None;
            s
        }
    }
}

/// Directory names skipped during recursive local AFF workspace discovery.
const IGNORED_LOCAL_DIRS: &[&str] = &[".git", "target", "node_modules"];
const MAX_LOCAL_WALK_DEPTH: usize = 16;

/// Recursively discover AFF source files under `dir` (including `src/` subdirectories),
/// skipping `.git`, `target`, and `node_modules`.
///
/// Returns sorted `(relative_path, file_name, utf8_content)` tuples.
pub fn load_from_dir(dir: &Path) -> std::io::Result<Vec<(PathBuf, String, String)>> {
    let mut out = Vec::new();
    walk_aff_dir(dir, dir, 0, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk_aff_dir(
    root: &Path,
    current: &Path,
    depth: usize,
    out: &mut Vec<(PathBuf, String, String)>,
) -> std::io::Result<()> {
    if depth > MAX_LOCAL_WALK_DEPTH {
        return Ok(());
    }
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(current)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if ft.is_dir() {
            if IGNORED_LOCAL_DIRS
                .iter()
                .any(|ignored| fname.eq_ignore_ascii_case(ignored))
            {
                continue;
            }
            walk_aff_dir(root, &path, depth + 1, out)?;
        } else if ft.is_file() {
            if parse_aff_filename(fname).is_none() {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&path) {
                let rel = path
                    .strip_prefix(root)
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|_| PathBuf::from(fname));
                out.push((rel, fname.to_owned(), content));
            }
        }
    }
    Ok(())
}

fn load_local_workspace_session(sid: String, dir: &Path) -> AdtSession {
    let mut session = AdtSession::new_empty(sid);

    let files = match load_from_dir(dir) {
        Ok(f) => f,
        Err(err) => {
            eprintln!(
                "[abap-cloud-adt] failed to read local workspace dir `{}`: {err}; seeding starter workspace",
                dir.display()
            );
            return AdtSession::new_seeded(session.id);
        }
    };

    if files.is_empty() {
        return AdtSession::new_seeded(session.id);
    }

    // Pass 1: main object files
    for (rel, fname, content) in &files {
        if let Some((obj_type, name, IncludeKind::Main)) = parse_aff_filename(fname) {
            let aff_key = IncludeKind::Main
                .aff_filename(obj_type, &name)
                .to_ascii_lowercase();
            session.local_paths.insert(aff_key, rel.clone());
            session.synced_local_files.insert(rel.clone());
            session.insert_object(AdtObject::new(
                obj_type,
                &name,
                DEFAULT_PACKAGE,
                &format!("{} {name}", obj_type.type_label()),
                content.clone(),
            ));
        }
    }
    // Pass 2: class includes
    for (rel, fname, content) in &files {
        if let Some((AdtObjectType::Clas, name, kind)) = parse_aff_filename(fname)
            && kind != IncludeKind::Main
            && let Some(obj) = session.get_object_mut(AdtObjectType::Clas, &name)
        {
            match kind {
                IncludeKind::TestClasses => obj.active_testclasses = Some(content.clone()),
                IncludeKind::LocalsDef => obj.active_locals_def = Some(content.clone()),
                IncludeKind::LocalsImp => obj.active_locals_imp = Some(content.clone()),
                IncludeKind::Main => {}
            }
            let aff_key = kind
                .aff_filename(AdtObjectType::Clas, &name)
                .to_ascii_lowercase();
            session.local_paths.insert(aff_key, rel.clone());
            session.synced_local_files.insert(rel.clone());
        }
    }

    session
}

fn sync_session_to_local_dir(session: &mut AdtSession, dir: &Path) -> std::io::Result<()> {
    let mut desired: HashSet<PathBuf> = HashSet::new();
    let mut writes: Vec<(String, PathBuf, String)> = Vec::new();

    for obj in session.objects.values() {
        let main_aff = IncludeKind::Main.aff_filename(obj.obj_type, &obj.name);
        let main_key = main_aff.to_ascii_lowercase();
        let main_rel = session
            .local_paths
            .get(&main_key)
            .cloned()
            .unwrap_or_else(|| PathBuf::from(&main_aff));
        desired.insert(main_rel.clone());
        writes.push((
            main_key,
            main_rel,
            obj.read_include(IncludeKind::Main, true),
        ));

        if obj.obj_type == AdtObjectType::Clas {
            for inc in [
                IncludeKind::TestClasses,
                IncludeKind::LocalsDef,
                IncludeKind::LocalsImp,
            ] {
                let text = obj.read_include(inc, true);
                if !text.trim().is_empty() {
                    let inc_aff = inc.aff_filename(obj.obj_type, &obj.name);
                    let inc_key = inc_aff.to_ascii_lowercase();
                    let inc_rel = session
                        .local_paths
                        .get(&inc_key)
                        .cloned()
                        .unwrap_or_else(|| {
                            // Keep class includes alongside their main class file when inside `src/`.
                            let main_key_lookup = IncludeKind::Main
                                .aff_filename(obj.obj_type, &obj.name)
                                .to_ascii_lowercase();
                            session
                                .local_paths
                                .get(&main_key_lookup)
                                .and_then(|p| p.parent())
                                .filter(|p| !p.as_os_str().is_empty())
                                .map(|parent| parent.join(&inc_aff))
                                .unwrap_or_else(|| PathBuf::from(&inc_aff))
                        });
                    desired.insert(inc_rel.clone());
                    writes.push((inc_key, inc_rel, text));
                }
            }
        }
    }

    for (key, rel, content) in writes {
        let full_path = dir.join(&rel);
        if let Some(parent) = full_path.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full_path, content)?;
        session.local_paths.insert(key, rel);
    }

    // Clean up any previously synced AFF files whose objects/includes were deleted.
    let stale: Vec<PathBuf> = session
        .synced_local_files
        .difference(&desired)
        .cloned()
        .collect();
    let mut first_err: Option<std::io::Error> = None;
    for rel in stale {
        let full_path = dir.join(&rel);
        match fs::remove_file(&full_path) {
            Ok(()) => {
                session.local_paths.retain(|_, p| p != &rel);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                session.local_paths.retain(|_, p| p != &rel);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    session.synced_local_files = desired;
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

#[must_use]
pub fn parse_aff_filename(fname: &str) -> Option<(AdtObjectType, String, IncludeKind)> {
    let low = fname.trim().to_ascii_lowercase();
    // Preserve `/dmo/*` namespace stems rather than treating `/dmo/` as a filesystem directory.
    if low.starts_with("/dmo/") {
        if let Some(stem) = low
            .strip_suffix(".tabl.abap")
            .or_else(|| low.strip_suffix(".tabl.acds"))
            .or_else(|| low.strip_suffix(".astabl"))
        {
            return Some((
                AdtObjectType::Tabl,
                stem.to_ascii_uppercase(),
                IncludeKind::Main,
            ));
        }
        return None;
    }

    let info = parse_aff_file_name(fname)?;
    let base = Path::new(fname)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fname)
        .to_ascii_lowercase();
    // Require an explicit AFF object-type segment (avoid sweeping arbitrary bare `.abap`/`.acds` files
    // unless they carry a known AFF suffix like `.clas.abap`, `.tabl.abap`, `.ddls.acds`, `.asddls`, etc.).
    let has_aff_suffix = base.matches('.').count() >= 2
        || base.ends_with(".asddls")
        || base.ends_with(".asbdef")
        || base.ends_with(".assrvd")
        || base.ends_with(".asddlx")
        || base.ends_with(".asdcls")
        || base.ends_with(".astabl")
        || base.ends_with(".asstru");
    if !has_aff_suffix {
        return None;
    }
    let obj_type = AdtObjectType::from_type_str(&info.object_type)?;
    let include = IncludeKind::from_adt_segment(&info.include_kind)?;
    Some((obj_type, info.object_name, include))
}
