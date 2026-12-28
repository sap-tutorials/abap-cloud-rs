//! Per-session isolated ADT object repository + optional local AFF workspace backing.
//!
//! Enforces all `abap-cloud-rs` compile-time sandbox ceilings (`MAX_WORKSPACE_FILES`,
//! `MAX_WORKSPACE_SOURCE_BYTES`, `CLOUD_SAP_NAMESPACE`), active/inactive source buffers,
//! ETag versioning, and ADT edit lock handles.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use abap_cloud_hir::{
    MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, SourceFileInput,
    is_allowed_playground_object_name,
};
use uuid::Uuid;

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

/// Supported ABAP Cloud Playground ADT repository object types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdtObjectType {
    Clas,
    Intf,
    Ddls,
    Bdef,
    Srvd,
    Ddlx,
    Dcls,
}

impl AdtObjectType {
    /// Full ADT subtype code (e.g. `CLAS/OC`, `DDLS/DF`).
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
        }
    }

    #[must_use]
    pub const fn category_tag(self) -> &'static str {
        match self {
            Self::Clas | Self::Intf => "source_library",
            Self::Ddls | Self::Bdef | Self::Srvd | Self::Ddlx | Self::Dcls => "core_data_services",
        }
    }

    #[must_use]
    pub const fn category_label(self) -> &'static str {
        match self {
            Self::Clas | Self::Intf => "Source Code Library",
            Self::Ddls | Self::Bdef | Self::Srvd | Self::Ddlx | Self::Dcls => "Core Data Services",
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
        }
    }

    #[must_use]
    pub fn object_uri(self, name: &str) -> String {
        let low = name.trim().to_ascii_lowercase();
        match self {
            Self::Clas => format!("/sap/bc/adt/oo/classes/{low}"),
            Self::Intf => format!("/sap/bc/adt/oo/interfaces/{low}"),
            Self::Ddls => format!("/sap/bc/adt/ddic/ddl/sources/{low}"),
            Self::Bdef => format!("/sap/bc/adt/bo/behaviordefinitions/{low}"),
            Self::Srvd => format!("/sap/bc/adt/ddic/srvd/sources/{low}"),
            Self::Ddlx => format!("/sap/bc/adt/ddic/ddlx/sources/{low}"),
            Self::Dcls => format!("/sap/bc/adt/acm/dcl/sources/{low}"),
        }
    }

    #[must_use]
    pub fn aff_main_filename(self, name: &str) -> String {
        let low = name.trim().to_ascii_lowercase();
        match self {
            Self::Clas => format!("{low}.clas.abap"),
            Self::Intf => format!("{low}.intf.abap"),
            Self::Ddls => format!("{low}.ddls.asddls"),
            Self::Bdef => format!("{low}.bdef.asbdef"),
            Self::Srvd => format!("{low}.srvd.assrvd"),
            Self::Ddlx => format!("{low}.ddlx.asddlx"),
            Self::Dcls => format!("{low}.dcls.asdcls"),
        }
    }

    #[must_use]
    pub fn from_type_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "CLAS" | "CLAS/OC" => Some(Self::Clas),
            "INTF" | "INTF/OI" => Some(Self::Intf),
            "DDLS" | "DDLS/DF" => Some(Self::Ddls),
            "BDEF" | "BDEF/BDO" => Some(Self::Bdef),
            "SRVD" | "SRVD/SRV" => Some(Self::Srvd),
            "DDLX" | "DDLX/EX" => Some(Self::Ddlx),
            "DCLS" | "DCLS/DL" => Some(Self::Dcls),
            _ => None,
        }
    }

    #[must_use]
    pub fn default_template(self, name: &str) -> String {
        let low = name.trim().to_ascii_lowercase();
        let up = name.trim().to_ascii_uppercase();
        match self {
            Self::Clas => format!(
                "CLASS {low} DEFINITION\n  PUBLIC\n  FINAL\n  CREATE PUBLIC.\n\n  PUBLIC SECTION.\n    INTERFACES if_oo_adt_classrun.\nENDCLASS.\n\nCLASS {low} IMPLEMENTATION.\n  METHOD if_oo_adt_classrun~main.\n    out->write( |Hello from {up}!| ).\n  ENDMETHOD.\nENDCLASS.\n"
            ),
            Self::Intf => format!("INTERFACE {low}\n  PUBLIC.\nENDINTERFACE.\n"),
            Self::Ddls => format!(
                "@AccessControl.authorizationCheck: #NOT_REQUIRED\n@EndUserText.label: '{up}'\ndefine view entity {up}\n  as select from /dmo/flight\n{{\n  key carrier_id    as CarrierId,\n  key connection_id as ConnectionId,\n  key flight_date   as FlightDate,\n      price         as Price,\n      currency_code as CurrencyCode\n}}\n"
            ),
            Self::Bdef => format!(
                "managed implementation in class zbp_{low} unique;\nstrict ( 2 );\n\ndefine behavior for {up}\n{{\n  create;\n  update;\n  delete;\n}}\n"
            ),
            Self::Srvd => format!(
                "@EndUserText.label: '{up}'\ndefine service {up} {{\n  expose ZI_DEMO_FLIGHT as Flights;\n}}\n"
            ),
            Self::Ddlx => "@Metadata.layer: #CORE\nannotate entity ZI_DEMO_FLIGHT with\n{\n  @UI.lineItem: [{ position: 10 }]\n  CarrierId;\n}\n".to_owned(),
            Self::Dcls => format!(
                "@EndUserText.label: 'Access control for {up}'\n@MappingRole: true\ndefine role {up} {{\n  grant select on ZI_DEMO_FLIGHT;\n}}\n"
            ),
        }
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
}

impl AdtSession {
    #[must_use]
    pub fn new_seeded(id: String) -> Self {
        let mut s = Self {
            id,
            csrf_token: format!("ADT_CSRF_{}", Uuid::new_v4().simple()),
            last_touched: Instant::now(),
            objects: BTreeMap::new(),
            atc_worklists: HashMap::new(),
            pretty_printer_indentation: true,
            pretty_printer_style: "keywordUpper".to_owned(),
        };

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

/// Thread-safe ADT session manager supporting both ephemeral cloud sessions and optional local AFF directory persistence.
pub struct SessionStore {
    local_dir: Option<PathBuf>,
    sessions: Mutex<HashMap<String, AdtSession>>,
    tickets: Mutex<HashMap<String, (String, Instant)>>,
}

impl SessionStore {
    /// Ephemeral cloud mode — isolated per-cookie in-memory sandboxes with TTL eviction.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            local_dir: None,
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
            sessions: Mutex::new(HashMap::new()),
            tickets: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn is_local(&self) -> bool {
        self.local_dir.is_some()
    }

    /// Issue a short-lived single-use reentrance ticket bound to a fresh session ID.
    #[must_use]
    pub fn issue_reentrance_ticket(&self) -> String {
        let ticket = format!("PLG_RT_{}", Uuid::new_v4().simple());
        let session_id = format!("PLG_{}", Uuid::new_v4().simple());
        let now = Instant::now();
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Prune stale tickets older than 5 minutes.
        tickets.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(300));
        if tickets.len() >= MAX_EPHEMERAL_SESSIONS * 2 {
            tickets.clear();
        }
        tickets.insert(ticket.clone(), (session_id, now));
        ticket
    }

    /// Resolve a `mysapsso2` ticket or existing session cookie to a session ID, creating the session if needed.
    #[must_use]
    pub fn ensure_session(
        &self,
        ticket: Option<&str>,
        cookie_sid: Option<&str>,
    ) -> (String, String) {
        // 1. Prefer existing cookie session ID if valid.
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.evict_expired_locked(&mut sessions);

        if let Some(sid) = cookie_sid
            && let Some(s) = sessions.get_mut(sid)
        {
            s.last_touched = Instant::now();
            return (s.id.clone(), s.csrf_token.clone());
        }

        // 2. Otherwise exchange reentrance ticket (or synthesize a session for direct clients).
        let sid = if let Some(t) = ticket {
            let mut tickets = self
                .tickets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tickets
                .remove(t)
                .map(|(id, _)| id)
                .unwrap_or_else(|| format!("PLG_{}", Uuid::new_v4().simple()))
        } else if let Some(c) = cookie_sid
            && !c.is_empty()
        {
            c.to_owned()
        } else {
            format!("PLG_{}", Uuid::new_v4().simple())
        };

        let session = if let Some(ref dir) = self.local_dir {
            load_local_workspace_session(sid.clone(), dir)
        } else {
            AdtSession::new_seeded(sid.clone())
        };
        let csrf = session.csrf_token.clone();
        sessions.insert(sid.clone(), session);
        (sid, csrf)
    }

    /// Execute a closure with mutable access to the caller's session (auto-creating if needed).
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
        if let Some(ref dir) = self.local_dir {
            let _ = sync_session_to_local_dir(session, dir);
        }
        result
    }

    pub fn end_session(&self, sid: &str) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.remove(sid);
    }

    fn evict_expired_locked(&self, sessions: &mut HashMap<String, AdtSession>) {
        let now = Instant::now();
        sessions.retain(|_, s| now.duration_since(s.last_touched) < SESSION_IDLE_TTL);
        while sessions.len() >= MAX_EPHEMERAL_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, s)| s.last_touched)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

fn load_local_workspace_session(sid: String, dir: &Path) -> AdtSession {
    let mut session = AdtSession {
        id: sid,
        csrf_token: format!("ADT_CSRF_{}", Uuid::new_v4().simple()),
        last_touched: Instant::now(),
        objects: BTreeMap::new(),
        atc_worklists: HashMap::new(),
        pretty_printer_indentation: true,
        pretty_printer_style: "keywordUpper".to_owned(),
    };

    let Ok(entries) = fs::read_dir(dir) else {
        return AdtSession::new_seeded(session.id);
    };

    let mut files: Vec<(String, String)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Ok(content) = fs::read_to_string(&path) {
            files.push((fname.to_owned(), content));
        }
    }

    if files.is_empty() {
        return AdtSession::new_seeded(session.id);
    }

    // Pass 1: main object files
    for (fname, content) in &files {
        if let Some((obj_type, name, IncludeKind::Main)) = parse_aff_filename(fname) {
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
    for (fname, content) in &files {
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
        }
    }

    session
}

fn sync_session_to_local_dir(session: &AdtSession, dir: &Path) -> std::io::Result<()> {
    for obj in session.objects.values() {
        let main_path = dir.join(IncludeKind::Main.aff_filename(obj.obj_type, &obj.name));
        fs::write(main_path, obj.read_include(IncludeKind::Main, true))?;
        if obj.obj_type == AdtObjectType::Clas {
            for inc in [
                IncludeKind::TestClasses,
                IncludeKind::LocalsDef,
                IncludeKind::LocalsImp,
            ] {
                let text = obj.read_include(inc, true);
                if !text.trim().is_empty() {
                    fs::write(dir.join(inc.aff_filename(obj.obj_type, &obj.name)), text)?;
                }
            }
        }
    }
    Ok(())
}

#[must_use]
pub fn parse_aff_filename(fname: &str) -> Option<(AdtObjectType, String, IncludeKind)> {
    let low = fname.to_ascii_lowercase();
    if let Some(stem) = low.strip_suffix(".clas.testclasses.abap") {
        return Some((
            AdtObjectType::Clas,
            stem.to_ascii_uppercase(),
            IncludeKind::TestClasses,
        ));
    }
    if let Some(stem) = low.strip_suffix(".clas.locals_def.abap") {
        return Some((
            AdtObjectType::Clas,
            stem.to_ascii_uppercase(),
            IncludeKind::LocalsDef,
        ));
    }
    if let Some(stem) = low.strip_suffix(".clas.locals_imp.abap") {
        return Some((
            AdtObjectType::Clas,
            stem.to_ascii_uppercase(),
            IncludeKind::LocalsImp,
        ));
    }
    if let Some(stem) = low.strip_suffix(".clas.abap") {
        return Some((
            AdtObjectType::Clas,
            stem.to_ascii_uppercase(),
            IncludeKind::Main,
        ));
    }
    if let Some(stem) = low.strip_suffix(".intf.abap") {
        return Some((
            AdtObjectType::Intf,
            stem.to_ascii_uppercase(),
            IncludeKind::Main,
        ));
    }
    if let Some(stem) = low
        .strip_suffix(".ddls.asddls")
        .or_else(|| low.strip_suffix(".ddls.acds"))
    {
        return Some((
            AdtObjectType::Ddls,
            stem.to_ascii_uppercase(),
            IncludeKind::Main,
        ));
    }
    if let Some(stem) = low
        .strip_suffix(".bdef.asbdef")
        .or_else(|| low.strip_suffix(".bdef.acds"))
    {
        return Some((
            AdtObjectType::Bdef,
            stem.to_ascii_uppercase(),
            IncludeKind::Main,
        ));
    }
    if let Some(stem) = low
        .strip_suffix(".srvd.assrvd")
        .or_else(|| low.strip_suffix(".srvd.acds"))
    {
        return Some((
            AdtObjectType::Srvd,
            stem.to_ascii_uppercase(),
            IncludeKind::Main,
        ));
    }
    if let Some(stem) = low
        .strip_suffix(".ddlx.asddlx")
        .or_else(|| low.strip_suffix(".ddlx.acds"))
    {
        return Some((
            AdtObjectType::Ddlx,
            stem.to_ascii_uppercase(),
            IncludeKind::Main,
        ));
    }
    if let Some(stem) = low
        .strip_suffix(".dcls.asdcls")
        .or_else(|| low.strip_suffix(".dcls.acds"))
    {
        return Some((
            AdtObjectType::Dcls,
            stem.to_ascii_uppercase(),
            IncludeKind::Main,
        ));
    }
    None
}
