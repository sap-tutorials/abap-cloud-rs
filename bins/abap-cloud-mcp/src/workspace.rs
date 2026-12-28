//! Unified ABAP File Format (AFF) & workspace provider for both local `--workspace`
//! mode (`SAPSE.adt-vscode` compatible) and stateless `developers.sap.com/mcp/abap` mode.

use std::fs;
use std::path::{Component, Path, PathBuf};

pub use abap_cloud_aff::{
    AffFileInfo, AffObjectType, DEFAULT_DESTINATION, DEFAULT_PACKAGE, builtin_stdlib_catalog,
    format_builtin_dmo_ddl, is_supported_source_file, parse_aff_file_name, scaffold_object,
    validate_object_creation, wildcard_match,
};
use abap_cloud_hir::{MAX_WORKSPACE_FILES, MAX_WORKSPACE_SOURCE_BYTES, SourceFileInput};

/// Local AFF directory workspace (or `None` when running in stateless cloud mode).
#[derive(Debug, Clone)]
pub struct WorkspaceStore {
    root: Option<PathBuf>,
}

impl WorkspaceStore {
    #[must_use]
    pub fn stateless() -> Self {
        Self { root: None }
    }

    pub fn local(dir: PathBuf) -> Result<Self, String> {
        if !dir.exists() {
            fs::create_dir_all(&dir)
                .map_err(|e| format!("Failed to create workspace `{}`: {e}", dir.display()))?;
        }
        let canon = fs::canonicalize(&dir)
            .map_err(|e| format!("Failed to canonicalize workspace `{}`: {e}", dir.display()))?;
        Ok(Self { root: Some(canon) })
    }

    #[must_use]
    pub fn is_local(&self) -> bool {
        self.root.is_some()
    }

    #[must_use]
    pub fn root_display(&self) -> Option<String> {
        self.root.as_ref().map(|p| p.display().to_string())
    }

    /// Format a canonical URI for `relative_file_name`.
    #[must_use]
    pub fn file_uri(&self, relative_file_name: &str) -> String {
        let norm = relative_file_name.replace('\\', "/");
        if let Some(root) = &self.root {
            let full = root.join(&norm);
            let s = full.to_string_lossy().replace('\\', "/");
            if s.starts_with('/') {
                format!("file://{s}")
            } else {
                format!("file:///{s}")
            }
        } else {
            format!("abap://{DEFAULT_DESTINATION}/{DEFAULT_PACKAGE}/{norm}")
        }
    }

    /// Convert an inbound `uri` or relative filename into a safe relative path within workspace.
    pub fn normalize_file_ref(&self, uri_or_name: &str) -> Result<String, String> {
        let trimmed = uri_or_name.trim();
        if trimmed.is_empty() {
            return Err("File URI or name must not be empty.".into());
        }
        let raw = if let Some(rest) = trimmed.strip_prefix("abap://") {
            // abap://ABAP_PLAYGROUND/$TMP/zcl_demo.clas.abap -> zcl_demo.clas.abap
            let parts: Vec<&str> = rest.splitn(3, '/').collect();
            parts.last().copied().unwrap_or(rest).to_owned()
        } else if let Some(rest) = trimmed.strip_prefix("file://") {
            let path_str = if cfg!(windows)
                && rest.starts_with('/')
                && rest.len() >= 3
                && rest.as_bytes()[2] == b':'
            {
                &rest[1..]
            } else {
                rest
            };
            if let Some(root) = &self.root {
                let candidate = PathBuf::from(path_str);
                let rel = candidate.strip_prefix(root).map_err(|_| {
                    format!("URI `{trimmed}` is outside the configured workspace root.")
                })?;
                rel.to_string_lossy().replace('\\', "/")
            } else {
                Path::new(path_str)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(path_str)
                    .to_owned()
            }
        } else {
            trimmed.replace('\\', "/")
        };

        validate_relative_path(&raw)?;
        Ok(raw)
    }

    /// Safely resolve a relative AFF path inside the local workspace root (preventing traversal).
    pub fn resolve_local_path(&self, rel_path: &str) -> Result<PathBuf, String> {
        let root = self.root.as_ref().ok_or_else(|| {
            "Server is running in stateless mode (no local --workspace configured).".to_owned()
        })?;
        validate_relative_path(rel_path)?;
        let candidate = root.join(rel_path);
        if candidate.exists() {
            let canon = fs::canonicalize(&candidate)
                .map_err(|e| format!("Failed to resolve `{rel_path}`: {e}"))?;
            if !canon.starts_with(root) {
                return Err(format!("Path `{rel_path}` escapes workspace root."));
            }
            Ok(canon)
        } else {
            if let Some(parent) = candidate.parent()
                && parent.exists()
            {
                let canon_parent = fs::canonicalize(parent)
                    .map_err(|e| format!("Failed to resolve parent of `{rel_path}`: {e}"))?;
                if !canon_parent.starts_with(root) {
                    return Err(format!("Path `{rel_path}` escapes workspace root."));
                }
            }
            Ok(candidate)
        }
    }

    /// Recursively load all supported ABAP/CDS AFF source files from the local workspace
    /// (sorted deterministically, bounded by sandbox limits).
    pub fn load_local_files(&self) -> Result<Vec<SourceFileInput>, String> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        let mut paths = Vec::new();
        collect_aff_paths(root, root, &mut paths)?;
        paths.sort();

        if paths.len() > MAX_WORKSPACE_FILES {
            return Err(format!(
                "Workspace contains {} ABAP/CDS files, exceeding the educational playground limit of {MAX_WORKSPACE_FILES}.",
                paths.len()
            ));
        }

        let mut total_bytes = 0usize;
        let mut files = Vec::with_capacity(paths.len());
        for rel in paths {
            let full = root.join(&rel);
            let content =
                fs::read_to_string(&full).map_err(|e| format!("Failed to read `{rel}`: {e}"))?;
            total_bytes += content.len();
            if total_bytes > MAX_WORKSPACE_SOURCE_BYTES {
                return Err(format!(
                    "Workspace source exceeds the educational playground limit of {MAX_WORKSPACE_SOURCE_BYTES} bytes."
                ));
            }
            files.push(SourceFileInput { name: rel, content });
        }
        Ok(files)
    }

    /// Write an AFF file into the local workspace (creating subdirectories if needed).
    pub fn write_local_file(&self, rel_path: &str, content: &str) -> Result<String, String> {
        if !is_supported_source_file(rel_path) {
            return Err(format!(
                "Unsupported ABAP/CDS file extension for `{rel_path}`. Use AFF extensions such as .clas.abap, .clas.testclasses.abap, .intf.abap, .ddls.asddls, .ddls.acds, or .bdef.asbdef."
            ));
        }
        if content.len() > MAX_WORKSPACE_SOURCE_BYTES {
            return Err(format!(
                "File content ({} bytes) exceeds maximum workspace size ({MAX_WORKSPACE_SOURCE_BYTES} bytes).",
                content.len()
            ));
        }
        let target = self.resolve_local_path(rel_path)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory for `{rel_path}`: {e}"))?;
        }
        fs::write(&target, content).map_err(|e| format!("Failed to write `{rel_path}`: {e}"))?;
        Ok(self.file_uri(rel_path))
    }

    /// Read a single AFF file from the local workspace.
    pub fn read_local_file(&self, rel_path: &str) -> Result<String, String> {
        let target = self.resolve_local_path(rel_path)?;
        fs::read_to_string(&target).map_err(|e| format!("Failed to read `{rel_path}`: {e}"))
    }
}

fn validate_relative_path(rel: &str) -> Result<(), String> {
    if rel.contains('\0') {
        return Err("File path contains null byte.".into());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("Expected relative workspace path, got `{rel}`."));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Path traversal is not permitted: `{rel}`."));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn collect_aff_paths(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory `{}`: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == "node_modules" || name_str == "target" {
            continue;
        }
        if path.is_dir() {
            collect_aff_paths(root, &path, out)?;
        } else if path.is_file()
            && is_supported_source_file(&name_str)
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}
