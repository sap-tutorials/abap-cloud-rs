//! Deterministic AFF file discovery, directory recursion, stdin (`-`), and `KEY=VALUE` parsing.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use abap_cloud_aff::is_supported_source_file;
use abap_cloud_hir::SourceFileInput;

/// A loaded ABAP/CDS source unit with optional on-disk backing path.
#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    /// Deterministic POSIX-normalized workspace / display name (e.g. `src/zcl_demo.clas.abap`).
    pub display_name: String,
    /// Backing filesystem path (`None` when loaded from stdin `-`).
    pub path: Option<PathBuf>,
    /// UTF-8 file contents.
    pub content: String,
}

impl DiscoveredFile {
    #[must_use]
    pub fn to_source_input(&self) -> SourceFileInput {
        SourceFileInput {
            name: self.display_name.clone(),
            content: self.content.clone(),
        }
    }
}

/// Convert discovered files into HIR [`SourceFileInput`]s.
#[must_use]
pub fn to_source_inputs(files: &[DiscoveredFile]) -> Vec<SourceFileInput> {
    files.iter().map(DiscoveredFile::to_source_input).collect()
}

/// Load source files from explicit file paths, directories (recursively scanned for AFF files),
/// or `-` (stdin). When `paths` is empty and `default_cwd` is `true`, recursively scans `.`.
pub fn load_inputs(paths: &[PathBuf], default_cwd: bool) -> Result<Vec<DiscoveredFile>, String> {
    let effective: Vec<PathBuf> = if paths.is_empty() {
        if default_cwd {
            vec![PathBuf::from(".")]
        } else {
            return Ok(Vec::new());
        }
    } else {
        paths.to_vec()
    };

    let mut out = Vec::new();
    let mut stdin_consumed = false;

    for p in &effective {
        if p.as_os_str() == "-" {
            if stdin_consumed {
                continue;
            }
            stdin_consumed = true;
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
            out.push(DiscoveredFile {
                display_name: "stdin.abap".to_owned(),
                path: None,
                content: buf,
            });
            continue;
        }

        if !p.exists() {
            return Err(format!("path `{}` does not exist", p.display()));
        }

        if p.is_dir() {
            let mut discovered = Vec::new();
            collect_aff_files(p, p, &mut discovered)?;
            discovered.sort_by(|a, b| a.0.cmp(&b.0));
            for (rel_display, full_path) in discovered {
                let content = fs::read_to_string(&full_path)
                    .map_err(|e| format!("failed to read `{}`: {e}", full_path.display()))?;
                out.push(DiscoveredFile {
                    display_name: rel_display,
                    path: Some(full_path),
                    content,
                });
            }
        } else {
            let content = fs::read_to_string(p)
                .map_err(|e| format!("failed to read `{}`: {e}", p.display()))?;
            let display_name = normalize_display_path(p);
            out.push(DiscoveredFile {
                display_name,
                path: Some(p.clone()),
                content,
            });
        }
    }

    Ok(out)
}

/// Read a single file or `-` (stdin).
pub fn read_single_file(path: &Path) -> Result<(String, String), String> {
    if path.as_os_str() == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        return Ok(("stdin.abap".to_owned(), buf));
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    Ok((normalize_display_path(path), content))
}

/// Parse repeatable `--param KEY=VALUE` flags into an uppercase-keyed map.
pub fn parse_kv_params(raw: &[String]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::with_capacity(raw.len());
    for entry in raw {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(format!(
                "invalid --param `{entry}`: expected `KEY=VALUE` format"
            ));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(format!("invalid --param `{entry}`: key must not be empty"));
        }
        map.insert(key.to_owned(), v.to_owned());
    }
    Ok(map)
}

fn normalize_display_path(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('\\', "/");
    let trimmed = raw.strip_prefix("./").unwrap_or(&raw);
    if trimmed.is_empty() {
        p.file_name()
            .map_or_else(|| raw.clone(), |s| s.to_string_lossy().into_owned())
    } else {
        trimmed.to_owned()
    }
}

fn should_skip_dir(name: &str) -> bool {
    name.starts_with('.') || matches!(name, "node_modules" | "target" | "dist" | "gen")
}

fn collect_aff_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory `{}`: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if should_skip_dir(&name_str) {
                continue;
            }
            collect_aff_files(root, &path, out)?;
        } else if path.is_file() && is_supported_source_file(&name_str) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let display = if root == Path::new(".") {
                rel
            } else {
                let prefix = normalize_display_path(root);
                if prefix == "." || prefix.is_empty() {
                    rel
                } else {
                    format!("{prefix}/{rel}")
                }
            };
            out.push((display, path));
        }
    }
    Ok(())
}
