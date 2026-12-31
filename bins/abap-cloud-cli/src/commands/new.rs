//! `abap-cloud new` — Scaffold clean ABAP Cloud AFF objects (all 13 types: `CLAS`, `INTF`, `DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`, `TABL`, `DTEL`, `DOMA`, `STRU`, `MSAG`, `SRVB`).

use std::fs;
use std::path::PathBuf;

use abap_cloud_aff::{AffObjectType, scaffold_object, validate_object_creation};

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK};

pub fn run(
    object_type: String,
    name: String,
    dir: PathBuf,
    acds: bool,
    with_tests: bool,
    description: Option<String>,
    force: bool,
) -> u8 {
    let Some(obj_type) = AffObjectType::parse(&object_type) else {
        let supported: Vec<&str> = AffObjectType::all().iter().map(|t| t.code()).collect();
        eprintln!(
            "error: unsupported object type `{object_type}` (expected one of: {})",
            supported.join(", ")
        );
        return EXIT_ERR;
    };

    let upper_name = match validate_object_creation(obj_type, &name, None) {
        Ok(u) => u,
        Err(errs) => {
            for e in errs {
                let code = e.get("code").and_then(|v| v.as_str()).unwrap_or("INVALID");
                let msg = e.get("message").and_then(|v| v.as_str()).unwrap_or("");
                eprintln!("error[{code}]: {msg}");
            }
            return EXIT_FAIL;
        }
    };

    let files = scaffold_object(
        obj_type,
        &upper_name,
        description.as_deref(),
        &[],
        with_tests && obj_type == AffObjectType::Clas,
        acds,
    );

    if !force {
        for f in &files {
            let target = dir.join(&f.name);
            if target.exists() {
                eprintln!(
                    "error: `{}` already exists (pass --force to overwrite)",
                    target.display()
                );
                return EXIT_ERR;
            }
        }
    }

    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("error: failed to create directory `{}`: {e}", dir.display());
        return EXIT_ERR;
    }

    for f in &files {
        let target = dir.join(&f.name);
        if let Err(e) = fs::write(&target, &f.content) {
            eprintln!("error: failed to write `{}`: {e}", target.display());
            return EXIT_ERR;
        }
        println!("created {}", target.display());
    }

    EXIT_OK
}
