//! `abap-cloud fmt` — Pure-Rust `Shift+F1` Pretty Printer for ABAP Cloud and CDS files.

use std::fs;
use std::path::PathBuf;

use abap_cloud_hir::format_source;

use crate::cli::{EXIT_ERR, EXIT_FAIL, EXIT_OK};
use crate::discovery::load_inputs;

pub fn run(paths: Vec<PathBuf>, check: bool, write: bool, quiet: bool) -> u8 {
    let has_dir_or_default = paths.is_empty() || paths.iter().any(|p| p.is_dir());
    let files = match load_inputs(&paths, true) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_ERR;
        }
    };

    if files.is_empty() {
        if !quiet {
            println!("No ABAP/CDS files found.");
        }
        return EXIT_OK;
    }

    let write_in_place = write || (has_dir_or_default && !check);
    let mut changed_count = 0usize;

    for f in &files {
        let uses_crlf = f.content.contains("\r\n");
        let mut formatted = format_source(&f.display_name, &f.content);
        if uses_crlf {
            formatted = formatted.replace('\n', "\r\n");
        }
        let changed = formatted != f.content;

        if check {
            if changed {
                changed_count += 1;
                println!("{}", f.display_name);
            }
            continue;
        }

        if write_in_place {
            if let Some(path) = &f.path {
                if changed {
                    if let Err(e) = fs::write(path, &formatted) {
                        eprintln!("error: failed to write `{}`: {e}", path.display());
                        return EXIT_ERR;
                    }
                    changed_count += 1;
                }
            } else {
                print!("{formatted}");
            }
        } else {
            print!("{formatted}");
        }
    }

    if check {
        if changed_count > 0 {
            if !quiet {
                eprintln!("{changed_count} file(s) would be reformatted.");
            }
            return EXIT_FAIL;
        }
        if !quiet {
            println!("OK ({} file(s) already formatted)", files.len());
        }
        return EXIT_OK;
    }

    if write_in_place && !quiet && files.iter().any(|f| f.path.is_some()) {
        eprintln!("Formatted {changed_count} of {} file(s).", files.len());
    }

    EXIT_OK
}
