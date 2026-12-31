//! `abap-cloud` — ABAP Cloud Playground & Clean Core Lint CLI.

mod cli;
mod commands;
mod discovery;
mod output;
mod remote;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{CheckFormat, Cli, Command, EXIT_ERR, TestFormat, TextJsonFormat};
use crate::remote::RemoteClient;

fn main() -> ExitCode {
    let cli = Cli::parse_from(cli::normalize_remote_args(std::env::args_os()));
    let quiet = cli.quiet;

    if let Some(remote_url) = cli.remote {
        let client = RemoteClient::new(remote_url, cli.token, cli.timeout);
        let code = remote::dispatch(&client, cli.command, quiet);
        return ExitCode::from(code);
    }

    if let Command::Mcp(mcp_args) = cli.command {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: failed to start async runtime for MCP server: {e}");
                return ExitCode::from(EXIT_ERR);
            }
        };
        return rt.block_on(abap_cloud_mcp::run_mcp_server(mcp_args));
    }

    let code = match cli.command {
        Command::Check {
            paths,
            fix,
            dry_run,
            codes,
            static_only,
            format,
            json,
            strict,
        } => {
            let eff_format = if json { CheckFormat::Json } else { format };
            commands::check::run(
                paths,
                fix,
                dry_run,
                codes,
                static_only,
                eff_format,
                strict,
                quiet,
            )
        }
        Command::Fmt {
            paths,
            check,
            write,
        } => commands::fmt::run(paths, check, write, quiet),
        Command::Run {
            paths,
            max_fuel,
            json,
            ctx,
        } => commands::run::run(paths, max_fuel, json, ctx, quiet),
        Command::Test {
            paths,
            max_fuel,
            test_method,
            format,
            json,
            ctx,
        } => {
            let eff_format = if json { TestFormat::Json } else { format };
            commands::test::run(paths, max_fuel, test_method, eff_format, ctx, quiet)
        }
        Command::Preview {
            entity,
            paths,
            max_rows,
            params,
            privileged,
            format,
            ctx,
        } => commands::preview::run(
            entity, paths, max_rows, params, privileged, format, ctx, quiet,
        ),
        Command::Debug {
            paths,
            max_fuel,
            max_steps,
            breakpoints_only,
            unit_tests,
            json,
            ctx,
        } => commands::debug::run(
            paths,
            max_fuel,
            max_steps,
            breakpoints_only,
            unit_tests,
            json,
            ctx,
            quiet,
        ),
        Command::Sql {
            entity,
            paths,
            dialect,
            params,
            json,
        } => commands::sql::run(entity, paths, dialect, params, json),
        Command::Odata {
            workspace,
            odata_path,
            method,
            body,
            headers,
            service,
            key_mode,
            max_fuel,
            format,
            json,
            ctx,
        } => {
            let eff_format = if json { TextJsonFormat::Json } else { format };
            commands::odata::run(
                workspace, odata_path, method, body, headers, service, key_mode, max_fuel,
                eff_format, ctx, quiet,
            )
        }
        Command::New {
            object_type,
            name,
            dir,
            acds,
            with_tests,
            description,
            force,
        } => commands::new::run(object_type, name, dir, acds, with_tests, description, force),
        Command::Symbols { paths, json } => commands::inspect::run_symbols(paths, json),
        Command::Def {
            paths,
            file,
            line,
            column,
            json,
        } => commands::inspect::run_def(paths, file, line, column, json),
        Command::Refs {
            paths,
            file,
            line,
            column,
            json,
        } => commands::inspect::run_refs(paths, file, line, column, json),
        Command::Hover {
            file,
            line,
            col,
            workspace,
            format,
            json,
        } => {
            let eff_format = if json { TextJsonFormat::Json } else { format };
            commands::inspect::run_hover(file, line, col, workspace, eff_format)
        }
        Command::Sig {
            file,
            line,
            col,
            workspace,
            format,
            json,
        } => {
            let eff_format = if json { TextJsonFormat::Json } else { format };
            commands::inspect::run_sig(file, line, col, workspace, eff_format)
        }
        Command::Search {
            query,
            paths,
            object_type,
            max_results,
            json,
        } => commands::inspect::run_search(query, paths, object_type, max_results, json),
        Command::Schemas { entity, json } => commands::inspect::run_schemas(entity, json),
        Command::Expand { file, class_name } => commands::inspect::run_expand(file, class_name),
        Command::Disasm { paths } => commands::inspect::run_disasm(paths),
        Command::Completions { shell } => commands::completions::run(shell),
        Command::Mcp(_) => unreachable!("handled above"),
    };

    ExitCode::from(code)
}
