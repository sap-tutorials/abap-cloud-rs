//! `abap-cloud completions` — Self-contained shell completion script generator
//! for `bash`, `zsh`, `fish`, and `powershell` (zero external crate dependencies).

use crate::cli::{CompletionShell, EXIT_OK};

const SUBCOMMANDS: &[(&str, &str)] = &[
    ("check", "Run syntax & ABAP Cloud v5 Gatekeeper checks"),
    ("fmt", "Format ABAP Cloud and CDS files"),
    ("run", "Compile and execute ABAP Cloud files"),
    ("test", "Execute FOR TESTING ABAP Unit suites"),
    (
        "preview",
        "Run ADT-style Data Preview (F8) on /DMO/* or CDS View Entity",
    ),
    ("debug", "Record deterministic /h execution trace"),
    ("sql", "Compile CDS View Entity to parameterized SQL"),
    ("odata", "Invoke OData V4 endpoint against workspace SRVD"),
    ("new", "Scaffold a new ABAP Cloud AFF object (all 13 types)"),
    ("symbols", "List document symbols"),
    ("def", "Resolve Go-to-Definition at a 1-based position"),
    ("refs", "Find all Where-Used references"),
    ("hover", "Display Hover type card at (line, col)"),
    ("sig", "Display Signature Help at (line, col)"),
    (
        "search",
        "Search workspace AFF objects, /DMO/* schemas, and stdlib",
    ),
    ("schemas", "List or print DDL for built-in /DMO/* schemas"),
    (
        "expand",
        "Expand Scratchpad snippet into global ADT classrun class",
    ),
    ("disasm", "Print compiled VM bytecode disassembly"),
    ("completions", "Generate shell completion scripts"),
    ("mcp", "Start ADT-compatible ABAP Cloud MCP server"),
];

const AFF_TYPES: &[&str] = &[
    "clas", "intf", "ddls", "bdef", "ddlx", "dcls", "srvd", "tabl", "dtel", "doma", "stru", "msag",
    "srvb",
];

pub fn run(shell: CompletionShell) -> u8 {
    let script = generate_script(shell);
    print!("{script}");
    EXIT_OK
}

#[must_use]
pub fn generate_script(shell: CompletionShell) -> String {
    match shell {
        CompletionShell::Bash => generate_bash(),
        CompletionShell::Zsh => generate_zsh(),
        CompletionShell::Fish => generate_fish(),
        CompletionShell::Powershell => generate_powershell(),
    }
}

fn generate_bash() -> String {
    let subcmd_names: Vec<&str> = SUBCOMMANDS.iter().map(|(name, _)| *name).collect();
    let subcmds = subcmd_names.join(" ");
    let aff_types = AFF_TYPES.join(" ");
    format!(
        r#"# bash completion for abap-cloud
_abap_cloud_completions() {{
    local cur prev words cword
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"

    local global_opts="--remote --token --timeout --quiet -q --help -h --version -V"
    local subcommands="{subcmds}"
    local aff_types="{aff_types}"

    local cmd=""
    local i
    for ((i=1; i < COMP_CWORD; i++)); do
        case "${{COMP_WORDS[i]}}" in
            {subcmd_case})
                cmd="${{COMP_WORDS[i]}}"
                break
                ;;
        esac
    done

    if [[ -z "$cmd" ]]; then
        if [[ "$cur" == -* ]]; then
            COMPREPLY=( $(compgen -W "$global_opts" -- "$cur") )
        else
            COMPREPLY=( $(compgen -W "$subcommands" -- "$cur") )
        fi
        return 0
    fi

    case "$cmd" in
        check)
            COMPREPLY=( $(compgen -W "--fix --dry-run --codes --static --format --json --strict $global_opts" -- "$cur") )
            ;;
        fmt)
            COMPREPLY=( $(compgen -W "--check --write -w $global_opts" -- "$cur") )
            ;;
        run)
            COMPREPLY=( $(compgen -W "--max-fuel --json --user --roles --date --timezone $global_opts" -- "$cur") )
            ;;
        test)
            COMPREPLY=( $(compgen -W "--max-fuel --method --format --json --user --roles --date --timezone $global_opts" -- "$cur") )
            ;;
        preview)
            COMPREPLY=( $(compgen -W "--max-rows --param --privileged --format --user --roles --date --timezone $global_opts" -- "$cur") )
            ;;
        debug)
            COMPREPLY=( $(compgen -W "--max-fuel --max-steps --breakpoints-only --unit-tests --json --user --roles --date --timezone $global_opts" -- "$cur") )
            ;;
        sql)
            COMPREPLY=( $(compgen -W "--dialect --param --json $global_opts" -- "$cur") )
            ;;
        odata)
            COMPREPLY=( $(compgen -W "--method --body --header --service --key-mode --max-fuel --format --json --user --roles --date --timezone $global_opts" -- "$cur") )
            ;;
        new)
            if [[ "$prev" == "new" ]]; then
                COMPREPLY=( $(compgen -W "$aff_types" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--dir --acds --with-tests --description --force $global_opts" -- "$cur") )
            fi
            ;;
        hover|sig)
            COMPREPLY=( $(compgen -W "--workspace --format --json $global_opts" -- "$cur") )
            ;;
        def|refs)
            COMPREPLY=( $(compgen -W "--file --line --column --json $global_opts" -- "$cur") )
            ;;
        search)
            COMPREPLY=( $(compgen -W "--type --max-results --json $global_opts" -- "$cur") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") )
            ;;
        mcp)
            COMPREPLY=( $(compgen -W "--stdio --stateless --workspace --enable-edit-file --host --port --token --no-auth --max-concurrent --rate-limit-rpm --trust-proxy --enable-adt" -- "$cur") )
            ;;
        *)
            COMPREPLY=( $(compgen -W "$global_opts" -- "$cur") )
            ;;
    esac
}}

complete -o default -F _abap_cloud_completions abap-cloud
"#,
        subcmd_case = subcmd_names.join("|")
    )
}

fn generate_zsh() -> String {
    let mut subcmd_lines = String::new();
    for (name, desc) in SUBCOMMANDS {
        subcmd_lines.push_str(&format!("        '{name}:{desc}'\n"));
    }
    let aff_types = AFF_TYPES.join(" ");
    format!(
        r#"#compdef abap-cloud
# zsh completion for abap-cloud

_abap_cloud() {{
    local -a commands
    commands=(
{subcmd_lines}    )

    _arguments -C \
        '--remote[Execute against remote MCP endpoint]:url:' \
        '--token[Bearer token for remote MCP]:secret:' \
        '--timeout[HTTP timeout in seconds]:secs:' \
        '(-q --quiet)'{{-q,--quiet}}'[Suppress informational notices]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case "$state" in
        cmd)
            _describe -t commands 'abap-cloud commands' commands
            ;;
        args)
            case "${{words[1]}}" in
                new)
                    _arguments \
                        '1:object type:({aff_types})' \
                        '2:object name:' \
                        '--dir[Target directory]:dir:_files -/' \
                        '--acds[Use .acds extension]' \
                        '--with-tests[Also scaffold testclasses include]' \
                        '--description[Object description]:text:' \
                        '--force[Overwrite existing files]'
                    ;;
                odata)
                    _arguments \
                        '--method[HTTP method]:method:(GET POST PATCH PUT DELETE)' \
                        '--body[Request body]:body:' \
                        '*--header[HTTP header K:V]:header:' \
                        '--service[SRVD service name]:name:' \
                        '--key-mode[JSON key mode]:mode:(camelCase lower upper)' \
                        '--format[Output format]:format:(text json)' \
                        '--json[JSON output]' \
                        '--user[ABAP user name]:user:' \
                        '--roles[Comma-separated DCL roles]:roles:' \
                        '--date[System date YYYYMMDD]:date:' \
                        '--timezone[User timezone]:tz:' \
                        '1:workspace:_files' \
                        '2:odata path:'
                    ;;
                hover|sig)
                    _arguments \
                        '--workspace[Workspace path]:path:_files' \
                        '--format[Output format]:format:(text json)' \
                        '--json[JSON output]' \
                        '1:file:_files' \
                        '2:line:' \
                        '3:col:'
                    ;;
                completions)
                    _arguments '1:shell:(bash zsh fish powershell)'
                    ;;
                *)
                    _files
                    ;;
            esac
            ;;
    esac
}}

compdef _abap_cloud abap-cloud
"#
    )
}

fn generate_fish() -> String {
    let mut out = String::from("# fish completion for abap-cloud\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_use_subcommand' -l remote -d 'Execute against remote MCP endpoint'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_use_subcommand' -l token -d 'Bearer token for remote MCP'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_use_subcommand' -l timeout -d 'HTTP timeout in seconds'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_use_subcommand' -s q -l quiet -d 'Suppress informational notices'\n\n");

    for (name, desc) in SUBCOMMANDS {
        out.push_str(&format!(
            "complete -c abap-cloud -f -n '__fish_use_subcommand' -a '{name}' -d '{desc}'\n"
        ));
    }

    out.push('\n');
    let aff_types = AFF_TYPES.join(" ");
    out.push_str(&format!(
        "complete -c abap-cloud -f -n '__fish_seen_subcommand_from new' -a '{aff_types}'\n"
    ));
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish powershell'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from odata' -l method -a 'GET POST PATCH PUT DELETE'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from odata hover sig' -l format -a 'text json'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from run test preview debug odata' -l user -d 'ABAP user name'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from run test preview debug odata' -l roles -d 'Comma-separated DCL roles'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from run test preview debug odata' -l date -d 'System date YYYYMMDD'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from run test preview debug odata' -l timezone -d 'User timezone'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from preview' -l privileged -a 'true false'\n");
    out.push_str("complete -c abap-cloud -f -n '__fish_seen_subcommand_from test' -l method -d 'Filter test method name'\n");
    out
}

fn generate_powershell() -> String {
    let subcmds: Vec<String> = SUBCOMMANDS
        .iter()
        .map(|(n, d)| format!("        @{{ Name = '{n}'; Desc = '{d}' }}"))
        .collect();
    let aff_list: Vec<String> = AFF_TYPES.iter().map(|t| format!("'{t}'")).collect();
    format!(
        r#"# PowerShell completion for abap-cloud
Register-ArgumentCompleter -Native -CommandName 'abap-cloud' -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)

    $subcommands = @(
{subcmd_block}
    )
    $affTypes = @({aff_joined})
    $shells = @('bash', 'zsh', 'fish', 'powershell')

    $tokens = $commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }}
    if ($tokens.Count -le 2) {{
        $subcommands | Where-Object {{ $_.Name -like "$wordToComplete*" }} | ForEach-Object {{
            [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc)
        }}
        return
    }}

    $cmd = $tokens[1]
    switch ($cmd) {{
        'new' {{
            if ($tokens.Count -eq 3 -and -not $wordToComplete.StartsWith('-')) {{
                $affTypes | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', "AFF object type $_")
                }}
            }}
        }}
        'completions' {{
            $shells | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', "Generate $_ completions")
            }}
        }}
        default {{
            $flags = @('--remote', '--token', '--timeout', '--quiet', '--help', '--json', '--format', '--user', '--roles', '--date', '--timezone')
            $flags | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_)
            }}
        }}
    }}
}}
"#,
        subcmd_block = subcmds.join("\n"),
        aff_joined = aff_list.join(", ")
    )
}
