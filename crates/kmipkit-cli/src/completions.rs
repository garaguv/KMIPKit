//! The completion scripts of the shells.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::args::Args;
use crate::{Done, Failure, commands};

/// `completions SHELL`: the script of that shell.
pub fn completions(args: &Args) -> Result<Done, Failure> {
    let shell = args.operand()?;
    let firsts: BTreeSet<&str> = commands::all()
        .map(|command| command.path.split(' ').next().expect("a word"))
        .collect();
    let firsts: Vec<&str> = firsts.into_iter().collect();
    let seconds = |first: &str| -> Vec<&str> {
        commands::all()
            .filter_map(|command| command.path.strip_prefix(first)?.strip_prefix(' '))
            .collect()
    };
    let mut flags: Vec<String> = Vec::new();
    for flag in crate::args::flags() {
        let flag = format!("--{}", flag.name);
        if !flags.contains(&flag) {
            flags.push(flag);
        }
    }
    let groups: Vec<&str> = firsts
        .iter()
        .copied()
        .filter(|first| !seconds(first).is_empty())
        .collect();
    let script = match shell {
        "bash" | "zsh" => {
            let mut cases = String::new();
            for group in &groups {
                cases.push_str(&format!(
                    "        {group}) words=\"{}\" ;;\n",
                    seconds(group).join(" ")
                ));
            }
            format!(
                "# kmipkit completion for {shell}\n{}_kmipkit() {{\n    local current=\"${{COMP_WORDS[COMP_CWORD]}}\" words\n    \
                 if [[ \"$current\" == -* ]]; then words=\"{}\"\n    elif [ \"$COMP_CWORD\" -eq 1 ]; then words=\"{}\"\n    \
                 elif [ \"$COMP_CWORD\" -eq 2 ]; then\n      case \"${{COMP_WORDS[1]}}\" in\n{cases}        completions) words=\"bash zsh fish powershell\" ;;\n        *) COMPREPLY=($(compgen -f -- \"$current\")); return ;;\n      esac\n    \
                 else COMPREPLY=($(compgen -f -- \"$current\")); return\n    fi\n    COMPREPLY=($(compgen -W \"$words\" -- \"$current\"))\n}}\ncomplete -F _kmipkit kmipkit\n",
                if shell == "zsh" {
                    "autoload -U +X bashcompinit && bashcompinit\n"
                } else {
                    ""
                },
                flags.join(" "),
                firsts.join(" ")
            )
        }
        "fish" => {
            let mut text = format!(
                "# kmipkit completion for fish\ncomplete -c kmipkit -n __fish_use_subcommand -f -a \"{}\"\n",
                firsts.join(" ")
            );
            for group in &groups {
                text.push_str(&format!(
                    "complete -c kmipkit -n \"__fish_seen_subcommand_from {group}\" -f -a \"{}\"\n",
                    seconds(group).join(" ")
                ));
            }
            text.push_str("complete -c kmipkit -n \"__fish_seen_subcommand_from completions\" -f -a \"bash zsh fish powershell\"\n");
            for flag in &flags {
                text.push_str(&format!("complete -c kmipkit -l {}\n", &flag[2..]));
            }
            text
        }
        "powershell" => {
            let mut cases = String::new();
            for group in &groups {
                cases.push_str(&format!(
                    "        '{group}' {{ '{}' }}\n",
                    seconds(group).join("','")
                ));
            }
            format!(
                "# kmipkit completion for PowerShell\nRegister-ArgumentCompleter -Native -CommandName kmipkit -ScriptBlock {{\n    \
                 param($word, $ast, $cursor)\n    $parts = @($ast.CommandElements | ForEach-Object {{ $_.ToString() }})\n    \
                 if ($word -like '-*') {{ $all = @('{}') }}\n    elseif ($parts.Count -le 2 -and $word -ne '' -or $parts.Count -le 1) {{ $all = @('{}') }}\n    \
                 else {{ $all = switch ($parts[1]) {{\n{cases}        'completions' {{ 'bash','zsh','fish','powershell' }}\n        default {{ @() }} }} }}\n    \
                 $all | Where-Object {{ $_ -like \"$word*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_) }}\n}}\n",
                flags.join("','"),
                firsts.join("','")
            )
        }
        _ => {
            return Err(Failure::Usage(format!(
                "completions {shell}: bash, zsh, fish or powershell"
            )));
        }
    };
    Ok(Done::ok(Value::Null, script))
}
