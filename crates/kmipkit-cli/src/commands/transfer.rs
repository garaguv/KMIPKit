//! The objects of a server moved to another.

use std::path::Path;

use kmipkit::transfer::{TransferOptions, transfer};
use serde_json::Value;

use super::{DRY_RUN, place_of, replace};
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::connection::Settings;
use crate::{Done, Failure, plain};

const TO_SERVER: Flag = flag(
    "to-server",
    "NAME",
    "The server the objects go to, of the configuration file. Required.",
);
const JOURNAL: Flag = flag(
    "journal",
    "FILE",
    "Where the transfer writes what it did, to go on after a stop: identifiers, and no key. Required.",
);
const WRAPPING_KEY_FROM: Flag = flag(
    "wrapping-key-from",
    "ID",
    "The AES key that wraps the others on the way, by its identifier in the old server. With --wrapping-key-to.",
);
const WRAPPING_KEY_TO: Flag = flag(
    "wrapping-key-to",
    "ID",
    "The same key, by its identifier in the new server.",
);
const ALLOW_CLEAR_MATERIAL: Flag = flag(
    "allow-clear-material",
    "",
    "Let secret keys pass in clear through the memory of this program. Without it, what cannot go wrapped is not moved.",
);
const REGISTER_ONLY: Flag = flag(
    "register-only",
    "",
    "Use Register also if the new server has Import.",
);
const ONLY: Flag = flag(
    "only",
    "LIST",
    "Only these objects: their identifiers in the old server, separated by commas.",
);
const EVERYTHING: Flag = flag(
    "everything",
    "",
    "Every object that the user of the old server can see. This, or --only, is required.",
);
const CHECK_USE: Flag = flag(
    "check-use",
    "",
    "Use each key once in both servers, to know that it is the same.",
);
const TABLE: Flag = flag(
    "table",
    "FILE",
    "Write the old and the new identifiers to this CSV file.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[command(
    "transfer",
    "NAME",
    &[
        TO_SERVER,
        JOURNAL,
        WRAPPING_KEY_FROM,
        WRAPPING_KEY_TO,
        ALLOW_CLEAR_MATERIAL,
        REGISTER_ONLY,
        EVERYTHING,
        ONLY,
        CHECK_USE,
        TABLE,
        DRY_RUN,
    ],
    "Moves the keys and other objects of the server to that of --to-server, and says what each became and what it lost. NAME is a name you give the old server, always the same. Only reads the old one. Run it again after a stop. Begin with --dry-run (docs/transfer.md).",
    "kmipkit transfer old-kms --server old --to-server new --journal old-kms.journal --wrapping-key-from 1f0c2a --wrapping-key-to 7d41be --everything --dry-run",
    Run::Settings(move_objects),
)];

/// The table is written over in each run, but not over a file that is another
/// thing.
fn may_write(table: &str) -> Result<(), Failure> {
    let header = "source_id,target_id,object_type,name,outcome\r\n";
    let is_table = |old: Vec<u8>| old.starts_with(header.as_bytes());
    if !Path::new(table).exists() || std::fs::read(table).is_ok_and(is_table) {
        return Ok(());
    }
    Err(Failure::Other(
        format!("{table}: it exists and is not a table of identifiers"),
        Some("--table names a new file, or that of an earlier run".into()),
    ))
}

fn move_objects(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let name = args.operand()?;
    let journal = args
        .value("journal")
        .ok_or_else(|| Failure::Usage("transfer needs --journal FILE".into()))?;
    let what = match (args.on("everything"), args.value("only")) {
        (true, None) => TransferOptions::everything(),
        (false, Some(list)) => {
            let ids: Vec<&str> = list.split(',').map(str::trim).collect();
            if ids.contains(&"") {
                return Err(Failure::Usage(format!("--only {list}: ID,ID...")));
            }
            TransferOptions::only(ids)
        }
        _ => {
            return Err(Failure::Usage(
                "say what to move: --everything, or --only ID,ID...".into(),
            ));
        }
    };
    let mut options = what
        .dry_run(args.on("dry-run"))
        .allow_clear_material(args.on("allow-clear-material"))
        .register_only(args.on("register-only"))
        .check_use(args.on("check-use"));
    match (
        args.value("wrapping-key-from"),
        args.value("wrapping-key-to"),
    ) {
        (Some(from), Some(to)) => options = options.wrapping_key(from, to),
        (None, None) => {}
        _ => {
            return Err(Failure::Usage(
                "--wrapping-key-from and --wrapping-key-to go together".into(),
            ));
        }
    }
    let target = Settings::target(args)?;
    if settings.is_same_server(&target) {
        return Err(Failure::Usage(
            "both servers are the same one: --server and --to-server".into(),
        ));
    }
    if let Some(table) = args.value("table") {
        let place = |path: &str| place_of(Path::new(path)).ok();
        // Two that cannot be found are not one.
        if place(table).is_some_and(|table| Some(table) == place(journal)) {
            return Err(Failure::Usage(
                "--table and --journal name the same file".into(),
            ));
        }
        may_write(table)?;
    }
    let (mut source, _) = settings.connect(args)?;
    let (mut target, _) = target.connect(args)?;
    let report = transfer(&mut source, &mut target, name, Path::new(journal), &options)?;
    let mut text = report.to_text();
    let mut json: Value = serde_json::from_str(&report.to_json()).expect("the report is JSON");
    let mut complete = report.is_complete();
    // A rehearsal has no new identifiers, and the table may have those of a run.
    if let Some(table) = args.value("table").filter(|_| !args.on("dry-run")) {
        // What was done is told, also if this fails.
        match may_write(table).and_then(|()| replace(table, report.to_csv().as_bytes())) {
            Ok(()) => text.push_str(&format!("\nidentifiers written to {table}\n")),
            Err(failure) => {
                complete = false;
                let why = format!("{}: run it again, nothing is moved twice", failure.said().1);
                eprintln!("kmipkit: {}", plain(&why));
                json["complete"] = false.into();
                if let Some(notes) = json["notes"].as_array_mut() {
                    notes.push(why.into());
                }
            }
        }
    }
    Ok(Done {
        json,
        text,
        code: if complete { crate::OK } else { crate::FAILED },
    })
}
