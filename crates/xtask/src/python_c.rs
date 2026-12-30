//! Reads the C headers of `crates/kmipkit-ffi` as far as the Python binding
//! needs: every structure with its fields in order, every function with its
//! parameters, the function types and the `#define`d numbers of
//! `kmipkit.h`. The headers are generated (`cargo xtask ffi`) and keep to a
//! small part of C, which is all this understands; anything else stops it
//! with an error that names the line.

use std::fs;
use std::path::Path;

/// A declaration of the headers, in the order C sees them.
pub enum Declaration {
    /// `typedef struct kmip_client kmip_client;`
    Opaque(String),
    /// `typedef struct kmip_bytes { ... } kmip_bytes;`
    Structure(Structure),
    /// `typedef uint32_t kmip_status;`
    Alias { name: String, c_type: String },
    /// `typedef void (*kmip_trace_function)(void *, const kmip_event *);`
    FunctionType {
        name: String,
        returns: String,
        parameters: Vec<String>,
    },
    /// A function the library exports.
    Function(Function),
    /// `#define KMIP_STATUS_OK 0u`
    Number {
        name: String,
        value: u64,
        docs: Vec<String>,
    },
}

pub struct Structure {
    pub name: String,
    pub docs: Vec<String>,
    pub fields: Vec<Field>,
}

pub struct Field {
    pub name: String,
    pub docs: Vec<String>,
    /// The C type, or for a pointer to a function its return type.
    pub c_type: String,
    /// The types of the parameters of a pointer to a function.
    pub function: Option<Vec<String>>,
}

pub struct Function {
    pub name: String,
    pub returns: String,
    /// Type and name of each.
    pub parameters: Vec<(String, String)>,
    /// The feature without which the library does not have it.
    pub feature: Option<&'static str>,
}

/// What `#if` the parser is inside.
#[derive(Clone, Copy, PartialEq)]
enum Frame {
    Keep,
    Skip,
    /// The declarations of a feature of the library.
    Feature(&'static str),
}

/// Reads `header` and the headers it includes from the same directory,
/// except the constants of the specification, which come from `spec/`.
pub fn read(header: &Path) -> Result<Vec<Declaration>, String> {
    let mut out = Vec::new();
    read_into(header, &mut out)?;
    Ok(out)
}

fn read_into(path: &Path, out: &mut Vec<Declaration>) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let lines: Vec<&str> = text.lines().collect();
    let mut frames: Vec<Frame> = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    let mut index = 0;
    let at = |index: usize, problem: &str| format!("{name}:{}: {problem}", index + 1);
    while index < lines.len() {
        let line = lines[index].trim_end();
        let skipping = frames.contains(&Frame::Skip);
        let feature = frames.iter().find_map(|frame| match frame {
            Frame::Feature(feature) => Some(*feature),
            _ => None,
        });
        index += 1;
        // Preprocessor lines are followed even where the rest is skipped.
        if let Some(directive) = line.strip_prefix('#') {
            let directive = directive.trim();
            if directive.starts_with("ifdef __cplusplus") {
                frames.push(Frame::Skip);
            } else if let Some(feature) = crate::ffi_header::feature_of(line) {
                // In that of crypto-agility, whose library uses no pool, it is inline C.
                let inline = name == "kmipkit_agility.h";
                frames.push(if inline {
                    Frame::Skip
                } else {
                    Frame::Feature(feature)
                });
            } else if directive.starts_with("ifndef") || directive.starts_with("if") {
                frames.push(Frame::Keep);
            } else if directive.starts_with("else") {
                let last = frames
                    .last_mut()
                    .ok_or_else(|| at(index - 1, "#else alone"))?;
                *last = match *last {
                    Frame::Skip => Frame::Keep,
                    _ => Frame::Skip,
                };
            } else if directive.starts_with("endif") {
                frames.pop().ok_or_else(|| at(index - 1, "#endif alone"))?;
            } else if skipping {
            } else if let Some(included) = directive.strip_prefix("include \"") {
                let included = included.trim_end_matches('"');
                // Nor the core's, which that of crypto-agility includes.
                if included != "kmipkit_constants.h" && included != "kmipkit.h" {
                    let directory = path.parent().unwrap_or(Path::new("."));
                    read_into(&directory.join(included), out)?;
                }
            } else if let Some(define) = directive.strip_prefix("define ") {
                // A macro written on several lines is an _INIT one: not a number.
                if line.ends_with('\\') {
                    while index < lines.len() && lines[index - 1].trim_end().ends_with('\\') {
                        index += 1;
                    }
                    docs.clear();
                    continue;
                }
                if let Some((name, value)) = define.split_once(' ')
                    && let Some(value) = number(value.trim())
                {
                    out.push(Declaration::Number {
                        name: name.to_string(),
                        value,
                        docs: std::mem::take(&mut docs),
                    });
                }
                docs.clear();
            }
            continue;
        }
        if skipping {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("/**") {
            index = comment(&lines, index - 1, &mut docs);
            continue;
        }
        if trimmed.starts_with("/*") {
            // A comment that documents nothing: a title, a notice.
            while index <= lines.len() && !lines[index - 1].contains("*/") {
                index += 1;
            }
            docs.clear();
            continue;
        }
        if trimmed.starts_with("static inline") {
            while index < lines.len() && lines[index].trim_end() != "}" {
                index += 1;
            }
            index += 1;
            docs.clear();
            continue;
        }
        if trimmed == "extern \"C\" {" || trimmed == "}" {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("typedef struct ") {
            if let Some(name) = rest.strip_suffix(" {") {
                let (structure, next) = structure(&lines, index, name, &name_of(path))?;
                index = next;
                out.push(Declaration::Structure(Structure {
                    docs: std::mem::take(&mut docs),
                    ..structure
                }));
            } else {
                let name = rest.split(' ').next().unwrap_or_default();
                out.push(Declaration::Opaque(name.to_string()));
                docs.clear();
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("typedef ") {
            let rest = rest.trim_end_matches(';');
            if let Some((returns, rest)) = rest.split_once("(*") {
                let (name, parameters) = rest
                    .split_once(")(")
                    .ok_or_else(|| at(index - 1, "a function type not understood"))?;
                out.push(Declaration::FunctionType {
                    name: name.to_string(),
                    returns: returns.trim().to_string(),
                    parameters: split_parameters(parameters.trim_end_matches(')')),
                });
            } else {
                let (c_type, name) = rest
                    .rsplit_once(' ')
                    .ok_or_else(|| at(index - 1, "a typedef not understood"))?;
                out.push(Declaration::Alias {
                    name: name.to_string(),
                    c_type: c_type.to_string(),
                });
            }
            docs.clear();
            continue;
        }
        if trimmed.contains("kmip_") && trimmed.contains('(') {
            let mut declaration = trimmed.to_string();
            while !declaration.ends_with(");") {
                let next = lines
                    .get(index)
                    .ok_or_else(|| at(index, "a declaration without its end"))?;
                declaration.push(' ');
                declaration.push_str(next.trim());
                index += 1;
            }
            let declaration = declaration.trim_end_matches(';').replace("( ", "(");
            let (head, parameters) = declaration
                .split_once('(')
                .ok_or_else(|| at(index - 1, "a declaration not understood"))?;
            let (returns, name) =
                split_name(head).ok_or_else(|| at(index - 1, "a function without a name"))?;
            let parameters = parameters.strip_suffix(')').unwrap_or(parameters);
            let parameters = split_parameters(parameters)
                .into_iter()
                .filter(|parameter| parameter != "void")
                .map(|parameter| {
                    split_name(&parameter)
                        .ok_or_else(|| at(index - 1, "a parameter without a name"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            docs.clear();
            out.push(Declaration::Function(Function {
                name,
                returns,
                parameters,
                feature,
            }));
            continue;
        }
        return Err(at(index - 1, &format!("not understood: {trimmed}")));
    }
    if !frames.is_empty() {
        return Err(format!("{name}: an #if without its #endif"));
    }
    Ok(())
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

/// `12u`, `0x0200u`.
fn number(text: &str) -> Option<u64> {
    let text = text.strip_suffix('u')?;
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// A `/** ... */` comment starting at line `start`: its lines without the
/// stars. Returns the index of the line after it.
fn comment(lines: &[&str], start: usize, docs: &mut Vec<String>) -> usize {
    docs.clear();
    let first = lines[start].trim();
    if let Some(one) = first
        .strip_prefix("/**")
        .and_then(|rest| rest.strip_suffix("*/"))
    {
        docs.push(one.trim().to_string());
        return start + 1;
    }
    let mut index = start + 1;
    while index < lines.len() {
        let line = lines[index].trim();
        index += 1;
        let (line, last) = match line.split_once("*/") {
            Some((before, _)) => (before.trim_end(), true),
            None => (line, false),
        };
        let text = line.strip_prefix('*').unwrap_or(line);
        let text = text.strip_prefix(' ').unwrap_or(text);
        if !(last && text.is_empty()) {
            docs.push(text.to_string());
        }
        if last {
            break;
        }
    }
    index
}

/// The fields of a structure whose `{` ended the line before `start`.
fn structure(
    lines: &[&str],
    start: usize,
    name: &str,
    file: &str,
) -> Result<(Structure, usize), String> {
    let mut fields = Vec::new();
    let mut docs = Vec::new();
    let mut index = start;
    while index < lines.len() {
        let line = lines[index].trim();
        if line.starts_with("/**") {
            index = comment(lines, index, &mut docs);
            continue;
        }
        index += 1;
        if line.starts_with('}') {
            if line != format!("}} {name};") {
                return Err(format!("{file}:{index}: `{name}` ends as `{line}`"));
            }
            return Ok((
                Structure {
                    name: name.to_string(),
                    docs: Vec::new(),
                    fields,
                },
                index,
            ));
        }
        if line.is_empty() {
            continue;
        }
        let declaration = line
            .strip_suffix(';')
            .ok_or_else(|| format!("{file}:{index}: a field not understood: {line}"))?;
        let docs = std::mem::take(&mut docs);
        if let Some((returns, rest)) = declaration.split_once("(*") {
            let (field, parameters) = rest
                .split_once(")(")
                .ok_or_else(|| format!("{file}:{index}: a function field not understood"))?;
            fields.push(Field {
                name: field.to_string(),
                docs,
                c_type: returns.trim().to_string(),
                function: Some(split_parameters(parameters.trim_end_matches(')'))),
            });
        } else {
            let (c_type, field) = split_name(declaration)
                .ok_or_else(|| format!("{file}:{index}: a field without a name"))?;
            fields.push(Field {
                name: field,
                docs,
                c_type,
                function: None,
            });
        }
    }
    Err(format!("{file}: `{name}` has no end"))
}

/// `const char *text` → (`const char *`, `text`); an array keeps its length
/// with its name (`checks[2]`).
fn split_name(declaration: &str) -> Option<(String, String)> {
    let declaration = declaration.trim();
    let start = declaration
        .split('[')
        .next()?
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let name = &declaration[start..];
    let c_type = declaration[..start].trim();
    (!name.is_empty() && !c_type.is_empty()).then(|| (c_type.to_string(), name.to_string()))
}

/// The parameters of a declaration, split at the commas that are not inside
/// the parameters of a pointer to a function.
fn split_parameters(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0;
    let mut current = String::new();
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(current.trim().to_string());
                current.clear();
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_parameters_are_split_as_c_reads_them() {
        assert_eq!(
            split_name("const char *const *items"),
            Some(("const char *const *".into(), "items".into()))
        );
        assert_eq!(
            split_parameters("void *, const uint8_t *, size_t, kmip_reply *"),
            ["void *", "const uint8_t *", "size_t", "kmip_reply *"]
        );
        assert_eq!(
            split_name("uint32_t checks[2]"),
            Some(("uint32_t".into(), "checks[2]".into()))
        );
        assert_eq!(number("0x0200u"), Some(0x200));
        assert_eq!(number("12u"), Some(12));
        assert_eq!(number("{ .size = 1 }"), None);
    }
}
