//! The data of the common tests, `tests/common/cases.txt`.

/// The fields of each `data` line of the case `name`.
pub fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../../tests/common/cases.txt");
    let found: Vec<Vec<&str>> = list
        .lines()
        .skip_while(|line| *line != format!("case {name}"))
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect();
    assert!(!found.is_empty(), "no data of {name}");
    found
}

/// The bytes a line has in hexadecimal; `-` is none.
pub fn hex(text: &str) -> Vec<u8> {
    let text = if text == "-" { "" } else { text };
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}
