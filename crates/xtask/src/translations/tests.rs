use super::*;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// What a page is made of, without its words: its blocks, its code, where its
/// links lead and the anchors of its headings.
fn structure(page: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut used = HashSet::new();
    let mut heading: Option<(Option<String>, String)> = None;
    let mut code = false;
    for event in parser(page) {
        match &event {
            Event::Start(Tag::Heading { id, .. }) => {
                heading = Some((id.as_ref().map(ToString::to_string), String::new()));
            }
            Event::End(TagEnd::Heading(_)) => {
                let (id, text) = heading.take().unwrap();
                out.push(format!(
                    "#{}",
                    id.unwrap_or_else(|| anchor(&text, &mut used))
                ));
            }
            Event::Start(Tag::CodeBlock(_)) => code = true,
            Event::End(TagEnd::CodeBlock) => code = false,
            Event::Text(text) if code => out.push(text.to_string()),
            Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) => {
                out.push(dest_url.to_string());
            }
            Event::SoftBreak if heading.is_some() => heading.as_mut().unwrap().1.push(' '),
            Event::Text(text) | Event::Code(text) if heading.is_some() => {
                heading.as_mut().unwrap().1.push_str(text);
            }
            _ => {}
        }
        match event {
            Event::Code(code) => out.push(format!("`{code}`")),
            Event::InlineHtml(html) => out.push(html.to_string()),
            Event::Start(Tag::Heading { level, .. }) => out.push(format!("{level}")),
            Event::Text(_) | Event::SoftBreak => {}
            event => out.push(format!("{event:?}")),
        }
    }
    out
}

fn all(page: &str, mark: impl Fn(&str) -> String) -> Catalogue {
    let ids = texts(page).into_iter().filter(|text| text.words);
    Catalogue(ids.map(|text| (text.id.clone(), mark(&text.id))).collect())
}

/// The proof of the module: on every page there is.
#[test]
fn only_the_words_of_a_page_change() {
    let pages = site::pages(&root()).unwrap();
    let standard = standard(&root()).unwrap();
    assert!(pages.len() >= 30);
    for page in pages {
        let text = fs::read_to_string(root().join(&page)).unwrap();
        let nothing = Catalogue(HashMap::new());
        assert_eq!(nothing.translate(&text), text, "{page}");

        let itself = all(&text, str::to_string).translate(&text);
        assert_eq!(structure(&itself), structure(&text), "{page}");
        let words = |text: &str| -> Vec<String> {
            let ids = texts(text).into_iter().filter(|text| text.words);
            ids.map(|text| with_links(&text.id, &text.links)).collect()
        };
        assert_eq!(words(&itself), words(&text), "{page}");

        let marked = all(&text, |id| {
            if id.contains('\n') {
                return id.to_string();
            }
            assert!(disagreements(id, id, &standard).is_empty(), "{page}: {id}");
            format!("Ω {id} Ω")
        });
        let translated = marked.translate(&text);
        assert_eq!(structure(&translated), structure(&text), "{page}");
        assert!(marked.whole(&text), "{page}");
        assert_eq!(nothing.whole(&text), words(&text).is_empty(), "{page}");
        for text in texts(&translated).into_iter().filter(|text| text.words) {
            let whole = text.id.starts_with("Ω ") && text.id.ends_with(" Ω");
            assert!(whole || text.id.contains('\n'), "{page}: {}", text.id);
        }
    }
}

#[test]
fn the_texts_of_a_page() {
    let page = "# The `x`\n\n\
        > [!WARNING]\n> One [link\n> here](../a.md#b) and\n> **two**.\n\n\
        - \\*item\n  more\n  - [![i](i.svg)](c.md)\n\n\
        | A | `b` |\n|---|---|\n| 12 | c \\| d |\n\n\
        ```rust\n// not this\n```\n\n\
        ```mermaid\nA[One] --> B\n```\n\n\
        ## The `x`\n";
    let ids: Vec<String> = texts(page).into_iter().map(|text| text.id).collect();
    assert_eq!(
        ids,
        [
            "The `x`",
            "One [link here](1) and **two**.",
            "\\*item more",
            "[![i](1)](2)",
            "A",
            "c \\| d",
            "A[One] --> B\n",
            "The `x`"
        ]
    );
    let of = |(id, text): (&str, &str)| (id.to_string(), text.to_string());
    let catalogue = Catalogue(
        [
            ("The `x`", "La `x`"),
            (
                "One [link here](1) and **two**.",
                "**Dos** y [un enlace](1).",
            ),
            ("[![i](1)](2)", "[![í](1)](2)"),
        ]
        .map(of)
        .into(),
    );
    assert_eq!(
        catalogue.translate(page),
        "# La `x` {#the-x}\n\n\
        > [!WARNING]\n> **Dos** y [un enlace](../a.md#b).\n\n\
        - \\*item\n  more\n  - [![í](i.svg)](c.md)\n\n\
        | A | `b` |\n|---|---|\n| 12 | c \\| d |\n\n\
        ```rust\n// not this\n```\n\n\
        ```mermaid\nA[One] --> B\n```\n\n\
        ## La `x` {#the-x-1}\n"
    );
}

fn entry(id: &str, text: &str) -> Entry {
    Entry {
        page: "docs/a.md".into(),
        id: id.into(),
        text: text.into(),
        ..Entry::default()
    }
}

#[test]
fn a_catalogue_is_read_as_it_was_written() {
    let mut entries = vec![
        entry("A \"b\" \\| c", "Á «b» \\| c"),
        entry("one\ntwo\n", ""),
        entry("New", "Viejo"),
    ];
    entries[2].stale = true;
    entries[2].previous = "Old".into();
    entries[2].comments = vec!["to be read again".into(), String::new()];
    let mut read = parse(&print("es", &entries)).unwrap();
    assert_eq!(read.remove(0).text, header("es"));
    assert_eq!(read, entries);
    // As other programs fold it.
    let folded = "msgid \"\"\nmsgstr \"\"\n\"Language: es\\n\"\n\n#: x\nmsgid \"\"\n\"a \"\n\"b\"\nmsgstr \"c\"\n";
    let read = parse(folded).unwrap();
    assert_eq!((&*read[1].id, &*read[1].text), ("a b", "c"));
}

#[test]
fn what_is_not_understood_in_a_catalogue_is_refused_with_its_line() {
    let start = "msgid \"\"\nmsgstr \"\"\n\n";
    for (rest, line) in [
        ("#~ msgid \"a\"\n", 4),
        ("#. extracted\n", 4),
        ("#, fuzzy, c-format\n", 4),
        ("msgctxt \"menu\"\n", 4),
        ("msgid \"a\"\nmsgid_plural \"b\"\n", 5),
        ("msgid \"a\"\n\n", 5),
        ("msgid \"a\"\nmsgstr \"b\n", 5),
        ("msgid \"a\"\nmsgstr \"\"\n\"\n", 6),
        ("msgid \"a\"\nmsgstr \"b\" c\"\n", 5),
        ("msgid \"a\"\nmsgstr \"\\q\"\n", 5),
        ("msgid \"a\"\nmsgstr \"b\"\nmsgid \"c\"\n", 6),
        ("msgid \"a\"\nmsgstr \"b\"\n# comment\n", 6),
        ("msgstr \"b\"\n", 4),
        ("\"b\"\n", 4),
        ("msgid \"\"\nmsgstr \"b\"\n", 6),
        ("nonsense\n", 4),
    ] {
        let error = parse(&format!("{start}{rest}")).unwrap_err();
        assert!(
            error.starts_with(&format!("line {line}: ")),
            "{rest}{error}"
        );
    }
    assert!(parse("").is_err());
    assert!(parse("msgid \"a\"\nmsgstr \"b\"\n").is_err());
}

#[test]
fn an_update_keeps_what_stands_and_marks_what_changed() {
    let of = |entries: &[Entry]| BTreeMap::from([("guides".to_string(), entries.to_vec())]);
    let before = of(&[
        entry("Same", "Igual"),
        entry(
            "The key is made by the server",
            "La clave la hace el servidor",
        ),
        entry("Gone", "Ido"),
    ]);
    let english = of(&[
        entry("New", ""),
        entry("Same", ""),
        entry("The key is made by the program", ""),
    ]);
    let after = &merge(&english, &before)["guides"];
    let mut stale = entry(
        "The key is made by the program",
        "La clave la hace el servidor",
    );
    stale.stale = true;
    stale.previous = "The key is made by the server".into();
    assert_eq!(*after, [entry("New", ""), entry("Same", "Igual"), stale]);
    // And again, with nothing new.
    assert_eq!(merge(&english, &of(after))["guides"], *after);
}

#[test]
fn a_translation_that_loses_something_is_reported() {
    let standard = standard(&root()).unwrap();
    let wrong = |id, text| disagreements(id, text, &standard).len();
    let id = "Send *Locate* with `--all` to [the server](1) in 5 s";
    assert_eq!(
        wrong(id, "Envía *Locate* con `--all` al [servidor](1) en 5 s"),
        0
    );
    assert_eq!(
        wrong(id, "Envía *Localizar* con `--all` al [servidor](1) en 5 s"),
        1
    );
    assert_eq!(
        wrong(id, "Envía *Locate* con `--todo` al [servidor](1) en 5 s"),
        1
    );
    assert_eq!(
        wrong(id, "Envía *Locate* con `--all` al [servidor](2) en 5 s"),
        1
    );
    assert_eq!(
        wrong(id, "Envía *Locate* con `--all` al [servidor](1) en 50 s"),
        1
    );
    assert_eq!(wrong("It is *not* so", "*No* es así"), 0);
    assert_eq!(wrong("*Crypto-agility*", "*Criptoagilidad*"), 0);
    // It is a list, and the number is its own.
    assert_eq!(wrong("Port. Default: 5696", "5696. Es el puerto"), 2);
    assert_eq!(wrong("Port. Default: 5696", "5696\\. Es el puerto"), 0);
    assert_eq!(wrong("[Create](1)", "[Create](1) (en inglés)"), 1);
    assert_eq!(wrong("a", "- a"), 1);
    assert_eq!(wrong("a", "a | b"), 1);
    assert_eq!(wrong("A[One] --> B\n", "A[Uno] --> B\n"), 0);
    assert_eq!(wrong("A[One] --> B\n", "A[Uno] --> B"), 1);
    assert_eq!(wrong("A[One] --> B\n", "C[Uno] --> B\n"), 1);
}
