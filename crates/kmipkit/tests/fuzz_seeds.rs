//! Writes the corpus the fuzzers in `fuzz/` start from: the messages of
//! the OASIS test vectors, in the form each fuzzer reads. Starting from
//! real messages, a fuzzer changes one thing in a valid message instead of
//! having to find by chance what a message looks like.
//!
//! Not a test of anything, so it does not run with the others:
//!
//! ```text
//! cargo test -p kmipkit --test fuzz_seeds -- --ignored
//! ```

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use kmipkit::codec::{json, xml};
use kmipkit::spec::Tag;
use kmipkit::ttlv::{self, Ttlv};

mod common;

/// Writes `bytes` as a seed of `target`, once.
struct Corpus {
    root: PathBuf,
    written: HashSet<(String, Vec<u8>)>,
    /// How many seeds each target has.
    seeds: HashMap<String, usize>,
}

impl Corpus {
    fn add(&mut self, target: &str, bytes: Vec<u8>) {
        if self.written.insert((target.to_string(), bytes.clone())) {
            let directory = self.root.join(target);
            let number = self.seeds.entry(target.to_string()).or_default();
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join(format!("vector-{number:05}")), bytes).unwrap();
            *number += 1;
        }
    }
}

/// The payloads of the batch items of a message, each as a structure.
fn payloads(message: &Ttlv) -> Vec<&Ttlv> {
    message
        .children_with(Tag::BatchItem)
        .flat_map(|item| {
            item.children_with(Tag::RequestPayload)
                .chain(item.children_with(Tag::ResponsePayload))
        })
        .collect()
}

#[test]
#[ignore = "writes fuzz/corpus; run it before fuzzing (docs/testing.md)"]
fn write_the_seeds_of_the_fuzzers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let mut corpus = Corpus {
        root,
        written: HashSet::new(),
        seeds: HashMap::new(),
    };
    common::for_each_message(|_, message| {
        let Ok(tree) = xml::decode(message) else {
            return;
        };
        let bytes = ttlv::encode(&tree).unwrap();
        let is_request = tree.tag == kmipkit::ttlv::TagId::from(Tag::RequestMessage);

        corpus.add("ttlv", bytes.clone());
        corpus.add("messages", bytes.clone());
        corpus.add("stream", bytes.clone());
        corpus.add("xml", xml::encode(&tree).unwrap().into_bytes());
        corpus.add("json", json::encode(&tree).unwrap().into_bytes());
        for payload in payloads(&tree) {
            let payload = ttlv::encode(payload).unwrap();
            corpus.add("payloads", payload.clone());
            if !is_request {
                // The client's fuzzer: a version, "this is only the
                // payload", a call, and the payload. One call each: the
                // fuzzer finds the others by changing that byte.
                let call = (payload.len() % 24) as u8;
                corpus.add("client", [&[5, call][..], &payload].concat());
            }
        }
        if is_request {
            corpus.add("serve", bytes.clone());
            let head = format!(
                "POST /kmip HTTP/1.1\r\nHost: kms\r\nContent-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n\r\n",
                bytes.len()
            );
            corpus.add("http", [head.as_bytes(), &bytes].concat());
        } else {
            corpus.add("client", [&[1, 0][..], &bytes].concat());
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n\r\n",
                bytes.len()
            );
            corpus.add("http", [head.as_bytes(), &bytes].concat());
        }
    });
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nBtlv\r\n0\r\n\r\n";
    corpus.add("http", chunked.to_vec());
    // What the HTTP reader skips or refuses: an interim answer before the
    // final one, a trailer after the last chunk.
    let interim = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nBtlv";
    corpus.add("http", interim.to_vec());
    let trailer =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nBtlv\r\n0\r\nX-T: 1\r\n\r\n";
    corpus.add("http", trailer.to_vec());
    // A tree as deep as the default limits allow, the innermost structure
    // empty: the deepest JSON the library writes (twice as many levels of
    // JSON), which it must read back.
    let mut deepest = Ttlv::structure(Tag::ProtocolVersion, Vec::new());
    for _ in 1..kmipkit::ttlv::Limits::default().max_depth {
        deepest = Ttlv::structure(Tag::ProtocolVersion, vec![deepest]);
    }
    corpus.add("ttlv", ttlv::encode(&deepest).unwrap());
    corpus.add("json", json::encode(&deepest).unwrap().into_bytes());
    corpus.add("xml", xml::encode(&deepest).unwrap().into_bytes());
    // The profiles of the repository, built in and of the tests.
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for directory in ["profiles", "crates/kmipkit/tests/profile-files"] {
        let mut files = Vec::new();
        for entry in fs::read_dir(repository.join(directory)).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.push(path.join("profile.yaml"));
            } else if path.extension().is_some_and(|e| e == "yaml") {
                files.push(path);
            }
        }
        files.sort();
        for file in files.into_iter().filter(|file| file.is_file()) {
            corpus.add("profiles", fs::read(file).unwrap());
        }
    }
    // The test vectors of envelope encryption (docs/envelope/format.md).
    let vectors = repository.join("docs/envelope/vectors");
    let mut vectors: Vec<_> = [vectors.join("suite-2"), vectors]
        .iter()
        .flat_map(|directory| fs::read_dir(directory).unwrap())
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "sealed"))
        .collect();
    vectors.sort();
    for vector in vectors {
        corpus.add("envelope", fs::read(vector).unwrap());
    }
    println!("{} seeds", corpus.written.len());
}
