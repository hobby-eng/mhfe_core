//! The public API, `docs/API.md`: every item that src/lib.rs and its public modules make public,
//! read from the sources, with its documentation, its declaration as the source writes it and its
//! `cfg`, `derive`, `non_exhaustive`, `must_use` and `repr` attributes; a struct's public fields,
//! an enum's variants and a trait's items; the public items of its inherent `impl` blocks and the
//! traits it implements, in its module's file and the files of the modules below it. An item that
//! a `pub use` takes from a crate of EXTERNAL, whose sources it does not read, is named as such.
//! `cargo xtask public-api --write` writes the file; `cargo xtask public-api` refuses one that
//! differs from the sources. The check also refuses `macro_export` and `doc(hidden)` in any
//! attribute in src/, `cfg_attr` included, a public item or associated item of a form it cannot
//! read, and a public enum without `#[non_exhaustive]`, but for the enums of EXHAUSTIVE. It reads
//! the sources as rustfmt writes them: an item of a module at the start of a line, its attributes
//! and documentation on the lines just above it, a body closed by `}` at the item's indentation.

mod render;
mod source;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use render::{Associated, Public, Section};
use source::{Impl, Item, Module};

use crate::Failure;

const CRATE: &str = "mhfe_core";
/// The folder of the library's sources, which holds LIBRARY.
const SOURCES: &str = "src";
const LIBRARY: &str = "src/lib.rs";
const REFERENCE: &str = "docs/API.md";
const TITLE: &str = "mhfe-core API";
const PREFACE: &str = "Every public item of mhfe-core, with its documentation and its declaration \
as the source writes it: the fields, variants and trait items it shows, the items of its inherent \
`impl` blocks and the traits it implements. `cargo xtask public-api --write` writes this file from \
the sources, and `cargo xtask check` refuses it when it differs from them, so it is never edited by \
hand. Links in the documentation are rustdoc's; [docs.rs](https://docs.rs/mhfe-core) shows them \
followed, for the versions on crates.io.";
/// The public enums that may stay exhaustive, by their paths in the crate: the outcomes of the
/// frozen MHFE-PASSWORD-CHECK-1.
const EXHAUSTIVE: &[&str] = &["password_check::Check"];
const NON_EXHAUSTIVE: &str = "#[non_exhaustive]";
/// The attributes that make public items without listing them, or hide public items, refused in
/// any attribute, its continuation lines included, so also under `cfg_attr`.
const REFUSED_ATTRIBUTES: &[&str] = &["macro_export", "doc(hidden)"];
/// The modules a `pub use` may not start from: the check follows a path down from its file only.
const UNREAD_MODULES: &[&str] = &["crate", "self", "super"];
/// The crates whose items a `pub use` may pass on as they are: the protection crate, whose
/// `Secret`, `Isolation` and `write_secret` are `protect`'s, and which the root passes on whole.
const EXTERNAL: &[&str] = &["secret_protection_core"];

/// Writes the reference with `--write`, else checks it against the sources.
pub(crate) fn run(root: &Path, write: bool) -> Result<(), Failure> {
    let mut sources = BTreeMap::new();
    read_sources(root, SOURCES, &mut sources)?;
    let (reference, count) = reference(&sources).map_err(|problems| {
        Failure(format!(
            "{}\n{} problems with the public API.",
            problems.join("\n"),
            problems.len()
        ))
    })?;
    let path = root.join(REFERENCE);
    if write {
        fs::write(&path, &reference)
            .map_err(|error| Failure(format!("{}: {error}", path.display())))?;
        println!("{REFERENCE} now holds the {count} public items.");
        return Ok(());
    }
    let written = read(&path)?;
    match first_difference(&written, &reference) {
        None => {
            println!("{REFERENCE} holds the {count} public items as the sources declare them.");
            Ok(())
        }
        Some(line) => Err(Failure(format!(
            "{REFERENCE} differs from the sources from line {line}: run `cargo xtask public-api \
             --write`."
        ))),
    }
}

/// The number of the first line where `written` and `expected` differ, `None` where they agree.
fn first_difference(written: &str, expected: &str) -> Option<usize> {
    if written == expected {
        return None;
    }
    let mut lines = written.split('\n').zip(expected.split('\n'));
    let same = lines.position(|(written, expected)| written != expected);
    Some(same.unwrap_or_else(|| written.lines().count().min(expected.lines().count())) + 1)
}

/// The reference of the Rust files of src/, by their paths from the root, and its number of
/// public items; or the problems found.
fn reference(sources: &BTreeMap<String, String>) -> Result<(String, usize), Vec<String>> {
    let mut problems = Vec::new();
    for (file, text) in sources {
        for whole in attributes_of(text) {
            for attribute in REFUSED_ATTRIBUTES {
                if whole.contains(attribute) {
                    problems.push(format!("{file}: {attribute} is refused"));
                }
            }
        }
    }
    let mut api = Api { sources, problems };
    let sections = api.sections(LIBRARY, CRATE, &[], Vec::new());
    // The same problem is found again each time a `pub use` is followed through its module.
    let problems = unique(api.problems);
    if !problems.is_empty() {
        return Err(problems);
    }
    let count = sections.iter().map(|section| section.items.len()).sum();
    Ok((render::reference(TITLE, PREFACE, &sections), count))
}

/// The attributes of `text`, each with its continuation lines: from a line that starts with `#`
/// to the line that closes its brackets.
fn attributes_of(text: &str) -> Vec<String> {
    let mut attributes = Vec::new();
    let mut open: Option<(String, usize)> = None;
    for line in text.split('\n').map(str::trim_start) {
        let (mut attribute, depth) = match open.take() {
            Some(pending) => pending,
            None if line.starts_with('#') => (String::new(), 0),
            None => continue,
        };
        attribute.push_str(line);
        let opened = line.matches('[').count();
        let closed = line.matches(']').count();
        match (depth + opened).checked_sub(closed) {
            Some(left) if left > 0 => open = Some((attribute, left)),
            _ => attributes.push(attribute),
        }
    }
    attributes.extend(open.map(|(attribute, _)| attribute));
    attributes
}

/// The reader of the public items: the sources it reads them from, and what it found wrong.
struct Api<'a> {
    sources: &'a BTreeMap<String, String>,
    problems: Vec<String>,
}

impl Api<'_> {
    /// The section of `file`, the module at `path`, then those of its public modules in their
    /// order; `inherited` are the attributes of the modules above, `docs` the documentation above
    /// its declaration.
    fn sections(
        &mut self,
        file: &str,
        path: &str,
        inherited: &[String],
        docs: Vec<String>,
    ) -> Vec<Section> {
        let module = self.module(file);
        let mut section = Section {
            path: path.to_owned(),
            docs: [docs, module.docs].concat(),
            items: Vec::new(),
        };
        let mut below = Vec::new();
        for item in module.items {
            let attributes = [inherited, &item.attributes].concat();
            match item.kind {
                "mod" => {
                    let name = declared_name(&item.rest).to_owned();
                    below.push((module_file(file, &name), name, attributes, item.docs));
                }
                "use" => {
                    for mut public in self.reexported(&item, file) {
                        public.attributes = [inherited, &public.attributes].concat();
                        section.items.push(public);
                    }
                }
                _ => {
                    let name = declared_name(&item.rest).to_owned();
                    let item = Item { attributes, ..item };
                    section.items.push(self.public(item, &name, file));
                }
            }
        }
        for item in &section.items {
            self.check_exhaustive(item, path);
        }
        let mut sections = vec![section];
        for (file, name, attributes, docs) in below {
            let path = format!("{path}::{name}");
            sections.extend(self.sections(&file, &path, &attributes, docs));
        }
        sections
    }

    /// A public enum must be non-exhaustive, but for those of EXHAUSTIVE.
    fn check_exhaustive(&mut self, item: &Public, module: &str) {
        let path = format!("{module}::{}", item.name);
        let exhaustive = path
            .strip_prefix(CRATE)
            .and_then(|in_crate| in_crate.strip_prefix("::"))
            .is_some_and(|in_crate| EXHAUSTIVE.contains(&in_crate));
        let marked = item
            .attributes
            .iter()
            .any(|attribute| attribute == NON_EXHAUSTIVE);
        if item.kind == "enum" && item.external.is_none() && !marked && !exhaustive {
            self.problems
                .push(format!("{path} is a public enum without {NON_EXHAUSTIVE}"));
        }
    }

    /// `item`, defined in `file`, as the module that makes it public names it: with its public
    /// fields, variants or trait items, the items of its inherent `impl` blocks and its traits.
    fn public(&mut self, item: Item, name: &str, file: &str) -> Public {
        let (associated, traits) = self.impls_of(name, file);
        let body = match item.kind {
            "struct" | "union" => struct_body(&item.body),
            "trait" => trait_body(&item.body),
            _ => item.body.clone(),
        };
        Public {
            kind: item.kind,
            name: name.to_owned(),
            attributes: item.attributes,
            docs: item.docs,
            declaration: item.declaration,
            body,
            associated,
            traits,
            external: None,
        }
    }

    /// The public items of the inherent `impl` blocks of the type `name` and the traits of its
    /// other blocks, in `file` and the files of the modules below it.
    fn impls_of(&mut self, name: &str, file: &str) -> (Vec<Associated>, Vec<String>) {
        let folder = format!("{}/", file.strip_suffix(".rs").unwrap_or(file));
        let in_scope = |path: &str| {
            path == file
                || (file == LIBRARY && path.starts_with("src/"))
                || path.starts_with(&folder)
        };
        let files: Vec<String> = self
            .sources
            .keys()
            .filter(|path| in_scope(path))
            .cloned()
            .collect();
        let mut associated = Vec::new();
        let mut traits = Vec::new();
        for path in files {
            for block in self.module(&path).impls {
                if block.type_name() != name {
                    continue;
                }
                if let Some(implemented) = block.trait_name() {
                    traits.push(implemented.to_owned());
                    continue;
                }
                for line in source::unreadable_members(&block.body) {
                    self.problems.push(format!(
                        "{path}: an associated item the check cannot read: {line}"
                    ));
                }
                associated.extend(inherent_items(&block));
            }
        }
        (associated, unique(traits))
    }

    /// The items a `pub use` of `file` re-exports, each with its public name and with the `use`'s
    /// attributes before its own.
    fn reexported(&mut self, item: &Item, file: &str) -> Vec<Public> {
        if let Some((krate, names)) = external(&item.rest) {
            return names
                .into_iter()
                .map(|name| Public {
                    kind: "use",
                    name: name.to_owned(),
                    attributes: item.attributes.clone(),
                    docs: item.docs.clone(),
                    declaration: Vec::new(),
                    body: Vec::new(),
                    associated: Vec::new(),
                    traits: Vec::new(),
                    external: Some(krate.to_owned()),
                })
                .collect();
        }
        let Some((source_file, names)) = exports_of(&item.rest, file) else {
            let problem = format!(
                "{file}: pub use {} is not a form this check reads",
                item.rest
            );
            self.problems.push(problem);
            return Vec::new();
        };
        let mut exported = Vec::new();
        for (source, alias) in names {
            let Some((defined, defined_file)) = self.definition(&source_file, source) else {
                self.problems.push(format!("{file}: {source} is not found"));
                continue;
            };
            let attributes = [item.attributes.as_slice(), &defined.attributes].concat();
            let defined = Item {
                attributes,
                ..defined
            };
            let defined_file = defined_file.unwrap_or_else(|| source_file.clone());
            let mut public = self.public(defined, source, &defined_file);
            alias.clone_into(&mut public.name);
            exported.push(public);
        }
        exported
    }

    /// The item `name` that `file` defines or re-exports, with the file that defines it; a file
    /// of `None` is `file` itself.
    fn definition(&mut self, file: &str, name: &str) -> Option<(Item, Option<String>)> {
        for item in self.module(file).items {
            if item.kind == "use" {
                let Some((source_file, names)) = exports_of(&item.rest, file) else {
                    continue;
                };
                let Some((source, _)) = names.into_iter().find(|(_, alias)| *alias == name) else {
                    continue;
                };
                let (defined, defined_file) = self.definition(&source_file, source)?;
                let attributes = [item.attributes, defined.attributes].concat();
                let found = defined_file.unwrap_or(source_file);
                return Some((
                    Item {
                        attributes,
                        ..defined
                    },
                    Some(found),
                ));
            } else if declared_name(&item.rest) == name {
                return Some((item, None));
            }
        }
        None
    }

    /// The module that `file` holds; a module declared without its file, and a public item of a
    /// form the reader does not know, are reported, never passed over.
    fn module(&mut self, file: &str) -> Module {
        let Some(text) = self.sources.get(file) else {
            self.problems.push(format!("{file}: no such file"));
            return Module::default();
        };
        for line in text.split('\n') {
            if line.starts_with("pub ") && source::public_item(line).is_none() {
                self.problems.push(format!(
                    "{file}: a public item the check cannot read: {line}"
                ));
            }
        }
        source::module(text)
    }
}

/// The public items of an inherent `impl` block, each with the block's header and attributes.
fn inherent_items(block: &Impl) -> Vec<Associated> {
    source::items_of_body(&block.body, |line| source::member_kind(line).is_some())
        .into_iter()
        .map(|mut member| {
            member.attributes = [block.attributes.clone(), member.attributes].concat();
            Associated {
                header: block.header.clone(),
                member,
            }
        })
        .collect()
}

/// A struct's body as the reference shows it: its public fields with their documentation and
/// attributes, and a note where it has private ones.
fn struct_body(body: &[String]) -> Vec<String> {
    let public = source::fields(body, |line| line.starts_with("pub "));
    let all = source::fields(body, |_| true).len();
    let mut lines = Vec::new();
    for field in &public {
        lines.extend(
            field
                .docs
                .iter()
                .map(|doc| format!("    /// {doc}").trim_end().to_owned()),
        );
        lines.extend(
            field
                .attributes
                .iter()
                .map(|attribute| format!("    {attribute}")),
        );
        lines.extend(field.declaration.iter().map(|line| format!("    {line}")));
    }
    if all > public.len() {
        lines.push("    /* private fields */".to_owned());
    }
    lines
}

/// A trait's body as the reference shows it: each item with its documentation and attributes,
/// a provided function's body as `{ … }`.
fn trait_body(body: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    for item in source::items_of_body(body, |_| true) {
        lines.extend(
            item.docs
                .iter()
                .map(|doc| format!("    /// {doc}").trim_end().to_owned()),
        );
        lines.extend(
            item.attributes
                .iter()
                .map(|attribute| format!("    {attribute}")),
        );
        let count = item.declaration.len();
        for (index, line) in item.declaration.iter().enumerate() {
            let provided = index + 1 == count && !line.trim_end().ends_with(';');
            let ending = if provided { " { … }" } else { "" };
            lines.push(format!("    {line}{ending}"));
        }
    }
    lines
}

/// The file of the module `name` that `file` declares (RUST-03: `a.rs` beside `a/`).
fn module_file(file: &str, name: &str) -> String {
    let folder = if file == LIBRARY {
        SOURCES
    } else {
        file.strip_suffix(".rs").unwrap_or(file)
    };
    format!("{folder}/{name}.rs")
}

/// The name an item's line declares: the first identifier after its kind.
fn declared_name(rest: &str) -> &str {
    rest.split(|character: char| !is_word(character))
        .next()
        .unwrap_or_default()
}

/// What a `use` of `file` exports, `a::B;` or `a::{B, C as D};`: the file of its module, then
/// each name with its public name; `None` for another form.
fn exports_of<'a>(rest: &'a str, file: &str) -> Option<(String, Vec<(&'a str, &'a str)>)> {
    let (prefix, names) = use_tree(rest)?;
    let modules: Vec<&str> = prefix.split("::").collect();
    if modules.iter().any(|module| UNREAD_MODULES.contains(module)) {
        return None;
    }
    let source_file = modules
        .iter()
        .fold(file.to_owned(), |file, name| module_file(&file, name));
    Some((source_file, names))
}

/// The crate and the public names of a `pub use` of items of a crate of EXTERNAL,
/// `krate::{A, B as C}` or `krate::A`, or of the crate itself, `krate`, whose name is then the
/// crate's; `None` for any other `use`.
fn external(rest: &str) -> Option<(&str, Vec<&str>)> {
    if let Some(krate) = rest.strip_suffix(';')
        && EXTERNAL.contains(&krate)
    {
        return Some((krate, vec![krate]));
    }
    let (prefix, names) = use_tree(rest)?;
    let krate = prefix.split("::").next()?;
    let names = names.into_iter().map(|(_, alias)| alias).collect();
    EXTERNAL.contains(&krate).then_some((krate, names))
}

/// The module path of a `use` tree, `a::B;` or `a::{B, C as D};`, and each name it takes with
/// its public name; `None` for another form.
fn use_tree(rest: &str) -> Option<(&str, Vec<(&str, &str)>)> {
    let tree = rest.split(';').next().unwrap_or_default().trim();
    let (prefix, names) = braced(tree).or_else(|| plain(tree))?;
    let names = names
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.split_once(" as ").unwrap_or((name, name)))
        .collect();
    Some((prefix, names))
}

/// The module path and the names of `a::b::{C, D as E}`.
fn braced(tree: &str) -> Option<(&str, &str)> {
    let (prefix, names) = tree.strip_suffix('}')?.split_once("::{")?;
    (is_path(prefix) && !names.contains(['{', '}'])).then_some((prefix, names))
}

/// The module path and the name of `a::b::C` or `a::b::C as D`.
fn plain(tree: &str) -> Option<(&str, &str)> {
    let (prefix, name) = tree.rsplit_once("::")?;
    let words: Vec<&str> = name.split(" as ").collect();
    let named = words.len() <= 2
        && words
            .iter()
            .all(|word| !word.is_empty() && word.chars().all(is_word));
    (is_path(prefix) && named).then_some((prefix, name))
}

/// Whether `prefix` is made of identifiers and colons only, as a module path is.
fn is_path(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix
            .chars()
            .all(|character| is_word(character) || character == ':')
}

/// Whether `character` may be part of an identifier as this check reads one, ASCII only.
fn is_word(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// `values` without repeats, in the order they first come.
fn unique<T: PartialEq>(values: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut unique = Vec::new();
    for value in values {
        if !unique.contains(&value) {
            unique.push(value);
        }
    }
    unique
}

/// Every Rust file under `directory`, by its path from the root, with its text.
fn read_sources(
    root: &Path,
    directory: &str,
    sources: &mut BTreeMap<String, String>,
) -> Result<(), Failure> {
    let folder = root.join(directory);
    let entries =
        fs::read_dir(&folder).map_err(|error| Failure(format!("{}: {error}", folder.display())))?;
    for entry in entries {
        let entry = entry?;
        let path = format!("{directory}/{}", entry.file_name().to_string_lossy());
        if entry.file_type()?.is_dir() {
            read_sources(root, &path, sources)?;
        } else if path.ends_with(".rs") {
            sources.insert(path, read(&entry.path())?);
        }
    }
    Ok(())
}

/// The text of the file at `path`.
fn read(path: &Path) -> Result<String, Failure> {
    fs::read_to_string(path).map_err(|error| Failure(format!("{}: {error}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sources of a crate, from pairs of a path and a text.
    fn crate_of(files: &[(&str, &str)]) -> BTreeMap<String, String> {
        files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
            .collect()
    }

    /// A crate with a public module, re-exports through a `use` over several lines, a `const fn`,
    /// methods in a module below the type's, a trait implemented on one line, attributes over
    /// several lines with a comment below them, and a struct with a private field.
    fn sample() -> BTreeMap<String, String> {
        crate_of(&[
            (
                "src/lib.rs",
                "//! The crate.\nmod cipher;\n/// Protection.\npub mod protect;\n#[cfg(unix)]\n\
                 pub use cipher::{\n    Mhfe,\n    Suite as Kind,\n};\n/// Words.\n\
                 pub const fn words() -> usize {\n    24\n}\n",
            ),
            (
                "src/cipher.rs",
                "mod encrypt;\n/// The cipher.\npub struct Mhfe {\n    /// Rounds.\n    \
                 pub rounds: u32,\n    key: u8,\n}\n#[non_exhaustive]\n// The suites.\n\
                 #[derive(\n    Debug,\n)]\n/// A suite.\npub enum Suite {\n    /// Three.\n    \
                 Three,\n}\nimpl std::error::Error for Mhfe {}\n",
            ),
            (
                "src/cipher/encrypt.rs",
                "impl Mhfe {\n    /// Makes one.\n    pub fn new(\n        rounds: u32,\n    \
                 ) -> Self {\n        Self { rounds, key: 0 }\n    }\n\n    fn hidden() {}\n}\n",
            ),
            (
                "src/protect.rs",
                "#[cfg(not(target_arch = \"wasm32\"))]\npub fn write_secret() {}\n",
            ),
        ])
    }

    const SAMPLE_REFERENCE: &str = "\n## Module `mhfe_core`\n\nThe crate.\n\n\
        ### Struct `Mhfe`\n\nThe cipher.\n\n```rust\n#[cfg(unix)]\npub struct Mhfe {\n    \
        /// Rounds.\n    pub rounds: u32,\n    /* private fields */\n}\n```\n\n\
        Implements `std::error::Error`.\n\n#### `Mhfe::new`\n\n```rust\n// impl Mhfe\n\
        pub fn new(\n    rounds: u32,\n) -> Self\n```\n\nMakes one.\n\n\
        ### Enum `Kind`\n\nA suite.\n\n```rust\n#[cfg(unix)]\n#[non_exhaustive]\n\
        #[derive(\n    Debug,\n)]\npub enum Suite {\n    /// Three.\n    Three,\n}\n```\n\n\
        ### Function `words`\n\nWords.\n\n```rust\npub const fn words() -> usize\n```\n\n\
        ## Module `mhfe_core::protect`\n\nProtection.\n\n### Function `write_secret`\n\n\
        ```rust\n#[cfg(not(target_arch = \"wasm32\"))]\npub fn write_secret()\n```\n";

    #[test]
    fn the_reference_shows_each_item_with_its_members_and_count() {
        let (reference, count) = reference(&sample()).unwrap_or_default();
        assert_eq!(count, 4);
        let body = reference
            .split_once(&format!("{PREFACE}\n"))
            .map(|(_, body)| body);
        assert_eq!(body, Some(SAMPLE_REFERENCE));
    }

    /// Items of the protection crate passed on by a `pub use` are named as such, renamed ones by
    /// their new name; another crate's are not a form the check reads.
    #[test]
    fn items_of_an_external_crate_are_named_as_re_exports() {
        let mut sources = sample();
        let protect = format!(
            "{}pub use secret_protection_core::{{Isolation, Secret as Buffer}};\n",
            sources["src/protect.rs"]
        );
        sources.insert("src/protect.rs".to_owned(), protect);
        let (reference, count) = reference(&sources).unwrap_or_default();
        assert_eq!(count, 6);
        assert!(reference.contains(
            "### Re-export `Buffer`\n\n```rust\npub use secret_protection_core::Buffer;\n```\n\n\
             secret-protection-core defines it"
        ));
        let whole = sources["src/protect.rs"].replace("::{Isolation, Secret as Buffer};", ";");
        sources.insert("src/protect.rs".to_owned(), whole);
        let whole_reference = reference_of(&sources).unwrap_or_default();
        assert!(whole_reference.contains(
            "### Re-export `secret_protection_core`\n\n```rust\npub use secret_protection_core;\n```\n"
        ));
        let other = sources["src/protect.rs"].replace("secret_protection_core", "other_crate");
        sources.insert("src/protect.rs".to_owned(), other);
        assert!(reference_of(&sources).is_err());
    }

    /// The reference of `sources` without its count.
    fn reference_of(sources: &BTreeMap<String, String>) -> Result<String, Vec<String>> {
        reference(sources).map(|(reference, _)| reference)
    }

    #[test]
    fn a_file_that_differs_from_the_sources_is_found_at_its_first_other_line() {
        assert_eq!(first_difference("a\nb\nc", "a\nb\nc"), None);
        assert_eq!(first_difference("a\nb\nc", "a\nx\nc"), Some(2));
        assert_eq!(first_difference("a\nb", "a\nb\nc"), Some(3));
    }

    #[test]
    fn macro_export_and_doc_hidden_are_refused_anywhere_in_src() {
        let mut sources = sample();
        sources.insert(
            "src/hidden.rs".to_owned(),
            "#[doc(hidden)]\nfn a() {}\n".to_owned(),
        );
        sources.insert(
            "src/macros.rs".to_owned(),
            "#[cfg_attr(test, macro_export)]\nmacro_rules! a {}\n".to_owned(),
        );
        sources.insert(
            "src/wrapped.rs".to_owned(),
            "#[cfg_attr(\n    all(test, feature = \"x\"),\n    doc(hidden)\n)]\nfn a() {}\n"
                .to_owned(),
        );
        assert_eq!(
            reference_of(&sources),
            Err(vec![
                "src/hidden.rs: doc(hidden) is refused".to_owned(),
                "src/macros.rs: macro_export is refused".to_owned(),
                "src/wrapped.rs: doc(hidden) is refused".to_owned(),
            ])
        );
    }

    #[test]
    fn a_public_item_or_associated_item_of_a_form_it_cannot_read_is_refused() {
        let mut sources = sample();
        let lib = format!("{}pub async fn wait() {{}}\n", sources["src/lib.rs"]);
        sources.insert("src/lib.rs".to_owned(), lib);
        let methods = sources["src/cipher/encrypt.rs"].replace("fn hidden", "pub async fn wait");
        sources.insert("src/cipher/encrypt.rs".to_owned(), methods);
        assert_eq!(
            reference_of(&sources),
            Err(vec![
                "src/lib.rs: a public item the check cannot read: pub async fn wait() {}"
                    .to_owned(),
                "src/cipher/encrypt.rs: an associated item the check cannot read: pub async fn \
                 wait() {}"
                    .to_owned(),
            ])
        );
    }

    #[test]
    fn a_public_enum_without_non_exhaustive_is_refused_but_those_of_exhaustive() {
        let mut sources = sample();
        let cipher = sources["src/cipher.rs"].replace("#[non_exhaustive]\n", "");
        sources.insert("src/cipher.rs".to_owned(), cipher);
        sources.insert(
            "src/password_check.rs".to_owned(),
            "pub enum Check {}\n".to_owned(),
        );
        let lib = format!("pub mod password_check;\n{}", sources["src/lib.rs"]);
        sources.insert("src/lib.rs".to_owned(), lib);
        assert_eq!(
            reference_of(&sources),
            Err(vec![
                "mhfe_core::Kind is a public enum without #[non_exhaustive]".to_owned()
            ])
        );
    }

    #[test]
    fn a_use_from_crate_and_a_name_its_module_lacks_are_refused() {
        let sources = crate_of(&[
            (
                "src/lib.rs",
                "mod cipher;\npub use crate::cipher::Mhfe;\npub use cipher::Gone;\n",
            ),
            ("src/cipher.rs", "pub struct Mhfe;\n"),
        ]);
        assert_eq!(
            reference_of(&sources),
            Err(vec![
                "src/lib.rs: pub use crate::cipher::Mhfe; is not a form this check reads"
                    .to_owned(),
                "src/lib.rs: Gone is not found".to_owned(),
            ])
        );
    }

    #[test]
    fn a_public_module_without_its_file_is_refused() {
        let sources = crate_of(&[("src/lib.rs", "pub mod protect;\n")]);
        assert_eq!(
            reference_of(&sources),
            Err(vec!["src/protect.rs: no such file".to_owned()])
        );
    }
}
