// SPDX-License-Identifier: GPL-3.0-or-later
//! `/dev/__properties__/property_info`: the serialized trie that maps a
//! property name to its context and type, in the format of
//! `system/core/property_service/libpropertyinfoserializer` and
//! `libpropertyinfoparser`.
//!
//! All numbers are little-endian `u32`, every allocation is padded to 4
//! bytes and offsets count from the start of the file. The file is a
//! header (`current_version`, `minimum_supported_version`, `size`,
//! `contexts_offset`, `types_offset`, `root_offset`), the sorted context
//! and type string lists (a count, an offset array, then the strings),
//! then the trie. A trie node is (`property_entry`, `num_child_nodes`,
//! `child_nodes`, `num_prefixes`, `prefix_entries`, `num_exact_matches`,
//! `exact_match_entries`) and an entry is (`name_offset`, `namelen`,
//! `context_index`, `type_index`), with `!0` for none.

use std::collections::BTreeSet;

use crate::area::{c_str, u32_at};
use crate::contexts::Entry;

const NONE: u32 = !0;
/// Header size: six words.
const HEADER: usize = 24;

/// What the trie says about one name, before serializing.
#[derive(Default)]
struct Match {
    name: String,
    context: Option<String>,
    kind: Option<String>,
}

#[derive(Default)]
struct Node {
    this: Match,
    prefixes: Vec<Match>,
    exacts: Vec<Match>,
    children: Vec<Node>,
}

impl Node {
    fn child(&mut self, piece: &str) -> &mut Node {
        let at = match self.children.iter().position(|c| c.this.name == piece) {
            Some(at) => at,
            None => {
                self.children.push(Node {
                    this: Match {
                        name: piece.into(),
                        ..Match::default()
                    },
                    ..Node::default()
                });
                self.children.len() - 1
            }
        };
        &mut self.children[at]
    }
}

/// Builds a `property_info` file from `property_contexts` entries.
pub struct Builder {
    root: Node,
    contexts: BTreeSet<String>,
    kinds: BTreeSet<String>,
}

impl Builder {
    /// A trie whose root gives every name `context` and `kind` until an
    /// entry says otherwise. `init` uses `u:object_r:default_prop:s0`
    /// and `string`.
    pub fn new(context: &str, kind: &str) -> Self {
        let mut builder = Builder {
            root: Node::default(),
            contexts: BTreeSet::new(),
            kinds: BTreeSet::new(),
        };
        builder.root.this = builder.matching("root", context, kind);
        builder
    }

    fn matching(&mut self, name: &str, context: &str, kind: &str) -> Match {
        // Like the serializer, keep even an empty type in the list.
        self.contexts.insert(context.into());
        self.kinds.insert(kind.into());
        Match {
            name: name.into(),
            context: Some(context.into()),
            kind: Some(kind.into()),
        }
    }

    /// Adds one entry. A name ending in `.` gives a whole subtree; any
    /// other prefix matches the last piece by its start.
    pub fn add(&mut self, entry: &Entry) -> Result<(), String> {
        let (pieces, subtree) = match entry.name.strip_suffix('.') {
            Some(rest) => (rest, true),
            None => (entry.name.as_str(), false),
        };
        let mut pieces: Vec<&str> = pieces.split('.').collect();
        let last = pieces.pop().unwrap_or_default();
        let found = self.matching(last, &entry.context, &entry.kind);
        let mut node = &mut self.root;
        for piece in pieces {
            node = node.child(piece);
        }
        let duplicate = || format!("duplicate match for '{}'", entry.name);
        if entry.exact {
            if node.exacts.iter().any(|m| m.name == last) {
                return Err(duplicate());
            }
            node.exacts.push(found);
        } else if !subtree {
            if node.prefixes.iter().any(|m| m.name == last) {
                return Err(duplicate());
            }
            node.prefixes.push(found);
        } else {
            let child = node.child(last);
            if child.this.context.is_some() || child.this.kind.is_some() {
                return Err(duplicate());
            }
            child.this = found;
        }
        Ok(())
    }

    /// The finished file.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Arena::default();
        out.alloc(HEADER);
        out.put(0, 1);
        out.put(4, 1);
        let contexts_offset = out.strings(&self.contexts);
        let types_offset = out.strings(&self.kinds);
        let contexts: Vec<&String> = self.contexts.iter().collect();
        let kinds: Vec<&String> = self.kinds.iter().collect();
        let index = |list: &[&String], s: &Option<String>| match s {
            Some(s) if !s.is_empty() => list.binary_search(&s).map_or(NONE, |i| i as u32),
            _ => NONE,
        };
        let mut write_match = |out: &mut Arena, m: &Match| {
            let at = out.alloc(16);
            let name = out.string(&m.name);
            out.put(at, name);
            out.put(at + 4, m.name.len() as u32);
            out.put(at + 8, index(&contexts, &m.context));
            out.put(at + 12, index(&kinds, &m.kind));
            at
        };
        let root = write_node(&mut out, &self.root, &mut write_match);
        let size = out.bytes.len() as u32;
        out.put(8, size);
        out.put(12, contexts_offset);
        out.put(16, types_offset);
        out.put(20, root);
        out.bytes
    }
}

fn write_node(
    out: &mut Arena,
    node: &Node,
    write_match: &mut dyn FnMut(&mut Arena, &Match) -> u32,
) -> u32 {
    let at = out.alloc(28);
    let this = write_match(out, &node.this);
    out.put(at, this);

    let mut prefixes: Vec<&Match> = node.prefixes.iter().collect();
    prefixes.sort_by_key(|m| std::cmp::Reverse(m.name.len()));
    let list = out.alloc(4 * prefixes.len());
    out.put(at + 12, prefixes.len() as u32);
    out.put(at + 16, list);
    for (i, m) in prefixes.iter().enumerate() {
        let entry = write_match(out, m);
        out.put(list + 4 * i as u32, entry);
    }

    let mut exacts: Vec<&Match> = node.exacts.iter().collect();
    exacts.sort_by(|a, b| a.name.cmp(&b.name));
    let list = out.alloc(4 * exacts.len());
    out.put(at + 20, exacts.len() as u32);
    out.put(at + 24, list);
    for (i, m) in exacts.iter().enumerate() {
        let entry = write_match(out, m);
        out.put(list + 4 * i as u32, entry);
    }

    let mut children: Vec<&Node> = node.children.iter().collect();
    children.sort_by(|a, b| a.this.name.cmp(&b.this.name));
    let list = out.alloc(4 * children.len());
    out.put(at + 4, children.len() as u32);
    out.put(at + 8, list);
    for (i, child) in children.iter().enumerate() {
        let child = write_node(out, child, write_match);
        out.put(list + 4 * i as u32, child);
    }
    at
}

#[derive(Default)]
struct Arena {
    bytes: Vec<u8>,
}

impl Arena {
    fn alloc(&mut self, size: usize) -> u32 {
        let at = self.bytes.len();
        self.bytes.resize(at + size.next_multiple_of(4), 0);
        at as u32
    }

    fn put(&mut self, at: u32, value: u32) {
        let at = at as usize;
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn string(&mut self, s: &str) -> u32 {
        let at = self.alloc(s.len() + 1);
        let start = at as usize;
        self.bytes[start..start + s.len()].copy_from_slice(s.as_bytes());
        at
    }

    fn strings(&mut self, set: &BTreeSet<String>) -> u32 {
        let start = self.alloc(4);
        self.put(start, set.len() as u32);
        let list = self.alloc(4 * set.len());
        for (i, s) in set.iter().enumerate() {
            let at = self.string(s);
            self.put(list + 4 * i as u32, at);
        }
        start
    }
}

/// A `property_info` file, read the way bionic reads it. Every read is
/// bounds-checked, so a damaged file answers `None`, never panics.
#[derive(Clone, Copy)]
pub struct Info<'a> {
    bytes: &'a [u8],
}

impl<'a> Info<'a> {
    /// Accepts a file whose header bionic would accept.
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let info = Info { bytes };
        let ok =
            bytes.len() >= HEADER && info.word(4)? <= 1 && info.word(8)? as usize == bytes.len();
        ok.then_some(info)
    }

    fn word(&self, at: u32) -> Option<u32> {
        u32_at(self.bytes, at as usize)
    }

    fn str(&self, at: u32) -> Option<&'a str> {
        std::str::from_utf8(c_str(self.bytes.get(at as usize..)?)?).ok()
    }

    fn list(&self, offset_field: u32, i: u32) -> Option<&'a str> {
        let start = self.word(offset_field)?;
        if i >= self.word(start)? {
            return None;
        }
        self.str(self.word(start + 4 + 4 * i)?)
    }

    /// Every context, in index order; each has an area file of that name.
    pub fn contexts(&self) -> Vec<&'a str> {
        let count = self.word(12).and_then(|at| self.word(at)).unwrap_or(0);
        (0..count).filter_map(|i| self.list(12, i)).collect()
    }

    /// The context index and type index for `name` (`None` for none).
    pub fn lookup(&self, name: &str) -> Option<(Option<u32>, Option<u32>)> {
        let mut found = (NONE, NONE);
        let mut node = self.word(20)?;
        let mut rest = name;
        loop {
            let this = self.word(node)?;
            take(&mut found, (self.word(this + 8)?, self.word(this + 12)?));
            self.prefix(node, rest, &mut found)?;
            let Some((piece, after)) = rest.split_once('.') else {
                break;
            };
            match self.child(node, piece)? {
                Some(child) => {
                    node = child;
                    rest = after;
                }
                None => break,
            }
        }
        let exacts = self.word(node + 24)?;
        for i in 0..self.word(node + 20)? {
            let entry = self.word(exacts + 4 * i)?;
            if self.str(self.word(entry)?)? == rest {
                let (context, kind) = (self.word(entry + 8)?, self.word(entry + 12)?);
                let pick = |own: u32, inherited: u32| if own != NONE { own } else { inherited };
                return Some(some_pair((pick(context, found.0), pick(kind, found.1))));
            }
        }
        self.prefix(node, rest, &mut found)?;
        Some(some_pair(found))
    }

    /// Applies the first (longest) prefix entry of `node` that starts `rest`.
    fn prefix(&self, node: u32, rest: &str, found: &mut (u32, u32)) -> Option<()> {
        let list = self.word(node + 16)?;
        for i in 0..self.word(node + 12)? {
            let entry = self.word(list + 4 * i)?;
            let name = self.str(self.word(entry)?)?;
            if rest.starts_with(name) {
                take(found, (self.word(entry + 8)?, self.word(entry + 12)?));
                break;
            }
        }
        Some(())
    }

    /// Binary search of `node`'s children for one named `piece`.
    fn child(&self, node: u32, piece: &str) -> Option<Option<u32>> {
        let list = self.word(node + 8)?;
        let (mut low, mut high) = (0, self.word(node + 4)?);
        while low < high {
            let mid = (low + high) / 2;
            let child = self.word(list + 4 * mid)?;
            let name = self.str(self.word(self.word(child)?)?)?;
            match name.cmp(piece) {
                std::cmp::Ordering::Equal => return Some(Some(child)),
                std::cmp::Ordering::Less => low = mid + 1,
                std::cmp::Ordering::Greater => high = mid,
            }
        }
        Some(None)
    }

    /// The context `name` belongs to.
    pub fn context(&self, name: &str) -> Option<&'a str> {
        let (context, _) = self.lookup(name)?;
        self.list(12, context?)
    }

    /// The type `name` has.
    pub fn kind(&self, name: &str) -> Option<&'a str> {
        let (_, kind) = self.lookup(name)?;
        self.list(16, kind?)
    }
}

fn take(found: &mut (u32, u32), (context, kind): (u32, u32)) {
    if context != NONE {
        found.0 = context;
    }
    if kind != NONE {
        found.1 = kind;
    }
}

fn some_pair((a, b): (u32, u32)) -> (Option<u32>, Option<u32>) {
    let some = |v| (v != NONE).then_some(v);
    (some(a), some(b))
}

#[cfg(test)]
mod tests;
