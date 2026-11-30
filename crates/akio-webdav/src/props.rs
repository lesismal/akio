//! Dead properties (RFC 4918 section 4): the ones `PROPPATCH` sets, kept in memory by path.
//! `COPY` copies them, `MOVE` moves them and `DELETE` drops them along with their resources.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use crate::path::DavPath;
use crate::xml::{Element, Name};

#[derive(Debug, Default)]
pub(crate) struct PropStore {
    map: Mutex<BTreeMap<DavPath, Vec<Element>>>,
}

/// One instruction of a `PROPPATCH`.
#[derive(Debug)]
pub(crate) enum Patch {
    Set(Element),
    Remove(Name),
}

impl PropStore {
    fn map(&self) -> MutexGuard<'_, BTreeMap<DavPath, Vec<Element>>> {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn get(&self, path: &DavPath) -> Vec<Element> {
        self.map().get(path).cloned().unwrap_or_default()
    }

    /// Applies the instructions in order, all of them.
    pub(crate) fn patch(&self, path: &DavPath, ops: Vec<Patch>) {
        let mut m = self.map();
        let props = m.entry(path.clone()).or_default();
        for op in ops {
            match op {
                Patch::Set(el) => {
                    if let Some(p) = props.iter_mut().find(|p| p.name == el.name) {
                        *p = el;
                    } else {
                        props.push(el);
                    }
                }
                Patch::Remove(n) => props.retain(|p| p.name != n),
            }
        }
        if props.is_empty() {
            m.remove(path);
        }
    }

    fn under(m: &BTreeMap<DavPath, Vec<Element>>, path: &DavPath) -> Vec<DavPath> {
        m.range(path.clone()..)
            .map(|(k, _)| k)
            .filter(|k| path.contains(k))
            .cloned()
            .collect()
    }

    pub(crate) fn remove_tree(&self, path: &DavPath) {
        let mut m = self.map();
        for k in Self::under(&m, path) {
            m.remove(&k);
        }
    }

    /// Copies `from`'s properties (and, with `deep`, those of everything below it) to `to`.
    pub(crate) fn copy_tree(&self, from: &DavPath, to: &DavPath, deep: bool) {
        let mut m = self.map();
        let keys = if deep {
            Self::under(&m, from)
        } else {
            m.contains_key(from)
                .then(|| from.clone())
                .into_iter()
                .collect()
        };
        for k in keys {
            if let (Some(v), Some(nk)) = (m.get(&k).cloned(), from.rebase(&k, to)) {
                m.insert(nk, v);
            }
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<(DavPath, Vec<Element>)> {
        self.map()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub(crate) fn restore(&self, saved: Vec<(DavPath, Vec<Element>)>) {
        let mut m = self.map();
        for (k, v) in saved {
            m.insert(k, v);
        }
    }

    pub(crate) fn move_tree(&self, from: &DavPath, to: &DavPath) {
        let mut m = self.map();
        for k in Self::under(&m, from) {
            if let (Some(v), Some(nk)) = (m.remove(&k), from.rebase(&k, to)) {
                m.insert(nk, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DavPath {
        DavPath::parse(s, "").unwrap()
    }

    fn el(local: &str, text: &str) -> Element {
        let mut e = Element::new(Name::new("urn:t", local));
        e.children.push(crate::xml::Node::Text(text.to_owned()));
        e
    }

    #[test]
    fn patch_copy_move_remove() {
        let s = PropStore::default();
        s.patch(
            &p("/a"),
            vec![Patch::Set(el("x", "1")), Patch::Set(el("y", "2"))],
        );
        s.patch(&p("/a/b"), vec![Patch::Set(el("z", "3"))]);
        s.patch(&p("/ab"), vec![Patch::Set(el("w", "4"))]);
        s.patch(
            &p("/a"),
            vec![
                Patch::Set(el("x", "5")),
                Patch::Remove(Name::new("urn:t", "y")),
            ],
        );
        assert_eq!(s.get(&p("/a")), vec![el("x", "5")]);
        s.copy_tree(&p("/a"), &p("/c"), false);
        assert_eq!(s.get(&p("/c")), vec![el("x", "5")]);
        assert!(s.get(&p("/c/b")).is_empty());
        s.copy_tree(&p("/a"), &p("/d"), true);
        assert_eq!(s.get(&p("/d/b")), vec![el("z", "3")]);
        s.move_tree(&p("/a"), &p("/e"));
        assert!(s.get(&p("/a")).is_empty());
        assert_eq!(s.get(&p("/e/b")), vec![el("z", "3")]);
        assert_eq!(s.get(&p("/ab")), vec![el("w", "4")]);
        s.remove_tree(&p("/e"));
        assert!(s.get(&p("/e")).is_empty() && s.get(&p("/e/b")).is_empty());
        s.patch(&p("/c"), vec![Patch::Remove(Name::new("urn:t", "x"))]);
        assert!(s.map().get(&p("/c")).is_none());
    }
}
