//! Whether the pages of a *Locate* are all that the server has: the one rule for
//! the packages of this repository that have to know it, to take the only object
//! with a name or to say that there is none.

use std::collections::HashSet;

use crate::protocol::Identifier;

/// The pages of a *Locate* so far.
#[derive(Debug, Default)]
pub struct Pages {
    /// What they brought, each once, of the kind it came.
    pub ids: Vec<Identifier>,
    /// The most the server has said there are. It need not say it, and below 0
    /// says nothing.
    pub total: Option<usize>,
    /// The bytes of `ids`.
    pub bytes: usize,
    known: HashSet<Identifier>,
    received: usize,
    /// Whether the last page brought nothing new.
    again: bool,
}

/// What to do after a page.
#[derive(Debug, PartialEq, Eq)]
pub enum After {
    /// To ask for the next one, with these *Offset Items*.
    Ask(i32),
    /// Nothing: they are all.
    Whole,
    /// Nothing: there are more, or it cannot be known. Why.
    Part(String),
}

impl Pages {
    /// Adds the answer to a *Locate*, its identifiers and its *Located Items*.
    /// They are all once as many different ones came as the server says there are,
    /// or once a page comes empty. A page with nothing new proves nothing: it is of
    /// a server that does not look at *Offset Items*, or that gives an object twice,
    /// and has others after it; so one is let pass, and not two together.
    pub fn add(&mut self, ids: Vec<Identifier>, located: Option<i32>) -> After {
        let (before, is_empty) = (self.ids.len(), ids.is_empty());
        self.received += ids.len();
        for id in ids {
            if self.known.insert(id.clone()) {
                self.bytes += id.to_string().len();
                self.ids.push(id);
            }
        }
        self.total = (self.total).max(located.and_then(|of| usize::try_from(of).ok()));
        let count = self.ids.len();
        if self.total.is_some_and(|total| count >= total) {
            return After::Whole;
        }
        let again = std::mem::replace(&mut self.again, count == before);
        match self.total {
            // It may count twice one that it gives twice.
            Some(total) if is_empty && self.received < total => {}
            _ if is_empty => return After::Whole,
            _ if !(again && self.again) => {
                return After::Ask(i32::try_from(self.received).unwrap_or(i32::MAX));
            }
            _ => {}
        }
        After::Part(match self.total {
            Some(total) => format!("the server says it has {total} objects, and gives {count}"),
            None => format!(
                "the server may have more objects than the {count} it gives: asked for the next \
                 ones, it gave the same again"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many come, and whether they are all, of a server that has `ids` and gives
    /// `size` at a time, says it has `total` and looks at *Offset Items* or not; and
    /// how many requests it took.
    fn read(ids: &[&str], size: usize, total: Option<i32>, looks: bool) -> (usize, bool, usize) {
        let (mut pages, mut after, mut asked) = (Pages::default(), 0, 0);
        loop {
            asked += 1;
            let skipped = if looks { after as usize } else { 0 };
            let page = ids.iter().skip(skipped).take(size);
            match pages.add(page.map(|id| Identifier::from(*id)).collect(), total) {
                After::Ask(next) => after = next,
                end => return (pages.ids.len(), end == After::Whole, asked),
            }
        }
    }

    #[test]
    fn all_the_pages_or_it_is_said() {
        let ids = ["a", "b", "c", "d"];
        assert_eq!(read(&ids, 2, Some(4), true), (4, true, 2));
        assert_eq!(read(&ids, 9, Some(4), false), (4, true, 1));
        for says_nothing in [None, Some(-1)] {
            assert_eq!(read(&ids, 2, says_nothing, true), (4, true, 3));
            assert_eq!(read(&ids, 9, says_nothing, false), (4, false, 3));
        }
        assert_eq!(read(&[], 2, None, true), (0, true, 1));
        assert_eq!(read(&[], 2, Some(1), true), (0, false, 1));
        assert_eq!(read(&ids, 2, Some(4), false), (2, false, 3));
        assert_eq!(read(&ids, 2, Some(5), true), (4, false, 3));
    }

    #[test]
    fn one_that_comes_twice_counts_once() {
        let twice = ["a", "a", "b", "b"];
        assert_eq!(read(&twice, 1, None, true), (2, true, 5));
        // Counted twice too, or not.
        assert_eq!(read(&twice, 9, Some(4), true), (2, true, 2));
        assert_eq!(read(&twice, 2, Some(2), true), (2, true, 2));
        assert_eq!(read(&["a", "a"], 2, Some(3), false), (1, false, 3));
    }
}
