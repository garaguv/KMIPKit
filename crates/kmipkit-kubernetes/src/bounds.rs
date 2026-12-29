//! What one namespace may take of a program that serves them all. Each names
//! a KMS of its own, which may be slow, or give more than anybody needs: it
//! costs its namespace, and no other.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How much a look at a KMS may take. Whoever runs the program says it, in the
/// environment of the program, and no resource of a namespace can.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bounds {
    /// `KMIPKIT_LOOK_SECONDS`: the longest a look may take. After it nothing
    /// more is asked of the KMS.
    pub time: Duration,
    /// `KMIPKIT_LOOK_BYTES`: the most bytes the objects a look brings may
    /// have, all together. One answer of the KMS may have twice as many.
    pub bytes: usize,
    /// `KMIPKIT_LOOKS`: how many looks there may be at once: of each kind of
    /// resource in the operator, and of volumes in the provider.
    pub looks: usize,
    /// `KMIPKIT_LOOKS_PER_NAMESPACE`: how many of those may be of one
    /// namespace.
    pub looks_per_namespace: usize,
}

impl Default for Bounds {
    /// The bytes are what a Secret of Kubernetes holds; the looks, what fits in
    /// the memory that the manifests give.
    fn default() -> Bounds {
        Bounds {
            time: Duration::from_secs(120),
            bytes: 1024 * 1024,
            looks: 8,
            looks_per_namespace: 2,
        }
    }
}

impl Bounds {
    /// Those that `variable` says, which gives the value of a variable of the
    /// environment, and the default of the others.
    pub fn read(variable: impl Fn(&str) -> Option<String>) -> Result<Bounds, String> {
        let number = |name: &str| {
            let read = |text: String| match text.parse::<u32>() {
                Ok(number) if number > 0 => Ok(number),
                _ => Err(format!("{name}: {text:?} is not a number from 1 on")),
            };
            variable(name).map(read).transpose()
        };
        let count = |name: &str, default: usize| {
            number(name).map(|number| number.map_or(default, |number| number as usize))
        };
        let default = Bounds::default();
        Ok(Bounds {
            time: number("KMIPKIT_LOOK_SECONDS")?
                .map_or(default.time, |seconds| Duration::from_secs(seconds.into())),
            bytes: count("KMIPKIT_LOOK_BYTES", default.bytes)?,
            looks: count("KMIPKIT_LOOKS", default.looks)?,
            looks_per_namespace: count("KMIPKIT_LOOKS_PER_NAMESPACE", default.looks_per_namespace)?,
        })
    }
}

/// Who may look at a KMS now: some at once, and fewer of one namespace, in the
/// order they came.
pub struct Turns {
    all: Arc<Semaphore>,
    each: Mutex<BTreeMap<String, Arc<Semaphore>>>,
    per_namespace: usize,
}

/// The turn of one look, until it is dropped.
#[derive(Debug)]
pub struct Turn {
    _own: OwnedSemaphorePermit,
    _all: OwnedSemaphorePermit,
}

impl Turns {
    /// As many as `bounds` says.
    pub fn new(bounds: &Bounds) -> Turns {
        Turns {
            all: Arc::new(Semaphore::new(bounds.looks)),
            each: Mutex::default(),
            per_namespace: bounds.looks_per_namespace,
        }
    }

    /// Waits for a turn of `namespace`. `None` if `most` of that namespace wait
    /// already, or after [`end`](Turns::end).
    pub async fn take(&self, namespace: &str, most: usize) -> Option<Turn> {
        let own = {
            let mut each = self.each.lock().unwrap_or_else(PoisonError::into_inner);
            // One that only this map has is of a namespace that has no turn and
            // waits for none.
            each.retain(|_, own| Arc::strong_count(own) > 1);
            let own = each
                .entry(namespace.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(self.per_namespace)));
            let others = Arc::strong_count(own) - 1;
            if others >= self.per_namespace.saturating_add(most) {
                return None;
            }
            Arc::clone(own)
        };
        // Its own first: what waits for that takes nothing from the others.
        let own = own.acquire_owned().await.ok()?;
        let all = Arc::clone(&self.all).acquire_owned().await.ok()?;
        Some(Turn {
            _own: own,
            _all: all,
        })
    }

    /// Gives no more turns, to those that wait neither: the program ends.
    pub fn end(&self) {
        self.all.close();
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;

    use super::*;

    #[test]
    fn the_environment_says_them() {
        let read = |name: &'static str, value: &'static str| {
            Bounds::read(move |asked| (asked == name).then(|| value.to_string()))
        };
        assert_eq!(Bounds::read(|_| None), Ok(Bounds::default()));
        let longer = read("KMIPKIT_LOOK_SECONDS", "600").unwrap();
        assert_eq!(longer.time, Duration::from_secs(600));
        assert_eq!(read("KMIPKIT_LOOK_BYTES", "7").unwrap().bytes, 7);
        assert_eq!(read("KMIPKIT_LOOKS", "7").unwrap().looks, 7);
        let own = read("KMIPKIT_LOOKS_PER_NAMESPACE", "7").unwrap();
        assert_eq!(own.looks_per_namespace, 7);
        for wrong in ["0", "-1", "", "2 minutes", "99999999999"] {
            let said = read("KMIPKIT_LOOK_SECONDS", wrong).unwrap_err();
            assert!(said.contains("KMIPKIT_LOOK_SECONDS"), "{said}");
        }
    }

    #[tokio::test]
    async fn a_namespace_waits_for_itself_and_not_for_another() {
        let turns = Turns::new(&Bounds {
            looks: 3,
            looks_per_namespace: 2,
            ..Bounds::default()
        });
        let now = Duration::from_millis(20);
        let first = turns.take("slow", 1).await.unwrap();
        let _second = turns.take("slow", 1).await.unwrap();
        // The third of that namespace waits, and the fourth is not let to.
        let mut third = pin!(turns.take("slow", 1));
        assert!(tokio::time::timeout(now, &mut third).await.is_err());
        assert!(turns.take("slow", 1).await.is_none());
        let other = turns.take("other", 0).await.unwrap();
        // There are three at once in all.
        let mut fourth = pin!(turns.take("another", 0));
        assert!(tokio::time::timeout(now, &mut fourth).await.is_err());
        drop(other);
        assert!(fourth.await.is_some());
        drop(first);
        let third = third.await.unwrap();

        // The end is said to those that wait, too.
        let mut last = pin!(turns.take("slow", 1));
        assert!(tokio::time::timeout(now, &mut last).await.is_err());
        turns.end();
        drop(third);
        assert!(last.await.is_none());
        // A namespace that has no turn and waits for none is forgotten.
        assert!(turns.take("one", 0).await.is_none());
        let known: Vec<String> = turns.each.lock().unwrap().keys().cloned().collect();
        assert_eq!(known, ["one", "slow"]);
    }
}
