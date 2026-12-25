//! When a serving core may poll for a moment before it sleeps (`monoio::hold_park_spin`).
use std::cell::Cell;
use std::marker::PhantomData;

/// With more connections there is usually other work than one client's next request, and
/// polling costs small files over HTTP/2 4% of their throughput.
const FEW: usize = 2;

thread_local! {
    static CONNECTIONS: Cell<usize> = const { Cell::new(0) };
    static PHP_RUNS: Cell<bool> = const { Cell::new(false) };
}

fn held() -> bool {
    PHP_RUNS.get() || CONNECTIONS.get() > FEW
}

/// The PHP worker a core waits for may need its CPU.
pub(crate) fn php_runs(runs: bool) {
    PHP_RUNS.set(runs);
    monoio::hold_park_spin(held());
}

/// A connection this core serves. Not `Send`: the count is the thread's.
pub(crate) struct Served(PhantomData<*const ()>);

impl Served {
    pub(crate) fn here() -> Self {
        CONNECTIONS.set(CONNECTIONS.get() + 1);
        monoio::hold_park_spin(held());
        Self(PhantomData)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        CONNECTIONS.set(CONNECTIONS.get() - 1);
        monoio::hold_park_spin(held());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_core_with_few_connections_and_no_php_polls() {
        let mut served: Vec<_> = (0..FEW).map(|_| Served::here()).collect();
        assert!(!held());
        php_runs(true);
        assert!(held());
        php_runs(false);
        served.push(Served::here());
        assert!(held());
        served.pop();
        assert!(!held());
        served.clear();
        assert_eq!(CONNECTIONS.get(), 0);
    }
}
