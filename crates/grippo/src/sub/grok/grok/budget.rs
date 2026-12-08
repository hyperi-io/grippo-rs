// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/budget.rs
// Purpose:   The one budget type the plan's build work is spent through
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

/// Units of work left. Work spends them before it runs, so a spend past what
/// is left fails and the work isn't done.
pub(super) struct Budget(usize);

impl Budget {
    pub(super) const fn new(units: usize) -> Self {
        Self(units)
    }

    pub(super) const fn left(&self) -> usize {
        self.0
    }

    /// Takes `units` off, or takes nothing and says so.
    pub(super) const fn spend(&mut self, units: usize) -> bool {
        match self.0.checked_sub(units) {
            Some(left) => {
                self.0 = left;
                true
            }
            None => false,
        }
    }

    /// Splits off up to `units` for work that runs out on its own. The grant
    /// comes off this budget now, so what it spends can't pass what was left.
    pub(super) const fn grant(&mut self, units: usize) -> Self {
        let n = if units < self.0 { units } else { self.0 };
        self.0 -= n;
        Self(n)
    }

    /// Takes back what a grant didn't spend.
    pub(super) const fn refund(&mut self, rest: &Self) {
        self.0 += rest.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spend_past_what_is_left_takes_nothing() {
        let mut b = Budget::new(10);
        assert!(b.spend(4));
        assert!(!b.spend(7));
        assert_eq!(b.left(), 6);
        assert!(b.spend(6));
        assert!(!b.spend(1));
        assert_eq!(b.left(), 0);
    }

    #[test]
    fn a_grant_is_capped_at_what_is_left_and_comes_off_it() {
        let mut plan = Budget::new(100);
        let mut a = plan.grant(70);
        let b = plan.grant(70);
        assert_eq!((a.left(), b.left(), plan.left()), (70, 30, 0));
        assert!(a.spend(20));
        plan.refund(&a);
        plan.refund(&b);
        assert_eq!(plan.left(), 80);
    }
}
