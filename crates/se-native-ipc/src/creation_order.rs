//! Whether a process could have created another, for proving that a recorded
//! creator PID was not reused. Windows creation times are wall-clock readings,
//! so a clock step between two launches can reverse them; the kernel's
//! creation sequence number cannot go backward within one boot.

/// One process's place in this boot's creation order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationOrder {
    pub filetime: u64,
    /// The kernel's creation sequence number, where this Windows reports one.
    pub sequence: Option<u64>,
}

impl CreationOrder {
    /// False proves this process is younger than `child`: not its creator, but
    /// a later process on a reused PID. The wall clock decides only when the
    /// kernel numbers are unavailable; alone it is not proof across a step.
    pub fn precedes(self, child: Self) -> bool {
        match (self.sequence, child.sequence) {
            (Some(own), Some(child)) => own <= child,
            _ => self.filetime <= child.filetime,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(filetime: u64, sequence: impl Into<Option<u64>>) -> CreationOrder {
        let sequence = sequence.into();
        CreationOrder { filetime, sequence }
    }

    #[test]
    fn a_clock_step_between_launches_neither_breaks_nor_forges_ancestry() {
        // The clock stepped back after the parent started.
        assert!(at(900, 7).precedes(at(500, 8)));
        // It stepped back before a younger process reused the parent's PID.
        assert!(!at(300, 9).precedes(at(500, 8)));
        assert!(at(500, 7).precedes(at(900, 8)));
        assert!(!at(900, 9).precedes(at(500, 8)));
    }

    #[test]
    fn without_both_kernel_numbers_the_wall_clock_decides() {
        for (own, child) in [(None, None), (Some(1), None), (None, Some(9))] {
            assert!(at(500, own).precedes(at(500, child)));
            assert!(!at(501, own).precedes(at(500, child)));
        }
    }
}
