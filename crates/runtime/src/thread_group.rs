// SPDX-License-Identifier: GPL-3.0-or-later
//! A clone reserves membership before pthread_create. The process lock
//! protects both halves of the transition from reserved to registered.
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct ThreadGroup {
    pub live: HashMap<i32, usize>,
    pub starting: usize,
}

impl ThreadGroup {
    pub fn reserve(&mut self) {
        self.starting += 1;
    }
    pub fn cancel(&mut self) {
        self.starting -= 1;
    }
    pub fn finish_start(&mut self, tid: i32, task: usize) {
        self.live.insert(tid, task);
        self.starting -= 1;
    }

    pub fn leave(&mut self, tid: i32) -> bool {
        self.live.remove(&tid).is_some() && self.live.is_empty() && self.starting == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_exit_waits_for_registered_child_and_failed_start_rolls_back() {
        let mut group = ThreadGroup::default();
        group.live.insert(1, 1);
        group.reserve();
        // Pause the child before install, then let its creator exit.
        assert!(!group.leave(1));
        group.finish_start(2, 2);
        assert_eq!(group.starting, 0);
        assert!(group.leave(2));
        assert!(!group.leave(2));

        group.live.insert(3, 3);
        group.reserve();
        group.cancel();
        assert!(group.leave(3));
    }
}
