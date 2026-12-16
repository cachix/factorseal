//! Android 14 predictive back. The Java UI thread reports one gesture at a time.
//! Progress events can pile up behind a busy frame; the handler keeps only the newest.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]
use super::{EPOCH, Event, post};
use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicI32, Ordering},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Gesture {
    Start { right: bool },
    Progress(f32),
    Cancel,
    Commit,
}

/// Filters platform callbacks into a well formed gesture: one start, progress
/// only while active, then exactly one cancel or commit. A gesture belongs to
/// the vault epoch it started in, so locking mid swipe ends it silently.
#[derive(Default)]
struct Tracker {
    active: Option<u64>,
    progress: f32,
}

impl Tracker {
    fn accept(&mut self, gesture: Gesture, epoch: u64) -> Option<Gesture> {
        if self.active.is_some_and(|started| started != epoch) {
            self.active = None;
        }
        match (self.active, gesture) {
            (_, Gesture::Start { .. }) => {
                self.active = Some(epoch);
                self.progress = 0.;
                Some(gesture)
            }
            (Some(_), Gesture::Progress(value)) => {
                let value = if value.is_finite() {
                    value.clamp(0., 1.)
                } else {
                    self.progress
                };
                (value.to_bits() != self.progress.to_bits()).then(|| {
                    self.progress = value;
                    Gesture::Progress(value)
                })
            }
            (Some(_), Gesture::Cancel | Gesture::Commit) => {
                self.active = None;
                Some(gesture)
            }
            (None, _) => None,
        }
    }
}

static TRACKER: Mutex<Tracker> = Mutex::new(Tracker {
    active: None,
    progress: 0.,
});
// Progress events waiting in the channel. The handler skips all but the newest.
static PENDING: AtomicI32 = AtomicI32::new(0);

/// Posts a gesture event. Returns whether a gesture was live before this
/// call, so a commit that no gesture owns can fall back to [`super::back`].
pub(crate) fn gesture(gesture: Gesture) -> bool {
    let mut tracker = TRACKER.lock().unwrap_or_else(PoisonError::into_inner);
    let epoch = EPOCH.load(Ordering::Acquire);
    let live = tracker.active == Some(epoch);
    if let Some(gesture) = tracker.accept(gesture, epoch) {
        match gesture {
            Gesture::Progress(_) => {
                PENDING.fetch_add(1, Ordering::AcqRel);
            }
            // Locking drops queued events unseen. Start a fresh count per gesture.
            Gesture::Start { .. } => PENDING.store(0, Ordering::Release),
            Gesture::Cancel | Gesture::Commit => {}
        }
        post(Event::Predictive(gesture));
    }
    live
}

/// Drops a progress event when a newer one is already queued behind it.
/// Start, cancel and commit always arrive, in order.
pub(super) fn deliver(gesture: Gesture) -> Option<Gesture> {
    match gesture {
        Gesture::Progress(_) => {
            // A count reset by Start can dip below zero. That only lets an older value through.
            (PENDING.fetch_sub(1, Ordering::AcqRel) <= 1).then_some(gesture)
        }
        other => Some(other),
    }
}

#[cfg(test)]
mod tests {
    use super::Gesture::{Cancel, Commit, Progress};
    use super::{Gesture, Tracker, deliver, gesture};

    fn run(steps: &[(Gesture, u64)]) -> Vec<Option<Gesture>> {
        let mut tracker = Tracker::default();
        steps
            .iter()
            .map(|&(g, epoch)| tracker.accept(g, epoch))
            .collect()
    }

    #[test]
    fn gesture_runs_start_progress_commit() {
        assert_eq!(
            run(&[
                (Gesture::Start { right: false }, 1),
                (Progress(0.2), 1),
                (Progress(0.6), 1),
                (Commit, 1)
            ]),
            [
                Some(Gesture::Start { right: false }),
                Some(Progress(0.2)),
                Some(Progress(0.6)),
                Some(Commit)
            ]
        );
    }

    #[test]
    fn repeated_and_stray_callbacks_are_dropped() {
        assert_eq!(
            run(&[
                (Progress(0.3), 1),
                (Commit, 1),
                (Gesture::Start { right: false }, 1),
                (Progress(0.3), 1),
                (Progress(0.3), 1),
                (Cancel, 1),
                (Cancel, 1),
                (Commit, 1),
            ]),
            [
                None,
                None,
                Some(Gesture::Start { right: false }),
                Some(Progress(0.3)),
                None,
                Some(Cancel),
                None,
                None
            ]
        );
    }

    #[test]
    fn progress_is_clamped_and_finite() {
        assert_eq!(
            run(&[
                (Gesture::Start { right: false }, 1),
                (Progress(2.), 1),
                (Progress(f32::NAN), 1),
                (Progress(-1.), 1)
            ]),
            [
                Some(Gesture::Start { right: false }),
                Some(Progress(1.)),
                None,
                Some(Progress(0.))
            ]
        );
    }

    #[test]
    fn locking_ends_the_gesture() {
        assert_eq!(
            run(&[
                (Gesture::Start { right: false }, 1),
                (Progress(0.5), 2),
                (Commit, 2),
                (Gesture::Start { right: true }, 2),
                (Commit, 2)
            ]),
            [
                Some(Gesture::Start { right: false }),
                None,
                None,
                Some(Gesture::Start { right: true }),
                Some(Commit)
            ]
        );
    }

    #[test]
    fn only_the_newest_queued_progress_is_drawn() {
        gesture(Gesture::Start { right: false });
        gesture(Progress(0.2));
        gesture(Progress(0.4));
        assert_eq!(deliver(Progress(0.2)), None);
        assert_eq!(deliver(Progress(0.4)), Some(Progress(0.4)));
        assert!(gesture(Commit));
        assert!(!gesture(Commit));
        assert_eq!(deliver(Commit), Some(Commit));
    }
}
