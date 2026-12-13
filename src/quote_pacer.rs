//! Paces SNP quote generation: at most one quote in flight and one quote
//! start per `interval`. Waiters queue on a `Notify` plus a pacing sleep;
//! nothing runs in the background.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

pub const QUOTE_INTERVAL: Duration = Duration::from_millis(100);
pub const QUOTE_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteKind {
    Attestation,
    ProofV1,
    Batch,
}

impl QuoteKind {
    fn slot(self) -> usize {
        match self {
            QuoteKind::Attestation => 0,
            QuoteKind::ProofV1 => 1,
            QuoteKind::Batch => 2,
        }
    }
}

/// One granted quote turn; dropping it ends the in-flight quote.
pub struct QuoteTurn<'a> {
    pacer: &'a QuotePacer,
}

impl Drop for QuoteTurn<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.pacer.state();
            state.inflight = false;
        }
        self.pacer.notify.notify_waiters();
    }
}

/// Fair quote-turn scheduler; `Default` paces at [`QUOTE_INTERVAL`].
pub struct QuotePacer {
    state: Mutex<PacerState>,
    notify: Notify,
}

struct PacerState {
    interval: Duration,
    inflight: bool,
    last_start: Option<Instant>,
    last_batch: bool,
    tickets: [VecDeque<u64>; 3],
    next_id: u64,
}

/// Removes the ticket from its queue and wakes waiters when the turn future
/// ends, including on grant where the id is already popped.
struct TicketGuard<'a> {
    pacer: &'a QuotePacer,
    kind: QuoteKind,
    id: u64,
}

impl Drop for TicketGuard<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.pacer.state();
            state.tickets[self.kind.slot()].retain(|t| *t != self.id);
        }
        self.pacer.notify.notify_waiters();
    }
}

impl QuotePacer {
    pub fn new(interval: Duration) -> Self {
        Self {
            state: Mutex::new(PacerState {
                interval,
                inflight: false,
                last_start: None,
                last_batch: false,
                tickets: std::array::from_fn(|_| VecDeque::new()),
                next_id: 0,
            }),
            notify: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, PacerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn enqueue(&self, kind: QuoteKind) -> TicketGuard<'_> {
        let mut state = self.state();
        let id = state.next_id;
        state.next_id += 1;
        state.tickets[kind.slot()].push_back(id);
        TicketGuard {
            pacer: self,
            kind,
            id,
        }
    }

    /// `Ok(())` when this ticket starts the next quote; `Err(Some(at))` when
    /// pacing blocks every grant until `at`, `Err(None)` until a notification.
    fn try_start(&self, ticket: &TicketGuard<'_>) -> Result<(), Option<Instant>> {
        let mut state = self.state();
        if state.inflight {
            return Err(None);
        }
        let now = Instant::now();
        if let Some(at) = state.last_start.map(|s| s + state.interval) {
            if now < at {
                return Err(Some(at));
            }
        }
        // Fair head: batch and single-quote waiters alternate, attestation
        // before proof_v1 among singles, FIFO within each kind.
        let order: [usize; 3] = if state.last_batch {
            [0, 1, 2]
        } else {
            [2, 0, 1]
        };
        for slot in order {
            if let Some(&head) = state.tickets[slot].front() {
                if head != ticket.id {
                    return Err(None);
                }
                state.tickets[slot].pop_front();
                state.inflight = true;
                state.last_start = Some(now);
                state.last_batch = ticket.kind == QuoteKind::Batch;
                return Ok(());
            }
        }
        Err(None)
    }

    /// Waits up to `wait` for this caller's quote turn; `None` when it did not come in time.
    pub async fn turn(&self, kind: QuoteKind, wait: Duration) -> Option<QuoteTurn<'_>> {
        let deadline = Instant::now() + wait;
        let ticket = self.enqueue(kind);
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register wake interest before checking state so a wake in
            // between is not lost.
            notified.as_mut().enable();
            let wake_at = match self.try_start(&ticket) {
                Ok(()) => return Some(QuoteTurn { pacer: self }),
                Err(eligible_at) => eligible_at.map_or(deadline, |at| at.min(deadline)),
            };
            if Instant::now() >= deadline {
                return None;
            }
            tokio::select! {
                _ = &mut notified => {},
                _ = tokio::time::sleep_until(wake_at) => {},
            }
        }
    }
}

impl Default for QuotePacer {
    fn default() -> Self {
        Self::new(QUOTE_INTERVAL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::task::JoinHandle;
    use tokio::time::Instant;

    type Done = Arc<Mutex<Vec<(usize, QuoteKind, Instant)>>>;

    fn spawn_waiter(
        pacer: &Arc<QuotePacer>,
        kind: QuoteKind,
        wait: Duration,
        done: Done,
        idx: usize,
    ) -> JoinHandle<()> {
        let pacer = pacer.clone();
        tokio::spawn(async move {
            let turn = pacer.turn(kind, wait).await;
            if turn.is_some() {
                done.lock().unwrap().push((idx, kind, Instant::now()));
            }
        })
    }

    async fn join_all(handles: impl IntoIterator<Item = JoinHandle<()>>) {
        for h in handles {
            tokio::time::timeout(Duration::from_secs(30), h)
                .await
                .expect("waiter hung")
                .expect("waiter panicked");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_turn_is_immediate_and_idle_bypass() {
        let pacer = Arc::new(QuotePacer::default());
        let start = Instant::now();

        let first = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(first.is_some());
        assert_eq!(Instant::now(), start);
        drop(first);

        // Nothing in flight and interval already satisfied: granted at once.
        tokio::time::sleep(QUOTE_INTERVAL).await;
        let second = pacer.turn(QuoteKind::Attestation, QUOTE_WAIT).await;
        assert!(second.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn pacing_blocks_until_interval_after_start() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        let h = spawn_waiter(&pacer, QuoteKind::Batch, QUOTE_WAIT, done, 0);
        tokio::task::yield_now().await;
        assert!(!h.is_finished());

        drop(held);
        // Still inside the interval measured from the previous start.
        tokio::task::yield_now().await;
        assert!(!h.is_finished());

        tokio::time::sleep(QUOTE_INTERVAL).await;
        tokio::task::yield_now().await;
        assert!(h.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn one_quote_in_flight_at_a_time() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        let h1 = spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 0);
        tokio::task::yield_now().await;
        assert!(!h1.is_finished());

        // Held well past the interval: still no second quote.
        tokio::time::sleep(QUOTE_INTERVAL * 3).await;
        tokio::task::yield_now().await;
        assert!(!h1.is_finished());
        assert!(done.lock().unwrap().is_empty());

        drop(held);
        join_all([h1]).await;
        let done = done.lock().unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].0, 0);
        assert_eq!(done[0].1, QuoteKind::ProofV1);
    }

    #[tokio::test(start_paused = true)]
    async fn waiter_times_out_then_next_is_granted() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        let timed_out = pacer
            .turn(QuoteKind::Attestation, Duration::from_millis(10))
            .await;
        assert!(timed_out.is_none());

        let h2 = spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 0);
        tokio::task::yield_now().await;
        assert!(!h2.is_finished());

        drop(held);
        join_all([h2]).await;
        let done = done.lock().unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].0, 0);
        assert_eq!(done[0].1, QuoteKind::ProofV1);
    }

    #[tokio::test(start_paused = true)]
    async fn burst_is_spaced_by_interval() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for i in 0..30 {
            handles.push(spawn_waiter(
                &pacer,
                QuoteKind::ProofV1,
                QUOTE_WAIT,
                done.clone(),
                i,
            ));
        }
        join_all(handles).await;
        let done = done.lock().unwrap();
        assert_eq!(done.len(), 30);
        // Same kind: grants come out in arrival order.
        for (i, d) in done.iter().enumerate() {
            assert_eq!(d.0, i);
        }
        for w in done.windows(2) {
            assert!(w[1].2 - w[0].2 >= QUOTE_INTERVAL);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn batch_and_singles_alternate() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Attestation, QUOTE_WAIT).await;
        assert!(held.is_some());

        let singles = [
            spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 0),
            spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 1),
            spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 2),
        ];
        let batches = [
            spawn_waiter(&pacer, QuoteKind::Batch, QUOTE_WAIT, done.clone(), 3),
            spawn_waiter(&pacer, QuoteKind::Batch, QUOTE_WAIT, done.clone(), 4),
        ];
        tokio::task::yield_now().await;

        drop(held);
        join_all(singles.into_iter().chain(batches)).await;
        // The held turn was a single, so batch goes first, then they alternate.
        let kinds: Vec<QuoteKind> = done.lock().unwrap().iter().map(|d| d.1).collect();
        assert_eq!(
            kinds,
            vec![
                QuoteKind::Batch,
                QuoteKind::ProofV1,
                QuoteKind::Batch,
                QuoteKind::ProofV1,
                QuoteKind::ProofV1
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn attestation_outranks_proof_v1_fifo_within_kind() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        // ProofV1 waiters queue first, attestation waiters after.
        let handles = [
            spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 0),
            spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 1),
            spawn_waiter(&pacer, QuoteKind::Attestation, QUOTE_WAIT, done.clone(), 2),
            spawn_waiter(&pacer, QuoteKind::Attestation, QUOTE_WAIT, done.clone(), 3),
            spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 4),
        ];
        tokio::task::yield_now().await;

        drop(held);
        join_all(handles).await;
        let done = done.lock().unwrap();
        let order: Vec<usize> = done.iter().map(|d| d.0).collect();
        let kinds: Vec<QuoteKind> = done.iter().map(|d| d.1).collect();
        assert_eq!(order, vec![2, 3, 0, 1, 4]);
        assert_eq!(
            kinds,
            vec![
                QuoteKind::Attestation,
                QuoteKind::Attestation,
                QuoteKind::ProofV1,
                QuoteKind::ProofV1,
                QuoteKind::ProofV1
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_head_waiter_lets_next_through() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        let h1 = spawn_waiter(&pacer, QuoteKind::Attestation, QUOTE_WAIT, done.clone(), 0);
        let h2 = spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 1);
        tokio::task::yield_now().await;

        // Aborting drops the turn future, which must dequeue its ticket.
        h1.abort();
        let _ = h1.await;

        drop(held);
        join_all([h2]).await;
        let done = done.lock().unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].0, 1);
        assert_eq!(done[0].1, QuoteKind::ProofV1);
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_head_waiter_lets_next_through() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        // Head attestation waiter times out while the quote is still held.
        let h1 = spawn_waiter(
            &pacer,
            QuoteKind::Attestation,
            Duration::from_millis(300),
            done.clone(),
            0,
        );
        let h2 = spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 1);
        tokio::task::yield_now().await;

        tokio::time::sleep(Duration::from_millis(400)).await;
        tokio::task::yield_now().await;
        assert!(!h2.is_finished());

        drop(held);
        join_all([h1, h2]).await;
        let done = done.lock().unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].0, 1);
        assert_eq!(done[0].1, QuoteKind::ProofV1);
    }

    #[tokio::test(start_paused = true)]
    async fn same_kind_waiters_are_granted_in_arrival_order() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        let handles: Vec<_> = (0..3)
            .map(|i| spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), i))
            .collect();
        tokio::task::yield_now().await;
        assert!(done.lock().unwrap().is_empty());

        drop(held);
        join_all(handles).await;
        let done = done.lock().unwrap();
        assert_eq!(done.len(), 3);
        for (i, d) in done.iter().enumerate() {
            assert_eq!(d.0, i);
        }
        for w in done.windows(2) {
            assert!(w[1].2 - w[0].2 >= QUOTE_INTERVAL);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_head_does_not_stall_later_batch() {
        let pacer = Arc::new(QuotePacer::default());
        let done: Done = Arc::new(Mutex::new(Vec::new()));
        let held = pacer.turn(QuoteKind::Batch, QUOTE_WAIT).await;
        assert!(held.is_some());

        // A times out before it can be granted; B takes the single slot.
        let a = spawn_waiter(
            &pacer,
            QuoteKind::ProofV1,
            Duration::from_millis(50),
            done.clone(),
            0,
        );
        let b = spawn_waiter(&pacer, QuoteKind::ProofV1, QUOTE_WAIT, done.clone(), 1);
        tokio::task::yield_now().await;
        drop(held);

        // A times out at 50ms, B is granted at the 100ms pacing instant and
        // its turn ends inside the task.
        tokio::time::sleep(Duration::from_millis(150)).await;
        tokio::task::yield_now().await;

        // A lone batch waiter arriving now must be granted at the next
        // pacing instant, not refused behind a phantom ticket.
        let c = spawn_waiter(&pacer, QuoteKind::Batch, QUOTE_WAIT, done.clone(), 2);
        join_all([a, b, c]).await;
        let done = done.lock().unwrap();
        assert_eq!(done.len(), 2);
        assert_eq!(done[0].0, 1);
        assert_eq!(done[0].1, QuoteKind::ProofV1);
        assert_eq!(done[1].0, 2);
        assert_eq!(done[1].1, QuoteKind::Batch);
        assert!(done[1].2 - done[0].2 >= QUOTE_INTERVAL);
    }
}
