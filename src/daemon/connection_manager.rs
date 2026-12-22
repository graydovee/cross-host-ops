use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionStage {
    Connect,
    Prepare,
    Started,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionStatusSnapshot {
    pub(crate) key: String,
    pub(crate) generation: u64,
    pub(crate) active: usize,
    pub(crate) idle: usize,
    pub(crate) capacity: usize,
}

pub(crate) struct ManagedSingleton<T> {
    inner: AsyncMutex<Option<SingletonEntry<T>>>,
    creating: AsyncMutex<()>,
    next_generation: Mutex<u64>,
}

struct SingletonEntry<T> {
    resource: Arc<T>,
    generation: u64,
    last_used: Instant,
}

pub(crate) struct SingletonLease<T> {
    resource: Arc<T>,
    generation: u64,
}

// Clone does not require `T: Clone` — only the `Arc` is duplicated.
impl<T> Clone for SingletonLease<T> {
    fn clone(&self) -> Self {
        Self {
            resource: self.resource.clone(),
            generation: self.generation,
        }
    }
}

impl<T> ManagedSingleton<T> {
    pub(crate) fn new() -> Self {
        Self {
            inner: AsyncMutex::new(None),
            creating: AsyncMutex::new(()),
            next_generation: Mutex::new(1),
        }
    }

    pub(crate) async fn checkout_or_insert_with<F, Fut, E>(
        &self,
        create: F,
    ) -> Result<SingletonLease<T>, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, E>>,
    {
        {
            let mut guard = self.inner.lock().await;
            if let Some(entry) = guard.as_mut() {
                entry.last_used = Instant::now();
                return Ok(SingletonLease {
                    resource: entry.resource.clone(),
                    generation: entry.generation,
                });
            }
        }

        // Serialize only the creation path. The inner state lock is never held
        // while SSH connect/auth/MFA runs, so status and pruning remain live.
        let _creating = self.creating.lock().await;
        {
            let mut guard = self.inner.lock().await;
            if let Some(entry) = guard.as_mut() {
                entry.last_used = Instant::now();
                return Ok(SingletonLease {
                    resource: entry.resource.clone(),
                    generation: entry.generation,
                });
            }
        }

        let resource = Arc::new(create().await?);
        let generation = self.allocate_generation();
        let now = Instant::now();
        let prev = self.inner.lock().await.replace(SingletonEntry {
            resource: resource.clone(),
            generation,
            last_used: now,
        });
        drop(prev);
        Ok(SingletonLease {
            resource,
            generation,
        })
    }

    pub(crate) async fn invalidate_generation(&self, generation: u64) -> bool {
        let evicted = {
            let mut guard = self.inner.lock().await;
            let should_clear = guard
                .as_ref()
                .map(|entry| entry.generation == generation)
                .unwrap_or(false);
            if should_clear { guard.take() } else { None }
        };
        let cleared = evicted.is_some();
        drop(evicted);
        cleared
    }

    pub(crate) async fn current_generation(&self) -> Option<u64> {
        let guard = self.inner.lock().await;
        guard.as_ref().map(|entry| entry.generation)
    }

    pub(crate) async fn prune_idle(&self, max_idle: Duration) -> bool {
        self.prune_idle_with(max_idle, |_| true).await
    }

    pub(crate) async fn prune_idle_with<F>(&self, max_idle: Duration, is_alive: F) -> bool
    where
        F: Fn(&T) -> bool,
    {
        let evicted = {
            let mut guard = self.inner.lock().await;
            let should_clear = guard
                .as_ref()
                .map(|entry| {
                    Arc::strong_count(&entry.resource) == 1
                        && (entry.last_used.elapsed() > max_idle || !is_alive(&entry.resource))
                })
                .unwrap_or(false);
            if should_clear { guard.take() } else { None }
        };
        let cleared = evicted.is_some();
        drop(evicted);
        cleared
    }

    pub(crate) async fn status_snapshot(&self, key: impl Into<String>) -> ConnectionStatusSnapshot {
        let guard = self.inner.lock().await;
        if let Some(entry) = guard.as_ref() {
            let active = Arc::strong_count(&entry.resource).saturating_sub(1);
            ConnectionStatusSnapshot {
                key: key.into(),
                generation: entry.generation,
                active,
                idle: if active == 0 { 1 } else { 0 },
                capacity: 1,
            }
        } else {
            ConnectionStatusSnapshot {
                key: key.into(),
                generation: 0,
                active: 0,
                idle: 0,
                capacity: 1,
            }
        }
    }

    fn allocate_generation(&self) -> u64 {
        let mut next = self.next_generation.lock();
        let generation = *next;
        *next = next.saturating_add(1);
        generation
    }
}

impl<T> SingletonLease<T> {
    pub(crate) fn resource(&self) -> Arc<T> {
        self.resource.clone()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
}

pub(crate) struct ManagedPool<K, T> {
    inner: Arc<Mutex<HashMap<K, PoolState<T>>>>,
    next_generation: Mutex<u64>,
    max_idle: Duration,
    capacity: usize,
}

struct PoolState<T> {
    semaphore: Arc<Semaphore>,
    notify: Arc<Notify>,
    idle: Vec<PoolEntry<T>>,
    active: usize,
    waiters: usize,
    latest_generation: u64,
}

struct PoolEntry<T> {
    resource: T,
    generation: u64,
    last_used: Instant,
    permit: OwnedSemaphorePermit,
}

enum CheckoutAttempt<K: Eq + Hash, T> {
    Idle(PoolLease<K, T>),
    Acquired(OwnedSemaphorePermit),
    Wait(Arc<Notify>),
}

struct WaiterGuard<K: Eq + Hash, T> {
    key: K,
    inner: Arc<Mutex<HashMap<K, PoolState<T>>>>,
}

impl<K: Eq + Hash, T> Drop for WaiterGuard<K, T> {
    fn drop(&mut self) {
        let mut inner = self.inner.lock();
        let remove_key = if let Some(state) = inner.get_mut(&self.key) {
            state.waiters = state.waiters.saturating_sub(1);
            state.active == 0 && state.idle.is_empty() && state.waiters == 0
        } else {
            false
        };
        if remove_key {
            inner.remove(&self.key);
        }
    }
}

struct ActiveCreateGuard<K: Eq + Hash, T> {
    key: K,
    permit: Option<OwnedSemaphorePermit>,
    inner: Arc<Mutex<HashMap<K, PoolState<T>>>>,
    committed: bool,
}

impl<K: Eq + Hash, T> Drop for ActiveCreateGuard<K, T> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // Release permit before notifying so a woken waiter can acquire immediately.
        self.permit.take();
        let mut inner = self.inner.lock();
        let remove_key = if let Some(state) = inner.get_mut(&self.key) {
            state.active = state.active.saturating_sub(1);
            state.notify.notify_one();
            state.active == 0 && state.idle.is_empty() && state.waiters == 0
        } else {
            false
        };
        if remove_key {
            inner.remove(&self.key);
        }
    }
}

pub(crate) struct PoolLease<K: Eq + Hash, T> {
    key: K,
    resource: Option<T>,
    generation: u64,
    permit: Option<OwnedSemaphorePermit>,
    inner: Arc<Mutex<HashMap<K, PoolState<T>>>>,
}

impl<K, T> ManagedPool<K, T>
where
    K: Clone + Eq + Hash,
{
    pub(crate) fn new(capacity: usize, max_idle: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            next_generation: Mutex::new(1),
            max_idle,
            capacity: capacity.max(1),
        }
    }

    pub(crate) async fn checkout_or_create_with<F, Fut, E>(
        &self,
        key: K,
        create: F,
    ) -> Result<PoolLease<K, T>, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, E>>,
    {
        let mut create = Some(create);
        loop {
            match self.try_checkout_or_acquire(&key) {
                CheckoutAttempt::Idle(lease) => return Ok(lease),
                CheckoutAttempt::Acquired(permit) => {
                    let mut guard = ActiveCreateGuard {
                        key: key.clone(),
                        permit: Some(permit),
                        inner: self.inner.clone(),
                        committed: false,
                    };
                    let create_fn = create
                        .take()
                        .expect("managed pool create callback consumed before use");
                    let resource = create_fn().await?;
                    guard.committed = true;
                    let permit = guard
                        .permit
                        .take()
                        .expect("active create guard missing permit");
                    let generation = self.allocate_generation();
                    self.record_generation(&key, generation);
                    return Ok(PoolLease {
                        key,
                        resource: Some(resource),
                        generation,
                        permit: Some(permit),
                        inner: self.inner.clone(),
                    });
                }
                CheckoutAttempt::Wait(notify) => {
                    let _waiter_guard = WaiterGuard {
                        key: key.clone(),
                        inner: self.inner.clone(),
                    };
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    // Register in the Notify waiter queue BEFORE re-checking state so
                    // concurrent notify_one()/notify_waiters() calls cannot be lost.
                    notified.as_mut().enable();
                    if self.has_idle_or_permit(&key) {
                        continue;
                    }
                    notified.await;
                }
            }
        }
    }

    pub(crate) fn return_healthy(&self, mut lease: PoolLease<K, T>) {
        let Some(resource) = lease.resource.take() else {
            return;
        };
        let permit = lease
            .permit
            .take()
            .expect("managed pool lease missing capacity permit");
        let now = Instant::now();
        let mut inner = self.inner.lock();
        let state = inner
            .entry(lease.key.clone())
            .or_insert_with(|| PoolState::new(self.capacity));
        state.active = state.active.saturating_sub(1);
        state.latest_generation = state.latest_generation.max(lease.generation);
        state.idle.push(PoolEntry {
            resource,
            generation: lease.generation,
            last_used: now,
            permit,
        });
        state.notify.notify_one();
    }

    pub(crate) fn discard(&self, mut lease: PoolLease<K, T>) {
        let resource = lease.resource.take();
        let permit = lease.permit.take();
        drop(permit);
        {
            let mut inner = self.inner.lock();
            let remove_key = if let Some(state) = inner.get_mut(&lease.key) {
                state.active = state.active.saturating_sub(1);
                state.notify.notify_one();
                state.active == 0 && state.idle.is_empty() && state.waiters == 0
            } else {
                false
            };
            if remove_key {
                inner.remove(&lease.key);
            }
        }
        drop(resource);
    }

    pub(crate) fn prune_idle_with<F>(&self, is_alive: F)
    where
        F: Fn(&T) -> bool,
    {
        let mut evicted = Vec::new();
        {
            let mut inner = self.inner.lock();
            for state in inner.values_mut() {
                let mut kept = Vec::with_capacity(state.idle.len());
                let mut removed = 0usize;
                for entry in state.idle.drain(..) {
                    if entry.last_used.elapsed() < self.max_idle && is_alive(&entry.resource) {
                        kept.push(entry);
                    } else {
                        let PoolEntry {
                            resource, permit, ..
                        } = entry;
                        drop(permit);
                        evicted.push(resource);
                        removed += 1;
                    }
                }
                state.idle = kept;
                if removed > 0 {
                    state.notify.notify_waiters();
                }
            }
            inner
                .retain(|_, state| state.active > 0 || !state.idle.is_empty() || state.waiters > 0);
        }
        drop(evicted);
    }

    pub(crate) fn status_snapshot_with<F>(&self, key_label: F) -> Vec<ConnectionStatusSnapshot>
    where
        F: Fn(&K) -> String,
    {
        let inner = self.inner.lock();
        inner
            .iter()
            .map(|(key, state)| ConnectionStatusSnapshot {
                key: key_label(key),
                generation: state.latest_generation,
                active: state.active,
                idle: state.idle.len(),
                capacity: self.capacity,
            })
            .collect()
    }

    fn try_checkout_or_acquire(&self, key: &K) -> CheckoutAttempt<K, T> {
        let mut expired = Vec::new();
        let attempt = {
            let mut inner = self.inner.lock();
            let state = inner
                .entry(key.clone())
                .or_insert_with(|| PoolState::new(self.capacity));
            let mut found = None;
            while let Some(entry) = state.idle.pop() {
                if entry.last_used.elapsed() < self.max_idle {
                    state.active += 1;
                    state.latest_generation = state.latest_generation.max(entry.generation);
                    found = Some(CheckoutAttempt::Idle(PoolLease {
                        key: key.clone(),
                        resource: Some(entry.resource),
                        generation: entry.generation,
                        permit: Some(entry.permit),
                        inner: self.inner.clone(),
                    }));
                    break;
                }
                // Release semaphore permit immediately so try_acquire_owned sees freed
                // capacity, while deferring resource Drop until after the lock drops.
                let PoolEntry {
                    resource, permit, ..
                } = entry;
                drop(permit);
                expired.push(resource);
            }
            if !expired.is_empty() {
                state.notify.notify_waiters();
            }
            if let Some(idle_attempt) = found {
                idle_attempt
            } else {
                match state.semaphore.clone().try_acquire_owned() {
                    Ok(permit) => {
                        state.active += 1;
                        CheckoutAttempt::Acquired(permit)
                    }
                    Err(TryAcquireError::NoPermits) => {
                        state.waiters += 1;
                        CheckoutAttempt::Wait(state.notify.clone())
                    }
                    Err(TryAcquireError::Closed) => {
                        unreachable!("managed pool semaphore is never closed");
                    }
                }
            }
        };
        drop(expired);
        attempt
    }

    fn has_idle_or_permit(&self, key: &K) -> bool {
        let inner = self.inner.lock();
        let Some(state) = inner.get(key) else {
            return true;
        };
        !state.idle.is_empty() || state.semaphore.available_permits() > 0
    }

    fn record_generation(&self, key: &K, generation: u64) {
        let mut inner = self.inner.lock();
        let state = inner
            .entry(key.clone())
            .or_insert_with(|| PoolState::new(self.capacity));
        state.latest_generation = state.latest_generation.max(generation);
    }

    fn allocate_generation(&self) -> u64 {
        let mut next = self.next_generation.lock();
        let generation = *next;
        *next = next.saturating_add(1);
        generation
    }
}

impl<T> PoolState<T> {
    fn new(capacity: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(capacity.max(1))),
            notify: Arc::new(Notify::new()),
            idle: Vec::new(),
            active: 0,
            waiters: 0,
            latest_generation: 0,
        }
    }
}

impl<K, T> PoolLease<K, T>
where
    K: Eq + Hash,
{
    pub(crate) fn resource(&self) -> &T {
        self.resource
            .as_ref()
            .expect("managed pool lease resource already consumed")
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
}

impl<K, T> Drop for PoolLease<K, T>
where
    K: Eq + Hash,
{
    fn drop(&mut self) {
        let resource = self.resource.take();
        let permit = self.permit.take();
        if resource.is_none() && permit.is_none() {
            return;
        }
        drop(permit);

        {
            let mut inner = self.inner.lock();
            let remove_key = if let Some(state) = inner.get_mut(&self.key) {
                state.active = state.active.saturating_sub(1);
                state.notify.notify_one();
                state.active == 0 && state.idle.is_empty() && state.waiters == 0
            } else {
                false
            };
            if remove_key {
                inner.remove(&self.key);
            }
        }
        drop(resource);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn singleton_generation_invalidation_does_not_clear_newer_entry() {
        let manager = ManagedSingleton::new();
        let first = manager
            .checkout_or_insert_with(|| async { Ok::<_, ()>(1usize) })
            .await
            .unwrap();
        assert!(manager.invalidate_generation(first.generation()).await);

        let second = manager
            .checkout_or_insert_with(|| async { Ok::<_, ()>(2usize) })
            .await
            .unwrap();
        assert!(!manager.invalidate_generation(first.generation()).await);
        assert_eq!(
            manager.current_generation().await,
            Some(second.generation())
        );
        assert_eq!(*second.resource(), 2);
    }

    #[tokio::test]
    async fn singleton_prune_keeps_active_lease() {
        let manager = ManagedSingleton::new();
        let lease = manager
            .checkout_or_insert_with(|| async { Ok::<_, ()>(1usize) })
            .await
            .unwrap();

        assert!(!manager.prune_idle(Duration::ZERO).await);
        assert_eq!(manager.current_generation().await, Some(lease.generation()));

        drop(lease);
        assert!(manager.prune_idle(Duration::ZERO).await);
        assert_eq!(manager.current_generation().await, None);
    }

    #[tokio::test]
    async fn managed_pool_reuses_idle_entries() {
        let manager = ManagedPool::new(2, Duration::from_secs(60));
        let creates = AtomicUsize::new(0);
        let lease = manager
            .checkout_or_create_with("a", || async {
                creates.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(10usize)
            })
            .await
            .unwrap();
        manager.return_healthy(lease);

        let lease = manager
            .checkout_or_create_with("a", || async {
                creates.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(20usize)
            })
            .await
            .unwrap();
        assert_eq!(*lease.resource.as_ref().unwrap(), 10);
        assert_eq!(creates.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn managed_pool_counts_active_and_idle_capacity() {
        let manager = ManagedPool::new(1, Duration::from_secs(60));
        let lease = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(10usize) })
            .await
            .unwrap();
        let snapshot = manager.status_snapshot_with(|key| key.to_string());
        assert_eq!(snapshot[0].active, 1);
        assert_eq!(snapshot[0].idle, 0);
        assert_eq!(snapshot[0].capacity, 1);

        manager.return_healthy(lease);
        let snapshot = manager.status_snapshot_with(|key| key.to_string());
        assert_eq!(snapshot[0].active, 0);
        assert_eq!(snapshot[0].idle, 1);
    }

    #[tokio::test]
    async fn managed_pool_drop_active_lease_discards_and_decrements_active() {
        let manager = ManagedPool::new(1, Duration::from_secs(60));
        let lease = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(10usize) })
            .await
            .unwrap();

        drop(lease);

        let snapshot = manager.status_snapshot_with(|key| key.to_string());
        assert!(snapshot.is_empty());
    }

    #[tokio::test]
    async fn managed_pool_drop_active_lease_wakes_waiter_at_capacity() {
        let manager = Arc::new(ManagedPool::new(1, Duration::from_secs(60)));
        let lease = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(10usize) })
            .await
            .unwrap();

        let creates = Arc::new(AtomicUsize::new(0));
        let waiter_manager = manager.clone();
        let waiter_creates = creates.clone();
        let waiter = tokio::spawn(async move {
            waiter_manager
                .checkout_or_create_with("a", || async {
                    waiter_creates.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, ()>(20usize)
                })
                .await
                .unwrap()
        });

        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        drop(lease);

        let lease = waiter.await.unwrap();
        assert_eq!(*lease.resource.as_ref().unwrap(), 20);
        assert_eq!(creates.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn managed_pool_returned_lease_drop_is_noop() {
        let manager = ManagedPool::new(1, Duration::from_secs(60));
        let lease = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(10usize) })
            .await
            .unwrap();

        manager.return_healthy(lease);

        let snapshot = manager.status_snapshot_with(|key| key.to_string());
        assert_eq!(snapshot[0].active, 0);
        assert_eq!(snapshot[0].idle, 1);
    }

    #[tokio::test]
    async fn managed_pool_discarded_lease_drop_is_noop() {
        let manager = ManagedPool::new(1, Duration::from_secs(60));
        let lease = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(10usize) })
            .await
            .unwrap();

        manager.discard(lease);

        let snapshot = manager.status_snapshot_with(|key| key.to_string());
        assert!(snapshot.is_empty());
    }

    #[tokio::test]
    async fn managed_pool_waiter_reuses_returned_idle_entry_at_capacity() {
        let manager = Arc::new(ManagedPool::new(1, Duration::from_secs(60)));
        let lease = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(10usize) })
            .await
            .unwrap();

        let waiter_manager = manager.clone();
        let waiter = tokio::spawn(async move {
            waiter_manager
                .checkout_or_create_with("a", || async { Ok::<_, ()>(20usize) })
                .await
                .unwrap()
        });

        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        manager.return_healthy(lease);
        let lease = waiter.await.unwrap();
        assert_eq!(*lease.resource.as_ref().unwrap(), 10);
    }

    #[tokio::test]
    async fn managed_pool_evicts_expired_idle_entries_on_checkout() {
        let manager = ManagedPool::new(1, Duration::from_millis(20));
        let first = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(10usize) })
            .await
            .unwrap();
        manager.return_healthy(first);

        tokio::time::sleep(Duration::from_millis(35)).await;

        let second = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(20usize) })
            .await
            .unwrap();
        assert_eq!(*second.resource(), 20);
    }

    #[tokio::test]
    async fn managed_pool_waiters_do_not_deadlock_on_concurrent_prune_and_discard() {
        let manager = Arc::new(ManagedPool::new(2, Duration::from_secs(60)));
        let lease1 = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(1usize) })
            .await
            .unwrap();
        let lease2 = manager
            .checkout_or_create_with("a", || async { Ok::<_, ()>(2usize) })
            .await
            .unwrap();

        let mut waiters = Vec::new();
        for i in 0..4usize {
            let m = manager.clone();
            waiters.push(tokio::spawn(async move {
                let lease = m
                    .checkout_or_create_with("a", || async move { Ok::<_, ()>(100 + i) })
                    .await
                    .unwrap();
                m.return_healthy(lease);
            }));
        }

        tokio::task::yield_now().await;
        // Release both active permits concurrently; enabled Notify registrations
        // must wake waiters without lost-wakeup deadlocks.
        manager.discard(lease1);
        manager.discard(lease2);

        for waiter in waiters {
            tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .expect("waiter must not deadlock")
                .expect("waiter must not panic");
        }
    }

    #[tokio::test]
    async fn singleton_prune_idle_with_removes_dead_entry_before_max_idle() {
        let manager = ManagedSingleton::new();
        let lease = manager
            .checkout_or_insert_with(|| async { Ok::<_, ()>(false) })
            .await
            .unwrap();
        drop(lease);

        assert!(
            manager
                .prune_idle_with(Duration::from_secs(3600), |alive| *alive)
                .await
        );
        assert_eq!(manager.current_generation().await, None);
    }
}
