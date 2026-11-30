use super::{ConfigHandle, ShareBindings};
use std::sync::{Arc, Weak, atomic::Ordering};

/// Generation-specific control for a dynamically registered share.
#[derive(Clone)]
pub struct RegisteredShare {
    pub(super) config: ConfigHandle,
    pub(super) name: String,
    pub(super) binding: Weak<ShareBindings>,
    pub(super) finished: Arc<tokio::sync::OnceCell<()>>,
}

impl RegisteredShare {
    /// Reject new tree connections and operations on this generation immediately.
    /// Follow with `retire` to disconnect idle handles and await cleanup.
    pub fn stop_admission(&self) {
        if let Some(binding) = self.binding.upgrade() {
            binding.retired.store(true, Ordering::Release);
            binding.files.break_read_leases();
        }
    }

    /// Stop admitting work, disconnect the generation and reserve its name until
    /// its last request, cached cursor and backend cleanup have drained. Repeated
    /// calls join the same retirement, including after the first waiter cancels.
    pub async fn retire(&self) -> Result<(), tokio::task::JoinError> {
        let reg = self.clone();
        tokio::spawn(async move {
            reg.finished.get_or_init(|| reg.drain()).await;
        })
        .await
    }

    async fn drain(&self) {
        let Some(binding) = self.binding.upgrade() else {
            return;
        };
        let shares = &self.config.state.shares;
        binding.retired.store(true, Ordering::Release);
        binding.files.break_read_leases();
        let reserved = {
            let mut slots = shares.by_name.write().await;
            let slot = slots.get_mut(&self.name);
            if let Some((_, current)) = slot
                && current.as_ref().is_some_and(|s| Arc::ptr_eq(s, &binding))
            {
                *current = None;
                true
            } else {
                false
            }
        };
        let mut lifetime = binding.lifetime.subscribe();
        let backend = binding.backend.clone();
        self.config.close_share_trees(&binding, None).await;
        drop(binding);
        let _ = lifetime.changed().await;
        backend.drain().await;
        if reserved {
            shares.by_name.write().await.remove(&self.name);
        }
    }
}

#[cfg(test)]
mod retirement_tests {
    use crate::backend::NotSupportedBackend;
    use crate::{ConfigError, Share, SmbServer};
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn retirement_reserves_name_until_detached_work_finishes() {
        let server = SmbServer::builder()
            .listen(([127, 0, 0, 1], 0).into())
            .build()
            .unwrap();
        let config = server.config_handle();
        let share = || Share::new("home", NotSupportedBackend);
        let registration = config.register_share(share()).await.unwrap();
        let active = server.state.find_share("home").await.unwrap();
        let waiting = tokio::spawn({
            let registration = registration.clone();
            async move { registration.retire().await }
        });
        while server.state.find_share("home").await.is_some() {
            tokio::task::yield_now().await;
        }
        assert!(active.retired.load(Ordering::Acquire));
        assert!(!waiting.is_finished());
        assert!(matches!(
            config.register_share(share()).await,
            Err(ConfigError::DuplicateShare(_))
        ));
        waiting.abort();
        drop(active);
        registration.retire().await.unwrap();
        let replacement = config.register_share(share()).await.unwrap();
        registration.retire().await.unwrap();
        assert!(server.state.find_share("home").await.is_some());
        replacement.retire().await.unwrap();
    }
}
