//! The APNs client behind a swap, so `push.apns_url` can change without a restart.

use async_trait::async_trait;
use fc_app::ports::{PushCertSource, PushOutcome, Pusher};
use fc_domain::{EnrollmentId, PushInfo};
use fc_push::{ApnsConfig, ApnsPusher};
use std::sync::{Arc, RwLock};

/// A [`Pusher`] that sends through an [`ApnsPusher`] for the current URL and builds a new one when the URL changes.
/// A wake-up already in flight finishes on the client it started with; the next batch uses the new one.
pub struct SwapPusher {
    source: Arc<dyn PushCertSource>,
    current: RwLock<(String, Arc<dyn Pusher>)>,
}

fn build(source: &Arc<dyn PushCertSource>, url: &str) -> Arc<dyn Pusher> {
    Arc::new(ApnsPusher::new(ApnsConfig { base_url: url.to_owned(), ..Default::default() }, source.clone()))
}

impl SwapPusher {
    /// Starts on the production endpoint; the binary calls [`SwapPusher::set_url`] with the setting before any
    /// wake-up is sent.
    pub fn new(source: Arc<dyn PushCertSource>) -> Self {
        let url = fc_push::PRODUCTION_URL.to_owned();
        let pusher = build(&source, &url);
        Self { source, current: RwLock::new((url, pusher)) }
    }

    /// Switches to `url`. Returns whether it changed.
    pub fn set_url(&self, url: &str) -> bool {
        let mut cur = self.current.write().unwrap_or_else(|p| p.into_inner());
        if cur.0 == url {
            return false;
        }
        *cur = (url.to_owned(), build(&self.source, url));
        true
    }

    pub fn url(&self) -> String {
        self.current.read().unwrap_or_else(|p| p.into_inner()).0.clone()
    }
}

#[async_trait]
impl Pusher for SwapPusher {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        let pusher = self.current.read().unwrap_or_else(|p| p.into_inner()).1.clone();
        pusher.push(targets).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_app::ports::PushIdentity;

    struct None_;

    #[async_trait]
    impl PushCertSource for None_ {
        async fn identity(&self, _topic: &str) -> Option<PushIdentity> {
            None
        }
    }

    #[test]
    fn the_url_changes_once_per_change() {
        let p = SwapPusher::new(Arc::new(None_));
        assert_eq!(p.url(), fc_push::PRODUCTION_URL);
        assert!(!p.set_url(fc_push::PRODUCTION_URL));
        assert!(p.set_url("http://127.0.0.1:2197"));
        assert_eq!(p.url(), "http://127.0.0.1:2197");
        assert!(!p.set_url("http://127.0.0.1:2197"));
    }
}
