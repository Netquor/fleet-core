use async_trait::async_trait;
use fc_app::ports::{PushOutcome, Pusher};
use fc_domain::{EnrollmentId, PushInfo};

/// A pusher that talks to nobody: for running without APNs and for other crates' tests.
#[derive(Debug, Clone, Copy)]
pub struct NullPusher {
    succeed: bool,
}

impl NullPusher {
    /// Answers `Failed("push disabled")` for every target.
    pub fn disabled() -> Self {
        Self { succeed: false }
    }

    /// Answers `Sent` for every target.
    pub fn sent() -> Self {
        Self { succeed: true }
    }

    /// `succeed` true answers `Sent`, false answers `Failed("push disabled")`.
    pub fn new(succeed: bool) -> Self {
        Self { succeed }
    }
}

#[async_trait]
impl Pusher for NullPusher {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        let one = if self.succeed { PushOutcome::Sent } else { PushOutcome::Failed("push disabled".into()) };
        vec![one; targets.len()]
    }
}
