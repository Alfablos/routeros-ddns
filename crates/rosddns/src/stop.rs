//! The requests to end the program: SIGTERM and SIGINT.
//!
//! The first process of a container has no default action for these signals, so
//! without a handler it would go on until the container engine kills it, and the
//! last telemetry would be lost.

use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

/// How long a cycle may go on after the signal. With the time limit of the last
/// export (5 seconds) the program ends before Docker kills it, after 10 seconds.
pub const CYCLE_LIMIT: Duration = Duration::from_secs(4);

/// Tells the parts of the program that it must end.
pub struct StopSignal(watch::Receiver<bool>);

impl StopSignal {
  /// Replace the default action of SIGTERM and SIGINT. Call it once, inside the
  /// tokio runtime.
  pub fn listen() -> std::io::Result<Self> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (sender, receiver) = watch::channel(false);
    tokio::spawn(async move {
      let name = tokio::select! {
        _ = terminate.recv() => "SIGTERM",
        _ = interrupt.recv() => "SIGINT",
      };
      tracing::info!("Stopping: received {name}.");
      let _ = sender.send(true);
    });
    Ok(Self(receiver))
  }

  /// Wait for a signal. Returns at once when one has already arrived.
  pub async fn received(&self) {
    if self.0.clone().wait_for(|stop| *stop).await.is_err() {
      std::future::pending().await
    }
  }

  /// Wait until [`CYCLE_LIMIT`] after a signal.
  pub async fn overdue(&self) {
    self.received().await;
    tokio::time::sleep(CYCLE_LIMIT).await;
  }
}
