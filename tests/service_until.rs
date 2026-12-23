use std::future::{pending, ready};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::time::{Instant, sleep};
use tokio_enet::{Host, HostConfig, UdpSocketImpl};

// Delay one poll inside each send so a ready wake would win a race against the
// entire service future. No real network or wall clock is needed.
#[derive(Default)]
struct TestSocket {
    sent: AtomicUsize,
}

impl UdpSocketImpl for TestSocket {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        _: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.sent.fetch_add(1, Ordering::Relaxed);
            Ok(buf.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        _: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(pending())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(([127, 0, 0, 1], 1234).into())
    }
}

#[tokio::test(start_paused = true)]
async fn ready_wake_does_not_cancel_a_pending_send() {
    let socket = Arc::new(TestSocket::default());
    let mut host = Host::from_socket(socket.clone(), HostConfig::default()).unwrap();
    host.connect(([127, 0, 0, 1], 4321).into(), 1, 0).unwrap();

    let start = Instant::now();
    let event = host
        .service_until(Duration::from_secs(1), ready(()))
        .await
        .unwrap();
    assert!(event.is_none());
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(socket.sent.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn receive_wait_ends_at_wake_or_timeout() {
    let mut host =
        Host::from_socket(Arc::new(TestSocket::default()), HostConfig::default()).unwrap();
    let timeout = Duration::from_secs(1);
    let delay = Duration::from_millis(10);
    let start = Instant::now();
    assert!(
        host.service_until(timeout, sleep(delay))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(start.elapsed(), delay);

    let start = Instant::now();
    assert!(
        host.service_until(timeout, pending())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(start.elapsed(), timeout);

    let start = Instant::now();
    assert!(host.service(timeout).await.unwrap().is_none());
    assert_eq!(start.elapsed(), timeout);
}
