//! Each authenticated reverse registration offers exactly one future data
//! stream. The remote local listener assigns an accepted socket to an offer.
use std::{collections::VecDeque, sync::{Arc, Mutex}, io};
use tokio::{net::{TcpListener, TcpStream}, sync::{Notify, oneshot}, time::{timeout, Duration}};

/// Until activation completes the listener owns the setup deadline. If the
/// standby is already dead, return the untouched local socket for reassignment.
#[derive(Debug)]
pub struct Assignment {
    local: TcpStream,
    accepted: oneshot::Sender<Option<TcpStream>>,
}
impl Assignment {
    pub fn commit(self) -> io::Result<TcpStream> {
        self.accepted.send(None).map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reverse caller no longer waiting"))?;
        Ok(self.local)
    }

    pub fn retry(self) {
        let _ = self.accepted.send(Some(self.local));
    }
}

#[derive(Debug, Default)]
pub struct Broker {
    pending: Mutex<VecDeque<oneshot::Sender<Assignment>>>,
    ready: Notify,
}

impl Broker {
    pub fn register(&self) -> oneshot::Receiver<Assignment> {
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            pending.retain(|tx| !tx.is_closed());
            pending.push_back(tx);
        }
        self.ready.notify_one();
        rx
    }

    async fn assign(&self, mut local: TcpStream) {
        loop {
            let ready = self.ready.notified();
            let offer = self.pending.lock().unwrap().pop_front();
            if let Some(offer) = offer {
                let (accepted, result) = oneshot::channel();
                match offer.send(Assignment { local, accepted }) {
                    Ok(()) => match result.await {
                        Ok(Some(returned)) => local = returned,
                        _ => return,
                    },
                    Err(returned) => local = returned.local,
                }
            } else {
                ready.await;
            }
        }
    }

    pub async fn listen(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        loop {
            let (local, _) = listener.accept().await?;
            local.set_nodelay(true)?;
            // No unbounded application-side queue when no client is online;
            // the ordinary setup timeout closes the waiting local socket.
            let _ = timeout(Duration::from_secs(10), self.assign(local)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn canceled_offer_does_not_steal_a_business_connection() {
        let broker = Arc::new(Broker::default());
        let stale = broker.register();
        drop(stale);
        let failed = broker.register();
        let valid = broker.register();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (local, _) = listener.accept().await.unwrap();
        let peer = local.peer_addr().unwrap();
        let assign = tokio::spawn(async move { broker.assign(local).await });
        failed.await.unwrap().retry();
        assert_eq!(valid.await.unwrap().commit().unwrap().peer_addr().unwrap(), peer);
        assign.await.unwrap();
        assert_eq!(client.local_addr().unwrap(), peer);
    }
}
