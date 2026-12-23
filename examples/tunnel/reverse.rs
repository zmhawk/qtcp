//! Each authenticated reverse registration offers exactly one future data
//! stream. The remote local listener assigns an accepted socket to an offer.
use std::{collections::VecDeque, sync::{Arc, Mutex}, io};
use tokio::{net::{TcpListener, TcpStream}, sync::{Notify, oneshot}, time::{timeout, Duration}};

#[path="../../src/verified/reverse_assignment.rs"]
mod reverse_assignment;

/// Until activation completes the listener owns the setup deadline. If the
/// standby is already dead, return the untouched local socket for reassignment.
#[derive(Debug)]
pub struct Assignment {
    local: Option<TcpStream>,
    accepted: Option<oneshot::Sender<Option<TcpStream>>>,
}
impl Assignment {
    fn take(&mut self)->Option<(TcpStream,oneshot::Sender<Option<TcpStream>>)> {
        reverse_assignment::take_pair(&mut self.local,&mut self.accepted)
    }

    pub fn commit(mut self) -> io::Result<TcpStream> {
        let (local,accepted)=self.take().ok_or_else(||io::Error::other("reverse assignment already consumed"))?;
        accepted.send(None).map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reverse caller no longer waiting"))?;
        Ok(local)
    }

    pub fn retry(self) {
        // Drop is also the retry path if activation was canceled.
        drop(self);
    }

    fn reclaim(mut self)->Option<TcpStream> {
        // The standby never received this assignment. The broker can keep
        // its local socket directly instead of waiting for a return message.
        self.take().map(|(local,_)|local)
    }
}

impl Drop for Assignment {
    fn drop(&mut self) {
        if let Some((local,accepted))=self.take() {
            // If the listener's setup deadline expired, its receiver is
            // gone; the uncommitted local socket then closes naturally.
            let _=accepted.send(Some(local));
        }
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
                match offer.send(Assignment { local:Some(local), accepted:Some(accepted) }) {
                    Ok(()) => match result.await {
                        Ok(Some(returned)) => local = returned,
                        _ => return,
                    },
                    Err(returned) => match returned.reclaim() {
                        Some(stream)=>local=stream,
                        None=>return,
                    },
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
    async fn dropped_uncommitted_assignment_returns_business_connection() {
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        let broker=Arc::new(Broker::default());
        let canceled=broker.register();
        let healthy=broker.register();
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client=TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (local,_)=listener.accept().await.unwrap();
        let peer=local.peer_addr().unwrap();
        client.write_all(b"queued").await.unwrap();
        let assign=tokio::spawn(async move {broker.assign(local).await});
        // A task canceled while awaiting activation drops the assignment
        // instead of explicitly calling retry().
        drop(canceled.await.unwrap());
        let next=timeout(Duration::from_millis(300),healthy).await.unwrap().unwrap();
        let mut local=next.commit().unwrap();
        assert_eq!(local.peer_addr().unwrap(),peer);
        let mut bytes=[0;6];
        local.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes,b"queued");
        assign.await.unwrap();
    }

    #[tokio::test]
    async fn assignment_cannot_commit_after_listener_cancellation() {
        let broker=Arc::new(Broker::default());
        let offer=broker.register();
        let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client=TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (local,_)=listener.accept().await.unwrap();
        let assign=tokio::spawn(async move {broker.assign(local).await});
        let outstanding=offer.await.unwrap();
        assign.abort();
        assert!(assign.await.unwrap_err().is_cancelled());
        assert_eq!(outstanding.commit().unwrap_err().kind(),io::ErrorKind::TimedOut);
    }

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
