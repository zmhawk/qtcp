//! Isolated, test-network-only direct QStream benchmark. It deliberately
//! bypasses the forwarding sockets and H2, not TCP delivery or acknowledgments.
//! The process uses the same device, tuning, storage and optional FEC as the tunnel.
#![allow(dead_code)]
#[cfg(all(target_os="linux",target_env="musl"))]
#[global_allocator]
static ALLOCATOR:tikv_jemallocator::Jemalloc=tikv_jemallocator::Jemalloc;
#[cfg(target_os="linux")]
#[path="benchmark/duration.rs"] mod duration;
#[cfg(target_os="linux")]
#[path="tunnel/config.rs"] mod config;
#[cfg(target_os="linux")]
#[path="tunnel/firewall.rs"] mod firewall;
#[cfg(target_os="linux")]
#[path="tunnel/http2.rs"] mod http2;
#[cfg(target_os="linux")]
#[path="tunnel/qtcp_stream.rs"] mod qtcp_stream;
#[cfg(target_os="linux")]
#[path="tunnel/permissions.rs"] mod permissions;
#[cfg(target_os="linux")]
#[path="tunnel/reverse.rs"] mod reverse;
#[cfg(target_os="linux")]
#[path="tunnel/services.rs"] mod services;
#[cfg(target_os="linux")]
#[path="tunnel/socks5.rs"] mod socks5;
#[cfg(target_os="linux")]
#[path="tunnel/tuning.rs"] mod tuning;
#[cfg(target_os="linux")]
#[path="tunnel/tls_config.rs"] mod tls_config;

#[cfg(not(target_os="linux"))]
fn main(){eprintln!("isolated Linux benchmark only");std::process::exit(1);}

#[cfg(target_os="linux")]
type Error=Box<dyn std::error::Error+Send+Sync>;
#[cfg(target_os="linux")]
use {config::{Mode,Protocol,Settings},tls_config::TlsConfig,
    std::{fs,io,net::IpAddr,path::Path,time::{Duration,Instant}},
    tokio::io::{AsyncRead,AsyncReadExt,AsyncWrite,AsyncWriteExt}};
#[cfg(target_os="linux")]
const CHUNK:usize=65536;

#[cfg(target_os="linux")]
fn cpu(pid:u32)->Result<[u64;2],Error>{
    let s=fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let tail=s.rsplit_once(')').ok_or("missing stat")?.1;
    let parts:Vec<_>=tail.split_whitespace().collect();
    Ok([parts[11].parse::<u64>()?,parts[12].parse::<u64>()?])
}
#[cfg(target_os="linux")]
#[derive(Clone,Copy)]
struct Snap{time:Instant,n:usize,tx:[u64;2],rx:[u64;2]}
#[cfg(target_os="linux")]
fn snap(n:usize,pid:u32)->Result<Snap,Error>{
    Ok(Snap{time:Instant::now(),n,tx:cpu(pid)?,rx:cpu(std::process::id())?})
}
#[cfg(target_os="linux")]
fn metric(a:Snap,b:Snap)->String{
    if b.n<=a.n{return "null".into();}
    let dt=(b.time-a.time).as_secs_f64();let n=b.n-a.n;
    let hz=unsafe{libc::sysconf(libc::_SC_CLK_TCK)}as f64;
    let txu=(b.tx[0]-a.tx[0])as f64/hz;let txs=(b.tx[1]-a.tx[1])as f64/hz;
    let rxu=(b.rx[0]-a.rx[0])as f64/hz;let rxs=(b.rx[1]-a.rx[1])as f64/hz;
    let tx=txu+txs;let rx=rxu+rxs;
    let gib=1073741824./n as f64;
    format!("{{\"seconds\":{dt},\"bytes\":{n},\"mbps\":{},\"tx_cpu_pct_one_core\":{},\"tx_cpu_seconds_per_gib\":{},\"rx_cpu_pct_one_core\":{},\"rx_cpu_seconds_per_gib\":{},\"tx_user_seconds_per_gib\":{},\"tx_system_seconds_per_gib\":{},\"rx_user_seconds_per_gib\":{},\"rx_system_seconds_per_gib\":{}}}",
        n as f64*8./dt/1e6,tx*100./dt,tx*gib,rx*100./dt,rx*gib,txu*gib,txs*gib,rxu*gib,rxs*gib)
}
#[cfg(target_os="linux")]
async fn serve_data(mut wire:impl AsyncRead+AsyncWrite+Unpin,blob:&[u8],repeats:usize)->Result<(),Error>{
    if wire.read_u8().await?!=1{return Err("invalid benchmark start".into());}
    if blob.len()<CHUNK{return Err("test blob is too short".into());}
    let mut first=blob[..CHUNK].to_vec();
    for i in 0..repeats{
        // Match qtcp-layer-long-http.py exactly: a repeated payload must
        // still detect a missing or duplicated cycle, not only byte errors.
        first[..8].copy_from_slice(&(i as u64).to_be_bytes());
        wire.write_all(&first).await?;
        for chunk in blob[CHUNK..].chunks(CHUNK){wire.write_all(chunk).await?;}
    }
    wire.flush().await?;
    if wire.read_u8().await?!=2{return Err("invalid benchmark completion".into());}
    // Keep the device alive until the isolated harness collects diagnostics.
    std::future::pending::<()>().await;
    Ok(())
}
/// Exact in-memory oracle for this deterministic, position-marked lab
/// fixture. Compare every byte, including the cycle marker, and never
/// accept merely because the buffer length is correct. No wire changes.
#[cfg(target_os="linux")]
fn exact_chunk(blob:&[u8],offset:usize,bytes:&[u8])->bool {
    if blob.len()<CHUNK || blob.len()%CHUNK!=0 || offset%CHUNK!=0 || bytes.len()!=CHUNK{return false;}
    let at=offset%blob.len();
    if at==0 {
        bytes[..8]==((offset/blob.len())as u64).to_be_bytes() && bytes[8..]==blob[8..CHUNK]
    } else { bytes==&blob[at..at+CHUNK] }
}

#[cfg(target_os="linux")]
async fn receive_data(mut wire:impl AsyncRead+AsyncWrite+Unpin,want:&str,expected:Option<&[u8]>,size:usize,pid:u32,begin:Snap)->Result<(),Error>{
    if let Some(blob)=expected {
        if blob.len()<CHUNK || blob.len()%CHUNK!=0 || size%blob.len()!=0 {
            return Err("exact verification requires whole, chunk-aligned fixture cycles".into());
        }
    }
    let mut hash=expected.is_none().then(||ring::digest::Context::new(&ring::digest::SHA256));
    let mut n=0;let mut buf=vec![0u8;CHUNK];let mut gaps=Vec::new();
    let mut start=None;let mut steady=None;let mut last:Option<Instant>=None;
    wire.write_u8(1).await?;wire.flush().await?;
    while n<size {
        let take=(size-n).min(CHUNK);
        wire.read_exact(&mut buf[..take]).await?;
        if let Some(hash)=hash.as_mut(){hash.update(&buf[..take]);}
        else if !exact_chunk(expected.unwrap(),n,&buf[..take]) {
            return Err(io::Error::other(format!("benchmark exact byte mismatch at chunk offset {n}")).into());
        }
        n+=take;
        let now=Instant::now();
        if let Some(prev)=last {gaps.push((now-prev).as_secs_f64()*1000.);}
        last=Some(now);
        if start.is_none(){start=Some(snap(n,pid)?);}
        if steady.is_none() && now-start.unwrap().time>=Duration::from_secs(10){steady=Some(snap(n,pid)?);}
    }
    let end=snap(n,pid)?;
    if let Some(hash)=hash {
        let got=hash.finish().as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
        if got!=want{return Err(io::Error::other(format!("benchmark SHA256 mismatch: got {got}, expected {want}, bytes={n}")).into());}
    }
    let verification=if expected.is_some(){"exact"}else{"sha256"};
    let start=start.ok_or("empty benchmark")?;
    gaps.sort_by(f64::total_cmp);
    let quantile=|p:f64|gaps[(p*gaps.len()as f64).ceil().max(1.)as usize-1];
    let thresholds=[50,100,150,250,300,450,600,900];
    let counts=thresholds.iter().map(|x|format!("\"{x}\":{}",gaps.iter().filter(|&&g|g>=*x as f64).count())).collect::<Vec<_>>().join(",");
    let sums=thresholds.iter().map(|x|format!("\"{x}\":{}",gaps.iter().filter(|&&g|g>=*x as f64).sum::<f64>())).collect::<Vec<_>>().join(",");
    println!("TAIL {{\"first_64k_ms\":{},\"intervals\":{},\"p95_ms\":{},\"p99_ms\":{},\"p999_ms\":{},\"max_ms\":{},\"counts_ge_ms\":{{{counts}}},\"sum_stall_ge_ms\":{{{sums}}}}}",
        (start.time-begin.time).as_secs_f64()*1000.,gaps.len(),quantile(0.95),quantile(0.99),quantile(0.999),gaps.last().unwrap());
    println!("{{\"verified_bytes\":{n},\"verification\":\"{verification}\",\"full\":{},\"body\":{},\"steady_10_60\":null,\"steady_10_to_end\":{}}}",
        metric(begin,end),metric(start,end),steady.map_or("null".into(),|a|metric(a,end)));
    wire.write_u8(2).await?;wire.flush().await?;
    Ok(())
}
#[cfg(target_os="linux")]
#[tokio::main(flavor="current_thread")]
async fn main()->Result<(),Error>{
    // Exact documentation/benchmark addresses only: no production invocation.
    let args:Vec<_>=std::env::args().skip(1).collect();
    if args==["--print-default-buffers"] {
        let buffers=tuning::Tuning::default().buffers;
        println!("{{\"tx_bytes\":{},\"rx_bytes\":{}}}",buffers.tx_bytes(),buffers.rx_bytes());
        return Ok(());
    }
    if args.len()!=4{return Err("usage: qtcp_stream_bench CONFIG server BLOB REPEATS | CONFIG client SHA256 BYTES (server PID via QTCP_BENCH_SERVER_PID)".into());}
    let mut groups=Settings::load_all(Path::new(&args[0]))?;
    if groups.len()!=1{return Err("one isolated benchmark group required".into());}
    let (_,config)=groups.pop().unwrap();
    let a:IpAddr="192.0.2.2".parse()?;let b:IpAddr="198.18.3.2".parse()?;
    let dial=config.mode==Mode::Dial;
    let timed=matches!(args[1].as_str(),"server-duration"|"client-duration");
    if config.protocol!=Protocol::Tcp || config.max_connections!=1
        || (dial&&(!matches!(args[1].as_str(),"client"|"client-duration")||config.local_ip!=b||config.peer_ip!=Some(a)))
        || (!dial&&(!matches!(args[1].as_str(),"server"|"server-duration")||config.local_ip!=a||config.peer_ip!=Some(b))){
        return Err("benchmark requires exact isolated endpoints and one TCP connection".into());
    }
    println!("QTCP_BUFFERS {{\"tx_bytes\":{},\"rx_bytes\":{}}}",config.tuning.buffers.tx_bytes(),config.tuning.buffers.rx_bytes());
    let blob=if dial{None}else{Some(fs::read(&args[2])?)};
    let _firewall=firewall::Firewall::install(&config)?;
    let (dialer,mut inbound)=qtcp_stream::start_with_storage(dial,&config.interface,config.local_ip,config.peer_ip,config.wire_port,1,config.tuning,matches!(&config.tls,TlsConfig::Accept(_)),config.send_cache.clone())?;
    if dial {
        let (size,timing)=if timed {
            let (warm,measure)=args[3].split_once(',').ok_or("duration requires warmup,measure seconds")?;
            let warm=Duration::try_from_secs_f64(warm.parse()?)?;
            let measure=Duration::try_from_secs_f64(measure.parse()?)?;
            if measure.is_zero(){return Err("zero measurement interval".into());}
            (0,Some((warm,measure)))
        } else {
            let size:usize=args[3].parse()?;if size<2*CHUNK{return Err("benchmark too short".into());}(size,None)
        };
        let pid:u32=std::env::var("QTCP_BENCH_SERVER_PID")?.parse()?;
        // Load the known fixture before timing. SHA256 remains default;
        // exact mode is isolated test-only and requires this reference file.
        let expected=std::env::var_os("QTCP_BENCH_EXPECT_BLOB").map(fs::read).transpose()?;
        let begin=snap(0,pid)?;
        let begin_host=if timed{duration::host_cpu()?}else{0};
        let wire=tokio::time::timeout(Duration::from_secs(10),dialer.connect(config.tuning)).await??;
        match config.tls {
            TlsConfig::Plain=>if let Some((warm,measure))=timing {
                duration::receive(wire,expected.as_deref().ok_or("duration fixture required")?,warm,measure,pid,begin,begin_host).await?
            } else {receive_data(wire,&args[2],expected.as_deref(),size,pid,begin).await?},
            TlsConfig::Dial(tls,name)=>{
                let wire=tokio_rustls::TlsConnector::from(tls).connect(name,wire).await?;
                if let Some((warm,measure))=timing {
                    duration::receive(wire,expected.as_deref().ok_or("duration fixture required")?,warm,measure,pid,begin,begin_host).await?;
                } else {receive_data(wire,&args[2],expected.as_deref(),size,pid,begin).await?;}
            }
            _=>return Err("wrong TLS role".into())
        }
    }else{
        let repeats:usize=if timed{0}else{args[3].parse()?};let blob=blob.ok_or("missing source")?;
        let wire=inbound.recv().await.ok_or("benchmark listener stopped")?.claim();
        match config.tls {
            TlsConfig::Plain=>if timed{duration::serve(wire,&blob).await?}else{serve_data(wire,&blob,repeats).await?},
            TlsConfig::Accept(tls)=>{
                let mut wire=tokio_rustls::TlsAcceptor::from(tls).accept(wire).await?;
                wire.get_mut().0.authorize_peer();
                if timed{duration::serve(wire,&blob).await?;}else{serve_data(wire,&blob,repeats).await?;}
            }
            _=>return Err("wrong TLS role".into())
        }
    }
    Ok(())
}


#[cfg(all(target_os="linux",test))]
#[test]
fn exact_fixture_detects_wrong_cycle_and_every_data_byte() {
    let blob=vec![93u8;2*CHUNK];
    let mut first=blob[..CHUNK].to_vec();
    first[..8].copy_from_slice(&1u64.to_be_bytes());
    assert!(exact_chunk(&blob,blob.len(),&first));
    assert!(!exact_chunk(&blob,0,&first));
    first[CHUNK-1]^=1;
    assert!(!exact_chunk(&blob,blob.len(),&first));
    let mut next=blob[CHUNK..].to_vec();
    assert!(exact_chunk(&blob,CHUNK,&next));
    next[CHUNK/2]^=1;
    assert!(!exact_chunk(&blob,CHUNK,&next));
    assert!(!exact_chunk(&blob,CHUNK,&next[..CHUNK-1]));
}
