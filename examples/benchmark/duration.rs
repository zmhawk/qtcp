//! Benchmark-only duration framing shared with tools/benchmark/tunnel.py.
use super::{snap, metric, Snap, Error, CHUNK};
use std::{fs,io,time::{Duration,Instant}};
use tokio::io::{AsyncRead,AsyncReadExt,AsyncWrite,AsyncWriteExt};

const START:u8=3;
const STOP:u8=4;
const ACK:u8=2;
const END:u64=u64::MAX;

fn fill_block(blob:&[u8],index:u64,block:&mut [u8])->Result<(),Error>{
    if blob.is_empty() || blob.len()%CHUNK!=0 || index==END || block.len()!=CHUNK {
        return Err("invalid duration fixture or index".into());
    }
    let at=(index%(blob.len()/CHUNK) as u64) as usize*CHUNK;
    block[..8].copy_from_slice(&index.to_be_bytes());
    block[8..].copy_from_slice(&blob[at+8..at+CHUNK]);
    Ok(())
}
fn end_block(total:usize,block:&mut [u8])->Result<(),Error>{
    block.fill(0);
    block[..8].copy_from_slice(&END.to_be_bytes());
    block[8..16].copy_from_slice(&u64::try_from(total)?.to_be_bytes());
    Ok(())
}
fn check_block(blob:&[u8],index:u64,data:&[u8])->bool{
    if data.len()!=CHUNK || blob.is_empty() || blob.len()%CHUNK!=0 || index==END{return false;}
    let at=(index%(blob.len()/CHUNK) as u64) as usize*CHUNK;
    data[..8]==index.to_be_bytes() && data[8..]==blob[at+8..at+CHUNK]
}

pub(super) async fn serve(mut wire:impl AsyncRead+AsyncWrite+Unpin,blob:&[u8])->Result<(),Error>{
    if wire.read_u8().await?!=START{return Err("invalid duration START".into());}
    let (mut reader,mut writer)=tokio::io::split(wire);
    let mut stop=Box::pin(reader.read_u8());
    let mut block=vec![0;CHUNK];
    let mut index=0u64;
    loop{
        fill_block(blob,index,&mut block)?;
        // A pending write is never cancelled on STOP: finish the entire
        // current block, then append END and the verified byte count.
        let mut writing=Box::pin(writer.write_all(&block));
        tokio::select!{
            biased;
            marker=&mut stop=>{
                if marker?!=STOP{return Err("invalid duration STOP".into());}
                writing.await?;
                index+=1;
                break;
            }
            result=&mut writing=>{result?;index+=1;}
        }
    }
    drop(stop);
    let total=usize::try_from(index)?.checked_mul(CHUNK).ok_or("duration byte count overflow")?;
    end_block(total,&mut block)?;
    writer.write_all(&block).await?;
    writer.flush().await?;
    let mut reply=[0u8;9];
    reader.read_exact(&mut reply).await?;
    if reply[0]!=ACK || reply[1..]!=u64::try_from(total)?.to_be_bytes(){
        return Err("duration verification ACK mismatch".into());
    }
    // The verifier must not exit while its final ACK only resides in its
    // user-space send buffer. Echo the verified count after receiving it.
    writer.write_all(&reply).await?;
    writer.flush().await?;
    println!("DURATION_VERIFIED {total}");
    // Keep the qtcp device alive for the isolated harness to collect stats.
    std::future::pending::<()>().await;
    Ok(())
}

fn metric_or_zero(a:Snap,b:Snap)->String{
    if b.n>a.n {return metric(a,b);}
    let seconds=(b.time-a.time).as_secs_f64();
    format!("{{\"seconds\":{seconds},\"bytes\":0,\"mbps\":0.0,\"tx_cpu_seconds_per_gib\":null,\"rx_cpu_seconds_per_gib\":null}}")
}
fn rss(pid:u32)->Result<u64,Error>{
    let status=fs::read_to_string(format!("/proc/{pid}/status"))?;
    Ok(status.lines().find_map(|l|l.strip_prefix("VmHWM:")).ok_or("missing peak RSS")?
       .split_whitespace().next().ok_or("missing peak RSS value")?.parse()?)
}
pub(super) fn host_cpu()->Result<u64,Error>{
    let data=fs::read_to_string("/proc/stat")?;
    let entries:Vec<u64>=data.lines().next().ok_or("missing cpu stat")?.split_whitespace().skip(1)
        .map(str::parse).collect::<Result<_,_>>()?;
    if entries.len()<7{return Err("incomplete cpu stat".into());}
    Ok([0,1,2,5,6].iter().map(|i|entries[*i]).sum())
}
#[derive(Clone,Copy)]
struct Boundary{process:Snap,host:u64}
fn boundary(n:usize,pid:u32)->Result<Boundary,Error>{Ok(Boundary{process:snap(n,pid)?,host:host_cpu()?})}
fn metric_with_host(a:Boundary,b:Boundary)->String{
    let mut value=metric_or_zero(a.process,b.process);
    value.pop();
    let count=b.process.n-a.process.n;
    if count==0{value.push_str(",\"whole_vm_cpu_seconds_per_gib\":null}");}
    else{
        let hz=unsafe{libc::sysconf(libc::_SC_CLK_TCK)} as f64;
        let cpu=(b.host-a.host) as f64/hz/(count as f64/1073741824.);
        value.push_str(&format!(",\"whole_vm_cpu_seconds_per_gib\":{cpu}}}"));
    }
    value
}

struct Window{
    first:Option<Instant>,
    start:Option<Boundary>,
    end:Option<Boundary>,
    last:Option<Instant>,
    gaps:Vec<f64>,
    warm:Duration,
    measure:Duration,
}
impl Window {
    fn new(warm:Duration,measure:Duration)->Self{
        Self{first:None,start:None,end:None,last:None,gaps:Vec::new(),warm,measure}
    }
    fn next(&self)->Option<Instant>{
        if self.end.is_some(){return None;}
        self.first.map(|first|first+self.warm+if self.start.is_some(){self.measure}else{Duration::ZERO})
    }
    // Returns true only once when STOP must be sent.
    fn advance(&mut self,now:Instant,total:usize,pid:u32)->Result<bool,Error>{
        let Some(first)=self.first else{return Ok(false);};
        if self.start.is_none() && now>=first+self.warm {
            let start=boundary(total,pid)?;
            self.last=Some(start.process.time);
            self.start=Some(start);
        }
        if self.end.is_none() && now>=first+self.warm+self.measure {
            let end=boundary(total,pid)?;
            let start=self.start.ok_or("missing warmup boundary")?;
            let elapsed=(end.process.time-start.process.time).as_secs_f64();
            if elapsed<self.measure.as_secs_f64()-0.05 || elapsed>self.measure.as_secs_f64()+0.5 {
                return Err("duration measurement deadlines were not reached accurately".into());
            }
            self.gaps.push(end.process.time.saturating_duration_since(self.last.ok_or("missing tail boundary")?).as_secs_f64()*1000.);
            self.end=Some(end);
            return Ok(true);
        }
        Ok(false)
    }
    fn delivered(&mut self,now:Instant){
        if self.start.is_some() && self.end.is_none(){
            self.gaps.push(now.saturating_duration_since(self.last.unwrap()).as_secs_f64()*1000.);
            self.last=Some(now);
        }
    }
}

pub(super) async fn receive(mut wire:impl AsyncRead+AsyncWrite+Unpin,blob:&[u8],warm:Duration,measure:Duration,pid:u32,begin:Snap,begin_host:u64)->Result<(),Error>{
    wire.write_u8(START).await?;
    wire.flush().await?;
    let mut window=Window::new(warm,measure);
    let mut block=vec![0;CHUNK];
    let mut total=0usize;
    let mut pos=0usize;
    let mut index=0u64;
    let begin=Boundary{process:begin,host:begin_host};
    loop{
        let now=Instant::now();
        if window.advance(now,total,pid)? {
            wire.write_u8(STOP).await?;
            wire.flush().await?;
        }
        // AsyncReadExt::read is cancellation safe. A timeout can therefore
        // split a data block at either boundary without hiding bytes.
        let deadline=window.next().unwrap_or_else(||now+Duration::from_secs(120));
        let read=tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),wire.read(&mut block[pos..])).await;
        let count=match read{
            Ok(result)=>result?,
            Err(error)=>{if window.first.is_none()||window.end.is_some(){return Err(error.into());}continue;}
        };
        if count==0{return Err("premature EOF before duration END".into());}
        let now=Instant::now();
        if window.first.is_none(){window.first=Some(now);}
        if window.advance(now,total,pid)? {
            wire.write_u8(STOP).await?;
            wire.flush().await?;
        }
        total=total.checked_add(count).ok_or("byte count overflow")?;
        pos+=count;
        if pos!=CHUNK{continue;}
        if block[..8]==END.to_be_bytes(){
            if window.end.is_none(){return Err("duration END before measurement cutoff".into());}
            total-=CHUNK;
            if block[8..16]!=u64::try_from(total)?.to_be_bytes() || block[16..].iter().any(|b|*b!=0){
                return Err("duration END or byte count mismatch".into());
            }
            break;
        }
        if !check_block(blob,index,&block){
            return Err(io::Error::other(format!("duration byte mismatch at block {index}")).into());
        }
        window.delivered(now);
        index+=1;
        pos=0;
    }
    let start=window.start.ok_or("missing duration warmup")?;
    let end=window.end.ok_or("missing duration cutoff")?;
    let first=window.first.ok_or("missing first payload")?;
    if usize::try_from(index)?.checked_mul(CHUNK)!=Some(total) || total<end.process.n {
        return Err("duration delivery accounting mismatch".into());
    }
    let finish=boundary(total,pid)?;
    let tx_rss=rss(pid)?;
    let rx_rss=rss(std::process::id())?;
    wire.write_u8(ACK).await?;
    wire.write_u64(total.try_into()?).await?;
    wire.flush().await?;
    let mut confirmation=[0u8;9];
    tokio::time::timeout(Duration::from_secs(30),wire.read_exact(&mut confirmation)).await??;
    if confirmation[0]!=ACK || confirmation[1..]!=u64::try_from(total)?.to_be_bytes(){
        return Err("duration sender confirmation mismatch".into());
    }
    // The measurement and CPU snapshots were closed before this handshake.
    let mut gaps=window.gaps;
    gaps.sort_by(f64::total_cmp);
    let p999=gaps[(0.999*gaps.len() as f64).ceil().max(1.) as usize-1];
    let longest=gaps.last().unwrap();
    let count300=gaps.iter().filter(|g|**g>=300.).count();
    println!("{{\"verified_bytes\":{total},\"verification\":\"exact\",\"full\":{},\"body\":{},\"measurement_window_complete\":true,\"duration\":{{\"warmup_seconds\":{},\"measure_seconds\":{},\"actual_measure_seconds\":{},\"first_payload_seconds\":{},\"warmup_bytes\":{},\"measured_bytes\":{},\"drain_bytes\":{},\"actual_total_seconds\":{}}},\"p999_delivery_gap_ms\":{p999},\"max_delivery_gap_ms\":{longest},\"delivery_gaps_ge_300ms\":{count300},\"tx_peak_rss_kib\":{tx_rss},\"rx_peak_rss_kib\":{rx_rss}}}",
             metric_with_host(begin,finish),metric_with_host(start,end),warm.as_secs_f64(),measure.as_secs_f64(),
             (end.process.time-start.process.time).as_secs_f64(),(first-begin.process.time).as_secs_f64(),
             start.process.n,end.process.n-start.process.n,total-end.process.n,
             (finish.process.time-begin.process.time).as_secs_f64());
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn duration_oracle_checks_absolute_index_and_every_byte(){
        let mut blob=vec![17;CHUNK*2];blob[CHUNK+17]=99;
        let mut block=vec![0;CHUNK];
        fill_block(&blob,3,&mut block).unwrap();
        assert!(check_block(&blob,3,&block));
        assert!(!check_block(&blob,1,&block));
        block[CHUNK-1]^=1;
        assert!(!check_block(&blob,3,&block));
        end_block(CHUNK*8,&mut block).unwrap();
        assert_eq!(&block[..8],&END.to_be_bytes());
        assert_eq!(&block[8..16],&(CHUNK as u64*8).to_be_bytes());
        assert!(block[16..].iter().all(|b|*b==0));
    }
    #[tokio::test]
    async fn stop_finishes_partial_block_and_verifies_end_count(){
        let blob=vec![41;CHUNK*2];
        let (server,mut client)=tokio::io::duplex(1024);
        let fixture=blob.clone();
        let task=tokio::spawn(async move {serve(server,&fixture).await});
        client.write_u8(START).await.unwrap();
        let mut block=vec![0;CHUNK];
        client.read_exact(&mut block[..17]).await.unwrap();
        client.write_u8(STOP).await.unwrap();
        client.read_exact(&mut block[17..]).await.unwrap();
        assert!(check_block(&blob,0,&block));
        let mut count=1u64;
        loop{
            client.read_exact(&mut block).await.unwrap();
            if block[..8]==END.to_be_bytes(){
                assert_eq!(block[8..16],(count*CHUNK as u64).to_be_bytes());
                assert!(block[16..].iter().all(|b|*b==0));
                break;
            }
            assert!(check_block(&blob,count,&block));
            count+=1;
        }
        client.write_u8(ACK).await.unwrap();
        client.write_u64(count*CHUNK as u64).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(),ACK);
        assert_eq!(client.read_u64().await.unwrap(),count*CHUNK as u64);
        tokio::task::yield_now().await;
        task.abort();
    }

}
