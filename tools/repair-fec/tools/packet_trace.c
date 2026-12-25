/* Isolated test namespace only: header metadata (no payload retention).
 * TPACKET_V3 receive ring + kernel port filter. Writes packed records; use
 * trace_analysis.py. SIGTERM drains user blocks and reports kernel drops. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdatomic.h>
static volatile sig_atomic_t stop;
static void finish(int sig){(void)sig;stop=1;}
static uint16_t u16(const unsigned char *p){return ((uint16_t)p[0]<<8)|p[1];}
static uint32_t u32(const unsigned char *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
struct __attribute__((packed)) rec {
    uint64_t ns;
    uint32_t seq, ack;
    uint16_t payload, iplen, ipid, src, dst, checksum, win;
    uint8_t flags, sack_n;
    uint32_t sack[8];
};
static uint64_t records,malformed;
static int sender_mode;
static int forward_only;
static void capture(FILE *out,const struct tpacket3_hdr *h){
    const unsigned char *eth=(const unsigned char *)h+h->tp_mac;
    size_t n=h->tp_snaplen;
    if(n<54 || u16(eth+12)!=ETH_P_IP)return;
    const unsigned char *ip=eth+14;size_t ihl=(ip[0]&15)*4;
    if(ihl<20||ip[9]!=6||n<14+ihl+20){malformed++;return;}
    const unsigned char *t=ip+ihl;size_t thl=(t[12]>>4)*4;
    uint16_t iplen=u16(ip+2);if(thl<20||iplen<ihl+thl){malformed++;return;}
    struct rec r={0};r.ns=(uint64_t)h->tp_sec*1000000000+h->tp_nsec;
    const struct sockaddr_ll *sll=(const struct sockaddr_ll*)((const char*)h+TPACKET_ALIGN(sizeof(*h)));
    int outgoing=sll->sll_pkttype==PACKET_OUTGOING;
    if(sender_mode){if(outgoing ? u16(t)!=41000 : u16(t+2)!=41000)return;}
    else if(outgoing ? u16(t+2)!=41000 : u16(t)!=41000)return;
    // Optional single-flow forward-only mode: skip ACK traffic and
    // retain only the TCP metadata needed to match data packet identity.
    if(forward_only && (u16(t)!=41000 || iplen==ihl+thl || ((t[13]&0x30)==0x20)))return;
    r.seq=u32(t+4);r.ack=u32(t+8);r.payload=iplen-ihl-thl;r.iplen=iplen;r.ipid=u16(ip+4);r.src=u16(t);r.dst=u16(t+2);r.checksum=u16(t+16);r.win=u16(t+14);r.flags=t[13];
    if(!forward_only && n>=14+ihl+thl){for(size_t j=20;j<thl;){uint8_t kind=t[j];if(kind==0)break;if(kind==1){j++;continue;}if(j+1>=thl||t[j+1]<2||j+t[j+1]>thl)break;uint8_t len=t[j+1];if(kind==5&&(len-2)%8==0){r.sack_n=(len-2)/8;if(r.sack_n>4)r.sack_n=4;for(unsigned i=0;i<2*r.sack_n;i++)r.sack[i]=u32(t+j+2+4*i);}j+=len;}}
    // Forward metadata layout is the prefix ending at flags/sack count,
    // with no SACK range array. All payload remains uncaptured/unwritten.
    if(fwrite(&r,forward_only ? 32 : sizeof(r),1,out)!=1){perror("write trace");stop=1;}else records++;
}
int main(int argc,char **argv){
    if(argc!=4 && argc!=5){fprintf(stderr,"usage: %s interface metadata-file sender|receiver [forward]\n",argv[0]);return 2;}
    forward_only=argc==5 && !strcmp(argv[4],"forward");if(argc==5&&!forward_only)return 2;
    sender_mode=!strcmp(argv[3],"sender");if(!sender_mode&&strcmp(argv[3],"receiver"))return 2;
    signal(SIGTERM,finish);signal(SIGINT,finish);
    int fd=socket(AF_PACKET,SOCK_RAW,htons(ETH_P_ALL));if(fd<0){perror("socket");return 1;}
    int ver=TPACKET_V3;if(setsockopt(fd,SOL_PACKET,PACKET_VERSION,&ver,sizeof(ver))){perror("version");return 1;}
    struct sock_filter filter[]={
      BPF_STMT(BPF_LD|BPF_H|BPF_ABS,12), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,ETH_P_IP,0,7),
      BPF_STMT(BPF_LD|BPF_B|BPF_ABS,23), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,6,0,5),
      BPF_STMT(BPF_LDX|BPF_B|BPF_MSH,14),BPF_STMT(BPF_LD|BPF_H|BPF_IND,14),
      BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,41000,2,0),BPF_STMT(BPF_LD|BPF_H|BPF_IND,16),
      BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,41000,0,1),BPF_STMT(BPF_RET|BPF_K,96),BPF_STMT(BPF_RET|BPF_K,0)};
    /* non-IP or non-TCP should jump to drop, not accept. */
    filter[1].jf=8;filter[3].jf=6;
    if(forward_only) {
        // Source port only, no reverse ACK duplication. Header snaplen
        // stays 96 to tolerate IPv4/TCP options.
        filter[6].jf=3;
    }
    struct sock_fprog prog={.len=sizeof(filter)/sizeof(filter[0]),.filter=filter};
    if(setsockopt(fd,SOL_SOCKET,SO_ATTACH_FILTER,&prog,sizeof(prog))){perror("filter");return 1;}
    struct ifreq ifr={0};strncpy(ifr.ifr_name,argv[1],IFNAMSIZ-1);
    /* if_nametoindex declaration via net/if.h conflicts with linux/if.h; use ioctl. */
    extern int ioctl(int,unsigned long,...);
    if(ioctl(fd,0x8933,&ifr)){perror("ifindex");return 1;}
    struct sockaddr_ll addr={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_ALL),.sll_ifindex=ifr.ifr_ifindex};
    if(bind(fd,(struct sockaddr*)&addr,sizeof(addr))){perror("bind");return 1;}
    struct tpacket_req3 req={.tp_block_size=1<<20,.tp_block_nr=16,.tp_frame_size=2048,.tp_retire_blk_tov=50};req.tp_frame_nr=req.tp_block_size*req.tp_block_nr/req.tp_frame_size;
    if(setsockopt(fd,SOL_PACKET,PACKET_RX_RING,&req,sizeof(req))){perror("ring");return 1;}
    size_t ring_size=req.tp_block_size*req.tp_block_nr;void *ring=mmap(NULL,ring_size,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);if(ring==MAP_FAILED){perror("mmap");return 1;}
    FILE *out=fopen(argv[2],"wb");if(!out){perror("open trace");return 1;}setvbuf(out,NULL,_IOFBF,1<<20);
    unsigned b=0;struct pollfd p={.fd=fd,.events=POLLIN};
    fprintf(stderr,"trace ready interface=%s record_size=%zu\n",argv[1],forward_only ? (size_t)32 : sizeof(struct rec));
    for(;;){struct tpacket_block_desc *blk=(struct tpacket_block_desc *)((char*)ring+b*req.tp_block_size);
      if(!(atomic_load_explicit((_Atomic uint32_t*)&blk->hdr.bh1.block_status,memory_order_acquire)&TP_STATUS_USER)){
        if(stop)break;poll(&p,1,100);continue;}
      struct tpacket3_hdr *h=(struct tpacket3_hdr *)((char *)blk+blk->hdr.bh1.offset_to_first_pkt);
      for(unsigned i=0;i<blk->hdr.bh1.num_pkts;i++){capture(out,h);if(!h->tp_next_offset)break;h=(struct tpacket3_hdr *)((char*)h+h->tp_next_offset);}
      atomic_store_explicit((_Atomic uint32_t*)&blk->hdr.bh1.block_status,TP_STATUS_KERNEL,memory_order_release);b=(b+1)%req.tp_block_nr;
    }
    struct tpacket_stats_v3 st={0};socklen_t sz=sizeof(st);getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&st,&sz);
    fprintf(stderr,"trace records=%llu drops=%u packets=%u freeze=%u malformed=%llu\n",(unsigned long long)records,st.tp_drops,st.tp_packets,st.tp_freeze_q_cnt,(unsigned long long)malformed);
    fclose(out);munmap(ring,ring_size);close(fd);return st.tp_drops?3:0;
}
