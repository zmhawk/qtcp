import hashlib,http.client,json,os,sys,time
want=sys.argv[1];size=int(sys.argv[2]);server=sys.argv[3];client=sys.argv[4]
hz=os.sysconf('SC_CLK_TCK')
def stat(pid):
    s=open('/proc/'+pid+'/stat').read().rsplit(')',1)[1].split();return [int(s[11]),int(s[12])]
def snap(n):
    before=time.monotonic();a=stat(server);b=stat(client);after=time.monotonic()
    return {'time':(before+after)/2,'bytes':n,'tx':a,'rx':b}
def metrics(x,y):
    dt=y['time']-x['time'];n=y['bytes']-x['bytes'];d={'seconds':dt,'bytes':n,'mbps':n*8/dt/1e6}
    for k in ('tx','rx'):
        cpu=sum(j-i for i,j in zip(x[k],y[k]))/hz
        d[k+'_cpu_pct_one_core']=100*cpu/dt;d[k+'_cpu_seconds_per_gib']=cpu/(n/2**30) if n else None
    return d
begin=snap(0);c=http.client.HTTPConnection('127.0.0.1',10821,timeout=120);c.request('GET','/blob',headers={'Connection':'close'});r=c.getresponse();assert r.status==200 and int(r.getheader('Content-Length'))==size
h=hashlib.sha256();total=0;start=prev=a=b=None;gaps=[];last_read=None;first_byte=None;last_wall=None;stalls=[];trace_phase=os.environ.get("QTCP_LAB_TAIL_PHASES")=="1"
# Opt-in timing decomposition for slow body reads. Only metadata is saved.
trace_read=os.environ.get("QTCP_LAB_APP_READ_PROBE")=="1"
app_reads=[]
try:
    while True:
        read_start=time.time_ns() if trace_read else None
        cpu_start=time.thread_time_ns() if trace_read else None
        data=r.read(65536)
        read_end=time.time_ns() if trace_read else None
        cpu_end=time.thread_time_ns() if trace_read else None
        if not data:break
        h.update(data);total+=len(data);now=time.monotonic()
        wall=time.time_ns() if trace_phase else None
        if last_read is not None:
            gap=(now-last_read)*1000;gaps.append(gap)
            if trace_phase and gap>=100:stalls.append({'start_ns':last_wall,'end_ns':wall,'ms':gap,'body_end':total})
            if trace_read and gap>=100:
                app_reads.append(dict(body_end=total,start_ns=read_start,end_ns=read_end,
                    read_ms=(read_end-read_start)/1e6,thread_cpu_ms=(cpu_end-cpu_start)/1e6,
                    outside_read_ms=gap-(read_end-read_start)/1e6))
        else: first_byte=(now-begin['time'])*1000
        last_read=now;last_wall=wall
        if start is None:
            start=prev=snap(total)
            if marker:=os.environ.get('QTCP_PROFILE_READY'):
                with open(marker,'w') as f: f.write(str(start['time']))
        elapsed=now-start['time']
        if a is None and elapsed>=10:a=snap(total)
        if a is not None and b is None and elapsed>=60:b=snap(total)
        if now-prev['time']>=1:
            x=snap(total);print('SAMPLE '+json.dumps({'elapsed':x['time']-start['time'],**metrics(prev,x)}),flush=True);prev=x
except BaseException:
    print('INCOMPLETE '+json.dumps({'bytes':total,'sha256':h.hexdigest()}),flush=True);raise
end=snap(total);c.close()
assert h.hexdigest()==want and total==size,(h.hexdigest(),total,size)
d={'verified_bytes':total,'full':metrics(begin,end),'body':metrics(start,end),'steady_10_60':metrics(a,b) if a is not None and b is not None else None,'steady_10_to_end':metrics(a,end) if a is not None and end['time']>a['time'] else None}
v=sorted(gaps)
def q(p): return v[min(len(v)-1, max(0, int(__import__('math').ceil(p*len(v)))-1))] if v else None
thresholds=[50,100,150,250,300,450,600,900]
if trace_phase: print('STALLS '+json.dumps(stalls),flush=True)
if trace_read: print('APPREADS '+json.dumps(app_reads),flush=True)
print('TAIL '+json.dumps({'first_64k_ms':first_byte,'intervals':len(gaps),'p95_ms':q(.95),'p99_ms':q(.99),'p999_ms':q(.999),'max_ms':max(v,default=0),'counts_ge_ms':{str(t):sum(g>=t for g in v) for t in thresholds},'sum_stall_ge_ms':{str(t):sum(g for g in v if g>=t) for t in thresholds}}),flush=True)
print(json.dumps(d),flush=True)
