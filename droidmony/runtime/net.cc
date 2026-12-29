// The network as HarmonyOS' services see it. An app may use sockets as it likes but may neither hear nor change how the phone is connected, so the
// kernel's side of that talk (netlink, interface ioctls, DHCP) is played here: "wlan0" while Android is on Wi-Fi, "rmnet0" for mobile data (drivers/sim/ril.cc), a cable "eth0" for anything else, all with the address Android gave the phone.
// Data goes straight through Android's own sockets.
#include "arena.h"
extern char root[]; extern int rootlen;
struct Nlh{ u32 len; u16 type,flags; u32 seq,pid; };
struct Un{ u16 fam; char p[108]; };
struct Cfg{ u32 ip,prefix,gw,dns,kind; };                                   // run/net, written by the app: numbers, addresses as in memory; kind: 0 not connected, 1 cable, 2 Wi-Fi, 3 mobile
enum{ LO=1,ETH=2,WLAN=3,RMNET=4,LAST=4 }; static const char*const IF[]={0,"lo","eth0","wlan0","rmnet0"}; static int byname(const char*n){ for(int i=1;i<=LAST;i++)if(eq(n,IF[i]))return i; return 0; }
struct Mac{ u8 b[6]; }; static Mac mac(int i){ return i==LO?Mac{}:Mac{{2,0x6d,0x73,0x68,0,(u8)(i-1)}}; }
static bool used;                                                           // this process has such a socket
static Cfg cfg(){ Cfg c={}; char b[400]; memcpy(b,root,rootlen); memcpy(b+rootlen,"/../run/net",12); i64 f=sc(N_openat,-100,(u64)b,02000000); if(f<0)return c; i64 n=sc(N_read,f,(u64)b,200); sc(N_close,f); u32 v[5]={}; int k=0; bool in=false; for(i64 i=0;i<n&&k<5;i++){ if(b[i]>='0'&&b[i]<='9'){ v[k]=v[k]*10+(b[i]-'0'); in=true; } else if(in){ k++; in=false; } } c.ip=v[0]; c.prefix=v[1]; c.gw=v[2]; c.dns=v[3]; c.kind=v[4]; return c; }
static bool has(u32&m,int i){ return __atomic_load_n(&m,__ATOMIC_ACQUIRE)>>i&1; } static bool turn(u32&m,int i,bool on){ u32 b=1u<<i,o=on?__atomic_fetch_or(&m,b,__ATOMIC_ACQ_REL):__atomic_fetch_and(&m,~b,__ATOMIC_ACQ_REL); return !!(o&b)!=on; }
/// Is there a connection behind it: a cable while Android has something else than Wi-Fi, the radio once HarmonyOS has logged in (drivers/wifi/wpa.cc says so).
static bool carrier(int i,const Cfg&c){ return i==LO||(i==ETH?c.kind==1:i==RMNET?c.kind!=0:has(A->net.link,i)); }
static u32 mask(u32 p){ return p?__builtin_bswap32(~0u<<(32-(p>32?32:p))):0; }
// ---- sockets ---- a datagram socket that sends to itself: its queue holds the answers. Its name says what it is: 0 "mshnl" protocol instance number
enum{ IP=20,ARP=21 };                                                        // beside the netlink protocols: packet sockets, for DHCP and "who has this address"
static const int NAME=2+1+5+1+16;
static void hex(char*w,u64 v){ for(int i=0;i<8;i++)w[i]="0123456789abcdef"[v>>(28-4*i)&15]; }
static void mkname(Un&u,int proto,u32 id){ u.fam=1; u.p[0]=0; memcpy(u.p+1,"mshnl",5); u.p[6]='A'+proto; hex(u.p+7,A->magic); hex(u.p+15,id); }
static int ours(const void*a,u32 l,u32*id=0){ const Un*u=(const Un*)a; if(l!=(u32)NAME||u->fam!=1||u->p[0]||memcmp(u->p+1,"mshnl",5))return -1; if(id){ *id=0; for(int i=0;i<8;i++){ char c=u->p[15+i]; *id=*id<<4|(u32)(c<='9'?c-'0':c-'a'+10); } } return u->p[6]-'A'; }
static int which(u64 fd,u32*id=0){ if(!used)return -1; Un u; u32 l=sizeof u; return sc(204,fd,(u64)&u,(u64)&l)?-1:ours(&u,l,id); }
bool net_socket(u64*x,i64&r){ int p=(int)x[2]; if(x[0]==17)p=(u16)p==0x0608?ARP:(u16)p==0x0008?IP:22; else if(x[0]!=16||(p&&p!=15&&p!=16))return false; if(!arena_have())return false; r=sc(198,1,2|(x[1]&~15ul),0); if(r<0)return true; Un u; mkname(u,p,__atomic_add_fetch(&A->net.ids,1,__ATOMIC_RELAXED)); i64 e=sc(200,r,(u64)&u,NAME); if(e){ sc(N_close,r); r=e; return true; } used=true; return true; }
static void listen_on(int proto,u32 id){ if(proto==16)return; for(auto&l:A->net.l){ u64 z=0,v=(u64)(proto+1)<<32|id; if(__atomic_load_n(&l,__ATOMIC_RELAXED)==v||__atomic_compare_exchange_n(&l,&z,v,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED))return; } }
static void tell_all(int proto,const void*b,u32 n){ static int s=-1; if(s<0)s=(int)sc(198,1,2|02000000|04000,0); if(s<0)return; for(auto&l:A->net.l){ u64 v=__atomic_load_n(&l,__ATOMIC_ACQUIRE); if((int)(v>>32)!=proto+1)continue; Un u; mkname(u,proto,(u32)v); if(sc(206,s,(u64)b,n,0x40,(u64)&u,NAME)==-111)__atomic_compare_exchange_n(&l,&v,0ul,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED); } }
// ---- messages ----
struct Msg{ alignas(8) u8 b[3000]; u32 n=0,at=0; void begin(u16 type,u16 fl,const Nlh&q){ at=n; Nlh h={0,type,fl,q.seq,q.pid}; memcpy(b+n,&h,16); n+=16; } void raw(const void*p,u32 l){ memcpy(b+n,p,l); n+=l; while(n&3)b[n++]=0; } void attr(u16 t,const void*p,u32 l){ u16 h[2]={(u16)(l+4),t}; memcpy(b+n,h,4); n+=4; raw(p,l); } void a32(u16 t,u32 v){ attr(t,&v,4); } void end(){ u32 l=n-at; memcpy(b+at,&l,4); } };
static void link(Msg&m,const Nlh&q,u16 fl,int i,const Cfg&c){ bool lo=i==LO,up=lo||has(A->net.up,i),on=up&&carrier(i,c); struct{ u8 f,p; u16 type; int i; u32 flags,change; } h={0,0,(u16)(lo?772:1),i,lo?0x10049u:!up?0x1002u:on?0x11043u:0x1003u,~0u}; Mac a=mac(i); u8 o=lo?0:on?6:2,k=on; m.begin(16,fl,q); m.raw(&h,16); m.attr(3,IF[i],strlen(IF[i])+1); m.a32(4,lo?65536:1500); m.attr(1,a.b,6); m.attr(16,&o,1); m.attr(33,&k,1); m.end(); }
static void addr(Msg&m,const Nlh&q,u16 type,u16 fl,int i,const Cfg&c){ bool lo=i==LO; u8 h[8]={2,(u8)(lo?8:c.prefix),0x80,(u8)(lo?254:0),(u8)i,0,0,0}; m.begin(type,fl,q); m.raw(h,8); u32 a=lo?0x0100007f:c.ip; m.a32(1,a); m.a32(2,a); if(!lo)m.a32(4,a|~mask(c.prefix)); m.attr(3,IF[i],strlen(IF[i])+1); m.end(); }
static void route(Msg&m,const Nlh&q,u16 fl,int i,const Cfg&c){ u8 h[12]={2,0,0,0,254,3,0,1}; m.begin(24,fl,q); m.raw(h,12); m.a32(15,254); m.a32(5,c.gw); m.a32(4,i); m.a32(7,c.ip); m.end(); }
static void err(Msg&m,const Nlh&q,int e){ m.begin(2,0,q); m.raw(&e,4); m.raw(&q,16); m.end(); }
static void tell_link(int i){ Msg m; Nlh q={}; link(m,q,0,i,cfg()); tell_all(0,m.b,m.n); }
static void link_up(int i,bool up){ if(turn(A->net.up,i,up))tell_link(i); }
static void addr_set(int i,bool on){ turn(A->net.addr,i,on); Msg m; Nlh q={}; addr(m,q,on?20:21,0,i,cfg()); tell_all(0,m.b,m.n); }
/// `msh -d` calls this when the app has written run/net anew: whoever watches the cable hears of it. The Wi-Fi side notices by itself.
void net_changed(){ static u32 last=~0u; Cfg c=cfg(); bool on=carrier(ETH,c); if(last!=on){ last=on; if(has(A->net.up,ETH))tell_link(ETH); } }
/// The kernel's news about devices (uevents), as far as the app tells any (the battery): `msh -d` gives what it writes into run/uevent to whoever listens; lines there, strings with a zero at the end on the way.
void uev_tell(){ static u64 last; char b[400]; memcpy(b,root,rootlen); memcpy(b+rootlen,"/../run/uevent",15); i64 f=sc(N_openat,-100,(u64)b,02000000); if(f<0)return; static char m[2048]; i64 n=sc(N_read,(u64)f,(u64)m,sizeof m); sc(N_close,(u64)f); if(n<=0)return;
  u64 h=1469598103934665603ull; for(i64 i=0;i<n;i++){ h=(h^(u8)m[i])*1099511628211ull; if(m[i]=='\n')m[i]=0; } if(h==last)return; last=h; tell_all(15,m,(u32)n); } // the same as before: another file of run has changed
/// HarmonyOS counts the traffic of each interface with a program in the kernel (bpf), which Android does not let an app have. Its table is played here, from what the app writes into /dev/msh/traffic:
/// a line per interface, its number and the packets and bytes that came and went. They are those of this app alone, so of all that runs in HarmonyOS. Other tables do not exist.
i64 net_bpf(int cmd,u32*a,u64 size){ static u64 ino; if(!a||size<32)return -EINVAL; u64 st[16]; auto same=[&](u32 fd){ return ino&&!sc(N_fstat,fd,(u64)st)&&st[1]==ino; };
  if(cmd==7){ const char*p=*(const char**)a,*q=p; if(!p)return -EFAULT; while(*q)q++; static const char w[]="/iface_stats_map"; if(q-p<16||memcmp(q-16,w,16))return -ENOENT; char b[400]; memcpy(b,root,rootlen); memcpy(b+rootlen,"/dev/msh/traffic",17); i64 f=sc(N_openat,-100,(u64)b,02000000); if(f>=0&&!sc(N_fstat,(u64)f,(u64)st))ino=st[1]; return f; }
  if((cmd!=1&&cmd!=4)||!same(a[0]))return -ENOSYS; char b[600]; i64 n=sc(N_pread,a[0],(u64)b,599,0); if(n<0)return n; b[n]=0; u64 v[5],*key=*(u64**)(a+2),*out=*(u64**)(a+4); int k=0; bool in=false,next=cmd==4&&!key; if(!out||(cmd==1&&!key))return -EFAULT; v[0]=0;
  for(i64 i=0;i<n;i++){ if(b[i]>='0'&&b[i]<='9'){ if(!in)v[k]=0; in=true; v[k]=v[k]*10+(u64)(b[i]-'0'); continue; } if(in&&k<4)k++; in=false; if(b[i]!='\n')continue; k=0; if(cmd==1){ if(v[0]==*key){ memcpy(out,v+1,32); return 0; } } else { if(next){ *out=v[0]; return 0; } if(v[0]==*key)next=true; } } return -ENOENT; }
static int asks(const Nlh*h,u32 l){ const u8*p=(const u8*)h; int i=0; if(l>=32)memcpy(&i,p+20,4); if(i)return i>=1&&i<=LAST?i:-1; for(u32 o=32;o+4<=l;){ u16 a[2]; memcpy(a,p+o,4); if(a[0]<4)break; if(a[1]==3&&o+a[0]<=l){ int k=byname((const char*)p+o+4); return k?k:-1; } o+=(a[0]+3)&~3u; } return ETH; }
static void answer(int proto,const Nlh*h,u32 l,Msg&m){ Nlh q=*h; if(!q.pid)q.pid=mypid(); if(proto==16){ err(m,q,-2); return; } if(proto)return; bool dump=(h->flags&0x300)==0x300; u16 fl=dump?2:0; int t=h->type; Cfg c=cfg();
  if(t==18){ if(dump)for(int i=1;i<=LAST;i++)link(m,q,fl,i,c); else { int i=asks(h,l); if(i<0){ err(m,q,-19); return; } link(m,q,fl,i,c); } }
  else if(t==22){ if(((const u8*)h)[16]!=10){ addr(m,q,20,fl,LO,c); for(int i=2;i<=LAST;i++)if(has(A->net.addr,i)&&c.ip)addr(m,q,20,fl,i,c); } }
  else if(t==26){ int i=c.kind==2?WLAN:c.kind==3?RMNET:ETH; if(((const u8*)h)[16]!=10&&c.ip&&has(A->net.addr,i))route(m,q,fl,i,c); else if(!dump){ err(m,q,-101); return; } }
  else if(!dump){ if(t==20||t==21){ int i=0; if(l>=24)memcpy(&i,(const u8*)h+20,4); if(i>=2&&i<=LAST&&((const u8*)h)[16]==2)addr_set(i,t==20); } if(h->flags&4)err(m,q,0); return; }
  if(dump){ int z=0; m.begin(3,2,q); m.raw(&z,4); m.end(); } else if(h->flags&4)err(m,q,0); }
// ---- packets ---- the router's side of DHCP: whoever asks gets the address the phone already has; and the router's answer to "who are you" (ARP)
static u16 sum(const u8*p,int n){ u32 s=0; for(int i=0;i<n;i+=2)s+=p[i]|(u32)p[i+1]<<8; while(s>>16)s=(s&0xffff)+(s>>16); return (u16)~s; }
static void packet(int proto,const u8*b,u64 n){ Cfg c=cfg(); if(proto==ARP){ if(n<28||b[7]!=1||memcmp(b+24,&c.gw,4))return; u8 a[28]; memcpy(a,b,28); a[7]=2; Mac g={{2,0x6d,0x73,0x68,0,0xfe}}; memcpy(a+8,g.b,6); memcpy(a+14,&c.gw,4); memcpy(a+18,b+8,6); memcpy(a+24,b+14,4); tell_all(ARP,a,28); return; }
  if(proto!=IP||n<28+241||b[9]!=17||b[22]||b[23]!=67)return; const u8*q=b+28; int type=0; for(u64 o=240;o+2<n-28&&q[o]!=255;){ if(!q[o]){ o++; continue; } if(q[o]==53)type=q[o+2]; o+=2+q[o+1]; } if(type!=1&&type!=3)return;
  u8 a[28+300]; for(auto&z:a){ z=0; asm volatile(""); } u8*r=a+28; memcpy(r,q,8); r[0]=2; memcpy(r+10,q+10,2); memcpy(r+16,&c.ip,4); memcpy(r+20,&c.gw,4); memcpy(r+28,q+28,16); memcpy(r+236,q+236,4); u8*w=r+240; auto opt=[&](u8 t,const void*p,u8 l){ *w++=t; *w++=l; memcpy(w,p,l); w+=l; };
  u8 k=type==1?2:5; u32 m=mask(c.prefix),lease=__builtin_bswap32(30*86400); opt(53,&k,1); opt(54,&c.gw,4); opt(51,&lease,4); opt(1,&m,4); opt(3,&c.gw,4); opt(6,&c.dns,4); *w=255;
  u16 l=sizeof a; a[0]=0x45; a[2]=l>>8; a[3]=(u8)l; a[8]=64; a[9]=17; memcpy(a+12,&c.gw,4); memcpy(a+16,&c.ip,4); u16 s=sum(a,20); memcpy(a+10,&s,2); a[21]=67; a[23]=68; l-=20; a[24]=l>>8; a[25]=(u8)l; tell_all(IP,a,sizeof a); }
static i64 asked(u64 fd,int proto,const u8*b,u64 n){ if(proto>=IP){ packet(proto,b,n); return (i64)n; } for(u64 o=0;o+16<=n;){ const Nlh*h=(const Nlh*)(b+o); if(h->len<16||o+h->len>n)break; Msg m; answer(proto,h,h->len,m); if(m.n){ Un u; u32 l=sizeof u; if(!sc(204,fd,(u64)&u,(u64)&l))sc(206,fd,(u64)m.b,m.n,0x40,(u64)&u,l); } o+=(h->len+3)&~3u; } return (i64)n; }
bool net_send(u64*x,i64&r){ int p=which(x[0]); if(p<0)return false; r=asked(x[0],p,(const u8*)x[1],x[2]); return true; }
bool net_sendmsg(u64*x,i64&r){ int p=which(x[0]); if(p<0)return false; u64*h=(u64*)x[1]; u64(*v)[2]=(u64(*)[2])h[2]; alignas(8) u8 b[4096]; u64 n=0; for(u64 i=0;i<h[3];i++){ if(n+v[i][1]>sizeof b){ r=-90; return true; } memcpy(b+n,(void*)v[i][0],v[i][1]); n+=v[i][1]; } r=asked(x[0],p,b,n); return true; }
bool net_bind(u64*x,bool conn,i64&r){ u32 id; if(!x[1])return false; u16 fam=*(u16*)x[1]; if(fam==2&&*(u16*)(x[1]+2)==(conn?0x4300:0x4400)){ r=conn?-101:0; return true; } if(fam!=16&&fam!=17)return false; int p=which(x[0],&id); if(p<0)return false; if(p>=IP){ if(p<=ARP)listen_on(p,id); r=0; return true; } if(!conn&&x[2]>=12&&((u32*)x[1])[2])listen_on(p,id); r=0; return true; }
bool net_opt(u64*x,i64&r){ if(x[1]==1&&(x[2]==36||x[2]==25)){ r=0; return true; } if(x[1]==1&&x[2]==26&&which(x[0])>=IP){ r=0; return true; } if(x[1]!=270)return false; u32 id; int p=which(x[0],&id); if(p<0)return false; if(x[2]==1)listen_on(p,id); r=0; return true; } // marks and "use this cable" are how HarmonyOS picks a network: there is one
void net_name(u64 a,u32*l,bool self){ if(!used||!a||!l)return; int p=ours((void*)a,*l); if(p<0||p>=IP)return; u32 o[3]={16,self?mypid():0,0}; memcpy((void*)a,o,12); *l=12; } // the sender is the kernel
// ---- ioctls ----
bool net_ioctl(u32 cmd,u64 arg,i64&r){ if(((cmd<0x8910||cmd>0x8946)&&cmd!=0x89f0)||!arg||!arena_have())return false; char*n=(char*)arg; u32*v=(u32*)(arg+16); if(cmd==0x8910&&*v>=2&&*v<=LAST){ const char*k=IF[*v]; memcpy(n,k,strlen(k)+1); r=0; return true; } if(cmd==0x8912)return false; int i=byname(n); if(i<ETH)return false; Cfg c=cfg(); r=0; Mac a=mac(i);
  auto in=[&](u32 a){ if(!has(A->net.addr,i)){ r=-99; return; } v[0]=2; v[1]=a; v[2]=v[3]=0; };
  switch(cmd){ case 0x8913: *(u16*)v=!has(A->net.up,i)?0x1002:carrier(i,c)?0x1043:0x1003; break; case 0x8914: link_up(i,*(u16*)v&1); break; case 0x8915: in(c.ip); break; case 0x8916: addr_set(i,v[1]!=0); break; case 0x8919: in(c.ip|~mask(c.prefix)); break; case 0x891b: in(mask(c.prefix)); break; case 0x8921: *v=1500; break; case 0x8927: *(u16*)v=1; memcpy((u8*)v+2,a.b,6); break; case 0x8933: *v=i; break;
    case 0x89f0: if(i==ETH)return false; if(turn(A->net.link,i,*v!=0))tell_link(i); break; // our own: the login part has or lost the network
    case 0x8946:{ u32*e=*(u32**)v; if(e&&*e==10)e[1]=carrier(i,c); else r=-95; break; } case 0x891a: case 0x891c: case 0x8922: case 0x8924: break; default: return false; } return true; }
