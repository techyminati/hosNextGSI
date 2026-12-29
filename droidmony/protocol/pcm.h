// Sound on the phone: the driver (drivers/audio/audio.cc) writes into memory shared with the Android app, whose AAudio stream reads it. One connection is one
// stream: closing it, or dying, ends the sound.
#pragma once
#include "disp.h"
#include <linux/futex.h>
#include <poll.h>
#include <sched.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
struct Pcm { int fd=-1; u32 rate=0,ch=0,fb=0,period=0; DRing*r=nullptr; size_t len=0;
  bool open_(const AudioSampleAttributesVdi&a,u32 kind=D_AUDIO){ int b=bytes_of(a.format); if(!b||!a.channelCount||a.channelCount>8||a.sampleRate<8000){ LOG(6,"format %{public}d, %{public}u channels, %{public}u Hz not possible",(int)a.format,a.channelCount,a.sampleRate); return false; }
    int s=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0); if(s<0)return false; sockaddr_un u; memset(&u,0,sizeof u); u.sun_family=AF_UNIX; strcpy(u.sun_path,MSHDISP); timeval tv={2,0}; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
    if(connect(s,(sockaddr*)&u,offsetof(sockaddr_un,sun_path)+strlen(MSHDISP)+1)){ LOG(6,"the app is not there: %{public}d",errno); close(s); return false; }
    rate=a.sampleRate; ch=a.channelCount; fb=ch*b; period=rate/50; DMsg m; memset(&m,0,D_HEAD); m.type=kind; m.w=(int)rate; m.h=(int)ch; m.fmt=a.format==AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT?2:b==2?1:b==3?3:4; m.stride=fb; m.n=period;
    int f=-1; if(send(s,&m,D_HEAD,MSG_NOSIGNAL)==(ssize_t)D_HEAD){ iovec v={&m,D_HEAD}; alignas(8) char c[CMSG_SPACE(4)]; msghdr h; memset(&h,0,sizeof h); h.msg_iov=&v; h.msg_iovlen=1; h.msg_control=c; h.msg_controllen=sizeof c; ssize_t n; do n=recvmsg(s,&h,MSG_CMSG_CLOEXEC); while(n<0&&errno==EINTR); if(n>=(ssize_t)D_HEAD)if(cmsghdr*q=CMSG_FIRSTHDR(&h))if(q->cmsg_type==SCM_RIGHTS)memcpy(&f,CMSG_DATA(q),4); }
    if(f<0){ LOG(6,"Android opens no sound for %{public}u Hz, %{public}u channels, format %{public}d",rate,ch,(int)a.format); close(s); return false; }
    len=m.size; void*p=mmap(nullptr,len,PROT_READ|PROT_WRITE,MAP_SHARED,f,0); close(f); if(p==MAP_FAILED){ close(s); return false; } r=(DRing*)p; fd=s; return true; }
  void shut(){ if(r)munmap(r,len); r=nullptr; if(fd>=0)::close(fd); fd=-1; }
  bool sleep_(u32 seen,int ms){ timespec t={ms/1000,ms%1000*1000000l}; return !syscall(SYS_futex,&r->tick,FUTEX_WAIT,seen,&t,nullptr,0)||errno!=ETIMEDOUT; }
  bool write(const u8*p,u32 frames){ if(!r)return false; u8*d=(u8*)r+4096; int late=0; while(frames){ u32 t=__atomic_load_n(&r->tick,__ATOMIC_ACQUIRE),w=r->wr,used=w-__atomic_load_n(&r->rd,__ATOMIC_ACQUIRE); if(__atomic_load_n(&r->dead,__ATOMIC_ACQUIRE))return false;
      const u32 buffer=__atomic_load_n(&r->fill,__ATOMIC_RELAXED),part=frames<period?frames:period; if(used+part>buffer){ /* a whole part at a time: one waking for each, not one for every sip Android takes */ pollfd q={fd,POLLIN,0}; if(!sleep_(t,100)&&(++late>4||poll(&q,1,0)>0)){ LOG(5,"Android stopped taking sound"); return false; } continue; }
      late=0; u32 n=buffer-used,at=w%r->cap; if(n>frames)n=frames; if(n>r->cap-at)n=r->cap-at; memcpy(d+(size_t)at*fb,p,(size_t)n*fb); __atomic_store_n(&r->wr,w+n,__ATOMIC_RELEASE); p+=(size_t)n*fb; frames-=n; } return true; }
  // the microphone: exactly this many frames, or false when Android has none (no permission, or it stopped)
  bool read(u8*p,u32 frames){ if(!r)return false; const u8*d=(u8*)r+4096; int late=0; while(frames){ u32 t=__atomic_load_n(&r->tick,__ATOMIC_ACQUIRE),rd=r->rd,have=__atomic_load_n(&r->wr,__ATOMIC_ACQUIRE)-rd; if(__atomic_load_n(&r->dead,__ATOMIC_ACQUIRE))return false; if(!have){ pollfd q={fd,POLLIN,0}; if(!sleep_(t,100)&&(++late>4||poll(&q,1,0)>0)){ LOG(5,"no sound from the microphone"); return false; } continue; }
      late=0; u32 n=have<frames?have:frames,at=rd%r->cap; if(n>r->cap-at)n=r->cap-at; memcpy(p,d+(size_t)at*fb,(size_t)n*fb); __atomic_store_n(&r->rd,rd+n,__ATOMIC_RELEASE); p+=(size_t)n*fb; frames-=n; } return true; }
  u32 delay(){ return r&&rate?(u32)((u64)(__atomic_load_n(&r->fill,__ATOMIC_RELAXED)+r->hw)*1000/rate):60; } // ms from the driver to the loudspeaker
  u32 queued(){ return r?r->wr-__atomic_load_n(&r->rd,__ATOMIC_ACQUIRE)+r->hw:0; }
  void drain(){ if(!r)return; __atomic_store_n(&r->last,1,__ATOMIC_RELEASE); i64 e=ns()+300000000; while(r->wr!=__atomic_load_n(&r->rd,__ATOMIC_ACQUIRE)&&!r->dead&&ns()<e)sleep_(r->tick,20); __atomic_store_n(&r->last,0,__ATOMIC_RELEASE); }
  void drop(){ if(r)__atomic_store_n(&r->skip,r->wr,__ATOMIC_RELEASE),__atomic_add_fetch(&r->skips,1,__ATOMIC_RELEASE); }
  void prepare(){} };
