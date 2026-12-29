// Video on the phone, HarmonyOS' side: drivers/video/omx.cc talks to the Android app, whose MediaCodec uses the phone's video chip. One connection is one decoder.
#pragma once
#include "disp.h"
#include <linux/memfd.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
struct Vid { int fd=-1; u8*m=nullptr; size_t cap=0;
  bool msg(const void*p,size_t n,int f){ iovec v={(void*)p,n}; alignas(8) char c[CMSG_SPACE(4)]; msghdr h; memset(&h,0,sizeof h); h.msg_iov=&v; h.msg_iovlen=1; if(f>=0){ h.msg_control=c; h.msg_controllen=sizeof c; cmsghdr*q=CMSG_FIRSTHDR(&h); q->cmsg_level=SOL_SOCKET; q->cmsg_type=SCM_RIGHTS; q->cmsg_len=CMSG_LEN(4); memcpy(CMSG_DATA(q),&f,4); } ssize_t r; do r=sendmsg(fd,&h,MSG_NOSIGNAL); while(r<0&&errno==EINTR); return r==(ssize_t)n; }
  bool ans(void*p,size_t n){ ssize_t r; do r=recv(fd,p,n,0); while(r<0&&errno==EINTR); return r==(ssize_t)n; }
  int shm(size_t n){ int f=(int)syscall(SYS_memfd_create,"msh video",MFD_CLOEXEC); if(f<0)return -1; void*p=ftruncate(f,(off_t)n)?MAP_FAILED:mmap(nullptr,n,PROT_READ|PROT_WRITE,MAP_SHARED,f,0); if(p==MAP_FAILED){ close(f); return -1; } if(m)munmap(m,cap); m=(u8*)p; cap=n; return f; }
  bool open_(int codec,size_t room=2<<20){ fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0); if(fd<0)return false; sockaddr_un u; memset(&u,0,sizeof u); u.sun_family=AF_UNIX; strcpy(u.sun_path,MSHDISP); if(connect(fd,(sockaddr*)&u,offsetof(sockaddr_un,sun_path)+strlen(MSHDISP)+1)){ shut(); return false; }
    int f=shm(room); DMsg d; memset(&d,0,D_HEAD); d.type=D_VIDEO; d.fmt=(u32)codec; d.size=cap; bool ok=f>=0&&msg(&d,D_HEAD,f)&&ans(&d,D_HEAD)&&!d.n; if(f>=0)close(f); if(!ok)shut(); return ok; }
  void shut(){ if(fd>=0)close(fd); fd=-1; if(m)munmap(m,cap); m=nullptr; cap=0; }
  bool data(const void*p,size_t n){ if(n>cap){ int f=shm((n*2+4095)&~4095ul); VMsg v; memset(&v,0,sizeof v); v.op=V_SHM; v.size=cap; bool ok=f>=0&&msg(&v,sizeof v,f)&&ans(&v,sizeof v)&&!v.status; if(f>=0)close(f); if(!ok)return false; } memcpy(m,p,n); return true; }
  bool ask(VMsg&v,int f=-1){ return fd>=0&&msg(&v,sizeof v,f)&&ans(&v,sizeof v); } };
