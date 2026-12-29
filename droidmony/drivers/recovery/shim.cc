// libmsh_recovery.so: goes in front of Huawei's own recovery program (/bin/updater of the firmware's updater_ramdisk, taken from the user's own firmware) and gives it what a real device has:
//   a frame buffer      /dev/graphics/fb0, an ordinary file here; the questions about it are answered, and every finished picture is counted in the page behind the picture
//   the input service   IInputInterfaces, with one touch screen: struct input_event from the pipe /dev/input/event0
//   the data partition  "format /data" becomes a request to the machine (/dev/msh/wipe), which deletes HarmonyOS' data and nothing else, and answers in the same file
//   restart, power off  the program's end: exit code 42 or 43
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fb.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#define OUT extern "C" __attribute__((visibility("default")))
typedef uint32_t u32; typedef uint64_t u64;
extern "C" void* _Znwm(size_t);
extern "C" void _ZN4OHOS7RefBaseC2Ev(void*); extern "C" void _ZN4OHOS7RefBase12IncStrongRefEPKv(void*,const void*);

static u32 W,H; static volatile u32*count;
static bool size(){ if(W)return true; int f=open("/dev/graphics/size",O_RDONLY|O_CLOEXEC); char b[64]; ssize_t n=f<0?0:read(f,b,63); if(f>=0)close(f); if(n<=0)return false; b[n]=0; return sscanf(b,"%u %u",&W,&H)==2&&W&&H; }
static bool screen(int fd){ char p[64],l[256]; snprintf(p,64,"/proc/self/fd/%d",fd); ssize_t n=readlink(p,l,255); if(n<=0)return false; l[n]=0; return strstr(l,"graphics/fb0")!=nullptr; }
OUT int ioctl(int fd,int rq,...){ va_list v; va_start(v,rq); void*a=va_arg(v,void*); va_end(v);
  if(((unsigned)rq>>8)==0x46&&screen(fd)&&size()) switch((unsigned)rq){
    case FBIOGET_FSCREENINFO: { auto*s=(fb_fix_screeninfo*)a; memset(s,0,sizeof *s); strcpy(s->id,"msh"); s->smem_len=W*H*4; s->line_length=W*4; s->type=FB_TYPE_PACKED_PIXELS; s->visual=FB_VISUAL_TRUECOLOR; return 0; }
    case FBIOGET_VSCREENINFO: { auto*s=(fb_var_screeninfo*)a; memset(s,0,sizeof *s); s->xres=s->xres_virtual=W; s->yres=s->yres_virtual=H; s->bits_per_pixel=32; s->blue={0,8,0}; s->green={8,8,0}; s->red={16,8,0}; s->transp={24,8,0}; return 0; }
    case FBIOPAN_DISPLAY: if(!count){ off_t at=((off_t)W*H*4+16383)&~(off_t)16383; void*m=mmap(nullptr,16384,PROT_READ|PROT_WRITE,MAP_SHARED,fd,at); if(m!=MAP_FAILED)count=(volatile u32*)m; } { static int disk=-1; if(disk<0){ struct stat t; disk=!fstat(fd,&t)&&S_ISBLK(t.st_mode); } if(disk)fsync(fd); /* the frame buffer may be a disk */ if(count)__atomic_add_fetch(count,1,__ATOMIC_RELEASE); if(disk)fsync(fd); } return 0;
    default: return 0; }
  long r=syscall(SYS_ioctl,fd,(unsigned long)(unsigned)rq,a); return (int)r; }

// ---- the input service. Its C++ class is only known by the places of its functions: 2 the list of devices, 3 open, 16 register for events; of the caller's: 2 "here are events".
struct Event { u32 type,code; int32_t value; u32 pad; u64 time; }; static_assert(sizeof(Event)==24);
struct Vec { char*b,*e,*c; }; struct Dev { u32 index,type; };
struct Raw { int64_t s,us; uint16_t type,code; int32_t value; };
static void*listener;
static void tell(Event*from,Event*to){ Vec v{(char*)from,(char*)to,(char*)to}; void*l=__atomic_load_n(&listener,__ATOMIC_ACQUIRE); if(l)((int(*)(void*,const Vec*,u32))(*(void***)l)[2])(l,&v,1); }
static void* reader(void*){ int f=open("/dev/input/event0",O_RDONLY|O_CLOEXEC|O_NOCTTY); if(f<0)return nullptr; termios o; if(!tcgetattr(f,&o)){ cfmakeraw(&o); tcsetattr(f,TCSANOW,&o); } /* it may be a terminal */ Raw r[64]; Event e[64]; int64_t down=0; for(;;){ ssize_t n=read(f,r,sizeof r); if(n<=0){ if(n<0&&errno==EINTR)continue; usleep(20000); continue; } while(n%sizeof(Raw)){ ssize_t k=read(f,(char*)r+n,sizeof(Raw)-n%sizeof(Raw)); if(k>0)n+=k; else usleep(1000); } n/=sizeof(Raw); for(ssize_t i=0,z;i<n;i=z){ for(z=i;z<n&&r[z++].type;); // one report at a time
      for(ssize_t k=i;k<z;k++){ e[k]={r[k].type,r[k].code,r[k].value,0,(u64)(r[k].s*1000000+r[k].us)}; if(r[k].type==1&&(r[k].code==0x14a||r[k].code>=114&&r[k].code<=116)){ timespec t; clock_gettime(CLOCK_MONOTONIC,&t); int64_t now=t.tv_sec*1000LL+t.tv_nsec/1000000; if(r[k].value)down=now; else if(now-down<120)usleep((useconds_t)(120-(now-down))*1000); } } // the program looks at the finger now and then: a very short touch would be missed
      tell(e+i,e+z); bool finger=false; Event at[3]; int m=0; for(ssize_t k=i;k<z;k++){ if(e[k].type==1&&e[k].code==0x14a&&e[k].value)finger=true; if(m<2&&e[k].type==3&&(e[k].code==0x35||e[k].code==0x36))at[m++]=e[k]; } if(finger&&m==2){ at[2]=e[z-1]; usleep(16000); tell(at,at+3); } } } } // a finger counts from its second report on
static int ok(){ return 0; }
static int scan(void*,Vec*v){ if(v->b)return 0; Dev*d=(Dev*)_Znwm(sizeof(Dev)); *d={1,0}; /* type 0 is a touch screen, others move a pointer */ v->b=(char*)d; v->e=v->c=(char*)(d+1); return 0; }
static int hear(void*,u32 dev,void*const*cb){ if(dev!=1||!*cb)return 0; void*l=*cb; int64_t base=((int64_t*)*(void**)l)[-3]; _ZN4OHOS7RefBase12IncStrongRefEPKv((char*)l+base,nullptr); if(!__atomic_exchange_n(&listener,l,__ATOMIC_ACQ_REL)){ pthread_t t; pthread_create(&t,nullptr,reader,nullptr); pthread_detach(t); } return 0; }
static void*table[3+32]; struct Service { void*vt; char base[64]; }; static Service service;
// returns sptr<IInputInterfaces> (one pointer, through x8)
struct Sptr { void*p; ~Sptr(); }; Sptr::~Sptr(){}
Sptr get(bool) __asm__("_ZN4OHOS3HDI5Input4V1_016IInputInterfaces3GetEb"); __attribute__((visibility("default"))) Sptr get(bool){ if(!service.vt){ for(int i=0;i<32;i++)table[3+i]=(void*)ok; table[0]=(void*)(uintptr_t)__builtin_offsetof(Service,base); table[3+2]=(void*)scan; table[3+16]=(void*)hear; _ZN4OHOS7RefBaseC2Ev(service.base); service.vt=table+3; _ZN4OHOS7RefBase12IncStrongRefEPKv(service.base,&service); } _ZN4OHOS7RefBase12IncStrongRefEPKv(service.base,nullptr); return Sptr{&service}; }

// ---- partitions
static const char* text(const void*s){ auto*b=(const unsigned char*)s; return b[0]&1?*(const char*const*)(b+16):(const char*)b+1; }
/** Asks the machine to delete the data and waits for its answer: "done", or why not. */
static int wipe(){ int f=open("/dev/msh/wipe",O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0666); if(f<0)return -1; if(write(f,"please",6)!=6){ close(f); return -1; } close(f); for(int i=0;i<6000;i++){ usleep(100000); char b[16]{}; f=open("/dev/msh/wipe",O_RDONLY|O_CLOEXEC); if(f<0)return -1; ssize_t n=read(f,b,15); close(f); if(n>=4&&!memcmp(b,"done",4)){ unlink("/dev/msh/wipe"); return 0; } if(n>=4&&!memcmp(b,"fail",4)){ unlink("/dev/msh/wipe"); return -1; } } return -1; }
#define PART __attribute__((visibility("default")))
PART int format(const void*path,bool) __asm__("_ZN7Updater15FormatPartitionERKNSt3__h12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb"); int format(const void*path,bool){ return strcmp(text(path),"/data")?0:wipe(); }
PART int on(const void*) __asm__("_ZN7Updater12MountForPathERKNSt3__h12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE"); int on(const void*){ return 0; }
PART int away(const void*) __asm__("_ZN7Updater13UmountForPathERKNSt3__h12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE"); int away(const void*){ return 0; }
PART int away2(const void*) __asm__("_ZN7Updater11UmountRetryERKNSt3__h12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE"); int away2(const void*){ return 0; }

// ---- parts of a real device that do not exist here
// The device's own notes (oeminfo and nvme: "was reset by the user", why, log switches) are kept by a service behind /dev/oeminfo/oeminfo_nvm; here they are files in /dev/oeminfo/kept.
// Requests: {what, id, size, char name[8]} or {0xfefe, what, id, part, size, ...}; what is 1 write, 2 read, 5 erase, and for nvme 7 write, 6 read, 8 erase. Data go through a file: {3, char path[256]}, sent after a write request or got before the final answer to a read; the reader deletes it.
// Answers {result, char[256]}: 1 done, 2 failed, 3 data follow, 4 nothing there.
struct Note { bool on; u32 what,size; char file[64],made[128]; int step,result; }; static Note notes[1024];
static ssize_t copy(const char*from,const char*to,size_t most){ int i=open(from,O_RDONLY|O_CLOEXEC); if(i<0)return -1; int o=open(to,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0644); if(o<0){ close(i); return -1; } char b[4096]; ssize_t n,all=0; while((size_t)all<most&&(n=read(i,b,most-all<sizeof b?most-all:sizeof b))>0){ if(write(o,b,n)!=n){ all=-1; break; } all+=n; } close(i); close(o); return all; }
OUT int connect(int f,const sockaddr*a,socklen_t n){ bool mine=f>=0&&f<1024; if(mine)notes[f].on=false; if(mine&&a&&a->sa_family==AF_UNIX&&!strcmp(((const sockaddr_un*)a)->sun_path,"/dev/oeminfo/oeminfo_nvm")){ notes[f]=Note{true}; return 0; } return (int)syscall(SYS_connect,f,a,n); }
OUT ssize_t send(int f,const void*b,size_t n,int flags){ if(f<0||f>=1024||!notes[f].on)return syscall(SYS_sendto,f,b,n,flags,nullptr,0);
  Note&k=notes[f]; auto*w=(const u32*)b; const char*dir="/dev/oeminfo/kept";
  if(n==20||n==40){ k.step=0; k.made[0]=0; if(n==40){ k.what=w[1]; k.size=w[4]; snprintf(k.file,64,"%s/r%u.%u",dir,w[2],w[3]); } else { k.what=w[0]; k.size=w[2]; snprintf(k.file,64,"%s/%c%u",dir,w[0]>5?'v':'o',w[1]); }
    if(k.what==2||k.what==6){ static u32 count; snprintf(k.made,128,"/dev/oeminfo/oinv/read%u",__atomic_add_fetch(&count,1,__ATOMIC_RELAXED)); if(copy(k.file,k.made,k.size)<=0){ unlink(k.made); k.made[0]=0; k.result=4; } else k.result=1; }
    else if(k.what==5||k.what==8){ unlink(k.file); k.result=1; } else k.result=2; }
  else if(n==260&&(k.what==1||k.what==7)){ char from[257]; memcpy(from,(const char*)b+4,256); from[256]=0; k.result=copy(from,k.file,1<<20)>=0?1:2; }
  return (ssize_t)n; }
OUT ssize_t recv(int f,void*b,size_t n,int flags){ if(f<0||f>=1024||!notes[f].on)return syscall(SYS_recvfrom,f,b,n,flags,nullptr,nullptr); Note&k=notes[f]; memset(b,0,n); if(n<260)return -1; if(k.made[0]&&!k.step++){ *(u32*)b=3; strcpy((char*)b+4,k.made); } else *(u32*)b=k.result; return (ssize_t)n; }
// dsmm switches the developer mode off in the security chip after a reset; the machine did that together with the data.
OUT int execl(const char*path,const char*arg,...){ if(!strcmp(path,"/system/bin/dsmm"))_exit(0); char*a[64]; int n=0; a[n++]=(char*)arg; va_list v; va_start(v,arg); while(n<63&&a[n-1])a[n++]=va_arg(v,char*); a[n]=nullptr; va_end(v); return execv(path,a); }

// The reset also clears the modem's own memory, through a file of the driver. There is no modem here: what is written goes nowhere.
static const char* there(const char*p){ return p&&!strcmp(p,"/proc/ModemNv")?"/dev/null":p; }
OUT int open(const char*p,int f,...){ mode_t m=0; if(f&(O_CREAT|O_TMPFILE&~O_DIRECTORY)){ va_list v; va_start(v,f); m=(mode_t)va_arg(v,int); va_end(v); } static int(*real)(const char*,int,...); if(!real)real=(int(*)(const char*,int,...))dlsym(RTLD_NEXT,"open"); return real(there(p),f,m); }
OUT FILE* fopen(const char*p,const char*m){ static FILE*(*real)(const char*,const char*); if(!real)real=(FILE*(*)(const char*,const char*))dlsym(RTLD_NEXT,"fopen"); return real(there(p),m); }

// The system's settings are kept by init, which does not run here: what the program itself sets is remembered in the program, everything else is asked as usual.
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER; static struct { char name[96],value[96]; } set[64]; static int sets;
OUT int SetParameter(const char*n,const char*v){ if(!n||!v||strlen(n)>95||strlen(v)>95)return -1; pthread_mutex_lock(&lock); int i=0; while(i<sets&&strcmp(set[i].name,n))i++; int r=i<64?0:-1; if(!r){ strcpy(set[i].name,n); strcpy(set[i].value,v); if(i==sets)sets++; } pthread_mutex_unlock(&lock); return r; }
OUT int GetParameter(const char*n,const char*def,char*to,u32 room){ if(n&&to){ pthread_mutex_lock(&lock); for(int i=0;i<sets;i++)if(!strcmp(set[i].name,n)&&strlen(set[i].value)<room){ strcpy(to,set[i].value); pthread_mutex_unlock(&lock); return (int)strlen(to); } pthread_mutex_unlock(&lock); }
  static int(*real)(const char*,const char*,char*,u32); if(!real)real=(int(*)(const char*,const char*,char*,u32))dlsym(RTLD_NEXT,"GetParameter"); return real?real(n,def,to,room):-1; }

// ---- the end
static int end(const char*what){ _exit(what&&strstr(what,"shutdown")?43:what&&!strncmp(what,"updater",7)?44:42); }
OUT int DoReboot(const char*o){ return end(o); }
OUT int DoRebootExt(const char*m,const char*o){ return end(m&&strstr(m,"shutdown")?m:o&&*o?o:m); }
OUT int reboot(int){ return end(nullptr); }
