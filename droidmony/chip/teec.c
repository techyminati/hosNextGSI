// libteec.so: the door to the security chip's programs. There is no such chip here, so every program gets the answer it got before ("nobody there"), except one:
// HarmonyOS' developer mode (dsmm_service, Settings > Developer options). It asks the chip to remember the switch; the machine's own store does it (phone: the file the system reads at its start, Mac: the terminal msh.clock).
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#define OUT __attribute__((visibility("default")))
typedef union { struct { unsigned a,b; } v; struct { void*p; unsigned n; } m; } Param;
typedef struct { unsigned started,types; Param p[4]; void*session; int cancel; } Op;
enum { NOBODY=0xffff5002u, MEMORY=0xffff000cu, UNSUPPORTED=0xffff000au };
static int dsmm(void){ static int is=-1; if(is<0){ char b[2048]; int f=open("/proc/self/cmdline",O_RDONLY|O_CLOEXEC); ssize_t k=f<0?0:read(f,b,2047); if(f>=0)close(f); is=0; for(ssize_t i=0;i+4<k;i++)if(!memcmp(b+i,"dsmm",4))is=1; } return is; }
static int file(int on){ mkdir("/proc/dsmm",0777); int f=open("/proc/dsmm/developer",O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0666); if(f<0)return -1; char s[64]; int n=snprintf(s,64,"const.security.developermode.state=%s\n",on?"true":"false"); n=write(f,s,n)==n?0:-1; fsync(f); close(f); return n; }
static int machine(int on){ char b[8192]; int f=open("/proc/cmdline",O_RDONLY|O_CLOEXEC); ssize_t k=f<0?0:read(f,b,8191); if(f>=0)close(f); b[k>0?k:0]=0; char*d=strstr(b,"msh.clock="); if(!d)return -1; d+=10; d[strcspn(d," \n")]=0; f=open(d,O_WRONLY|O_NOCTTY|O_CLOEXEC); if(f<0)return -1; const char*s=on?"\nDEVELOPER 1\n":"\nDEVELOPER 0\n"; int e=write(f,s,strlen(s))<0?-1:0; tcdrain(f); close(f); return e; }
OUT unsigned TEEC_InitializeContext(const char*n,void*c){ (void)n; (void)c; return dsmm()?0:NOBODY; }
OUT void TEEC_FinalizeContext(void*c){ (void)c; }
OUT unsigned TEEC_OpenSession(void*c,void*s,const void*u,unsigned m,const void*d,Op*o,unsigned*r){ (void)c;(void)s;(void)u;(void)m;(void)d;(void)o; if(r)*r=0; return dsmm()?0:NOBODY; }
OUT void TEEC_CloseSession(void*s){ (void)s; }
// command 0: the switch, its new state as the first value
OUT unsigned TEEC_InvokeCommand(void*s,unsigned cmd,Op*o,unsigned*r){ (void)s; if(r)*r=0; if(!dsmm()||!o)return NOBODY; if(cmd||(o->types&15)!=1)return UNSUPPORTED; int on=o->p[0].v.a!=0; return machine(on)&&file(on)?0xffff0000u:0; }
OUT unsigned TEEC_RegisterSharedMemory(void*c,void*m){ (void)c;(void)m; return NOBODY; }
OUT unsigned TEEC_AllocateSharedMemory(void*c,void*m){ (void)c;(void)m; return MEMORY; }
OUT void TEEC_ReleaseSharedMemory(void*m){ (void)m; }
OUT void TEEC_RequestCancellation(void*o){ (void)o; }
OUT unsigned TEEC_SendSecfile(const char*p,void*s){ (void)p;(void)s; return NOBODY; }
OUT unsigned TEEC_GetTEEVersion(void){ return 0; }
OUT int tee_open(const char*n,int f,int m){ (void)n;(void)f;(void)m; return -1; }
OUT void tee_close(int*f){ (void)f; }
OUT int TeeSocket;
