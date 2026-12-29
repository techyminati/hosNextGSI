// Inside HarmonyOS on the phone: the questions Chromium's sandbox asks before it starts (ArkWeb shows no page when the answers are wrong).
#include <errno.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
struct F{ unsigned short code; unsigned char t,f; unsigned k; }; struct P{ unsigned short n; struct F*f; };
static int bad; static void is(const char*what,long r,int e,long wr,int we){ int ok=r==wr&&(wr!=-1||e==we); printf("%s: %ld errno %d %s\n",what,r,r==-1?e:0,ok?"right":"WRONG"); bad+=!ok; }
int main(){ struct F allow={6,0,0,0x7fff0000}; struct P p={1,&allow}; long r;
  errno=0; r=prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0); is("no new privileges",r,errno,0,0);
  errno=0; r=prctl(PR_SET_SECCOMP,2,0,0,0); is("prctl without a filter",r,errno,-1,EFAULT);
  errno=0; r=syscall(SYS_seccomp,1,0,0); is("seccomp without a filter",r,errno,-1,EFAULT);
  errno=0; r=syscall(SYS_seccomp,1,1,0); is("seccomp for all threads without a filter",r,errno,-1,EFAULT);
  errno=0; r=syscall(SYS_seccomp,1,1,&p); is("seccomp with a filter",r,errno,0,0);
  errno=0; r=prctl(PR_SET_SECCOMP,2,&p,0,0); is("prctl with a filter",r,errno,0,0);
  r=getppid(); is("still running",r>0,0,1,0); printf(bad?"%d wrong\n":"all right\n",bad); return bad; }
