// Fences on Arm's Mali driver (drivers/kbase.h): are they real sync files, open before their number and finished after it, and does the driver keep up?
//   zig c++ -target aarch64-linux-musl -static -O2 -Idrivers tests/kbase.cc -o kbase; adb push kbase /data/local/tmp/; adb shell /data/local/tmp/kbase
#include <stdio.h>
#include <poll.h>
#include <time.h>
#include "kbase.h"
static bool finished(int fd,int ms){ pollfd p={fd,POLLIN,0}; return poll(&p,1,ms)==1; }
static double us(){ timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6+t.tv_nsec/1e3; }
struct Info { char name[32]; int status; uint32_t flags,n,pad; uint64_t p; };
int main(){ int bad=0; auto say=[&](const char*what,bool ok){ printf("%-52s %s\n",what,ok?"yes":"NO"); bad+=!ok; }; Kbase k; if(!kb_start(k)){ printf("no clock: step %d, %s\n",k.step,strerror(errno)); return 1; }
  int a=kb_fence(k,1),b=kb_fence(k,2),c=kb_fence(k,2),d=kb_fence(k,5); say("four fences",a>=0&&b>=0&&c>=0&&d>=0); Info i; memset(&i,0,sizeof i); say("they are sync files",!ioctl(a,_IOWR('>',4,Info),&i)&&i.status==0);
  say("open before their number",!finished(a,30)&&!finished(d,0)); kb_done(k,1); say("1 finishes the first",finished(a,500)); say("and not the second",!finished(b,30)); kb_done(k,3); say("3 finishes both fences of 2",finished(b,500)&&finished(c,500)); say("and not 5",!finished(d,30)); kb_done(k,9); say("9 finishes 5",finished(d,500)); close(a); close(b); close(c); close(d);
  int late=kb_fence(k,9); say("one for a number that has passed is finished",late>=0&&finished(late,500)); if(late>=0)close(late);
  double sum=0,most=0; int lost=0; const int N=5000; for(uint64_t s=10;s<10+N;s++){ int f=kb_fence(k,s),g=kb_fence(k,s); double t=us(); kb_done(k,s); if(f<0||g<0||!finished(f,1000)||!finished(g,1000))lost++; t=us()-t; sum+=t; if(t>most)most=t; if(f>=0)close(f); if(g>=0)close(g); } printf("%d pairs: %d lost, %.0f us on average, %.0f at most\n",N,lost,sum/N,most); say("none lost",!lost); return bad!=0; }
