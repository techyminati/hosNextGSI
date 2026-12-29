// Lock hand-over between threads, as HarmonyOS' FFRT and libc++ do it: does a wake-up ever get lost? locks [SECONDS]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <dlfcn.h>
#include <unistd.h>
#include <time.h>
typedef unsigned long u64; typedef int (*fn)(void*);
static fn flock_,funlock_; alignas(64) static char fm[256]; static pthread_mutex_t pm=PTHREAD_MUTEX_INITIALIZER,qm=PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t qc=PTHREAD_COND_INITIALIZER; static int token; static volatile u64 n[3][8]; static volatile bool stop;
static void spin(int k){ for(volatile int i=0;i<k;i++); }
static void*w_ffrt(void*a){ long i=(long)a; while(!stop){ flock_(fm); spin(200); funlock_(fm); n[0][i]++; spin(50*(i+1)); } return 0; }
static void*w_mutex(void*a){ long i=(long)a; while(!stop){ pthread_mutex_lock(&pm); spin(200); pthread_mutex_unlock(&pm); n[1][i]++; spin(50*(i+1)); } return 0; }
static void*w_cond(void*a){ long i=(long)a; while(!stop){ pthread_mutex_lock(&qm); while(token!=i&&!stop)pthread_cond_wait(&qc,&qm); token=(i+1)%6; n[2][i]++; pthread_cond_broadcast(&qc); pthread_mutex_unlock(&qm); } return 0; }
extern "C" int main(int c,char**v){ setvbuf(stdout,0,_IONBF,0); int s=c>1?atoi(v[1]):5; void*h=dlopen("libffrt.so",RTLD_NOW); if(!h)h=dlopen("/system/lib64/ndk/libffrt.so",RTLD_NOW); if(h){ fn in=(fn)dlsym(h,"ffrt_mutex_init"); flock_=(fn)dlsym(h,"ffrt_mutex_lock"); funlock_=(fn)dlsym(h,"ffrt_mutex_unlock"); ((int(*)(void*,void*))in)(fm,0); } printf("ffrt %s\n",flock_?"ok":dlerror());
 pthread_t t; for(long i=0;i<6;i++){ if(flock_)pthread_create(&t,0,w_ffrt,(void*)i); pthread_create(&t,0,w_mutex,(void*)i); pthread_create(&t,0,w_cond,(void*)i); }
 u64 last[3][8]={}; int bad=0; for(int k=0;k<s;k++){ sleep(1); for(int j=flock_?0:1;j<3;j++){ u64 sum=0; int still=0; for(int i=0;i<6;i++){ sum+=n[j][i]-last[j][i]; still+=n[j][i]==last[j][i]; last[j][i]=n[j][i]; } printf("%s: %lu/s, %d threads without progress\n",j==0?"ffrt mutex":j==1?"mutex":"condition",sum,still); bad+=still; } } printf(bad?"STUCK\n":"fine\n"); _exit(bad!=0); }
