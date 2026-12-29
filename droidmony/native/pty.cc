// A program on a terminal line of its own, for Droidmony's shell (Pty.kt).
#include <jni.h>
#include <errno.h>
#include <pty.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#define J(R,n) extern "C" __attribute__((visibility("default"))) R Java_moe_n4tsu_ash_Session_##n
static char**words(JNIEnv*e,jobjectArray a){ int n=e->GetArrayLength(a); char**r=(char**)calloc(n+1,sizeof(char*)); for(int i=0;i<n;i++){ jstring s=(jstring)e->GetObjectArrayElement(a,i); const char*p=e->GetStringUTFChars(s,nullptr); r[i]=strdup(p); e->ReleaseStringUTFChars(s,p); e->DeleteLocalRef(s); } return r; }
static void drop(char**w){ for(char**p=w;*p;p++)free(*p); free(w); }
// everything is made before the fork: the child of a program with threads may do little
J(jint,open)(JNIEnv*e,jclass,jobjectArray command,jobjectArray environment,jint cols,jint rows,jintArray pid){
  char**a=words(e,command),**v=words(e,environment); winsize z={(unsigned short)rows,(unsigned short)cols,0,0}; int fd=-1; pid_t p=forkpty(&fd,nullptr,nullptr,&z);
  if(!p){ sigset_t s; sigemptyset(&s); sigprocmask(SIG_SETMASK,&s,nullptr); for(int i=1;i<32;i++)signal(i,SIG_DFL); for(int i=3;i<1024;i++)close(i); execve(a[0],a,v); _exit(127); }
  int err=errno; drop(a); drop(v); if(p<0)return -err; jint k=p; e->SetIntArrayRegion(pid,0,1,&k); return fd; }
J(void,size)(JNIEnv*,jclass,jint fd,jint cols,jint rows){ winsize z={(unsigned short)rows,(unsigned short)cols,0,0}; ioctl(fd,TIOCSWINSZ,&z); }
J(void,reap)(JNIEnv*,jclass,jint pid){ if(pid>0)waitpid(pid,nullptr,0); }
J(void,hang)(JNIEnv*,jclass,jint pid){ if(pid>0){ kill(-pid,SIGHUP); kill(pid,SIGHUP); kill(pid,SIGKILL); } }
