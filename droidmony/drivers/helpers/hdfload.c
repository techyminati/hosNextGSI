// hdfload SERVICE: asks HarmonyOS' driver manager for a driver that its list only loads on request (init.msh.cfg: the cameras)
#include <stdio.h>
#include <unistd.h>
struct Mgr; struct Mgr*HDIDeviceManagerGet(void); int DevmgrLoadDevice(struct Mgr*,const char*);
int main(int c,char**v){ if(c<2)return 2; int e=-1; for(int i=0;i<60;i++){ struct Mgr*m=HDIDeviceManagerGet(); if(m&&!(e=DevmgrLoadDevice(m,v[1])))break; usleep(500000); } printf("%s: %d\n",v[1],e); return e!=0; }
