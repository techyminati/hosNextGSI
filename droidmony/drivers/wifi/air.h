// What the app writes about Android's Wi-Fi connection of the moment (Net.java), as seen from inside HarmonyOS. Empty: Android is not on Wi-Fi.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>
extern "C" int HiLogPrint(int type,int level,unsigned domain,const char*tag,const char*fmt,...);
#define LOG(...) HiLogPrint(3,4,0xD001566,"msh.wifi",__VA_ARGS__)
struct Air{ char ssid[33]; uint8_t bssid[6]; int rssi,freq,speed,sec,std; bool on; };
static inline Air air(){ Air a={}; char b[600]; int f=open("/dev/msh/wifi",O_RDONLY|O_CLOEXEC); if(f<0)return a; long n=read(f,b,sizeof b-1); close(f); if(n<=0)return a; b[n]=0;
  for(char*l=b;*l;){ char*e=strchr(l,'\n'); if(e)*e=0; char*v=strchr(l,'='); if(v){ *v++=0; if(!strcmp(l,"ssid"))strncpy(a.ssid,v,32); else if(!strcmp(l,"rssi"))a.rssi=atoi(v); else if(!strcmp(l,"freq"))a.freq=atoi(v); else if(!strcmp(l,"speed"))a.speed=atoi(v); else if(!strcmp(l,"security"))a.sec=atoi(v); else if(!strcmp(l,"standard"))a.std=atoi(v); else if(!strcmp(l,"bssid")){ unsigned m[6]; if(sscanf(v,"%x:%x:%x:%x:%x:%x",m,m+1,m+2,m+3,m+4,m+5)==6)for(int i=0;i<6;i++)a.bssid[i]=(uint8_t)m[i]; } } if(!e)break; l=e+1; }
  a.on=a.ssid[0]&&a.freq>0; if(a.rssi>=0||a.rssi<-120)a.rssi=-60; return a; }
