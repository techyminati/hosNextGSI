// The few HarmonyOS types our replacement libraries exchange with the system.
#pragma once
#include <pthread.h>
#include <string.h>
extern "C" int HiLogPrint(int type,int level,unsigned domain,const char*tag,const char*fmt,...);
template<class T> struct Vec { T*b,*e,*c; size_t size()const{ return e-b; } void resize(size_t n){ if(n>size_t(c-b)){ T*p=(T*)::operator new(n*sizeof(T)); size_t k=size(); if(k)memcpy((void*)p,b,k*sizeof(T)); if(b)::operator delete((void*)b); b=p; e=p+k; c=p+n; } if(n>size())memset((void*)e,0,(n-size())*sizeof(T)); e=b+n; } }; // libc++'s std::vector for plain types
