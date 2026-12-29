#pragma once
#ifdef __cplusplus
extern "C" {
#endif
int GetDevUdid(char*udid,int size); int GetParameter(const char*key,const char*def,char*value,unsigned int len); int SetParameter(const char*key,const char*value);
#ifdef __cplusplus
}
#endif
