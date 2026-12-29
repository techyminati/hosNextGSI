// The log macros of the driver framework, on hilog
#pragma once
#include "hilog/log.h"
#ifndef HDF_LOG_TAG
#define HDF_LOG_TAG msh_tee
#endif
#define MSH_S_(x) #x
#define MSH_S(x) MSH_S_(x)
#define MSH_LOG(l,fmt,...) HiLogPrint((LogType)3,(LogLevel)l,0xD001400,MSH_S(HDF_LOG_TAG),"[%{public}s:%{public}d] " fmt,__func__,__LINE__,##__VA_ARGS__)
#define HDF_LOGV_WRAPPER(fmt,...) ((void)0)
#define HDF_LOGD_WRAPPER(fmt,...) ((void)0)
#define HDF_LOGI_WRAPPER(fmt,...) MSH_LOG(4,fmt,##__VA_ARGS__)
#define HDF_LOGW_WRAPPER(fmt,...) MSH_LOG(5,fmt,##__VA_ARGS__)
#define HDF_LOGE_WRAPPER(fmt,...) MSH_LOG(6,fmt,##__VA_ARGS__)
