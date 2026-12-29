// The two numbering schemes for how a user proved who they are
#include "hks_core_useriam_wrap.h"
#include "hks_type_enum.h"
#include "hks_type_inner.h"
int32_t HksCoreConvertUserIamTypeToHksType(enum HksUserIamType type,uint32_t v,uint32_t*o){ if(!o)return HKS_ERROR_NULL_POINTER; if(type!=HKS_AUTH_TYPE)return HKS_ERROR_NOT_SUPPORTED;
  switch(v){ case HKS_IAM_USER_AUTH_TYPE_FACE: *o=HKS_USER_AUTH_TYPE_FACE; break; case HKS_IAM_USER_AUTH_TYPE_PIN: *o=HKS_USER_AUTH_TYPE_PIN; break; case HKS_IAM_USER_AUTH_TYPE_FINGERPRINT: *o=HKS_USER_AUTH_TYPE_FINGERPRINT; break; case HKS_IAM_USER_AUTH_TYPE_TUI_PIN: *o=HKS_USER_AUTH_TYPE_TUI_PIN; break; default: return HKS_ERROR_NOT_SUPPORTED; } return HKS_SUCCESS; }
int32_t HksCoreConvertToHksAuthTrustLevel(uint32_t v,uint32_t*o){ if(!o)return HKS_ERROR_NULL_POINTER;
  switch(v){ case HKS_IAM_USER_AUTH_ATL1: *o=HKS_USER_AUTH_ATL1; break; case HKS_IAM_USER_AUTH_ATL2: *o=HKS_USER_AUTH_ATL2; break; case HKS_IAM_USER_AUTH_ATL3: *o=HKS_USER_AUTH_ATL3; break; case HKS_IAM_USER_AUTH_ATL4: *o=HKS_USER_AUTH_ATL4; break; default: return HKS_ERROR_NOT_SUPPORTED; } return HKS_SUCCESS; }
