// What a chip would hold for the key engine: the root key, the key that authentication tokens are checked with, and the attestation key with its certificates.
// All of it belongs to this VM alone. The certificates name "msh software attestation" as their issuer: nobody should take them for a real device's.
#include "hks_core_get_main_key.h"
#include "hks_ability.h"
#include "hks_keyblob.h"
#include "hks_log.h"
#include "hks_mem.h"
#include "dcm_attest_utils.h"
#include "secret.h"
#define DIR "/dev/msh_tee/huks/"
int32_t HksCoreGetMainKey(const struct HksBlob*message,struct HksBlob*mainKey){ (void)message; if(mainKey->size<32||secret(DIR"root",mainKey->data,32)!=32){ HKS_LOG_E("no root key"); return HKS_ERROR_NO_PERMISSION; } return HKS_SUCCESS; }
void RegisterAbilityGetMainKey(void){ (void)RegisterAbility(HKS_CRYPTO_ABILITY_GET_MAIN_KEY,(void*)HksCoreGetMainKey); }
int32_t msh_token_key(struct HksAuthTokenKey*k){ uint8_t b[64]; if(secret(DIR"token",b,64)!=64){ HKS_LOG_E("no token key"); return HKS_ERROR_NO_PERMISSION; } __builtin_memcpy(k->macKey,b,32); __builtin_memcpy(k->cipherKey,b+32,32); return HKS_SUCCESS; }
int32_t msh_cert(enum HksCertType t,struct HksBlob*out){ static const char*const n[]={DIR"root.der",DIR"ca.der",DIR"device.der",DIR"device.key"},*const a[]={DIR"anon_root.der",DIR"anon_ca.der",DIR"anon_ca.key",DIR"anon_dev.der",DIR"anon_dev.key"};
  const char*f=t<=HKS_DEVICE_KEY?n[t]:t>=HKS_ANON_ROOT_CERT&&t<=HKS_ANON_CA_DEV_KEY?a[t-HKS_ANON_ROOT_CERT]:0; if(!f)return HKS_ERROR_NOT_SUPPORTED; uint8_t*p=HksMalloc(4096); if(!p)return HKS_ERROR_MALLOC_FAIL;
  long l=secret(f,p,4096); if(l<=0){ HKS_FREE(p); HKS_LOG_E("no certificate %" LOG_PUBLIC "d",t); return HKS_ERROR_NOT_SUPPORTED; } out->data=p; out->size=(uint32_t)l; return HKS_SUCCESS; }
// Calls that the vendor's library has and the public engine does not: moving keys between devices, and data wrapping for the HMS services. They say "not supported" instead of pretending.
#define NO(n) __attribute__((visibility("default"))) int32_t n(void){ HKS_LOG_W(#n ": not supported here"); return HKS_ERROR_NOT_SUPPORTED; }
NO(DistributeKeyHdiCheckKeyValidity) NO(DistributeKeyHdiClearRecoveredKey) NO(DistributeKeyHdiExistsRecoveredKey) NO(DistributeKeyHdiLoadKey) NO(DistributeKeyHdiPackKey) NO(DistributeKeyHdiPostPackKey) NO(DistributeKeyHdiPrePackKey) NO(DistributeKeyHdiRecoveryKey) NO(DistributeKeyHdiRefreshKey) NO(DistributeKeyHdiSliceKey)
NO(HuksHdiBatchUnwrapKey) NO(HuksHdiDeleteKey) NO(HuksHdiMigrateKey) NO(HuksHdiUnwrapData) NO(HuksHdiUpgradeData) NO(HuksHdiWrapData)
