// The key that signs "this user has just proved who they are"; the key engine (chip/root_key.c) checks with the same one. The public sources have a fixed text here.
#include "token_key.h"
#include "secret.h"
ResultCode GetTokenKey(HksAuthTokenKey*key){ unsigned char b[64]; if(secret("/dev/msh_tee/user_auth/token",b,64)!=64)return RESULT_GENERAL_ERROR; __builtin_memcpy(key->macKey,b,32); __builtin_memcpy(key->cipherKey,b+32,32); return RESULT_SUCCESS; }
