// The few C++ runtime functions the driver needs, so that it depends on nothing but HarmonyOS' C library.
#include <string>
#include <mutex>
#include <unordered_map>
#include <memory>
#include <new>
#include <cstdlib>
#include <cmath>
void*operator new(size_t n){ void*p=malloc(n?n:1); if(!p)abort(); return p; } void*operator new[](size_t n){ return operator new(n); }
void operator delete(void*p)noexcept{ free(p); } void operator delete(void*p,size_t)noexcept{ free(p); } void operator delete[](void*p)noexcept{ free(p); } void operator delete[](void*p,size_t)noexcept{ free(p); }
namespace std {
  void __throw_system_error(int){ abort(); } void __throw_length_error(const char*){ abort(); } void __throw_bad_array_new_length(){ abort(); } void __throw_bad_alloc(){ abort(); } void __throw_logic_error(const char*){ abort(); } void __throw_out_of_range_fmt(const char*,...){ abort(); } void __throw_out_of_range(const char*){ abort(); }
  __thread void*__once_callable; __thread void(*__once_call)();
  bool _Sp_make_shared_tag::_S_eq(const type_info&)noexcept{ return false; }
  namespace __detail {
    size_t _Prime_rehash_policy::_M_next_bkt(size_t n)const{ if(n<13)n=13; for(n|=1;;n+=2){ bool p=true; for(size_t d=3;d*d<=n;d+=2)if(n%d==0){ p=false; break; } if(p)break; } _M_next_resize=(size_t)floor((double)n*_M_max_load_factor); return n; }
    pair<bool,size_t> _Prime_rehash_policy::_M_need_rehash(size_t bkt,size_t elt,size_t ins)const{ if(elt+ins<=_M_next_resize)return {false,0}; size_t want=(size_t)floor((double)max(elt+ins,_M_next_resize?0ul:11ul)/_M_max_load_factor)+1; if(want>bkt)return {true,_M_next_bkt(max(want,bkt*2))}; _M_next_resize=(size_t)floor((double)bkt*_M_max_load_factor); return {false,0}; }
  }
  template class basic_string<char>;
}
extern "C" { void __once_proxy(){ std::__once_call(); } int __gxx_personality_v0(...){ abort(); }
void*gzopen(const char*,const char*){ return nullptr; } int gzwrite(void*,const void*,unsigned){ return 0; } int gzflush(void*,int){ return 0; } int gzclose(void*){ return 0; } const char*gzerror(void*,int*e){ if(e)*e=0; return ""; } }
