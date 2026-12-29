// What the OpenGL ES part of Mesa needs of the C++ runtime beyond cxx.cc: nothing throws and nobody asks for a type at run time, so the type tables may be empty
typedef unsigned long u64;
extern "C" { void abort(); int sched_yield();
[[gnu::visibility("hidden")]] void*_ZTVN10__cxxabiv117__class_type_infoE[16]; [[gnu::visibility("hidden")]] void*_ZTVN10__cxxabiv120__si_class_type_infoE[16]; [[gnu::visibility("hidden")]] void*_ZTVN10__cxxabiv121__vmi_class_type_infoE[16];
void _ZSt9terminatev(){ abort(); } void _Unwind_Resume(void*){ abort(); } void*__cxa_begin_catch(void*p){ abort(); return p; } void __cxa_end_catch(){ abort(); }
// first byte: made; second: being made
int __cxa_guard_acquire(u64*g){ unsigned char*b=(unsigned char*)g; for(;;){ if(__atomic_load_n(b,__ATOMIC_ACQUIRE))return 0; unsigned char z=0; if(__atomic_compare_exchange_n(b+1,&z,1,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)){ if(!__atomic_load_n(b,__ATOMIC_ACQUIRE))return 1; __atomic_store_n(b+1,0,__ATOMIC_RELEASE); return 0; } sched_yield(); } }
void __cxa_guard_release(u64*g){ unsigned char*b=(unsigned char*)g; __atomic_store_n(b,1,__ATOMIC_RELEASE); __atomic_store_n(b+1,0,__ATOMIC_RELEASE); } void __cxa_guard_abort(u64*g){ __atomic_store_n((unsigned char*)g+1,0,__ATOMIC_RELEASE); } }
