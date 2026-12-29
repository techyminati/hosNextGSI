// What HarmonyOS' C library does not have and Mesa names all the same: ending a thread from outside. Only the part that drives a monitor without a compositor would do it, and that is never used here
int pthread_cancel(unsigned long t){ (void)t; return 38; } // ENOSYS
int pthread_setcanceltype(int k,int*was){ (void)k; if(was)*was=0; return 0; }
