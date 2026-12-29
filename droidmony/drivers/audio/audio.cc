// Sound: replaces the vendor's libaudio_primary_impl.z.so, which wants the Kirin sound chip. Implements OpenHarmony's audio VDI (audio_vdi/, the same
// layout as in the firmware: checked against its libaudio_primary_impl_vendor.z.so)
// on the Android app's stream (protocol/pcm.h). Recording comes from the phone's microphone. No fast (mmap) streams: reported missing, so that the system uses the normal ones.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include "audio_vdi/audio_types_vdi.h"
#include "audio_vdi/iaudio_manager_vdi.h"
#include "audio_vdi/iaudio_adapter_vdi.h"
#include "audio_vdi/iaudio_render_vdi.h"
#include "audio_vdi/iaudio_capture_vdi.h"
#include "ohos.h"
#define LOG(l,...) HiLogPrint(3,l,0xD001400,"mshaudio",__VA_ARGS__)
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64; typedef int32_t i32; typedef int64_t i64;
enum { OK=0, FAIL=-1, NOSUP=-2, INVAL=-3 };
static int bytes_of(AudioFormatVdi f){ return f==AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT?2:f==AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT?3:f==AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT||f==AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT?4:0; }
static i64 ns(){ timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1000000000ll+t.tv_nsec; }
static void until(i64 t){ timespec x={(time_t)(t/1000000000),(long)(t%1000000000)}; clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&x,nullptr); }
static void stamp(AudioTimeStampVdi*t){ timespec x; clock_gettime(CLOCK_MONOTONIC,&x); t->tvSec=x.tv_sec; t->tvNSec=x.tv_nsec; }

// ---- the kernel's PCM device ----
#include "pcm.h"
// ---- playback ----
template<class...A> static i32 yes(A...){ return OK; } template<class...A> static i32 no(A...){ return NOSUP; }
struct Render:IAudioRenderVdi { pthread_mutex_t m; Pcm pcm; AudioSampleAttributesVdi at; float vol=1,speed=1; bool mute=false,run=false,paused=false; i64 retry=0; AudioChannelModeVdi mode=AUDIO_VDI_CHANNEL_NORMAL; u64 frames=0; u8*tmp=nullptr; u32 ntmp=0; i64 clock=0; u32 id; i32 who=0; };
#define R ((Render*)s)
struct Lock{ pthread_mutex_t*m; Lock(pthread_mutex_t&x):m(&x){ pthread_mutex_lock(m); } ~Lock(){ pthread_mutex_unlock(m); } };
static const u8*gain(Render*r,const int8_t*f,u32 n){ float v=r->mute?0:r->vol; if(v>=.9999f)return (const u8*)f; if(r->ntmp<n){ free(r->tmp); r->tmp=(u8*)malloc(n); r->ntmp=r->tmp?n:0; if(!r->tmp)return (const u8*)f; } u8*o=r->tmp; if(v<=0){ memset(o,0,n); return o; }
  switch(r->at.format){ case AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT: for(u32 i=0;i<n/2;i++)((int16_t*)o)[i]=(int16_t)(((const int16_t*)f)[i]*v); break; case AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT: { i64 k=(i64)(v*65536); for(u32 i=0;i<n/4;i++)((i32*)o)[i]=(i32)((((const i32*)f)[i]*k)>>16); break; }
    case AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT: for(u32 i=0;i<n/4;i++)((float*)o)[i]=((const float*)f)[i]*v; break;
    case AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT: for(u32 i=0;i+3<=n;i+=3){ const u8*q=(const u8*)f+i; i32 x=(i32)((u32)q[0]<<8|(u32)q[1]<<16|(u32)q[2]<<24)>>8; x=(i32)(x*v); o[i]=(u8)x; o[i+1]=(u8)(x>>8); o[i+2]=(u8)(x>>16); } break; default: return (const u8*)f; } return o; }
// The thread that brings the sound has 40 ms for each part; Huawei's kernel gives it real time, which Android does not give to an app: then before all the others
static void first(Render*r){ i32 t=(i32)syscall(SYS_gettid); if(r->who!=t){ r->who=t; syscall(SYS_setpriority,0,0,-15); } }
static i32 r_frame(IAudioRenderVdi*s,const int8_t*f,u32 n,u64*done){ if(!s||!f||!done)return INVAL; Lock l(R->m); if(!R->run)return FAIL; first(R); u32 fb=R->at.channelCount*bytes_of(R->at.format),c=n/fb; if(R->pcm.fd<0&&!R->paused&&ns()>R->retry&&!R->pcm.open_(R->at))R->retry=ns()+500000000; bool ok=R->pcm.fd>=0&&R->pcm.write(gain(R,f,c*fb),c);
  if(!ok){ R->pcm.shut(); i64 t=ns(); if(R->retry<t)R->retry=t+500000000; /* open it anew in half a second instead of staying silent */ if(R->clock<t-200000000)R->clock=t; R->clock+=(i64)c*1000000000/R->at.sampleRate; until(R->clock); } R->frames+=c; *done=n; return OK; }   // without a card time still passes
static i32 r_latency(IAudioRenderVdi*s,u32*ms){ if(!s||!ms)return INVAL; *ms=R->pcm.delay(); return OK; }
static i32 r_pos(IAudioRenderVdi*s,u64*f,AudioTimeStampVdi*t){ if(!s||!f||!t)return INVAL; u32 d=R->pcm.queued(); *f=R->frames>d?R->frames-d:0; stamp(t); return OK; }
static i32 r_start(IAudioRenderVdi*s){ if(!s)return INVAL; i64 t0=ns(); Lock l(R->m); if(R->run)return OK; R->frames=0; i64 t1=ns(); if(R->pcm.fd<0)R->pcm.open_(R->at); R->run=true; R->paused=false; LOG(5,"render %{public}u starts, card %{public}d, lock %{public}d us, open %{public}d us",R->id,R->pcm.fd>=0,(int)((t1-t0)/1000),(int)((ns()-t1)/1000)); return OK; }
static void quiet(Render*r){ if(r->pcm.fd>=0){ r->pcm.drop(); r->pcm.shut(); } }
static i32 r_stop(IAudioRenderVdi*s){ if(!s)return INVAL; Lock l(R->m); if(R->run&&R->pcm.fd>=0&&!R->paused)R->pcm.drain(); quiet(R); R->run=false; return OK; }
static i32 r_pause(IAudioRenderVdi*s){ if(!s)return INVAL; Lock l(R->m); if(!R->run)return FAIL; quiet(R); R->paused=true; return OK; }
static i32 r_resume(IAudioRenderVdi*s){ if(!s)return INVAL; Lock l(R->m); if(!R->run)return FAIL; if(R->pcm.fd<0)R->pcm.open_(R->at); R->paused=false; return OK; }
static i32 r_flush(IAudioRenderVdi*s){ if(!s)return INVAL; Lock l(R->m); if(R->pcm.fd>=0){ R->pcm.drop(); R->pcm.prepare(); } return OK; }
static i32 r_standby(IAudioRenderVdi*s){ return r_stop(s); }
static void fill(IAudioRenderVdi*s){ s->GetLatency=r_latency; s->RenderFrame=r_frame; s->GetRenderPosition=r_pos; s->SetRenderSpeed=[](auto*s,float v){ R->speed=v; return v==1?(i32)OK:(i32)NOSUP; }; s->GetRenderSpeed=[](auto*s,float*v){ *v=1; return (i32)OK; }; s->SetChannelMode=[](auto*s,AudioChannelModeVdi m){ R->mode=m; return (i32)OK; }; s->GetChannelMode=[](auto*s,AudioChannelModeVdi*m){ *m=R->mode; return (i32)OK; };
  s->RegCallback=yes; s->DrainBuffer=[](auto*s,AudioDrainNotifyTypeVdi*){ Lock l(R->m); if(R->pcm.fd>=0){ R->pcm.drain(); R->pcm.prepare(); } return (i32)OK; }; s->IsSupportsDrain=[](auto*,bool*b){ *b=true; return (i32)OK; }; s->CheckSceneCapability=[](auto*,const AudioSceneDescriptorVdi*,bool*b){ *b=true; return (i32)OK; }; s->SelectScene=yes;
  s->SetMute=[](auto*s,bool b){ R->mute=b; return (i32)OK; }; s->GetMute=[](auto*s,bool*b){ *b=R->mute; return (i32)OK; }; s->SetVolume=[](auto*s,float v){ if(!(v>=0&&v<=1))return (i32)INVAL; R->vol=v; return (i32)OK; }; s->SetVolumeWithRamp=[](auto*s,float v,u32){ if(!(v>=0&&v<=1))return (i32)INVAL; R->vol=v; return (i32)OK; }; s->GetVolume=[](auto*s,float*v){ *v=R->vol; return (i32)OK; };
  s->GetGainThreshold=[](auto*,float*a,float*b){ *a=0; *b=1; return (i32)OK; }; s->GetGain=[](auto*,float*g){ *g=1; return (i32)OK; }; s->SetGain=yes; s->GetFrameSize=[](auto*s,u64*n){ *n=(u64)R->at.sampleRate/50*R->at.channelCount*bytes_of(R->at.format); return (i32)OK; }; s->GetFrameCount=[](auto*s,u64*n){ *n=R->at.sampleRate/50; return (i32)OK; };
  s->SetSampleAttributes=[](auto*s,const AudioSampleAttributesVdi*a){ if(!a||!bytes_of(a->format))return (i32)INVAL; Lock l(R->m); quiet(R); R->at=*a; if(R->run&&!R->paused)R->pcm.open_(R->at); return (i32)OK; }; s->GetSampleAttributes=[](auto*s,AudioSampleAttributesVdi*a){ *a=R->at; return (i32)OK; }; s->GetCurrentChannelId=[](auto*,u32*c){ *c=0; return (i32)OK; }; s->SetExtraParams=yes; s->GetExtraParams=no;
  s->ReqMmapBuffer=no; s->GetMmapPosition=no; s->AddAudioEffect=yes; s->RemoveAudioEffect=yes; s->GetFrameBufferSize=[](auto*s,u64*n){ *n=(u64)R->at.sampleRate/50*R->at.channelCount*bytes_of(R->at.format); return (i32)OK; }; s->Start=r_start; s->Stop=r_stop; s->Pause=r_pause; s->Resume=r_resume; s->Flush=r_flush; s->TurnStandbyMode=r_standby; s->AudioDevDump=yes; s->IsSupportsPauseAndResume=[](auto*,bool*a,bool*b){ *a=*b=true; return (i32)OK; }; s->SetBufferSize=yes; }
#undef R
// ---- recording: the microphone where there is one, else silence at the right speed ----
struct Mic { pthread_mutex_t m=PTHREAD_MUTEX_INITIALIZER; Pcm pcm; i64 retry=0;
  bool take(const AudioSampleAttributesVdi&a,u8*p,u32 n){ Lock l(m); if(pcm.fd<0){ if(ns()<retry)return false; if(!pcm.open_(a,D_MIC)){ retry=ns()+2000000000; return false; } LOG(5,"the microphone is on"); } if(pcm.read(p,n/pcm.fb))return true; pcm.shut(); retry=ns()+500000000; return false; }
  void off(){ Lock l(m); if(pcm.fd>=0)LOG(5,"the microphone is off"); pcm.shut(); retry=0; } };
struct Capture:IAudioCaptureVdi { Mic mic; AudioSampleAttributesVdi at; float vol=1; bool mute=false,run=false; u64 frames=0; i64 clock=0; };
#define R ((Capture*)s)
static bool adapter_mute;
static i32 pace(Capture*s,u32 n);
static i32 hear(Capture*s,void*f,u32 n){ if(!R->run)return FAIL; if(!f||adapter_mute||!R->mic.take(R->at,(u8*)f,n)){ if(f)memset(f,0,n); return pace(s,n); } if(R->mute)memset(f,0,n); R->frames+=n/(R->at.channelCount*bytes_of(R->at.format)); return OK; }
static i32 pace(Capture*s,u32 n){ if(!R->run)return FAIL; u32 c=n/(R->at.channelCount*bytes_of(R->at.format)); i64 t=ns(); if(R->clock<t-200000000)R->clock=t; R->clock+=(i64)c*1000000000/R->at.sampleRate; until(R->clock); R->frames+=c; return OK; }
static void fill(IAudioCaptureVdi*s){ s->CaptureFrame=[](auto*s,int8_t*f,u32*n,u64*done){ if(!f||!n||!done)return (i32)INVAL; *done=*n; return hear(R,f,*n); }; s->CaptureFrameEc=[](auto*s,AudioCaptureFrameInfoVdi*i){ if(!i)return (i32)INVAL; i->replyBytes=i->frame?i->frameLen:0; if(i->frameEc)memset(i->frameEc,0,i->frameEcLen); i->replyBytesEc=i->frameEc?i->frameEcLen:0; return hear(R,i->frame,i->frameLen); };
  s->GetCapturePosition=[](auto*s,u64*f,AudioTimeStampVdi*t){ *f=R->frames; stamp(t); return (i32)OK; }; s->CheckSceneCapability=[](auto*,const AudioSceneDescriptorVdi*,bool*b){ *b=true; return (i32)OK; }; s->SelectScene=yes; s->SetMute=[](auto*s,bool b){ R->mute=b; return (i32)OK; }; s->GetMute=[](auto*s,bool*b){ *b=R->mute; return (i32)OK; }; s->SetVolume=[](auto*s,float v){ R->vol=v; return (i32)OK; }; s->GetVolume=[](auto*s,float*v){ *v=R->vol; return (i32)OK; };
  s->GetGainThreshold=[](auto*,float*a,float*b){ *a=0; *b=1; return (i32)OK; }; s->GetGain=[](auto*,float*g){ *g=1; return (i32)OK; }; s->SetGain=yes; s->GetFrameSize=[](auto*s,u64*n){ *n=(u64)R->at.sampleRate/50*R->at.channelCount*bytes_of(R->at.format); return (i32)OK; }; s->GetFrameCount=[](auto*s,u64*n){ *n=R->at.sampleRate/50; return (i32)OK; }; s->SetSampleAttributes=[](auto*s,const AudioSampleAttributesVdi*a){ if(!bytes_of(a->format))return (i32)INVAL; R->at=*a; return (i32)OK; }; s->GetSampleAttributes=[](auto*s,AudioSampleAttributesVdi*a){ *a=R->at; return (i32)OK; };
  s->GetCurrentChannelId=[](auto*,u32*c){ *c=0; return (i32)OK; }; s->SetExtraParams=yes; s->GetExtraParams=no; s->ReqMmapBuffer=no; s->GetMmapPosition=no; s->AddAudioEffect=yes; s->RemoveAudioEffect=yes; s->GetFrameBufferSize=[](auto*s,u64*n){ *n=(u64)R->at.sampleRate/50*R->at.channelCount*bytes_of(R->at.format); return (i32)OK; };
  s->Start=[](auto*s){ R->run=true; R->frames=0; return (i32)OK; }; s->Stop=[](auto*s){ R->run=false; R->mic.off(); return (i32)OK; }; s->Pause=[](auto*s){ R->run=false; R->mic.off(); return (i32)OK; }; s->Resume=[](auto*s){ R->run=true; return (i32)OK; }; s->Flush=yes; s->TurnStandbyMode=[](auto*s){ R->run=false; R->mic.off(); return (i32)OK; }; s->AudioDevDump=yes; s->IsSupportsPauseAndResume=[](auto*,bool*a,bool*b){ *a=*b=true; return (i32)OK; }; s->RegCallback=yes; }
#undef R
// ---- the adapter ----
struct Adapter:IAudioAdapterVdi { bool mic=false; } static adapter; static bool usable(const AudioSampleAttributesVdi*a){ return a&&a->channelCount&&a->sampleRate&&bytes_of(a->format)&&a->type!=AUDIO_VDI_MMAP_NOIRQ&&a->type!=AUDIO_VDI_MMAP_VOIP&&a->type!=AUDIO_VDI_OFFLOAD; }
static i32 mkrender(IAudioAdapterVdi*,const AudioDeviceDescriptorVdi*d,const AudioSampleAttributesVdi*a,IAudioRenderVdi**o){ if(!d||!a||!o)return INVAL; LOG(5,"render: type %{public}d, format %{public}d, %{public}u Hz, %{public}u channels, pins %{public}x",(int)a->type,(int)a->format,a->sampleRate,a->channelCount,(u32)d->pins); if(!usable(a))return NOSUP; static u32 n; auto*r=new Render; pthread_mutex_init(&r->m,nullptr); r->at=*a; r->id=n++; fill(r); *o=r; return OK; }
static i32 mkcapture(IAudioAdapterVdi*,const AudioDeviceDescriptorVdi*d,const AudioSampleAttributesVdi*a,IAudioCaptureVdi**o){ if(!d||!a||!o)return INVAL; LOG(5,"capture: type %{public}d, format %{public}d, %{public}u Hz, %{public}u channels",(int)a->type,(int)a->format,a->sampleRate,a->channelCount); if(!usable(a))return NOSUP; auto*c=new Capture; c->at=*a; fill(c); *o=c; return OK; }
static void fill(IAudioAdapterVdi*s){ s->InitAllPorts=yes; s->CreateRender=mkrender; s->DestroyRender=[](auto*,IAudioRenderVdi*r){ if(!r)return (i32)INVAL; auto*x=(Render*)r; { Lock l(x->m); quiet(x); } free(x->tmp); delete x; return (i32)OK; }; s->CreateCapture=mkcapture; s->DestroyCapture=[](auto*,IAudioCaptureVdi*c){ if(!c)return (i32)INVAL; ((Capture*)c)->mic.off(); delete (Capture*)c; return (i32)OK; };
  s->GetPortCapability=[](auto*,const AudioPortVdi*p,AudioPortCapabilityVdi*c){ if(!p||!c)return (i32)INVAL; memset(c,0,sizeof *c); c->deviceType=(u32)p->dir; c->deviceId=p->portId; c->sampleRateMasks=AUDIO_VDI_SAMPLE_RATE_MASK_48000; c->channelMasks=AUDIO_VDI_CHANNEL_STEREO; c->channelCount=2; return (i32)OK; };
  s->SetPassthroughMode=yes; s->GetPassthroughMode=[](auto*,const AudioPortVdi*,AudioPortPassthroughModeVdi*m){ *m=PORT_VDI_PASSTHROUGH_LPCM; return (i32)OK; }; s->GetDeviceStatus=[](auto*,AudioDeviceStatusVdi*d){ d->pnpStatus=0; return (i32)OK; }; s->UpdateAudioRoute=[](auto*,const AudioRouteVdi*,i32*h){ static i32 n; if(h)*h=++n; return (i32)OK; }; s->ReleaseAudioRoute=yes; s->SetMicMute=[](auto*s,bool b){ ((Adapter*)s)->mic=adapter_mute=b; return (i32)OK; }; s->GetMicMute=[](auto*s,bool*b){ *b=((Adapter*)s)->mic; return (i32)OK; }; s->SetVoiceVolume=yes;
  s->SetExtraParams=yes; s->GetExtraParams=[](auto*,AudioExtParamKeyVdi,const char*,char*v,u32 n){ if(v&&n)v[0]=0; return (i32)NOSUP; }; s->RegExtraParamObserver=yes; s->CreateCognitionStream=no; s->DestroyCognitionStream=no; s->NotifyCognitionData=no; s->CreateCallTransfer=no; s->SetPhoneCallScene=yes; s->CheckSupport=yes; }
// the caller frees the names and the ports
static i32 all(IAudioManagerVdi*,AudioAdapterDescriptorVdi*d,u32*n){ if(!d||!n||!*n)return INVAL; auto*p=(AudioPortVdi*)calloc(3,sizeof(AudioPortVdi)); if(!p)return FAIL; p[0]={PORT_VDI_OUT,0,strdup("AOP")}; p[1]={PORT_VDI_IN,1,strdup("AIP")}; p[2]={PORT_VDI_OUT_IN,11,strdup("AIOP")}; d[0]={strdup("primary"),p,3}; *n=1; return OK; }
static IAudioManagerVdi mgr;
extern "C" __attribute__((visibility("default"))) IAudioManagerVdi*AudioManagerCreateIfInstance(){ mgr.GetAllAdapters=all; mgr.LoadAdapter=[](auto*,const AudioAdapterDescriptorVdi*d,IAudioAdapterVdi**a){ if(!d||!d->adapterName||!a)return (i32)INVAL; if(strcmp(d->adapterName,"primary"))return (i32)NOSUP; fill(&adapter); *a=&adapter; LOG(5,"adapter ready"); return (i32)OK; }; mgr.UnloadAdapter=yes; mgr.ReleaseAudioManagerObject=yes; return &mgr; }
extern "C" __attribute__((visibility("default"))) i32 AudioManagerDestroyIfInstance(IAudioManagerVdi*){ return OK; }
