#include <jni.h>
#include "pq_probe.h"
JNIEXPORT jint JNICALL Java_com_manpoll_agent_PqProbe_handshake(JNIEnv *env,jclass cls,jint fd,jstring host,jstring pem){
    (void)cls;
    if(!host||!pem)return 1;
    const char *h=(*env)->GetStringUTFChars(env,host,NULL);
    if(!h)return 1;
    const char *p=(*env)->GetStringUTFChars(env,pem,NULL);
    if(!p){(*env)->ReleaseStringUTFChars(env,host,h);return 1;}
    int result=vigilyn_pq_probe(fd,h,p);
    (*env)->ReleaseStringUTFChars(env,pem,p);
    (*env)->ReleaseStringUTFChars(env,host,h);
    return result;
}
