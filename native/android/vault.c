#include <jni.h>
#include "moi_plugin.h"
#include "store.h"

static jclass vault_class(JNIEnv *env, jobject activity) {
    jclass owner = (*env)->GetObjectClass(env, activity);
    if (!owner) return NULL;
    jmethodID getter = (*env)->GetMethodID(env, owner, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jobject loader = getter ? (*env)->CallObjectMethod(env, activity, getter) : NULL;
    if (!loader || (*env)->ExceptionCheck(env)) return NULL;
    jclass cls = (*env)->GetObjectClass(env, loader);
    if (!cls) return NULL;
    jmethodID load = (*env)->GetMethodID(env, cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (!load) return NULL;
    jstring name = (*env)->NewStringUTF(env, "org.moi.vault.SecretStore");
    return name ? (*env)->CallObjectMethod(env, loader, load, name) : NULL;
}

int platform_store(int op, const char *name, uint8_t *bytes, int length) {
    JNIEnv *env = SDL_GetAndroidJNIEnv();
    if (!env || (*env)->PushLocalFrame(env, 16) < 0) return STORE_UNAVAILABLE;
    int rc = STORE_UNAVAILABLE;
    jobject activity = SDL_GetAndroidActivity();
    jclass cls = activity ? vault_class(env, activity) : NULL;
    if (cls && !(*env)->ExceptionCheck(env)) {
        jmethodID call = (*env)->GetStaticMethodID(env, cls, "access",
            "(Landroid/app/Activity;ILjava/lang/String;Ljava/nio/ByteBuffer;I)I");
        jstring id = call ? (*env)->NewStringUTF(env, name) : NULL;
        jobject buffer = id ? (*env)->NewDirectByteBuffer(env, bytes, STORE_LIMIT) : NULL;
        if (buffer) rc = (*env)->CallStaticIntMethod(env, cls, call, activity, op, id, buffer, length);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        rc = STORE_UNAVAILABLE;
    }
    (*env)->PopLocalFrame(env, NULL);
    return rc;
}
