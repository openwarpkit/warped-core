#include <jni.h>
#include <stdint.h>

extern int64_t warped_start(const uint8_t *bytes, int32_t length);
extern void warped_poll(int64_t handle, int64_t *out);
extern void warped_stop(int64_t handle, int32_t release);

static jlong start(JNIEnv *env, jobject instance, jbyteArray request) {
    (void)instance;
    if (!request) return -2;
    jsize length = (*env)->GetArrayLength(env, request);
    if (length < 1 || length > 1048576) return -2;
    jbyte *bytes = (*env)->GetByteArrayElements(env, request, NULL);
    if (!bytes) return -14;
    jlong handle = warped_start((const uint8_t *)bytes, length);
    (*env)->ReleaseByteArrayElements(env, request, bytes, JNI_ABORT);
    return handle;
}

static jlongArray poll(JNIEnv *env, jobject instance, jlong handle) {
    (void)instance;
    jlongArray result = (*env)->NewLongArray(env, 5);
    if (!result) return NULL;
    int64_t snapshot[5] = {0};
    warped_poll(handle, snapshot);
    jlong values[5];
    for (int i = 0; i < 5; ++i) values[i] = snapshot[i];
    (*env)->SetLongArrayRegion(env, result, 0, 5, values);
    return result;
}

static void stop(JNIEnv *env, jobject instance, jlong handle) {
    (void)env;
    (void)instance;
    warped_stop(handle, 0);
}

static void release(JNIEnv *env, jobject instance, jlong handle) {
    (void)env;
    (void)instance;
    warped_stop(handle, 1);
}

jint warped_register(JavaVM *vm) {
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass binding = (*env)->FindClass(env, "org/openwarpkit/warped/engine/NativeBinding");
    if (!binding) return JNI_ERR;
    const JNINativeMethod methods[] = {
        {"start", "([B)J", (void *)start},
        {"poll", "(J)[J", (void *)poll},
        {"stop", "(J)V", (void *)stop},
        {"release", "(J)V", (void *)release}
    };
    jint status = (*env)->RegisterNatives(env, binding, methods, sizeof(methods) / sizeof(methods[0]));
    (*env)->DeleteLocalRef(env, binding);
    return status == JNI_OK ? JNI_VERSION_1_6 : JNI_ERR;
}
