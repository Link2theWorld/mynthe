// 小应用和核心之间的转接：Java 的字节数组换成指针，核心叫的换成叫 Java。
#include <jni.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mynthe.h"

static JavaVM *machine;
static pthread_key_t leave;
static jmethodID say_, guard_, whose_;

static void gone(void *_) { (void)_; (*machine)->DetachCurrentThread(machine); }

// 核心自己的线程头一次来时登记，线程没了要注销，不然系统会让整个程序崩掉。
static JNIEnv *here(void) {
  JNIEnv *env = NULL;
  if ((*machine)->GetEnv(machine, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
    JavaVMAttachArgs as = {JNI_VERSION_1_6, "mynthe", NULL};  // 不写名字会被改掉，数线程时就认不出
    (*machine)->AttachCurrentThreadAsDaemon(machine, &env, &as);
    pthread_setspecific(leave, env);
  }
  return env;
}

static void calm(JNIEnv *env) {
  if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
}

static void say(void *me, const uint8_t *text, size_t len) {
  JNIEnv *env = here();
  jbyteArray copy = (*env)->NewByteArray(env, (jsize)len);
  if (!copy) return calm(env);
  (*env)->SetByteArrayRegion(env, copy, 0, (jsize)len, (const jbyte *)text);
  (*env)->CallVoidMethod(env, me, say_, copy);
  calm(env);
  (*env)->DeleteLocalRef(env, copy);
}

static int32_t guard(void *me, int32_t socket) {
  JNIEnv *env = here();
  jint said = (*env)->CallIntMethod(env, me, guard_, socket);
  if ((*env)->ExceptionCheck(env)) return calm(env), MYNTHE_GUARD_NEVER;
  return said;
}

static int32_t whose(void *me, int32_t udp, const char *from, const char *to, char *name, size_t room) {
  JNIEnv *env = here();
  jstring a = (*env)->NewStringUTF(env, from), b = (*env)->NewStringUTF(env, to);
  jstring said = (*env)->CallObjectMethod(env, me, whose_, (jboolean)(udp != 0), a, b);
  calm(env);
  int32_t user = -1;
  if (said) {
    const char *text = (*env)->GetStringUTFChars(env, said, NULL);
    const char *gap = text ? strchr(text, ' ') : NULL;
    if (gap && strlen(gap + 1) < room) user = atoi(text), strcpy(name, gap + 1);
    if (text) (*env)->ReleaseStringUTFChars(env, said, text);
    (*env)->DeleteLocalRef(env, said);
  }
  (*env)->DeleteLocalRef(env, a);
  (*env)->DeleteLocalRef(env, b);
  return user;
}

jint JNI_OnLoad(JavaVM *vm, void *_) {
  (void)_;
  machine = vm;
  pthread_key_create(&leave, gone);
  return JNI_VERSION_1_6;
}

typedef struct { mynthe *core; jobject tunnel; } box;

JNIEXPORT jlong JNICALL Java_test_mynthe_Tunnel_open(JNIEnv *env, jclass kind, jobject tunnel) {
  say_ = (*env)->GetMethodID(env, kind, "say", "([B)V");
  guard_ = (*env)->GetMethodID(env, kind, "guard", "(I)I");
  whose_ = (*env)->GetMethodID(env, kind, "whose", "(ZLjava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
  box *it = malloc(sizeof *it);
  it->tunnel = (*env)->NewGlobalRef(env, tunnel);
  mynthe_calls calls = {.say = say, .guard = guard, .whose = whose};
  it->core = mynthe_open(&calls, it->tunnel);
  if (it->core) return (jlong)it;
  (*env)->DeleteGlobalRef(env, it->tunnel);
  free(it);
  return 0;
}

JNIEXPORT jint JNICALL Java_test_mynthe_Tunnel_tell(JNIEnv *env, jclass kind, jlong it, jbyteArray text) {
  (void)kind;
  jbyte *bytes = (*env)->GetByteArrayElements(env, text, NULL);
  jint said = mynthe_tell(((box *)it)->core, (const uint8_t *)bytes, (size_t)(*env)->GetArrayLength(env, text));
  (*env)->ReleaseByteArrayElements(env, text, bytes, JNI_ABORT);
  return said;
}

JNIEXPORT void JNICALL Java_test_mynthe_Tunnel_close(JNIEnv *env, jclass kind, jlong at) {
  (void)kind;
  box *it = (box *)at;
  mynthe_close(it->core);
  (*env)->DeleteGlobalRef(env, it->tunnel);
  free(it);
}
