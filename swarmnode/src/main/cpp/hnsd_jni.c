/*
 * JNI shim between `baby.freedom.swarm.HnsdNative` and hnsd, the Handshake
 * light node (`libhnsd.so`, built by scripts/build-hnsd.sh). That library
 * exports one function: hnsd's own main(), renamed.
 *
 * Built into its own libfreedom_hnsd.so, which only the `:hns` process
 * loads (HnsService): hnsd runs until its process ends, and calls exit()
 * when it can't go on.
 */

#include <jni.h>
#include <stdlib.h>
#include <string.h>

extern int hnsd_main(int argc, char **argv);

JNIEXPORT jint JNICALL
Java_baby_freedom_swarm_HnsdNative_run(JNIEnv *env, jobject self, jobjectArray arguments) {
    (void)self;
    jsize count = (*env)->GetArrayLength(env, arguments);
    /* Kept: hnsd uses them for as long as the process lives. */
    char **argv = calloc((size_t)count + 2, sizeof(*argv));
    if (argv == NULL) return -1;
    argv[0] = strdup("hnsd");
    for (jsize i = 0; i < count; i++) {
        jstring argument = (*env)->GetObjectArrayElement(env, arguments, i);
        const char *text = (*env)->GetStringUTFChars(env, argument, NULL);
        if (text == NULL) return -1;
        argv[i + 1] = strdup(text);
        (*env)->ReleaseStringUTFChars(env, argument, text);
        (*env)->DeleteLocalRef(env, argument);
    }
    for (jsize i = 0; i <= count; i++) if (argv[i] == NULL) return -1;
    return hnsd_main(count + 1, argv);
}
