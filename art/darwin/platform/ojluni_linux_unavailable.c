// SPDX-License-Identifier: Apache-2.0
// Darwin boundary adapters for pinned r84 Linux-only JNI APIs. Every call
// throws, including layout/init queries; this is not an epoll/inotify port.
#include <jni.h>
#include <nativehelper/JNIHelp.h>

JNIEXPORT jint JNICALL Java_sun_nio_ch_EPoll_eventSize(JNIEnv* env, jclass this) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_ch_EPoll_eventSize is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_ch_EPoll_eventsOffset(JNIEnv* env, jclass this) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_ch_EPoll_eventsOffset is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_ch_EPoll_dataOffset(JNIEnv* env, jclass this) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_ch_EPoll_dataOffset is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_ch_EPoll_epollCreate(JNIEnv *env, jclass c) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_ch_EPoll_epollCreate is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_ch_EPoll_epollCtl(JNIEnv *env, jclass c, jint epfd,
                                   jint opcode, jint fd, jint events) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_ch_EPoll_epollCtl is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_ch_EPoll_epollWait(JNIEnv *env, jclass c,
                                    jint epfd, jlong address, jint numfds) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_ch_EPoll_epollWait is unavailable");
    return 0;
}

JNIEXPORT void JNICALL Java_sun_nio_ch_EPoll_close0(JNIEnv *env, jclass c, jint epfd) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_ch_EPoll_close0 is unavailable");
}

JNIEXPORT void JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_init(JNIEnv *env, jclass clazz) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_init is unavailable");
}

JNIEXPORT jint JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_fgetxattr0(JNIEnv* env, jclass clazz,
    jint fd, jlong nameAddress, jlong valueAddress, jint valueLen) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_fgetxattr0 is unavailable");
    return 0;
}

JNIEXPORT void JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_fsetxattr0(JNIEnv* env, jclass clazz,
    jint fd, jlong nameAddress, jlong valueAddress, jint valueLen) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_fsetxattr0 is unavailable");
}

JNIEXPORT void JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_fremovexattr0(JNIEnv* env, jclass clazz,
    jint fd, jlong nameAddress) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_fremovexattr0 is unavailable");
}

JNIEXPORT jint JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_flistxattr(JNIEnv* env, jclass clazz,
    jint fd, jlong listAddress, jint size) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_flistxattr is unavailable");
    return 0;
}

JNIEXPORT jlong JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_setmntent0(JNIEnv* env, jclass this, jlong pathAddress,
                                                 jlong modeAddress) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_setmntent0 is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_getmntent(JNIEnv* env, jclass this,
    jlong value, jobject entry) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_getmntent is unavailable");
    return 0;
}

JNIEXPORT void JNICALL Java_sun_nio_fs_LinuxNativeDispatcher_endmntent(JNIEnv* env, jclass this, jlong stream) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxNativeDispatcher_endmntent is unavailable");
}

JNIEXPORT jint JNICALL Java_sun_nio_fs_LinuxWatchService_eventSize(JNIEnv *env, jclass clazz) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_eventSize is unavailable");
    return 0;
}

JNIEXPORT jintArray JNICALL Java_sun_nio_fs_LinuxWatchService_eventOffsets(JNIEnv *env, jclass clazz) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_eventOffsets is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_fs_LinuxWatchService_inotifyInit(JNIEnv* env, jclass clazz) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_inotifyInit is unavailable");
    return 0;
}

JNIEXPORT jint JNICALL Java_sun_nio_fs_LinuxWatchService_inotifyAddWatch(JNIEnv* env, jclass clazz, jint fd, jlong address, jint mask) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_inotifyAddWatch is unavailable");
    return 0;
}

JNIEXPORT void JNICALL Java_sun_nio_fs_LinuxWatchService_inotifyRmWatch(JNIEnv* env, jclass clazz, jint fd, jint wd) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_inotifyRmWatch is unavailable");
}

JNIEXPORT void JNICALL Java_sun_nio_fs_LinuxWatchService_configureBlocking(JNIEnv* env, jclass clazz, jint fd, jboolean blocking) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_configureBlocking is unavailable");
}

JNIEXPORT void JNICALL Java_sun_nio_fs_LinuxWatchService_socketpair(JNIEnv* env, jclass clazz, jintArray sv) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_socketpair is unavailable");
}

JNIEXPORT jint JNICALL Java_sun_nio_fs_LinuxWatchService_poll(JNIEnv* env, jclass clazz, jint fd1, jint fd2) {
    jniThrowException(env, "java/lang/UnsupportedOperationException", "Darwin ART: Java_sun_nio_fs_LinuxWatchService_poll is unavailable");
    return 0;
}
