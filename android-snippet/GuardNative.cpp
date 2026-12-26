#include <jni.h>

static volatile bool g_guard_passed = false;

extern "C" JNIEXPORT void JNICALL
Java_com_bad_team_back_BadTeam_markVerified(JNIEnv *, jclass, jboolean verified) {
    g_guard_passed = verified == JNI_TRUE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_bad_team_back_BadTeam_isGuardPassed(JNIEnv *, jclass) {
    return g_guard_passed ? JNI_TRUE : JNI_FALSE;
}
