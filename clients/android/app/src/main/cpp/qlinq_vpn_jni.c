/* JNI bridge between kotlin VPN service and shared C core */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "qlinq_vpn.h"

#include <jni.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <android/log.h>
#include <android/multinetwork.h>
#define LOG_TAG "qlinq-vpn"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#else
#define LOGI(...) fprintf(stderr, __VA_ARGS__)
#define LOGW(...) fprintf(stderr, __VA_ARGS__)
#define LOGE(...) fprintf(stderr, __VA_ARGS__)
#endif

static JavaVM *g_jvm;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_lifecycle_mu = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_generation;
static jobject g_service;
static jmethodID g_protect_mid;
static jmethodID g_net_handle_mid;
static jmethodID g_state_mid;
static qlinq_vpn_session_t *g_session;
static char g_cache_dir[256];

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
  (void)reserved;
  g_jvm = vm;
  return JNI_VERSION_1_6;
}

static JNIEnv *get_jni_env(bool *did_attach) {
  *did_attach = false;
  if (!g_jvm)
    return NULL;
  JNIEnv *env = NULL;
  if ((*g_jvm)->GetEnv(g_jvm, (void **)&env, JNI_VERSION_1_6) == JNI_OK)
    return env;
#ifdef __ANDROID__
  if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) == JNI_OK) {
#else
  if ((*g_jvm)->AttachCurrentThread(g_jvm, (void **)&env, NULL) == JNI_OK) {
#endif
    *did_attach = true;
    return env;
  }
  return NULL;
}

static int android_protect_socket(int fd, void *user_data) {
  (void)user_data;
  bool attached = false;
  JNIEnv *env = get_jni_env(&attached);
  if (!env)
    return -1;
  pthread_mutex_lock(&g_mu);
  jobject svc = g_service ? (*env)->NewLocalRef(env, g_service) : NULL;
  jmethodID mid = g_protect_mid;
  pthread_mutex_unlock(&g_mu);

  jboolean ok = JNI_TRUE; /* handshake tests can run without a VPN service */
  if (svc && mid) {
    ok = (*env)->CallBooleanMethod(env, svc, mid, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
      (*env)->ExceptionClear(env);
      ok = JNI_FALSE;
    }
  }
  if (svc)
    (*env)->DeleteLocalRef(env, svc);
  if (attached)
    (*g_jvm)->DetachCurrentThread(g_jvm);
  return ok == JNI_TRUE ? 0 : -1;
}

static int android_bind_socket_to_iface(int fd, const char *ifname,
                                        void *user_data) {
  (void)user_data;
  if (fd < 0 || !ifname || !*ifname)
    return -1;
  bool attached = false;
  JNIEnv *env = get_jni_env(&attached);
  if (!env)
    return -1;
  pthread_mutex_lock(&g_mu);
  jobject svc = g_service ? (*env)->NewLocalRef(env, g_service) : NULL;
  jmethodID mid = g_net_handle_mid;
  pthread_mutex_unlock(&g_mu);

  jlong net_handle = 0;
  if (svc && mid) {
    jstring jif = (*env)->NewStringUTF(env, ifname);
    if (jif) {
      net_handle = (*env)->CallLongMethod(env, svc, mid, jif);
      (*env)->DeleteLocalRef(env, jif);
    }
    if ((*env)->ExceptionCheck(env)) {
      (*env)->ExceptionClear(env);
      net_handle = 0;
    }
  }
  if (svc)
    (*env)->DeleteLocalRef(env, svc);
  if (attached)
    (*g_jvm)->DetachCurrentThread(g_jvm);

  if (net_handle == 0)
    return -1;
#ifdef __ANDROID__
  return android_setsocknetwork((net_handle_t)net_handle, fd) == 0 ? 0 : -1;
#else
  (void)fd;
  return 0;
#endif
}

static void android_on_state(qlinq_vpn_state_t st, const char *detail,
                             void *user_data) {
  bool attached = false;
  JNIEnv *env = get_jni_env(&attached);
  if (!env)
    return;
  pthread_mutex_lock(&g_mu);
  jobject svc = (uintptr_t)user_data == g_generation && g_service
                    ? (*env)->NewLocalRef(env, g_service)
                    : NULL;
  jmethodID mid = g_state_mid;
  pthread_mutex_unlock(&g_mu);

  if (svc && mid) {
    jstring jdetail = (*env)->NewStringUTF(env, detail ? detail : "");
    if (jdetail) {
      (*env)->CallVoidMethod(env, svc, mid, (jint)st, jdetail,
                             (jlong)(uintptr_t)user_data);
      (*env)->DeleteLocalRef(env, jdetail);
    }
    if ((*env)->ExceptionCheck(env))
      (*env)->ExceptionClear(env);
  }
  if (svc)
    (*env)->DeleteLocalRef(env, svc);
  if (attached)
    (*g_jvm)->DetachCurrentThread(g_jvm);
}

static void android_on_log(int level, const char *msg, void *user_data) {
  (void)user_data;
  if (level >= 2)
    LOGE("%s", msg);
  else if (level == 1)
    LOGW("%s", msg);
  else
    LOGI("%s", msg);
}

JNIEXPORT void JNICALL Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_bindService(
    JNIEnv *env, jclass clazz, jobject svc, jstring cache_dir) {
  (void)clazz;
  JavaVM *vm = NULL;
  if ((*env)->GetJavaVM(env, &vm) == JNI_OK)
    g_jvm = vm;

  if (cache_dir) {
    const char *cdir = (*env)->GetStringUTFChars(env, cache_dir, NULL);
    if (cdir) {
      snprintf(g_cache_dir, sizeof(g_cache_dir), "%s", cdir);
      setenv("TMPDIR", g_cache_dir, 1);
      (*env)->ReleaseStringUTFChars(env, cache_dir, cdir);
    }
  }

  pthread_mutex_lock(&g_mu);
  if (g_service) {
    (*env)->DeleteGlobalRef(env, g_service);
    g_service = NULL;
  }
  g_protect_mid = NULL;
  g_net_handle_mid = NULL;
  g_state_mid = NULL;
  if (svc) {
    g_service = (*env)->NewGlobalRef(env, svc);
    jclass cls = (*env)->GetObjectClass(env, svc);
    g_protect_mid = (*env)->GetMethodID(env, cls, "protect", "(I)Z");
    g_net_handle_mid = (*env)->GetMethodID(
        env, cls, "networkHandleForInterface", "(Ljava/lang/String;)J");
    g_state_mid = (*env)->GetMethodID(env, cls, "onNativeState",
                                      "(ILjava/lang/String;J)V");
    (*env)->DeleteLocalRef(env, cls);
  }
  pthread_mutex_unlock(&g_mu);
}

JNIEXPORT jint JNICALL Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_start(
    JNIEnv *env, jclass clazz, jint tun_fd, jbyteArray key_arr, jstring server,
    jint port, jstring delivery_mode, jboolean multipath, jint mtu) {
  (void)clazz;
  if (tun_fd < 0 || !key_arr || !server || port <= 0 || port > 65535 ||
      (*env)->GetStringUTFLength(env, server) >= 256) {
    if (tun_fd >= 0)
      close(tun_fd);
    return -1;
  }

  jsize key_len = (*env)->GetArrayLength(env, key_arr);
  if (key_len != (jsize)QLINQ_VPN_KEY_BYTES) {
    if (tun_fd >= 0)
      close(tun_fd);
    return -1;
  }

  pthread_mutex_lock(&g_lifecycle_mu);
  pthread_mutex_lock(&g_mu);
  uintptr_t generation = ++g_generation;
  qlinq_vpn_session_t *prev = g_session;
  g_session = NULL;
  pthread_mutex_unlock(&g_mu);
  if (prev)
    qlinq_vpn_session_destroy(prev);

  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  (*env)->GetByteArrayRegion(env, key_arr, 0, key_len, (jbyte *)cfg.key);

  const char *srv_utf = (*env)->GetStringUTFChars(env, server, NULL);
  if (srv_utf) {
    snprintf(cfg.server_host, sizeof(cfg.server_host), "%s", srv_utf);
    (*env)->ReleaseStringUTFChars(env, server, srv_utf);
  }
  if (delivery_mode) {
    const char *m_utf = (*env)->GetStringUTFChars(env, delivery_mode, NULL);
    if (m_utf) {
      (void)qlinq_vpn_mode_parse(m_utf, &cfg.mode);
      (*env)->ReleaseStringUTFChars(env, delivery_mode, m_utf);
    }
  }

  cfg.port = (uint16_t)port;
  cfg.multipath = (multipath == JNI_TRUE);
  cfg.mtu = (mtu >= (jint)QLINQ_VPN_MIN_MTU && mtu <= (jint)QLINQ_VPN_MAX_MTU)
                ? (uint16_t)mtu
                : QLINQ_VPN_DEFAULT_MTU;
  cfg.configure_os_network = false;
  cfg.fwmark = 0;
  cfg.borrowed_tun_fd = (int)tun_fd;
  cfg.close_borrowed_tun = true;
  cfg.protect_fd = android_protect_socket;
  cfg.bind_iface = android_bind_socket_to_iface;
  cfg.state_cb = android_on_state;
  cfg.state_user_data = (void *)generation;
  cfg.log_cb = android_on_log;

  char err[256] = {0};
  qlinq_vpn_session_t *sess = qlinq_vpn_session_start(&cfg, err, sizeof(err));
  OPENSSL_cleanse(&cfg, sizeof(cfg));
  if (!sess) {
    if (tun_fd >= 0)
      close(tun_fd);
    LOGE("start failed: %s", err);
    pthread_mutex_unlock(&g_lifecycle_mu);
    return -1;
  }

  pthread_mutex_lock(&g_mu);
  g_session = sess;
  pthread_mutex_unlock(&g_mu);
  pthread_mutex_unlock(&g_lifecycle_mu);
  return 0;
}

JNIEXPORT void JNICALL
Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_stop(JNIEnv *env, jclass clazz) {
  (void)env;
  (void)clazz;
  pthread_mutex_lock(&g_lifecycle_mu);
  pthread_mutex_lock(&g_mu);
  ++g_generation;
  qlinq_vpn_session_t *sess = g_session;
  g_session = NULL;
  pthread_mutex_unlock(&g_mu);
  if (sess)
    qlinq_vpn_session_destroy(sess);
  pthread_mutex_unlock(&g_lifecycle_mu);
}

JNIEXPORT jlong JNICALL
Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_callbackGeneration(JNIEnv *env,
                                                                jclass clazz) {
  (void)env;
  (void)clazz;
  pthread_mutex_lock(&g_mu);
  jlong generation = (jlong)g_generation;
  pthread_mutex_unlock(&g_mu);
  return generation;
}

JNIEXPORT jboolean JNICALL
Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_isRunning(JNIEnv *env,
                                                       jclass clazz) {
  (void)env;
  (void)clazz;
  pthread_mutex_lock(&g_mu);
  bool running = (g_session != NULL);
  pthread_mutex_unlock(&g_mu);
  return running ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_test(
    JNIEnv *env, jclass clazz, jstring server, jint port, jbyteArray key_arr,
    jstring delivery_mode, jstring cache_dir) {
  (void)clazz;
  if (!server || !key_arr || port <= 0 || port > 65535 ||
      (*env)->GetStringUTFLength(env, server) >= 256)
    return -1;
  if (cache_dir) {
    const char *cdir = (*env)->GetStringUTFChars(env, cache_dir, NULL);
    if (cdir) {
      setenv("TMPDIR", cdir, 1);
      (*env)->ReleaseStringUTFChars(env, cache_dir, cdir);
    }
  }
  jsize key_len = (*env)->GetArrayLength(env, key_arr);
  if (key_len != (jsize)QLINQ_VPN_KEY_BYTES)
    return -1;

  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  (*env)->GetByteArrayRegion(env, key_arr, 0, key_len, (jbyte *)cfg.key);
  const char *srv_utf = (*env)->GetStringUTFChars(env, server, NULL);
  if (srv_utf) {
    snprintf(cfg.server_host, sizeof(cfg.server_host), "%s", srv_utf);
    (*env)->ReleaseStringUTFChars(env, server, srv_utf);
  }
  if (delivery_mode) {
    const char *m_utf = (*env)->GetStringUTFChars(env, delivery_mode, NULL);
    if (m_utf) {
      (void)qlinq_vpn_mode_parse(m_utf, &cfg.mode);
      (*env)->ReleaseStringUTFChars(env, delivery_mode, m_utf);
    }
  }
  cfg.port = (uint16_t)port;
  cfg.configure_os_network = false;
  cfg.fwmark = 0;
  cfg.protect_fd = android_protect_socket;
  cfg.log_cb = android_on_log;

  char err[256] = {0};
  int rc = qlinq_vpn_client_test(&cfg, 5000U, err, sizeof(err));
  OPENSSL_cleanse(&cfg, sizeof(cfg));
  return rc;
}

JNIEXPORT jlongArray JNICALL
Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_getStats(JNIEnv *env,
                                                      jclass clazz) {
  (void)clazz;
  qlinq_vpn_stats_t st;
  memset(&st, 0, sizeof(st));
  pthread_mutex_lock(&g_mu);
  if (g_session)
    qlinq_vpn_session_get_stats(g_session, &st);
  pthread_mutex_unlock(&g_mu);

  jlong vals[10] = {
      (jlong)st.tx_packets, (jlong)st.tx_bytes,      (jlong)st.rx_packets,
      (jlong)st.rx_bytes,   (jlong)st.fec_recovered, (jlong)st.fec_decoded,
      (jlong)st.fec_lost,   (jlong)st.rtt_ms,        (jlong)st.active_paths,
      st.connected ? 1 : 0,
  };
  jlongArray arr = (*env)->NewLongArray(env, 10);
  if (arr)
    (*env)->SetLongArrayRegion(env, arr, 0, 10, vals);
  return arr;
}

JNIEXPORT jstring JNICALL
Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_getStatsJson(JNIEnv *env,
                                                          jclass clazz) {
  (void)clazz;
  qlinq_vpn_stats_t st;
  memset(&st, 0, sizeof(st));
  pthread_mutex_lock(&g_mu);
  if (g_session)
    qlinq_vpn_session_get_stats(g_session, &st);
  pthread_mutex_unlock(&g_mu);

  char json[4096];
  qlinq_vpn_format_stats_json(&st, json, sizeof(json));
  return (*env)->NewStringUTF(env, json);
}

JNIEXPORT jstring JNICALL
Java_io_sleepybishop_qlinqvpn_QlinqVpnNative_fingerprint(JNIEnv *env,
                                                         jclass clazz,
                                                         jbyteArray key_arr) {
  (void)clazz;
  if (!key_arr ||
      (*env)->GetArrayLength(env, key_arr) != (jsize)QLINQ_VPN_KEY_BYTES)
    return (*env)->NewStringUTF(env, "");
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  char fp[QLINQ_VPN_FINGERPRINT_HEX_LEN];
  (*env)->GetByteArrayRegion(env, key_arr, 0, QLINQ_VPN_KEY_BYTES,
                             (jbyte *)key);
  bool ok = qlinq_vpn_key_fingerprint(key, fp);
  OPENSSL_cleanse(key, sizeof(key));
  return (*env)->NewStringUTF(env, ok ? fp : "");
}
