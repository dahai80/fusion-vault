#include "napi/native_api.h"
#include <atomic>
#include <cstring>
#include <dlfcn.h>
#include <pthread.h>
#include <string>
#include <unistd.h>

static const char *TAG = "vault_spawn";

typedef int (*vault_start_fn)(const char *);
typedef int (*vault_running_fn)(void);

static std::atomic<bool> g_started{false};

static std::string GetStringArg(napi_env env, napi_value value) {
    size_t size = 0;
    napi_get_value_string_utf8(env, value, nullptr, 0, &size);
    std::string result(size, '\0');
    napi_get_value_string_utf8(env, value, &result[0], size + 1, &size);
    return result;
}

// dlopen the Rust cdylib libvault_daemon.so and call vault_start(home) once.
// SELinux denies execv of app-shipped binaries on phones, so the daemon runs
// INSIDE this process on a thread owned by the cdylib itself.
static napi_value VaultStart(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);

    std::string home = GetStringArg(env, argv[0]);

    void *handle = dlopen("libvault_daemon.so", RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char *err = dlerror();
        std::string msg = std::string("dlopen libvault_daemon.so failed: ") + (err ? err : "?");
        napi_throw_error(env, nullptr, msg.c_str());
        return nullptr;
    }
    void *sym = dlsym(handle, "vault_start");
    if (sym == nullptr) {
        napi_throw_error(env, nullptr, (std::string("dlsym vault_start failed: ") + dlerror()).c_str());
        return nullptr;
    }

    int rc = reinterpret_cast<vault_start_fn>(sym)(home.c_str());
    if (rc == 0) {
        g_started = true;
    }

    napi_value out;
    napi_create_int32(env, rc, &out);
    return out;
}

static napi_value VaultRunning(napi_env env, napi_callback_info info) {
    void *handle = dlopen("libvault_daemon.so", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    if (handle == nullptr) {
        napi_value out;
        napi_get_boolean(env, false, &out);
        return out;
    }
    void *sym = dlsym(handle, "vault_running");
    if (sym == nullptr) {
        napi_value out;
        napi_get_boolean(env, false, &out);
        return out;
    }
    napi_value out;
    napi_get_boolean(env, reinterpret_cast<vault_running_fn>(sym)() == 1, &out);
    return out;
}

static napi_value IsStarted(napi_env env, napi_callback_info info) {
    napi_value out;
    napi_get_boolean(env, g_started.load(), &out);
    return out;
}

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor desc[] = {
        {"vaultStart", nullptr, VaultStart, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vaultRunning", nullptr, VaultRunning, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"isStarted", nullptr, IsStarted, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}
EXTERN_C_END

static napi_module vaultSpawnModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = Init,
    .nm_modname = "vault_spawn",
    .nm_priv = nullptr,
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void RegisterVaultSpawnModule(void) {
    napi_module_register(&vaultSpawnModule);
}
