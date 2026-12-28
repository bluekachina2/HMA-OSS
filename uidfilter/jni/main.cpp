#include <android/log.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "filter.h"
#include "zygisk.hpp"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "HMA-UidFilter", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "HMA-UidFilter", __VA_ARGS__)

namespace {

constexpr size_t kMaxKey = 256;

// A key is an app UID, or "<user>_<package>". It becomes a file name, read as root.
bool validKey(const std::string &key) {
    if (key.empty() || key.size() > kMaxKey || key[0] == '.') return false;
    for (char c : key) {
        if (!isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '.') return false;
    }
    return true;
}

bool transfer(int fd, void *data, size_t size, bool sending) {
    auto *p = static_cast<char *>(data);
    while (size > 0) {
        ssize_t n = sending ? write(fd, p, size) : read(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        size -= n;
    }
    return true;
}

// Runs as root. Returns nothing if HMA itself is disabled or being removed.
std::vector<uint32_t> readList(const std::string &key) {
    std::vector<uint32_t> uids;

    const char *module = "/data/adb/modules/hma_oss_zygisk";
    char path[512];
    snprintf(path, sizeof(path), "%s/disable", module);
    if (access(path, F_OK) == 0) return uids;
    snprintf(path, sizeof(path), "%s/remove", module);
    if (access(path, F_OK) == 0) return uids;

    DIR *misc = opendir("/data/misc");
    if (!misc) return uids;

    while (dirent *entry = readdir(misc)) {
        if (strncmp(entry->d_name, "hide_my_applist_", 16) != 0) continue;

        snprintf(path, sizeof(path), "/data/misc/%s/uid_filter/%s", entry->d_name, key.c_str());
        FILE *file = fopen(path, "re");
        if (!file) continue;

        unsigned value;
        while (uids.size() < uidfilter::kMaxUids && fscanf(file, "%u", &value) == 1) {
            uids.push_back(value);
        }
        fclose(file);
        break;
    }

    closedir(misc);
    return uids;
}

void companion(int fd) {
    uint32_t length = 0;
    if (!transfer(fd, &length, sizeof(length), false) || length > kMaxKey) return;
    std::string key(length, '\0');
    if (!transfer(fd, &key[0], length, false) || !validKey(key)) return;

    std::vector<uint32_t> uids = readList(key);
    uint32_t count = uids.size();
    if (!transfer(fd, &count, sizeof(count), true)) return;
    transfer(fd, uids.data(), count * sizeof(uint32_t), true);
}

class UidFilter : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);

        int uid = args->uid;
        int app_id = uid % 100000;
        bool isolated = app_id >= 99000 && app_id <= 99999;
        if (!isolated && (app_id < 10000 || app_id > 19999)) return;

        std::string key = isolated ? isolatedKey(uid / 100000, args) : std::to_string(uid);
        if (!validKey(key)) {
            if (isolated) LOGW("isolated uid %d: app not identified", uid);
            return;
        }

        std::vector<uint32_t> uids = fetch(key);
        if (uids.empty()) return;

        // Installed now, while the process still has the privileges to do so
        // without setting no_new_privs.
        std::vector<sock_filter> program = uidfilter::build(uidfilter::kArchs, uids);
        sock_fprog prog = {static_cast<unsigned short>(program.size()), program.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
            LOGW("uid %d: filter not installed: %s", uid, strerror(errno));
        } else if (isolated) {
            LOGI("isolated uid %d: filtering as %s", uid, key.c_str());
        }
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;

    std::string toString(jstring value) {
        if (!value) return {};
        const char *chars = env_->GetStringUTFChars(value, nullptr);
        if (!chars) return {};
        std::string result(chars);
        env_->ReleaseStringUTFChars(value, chars);
        return result;
    }

    // The data directory ends with the package name. The process name,
    // usually "<package>:<name>", is used only if there is no directory.
    std::string isolatedKey(int user, const zygisk::AppSpecializeArgs *args) {
        std::string name = toString(args->app_data_dir);
        if (!name.empty()) {
            name = name.substr(name.find_last_of('/') + 1);
        } else {
            name = toString(args->nice_name);
            name = name.substr(0, name.find(':'));
        }
        if (name.empty()) return {};
        return std::to_string(user) + "_" + name;
    }

    std::vector<uint32_t> fetch(const std::string &key) {
        std::vector<uint32_t> uids;
        int fd = api_->connectCompanion();
        if (fd < 0) return uids;

        uint32_t length = key.size();
        uint32_t count = 0;
        if (transfer(fd, &length, sizeof(length), true) &&
            transfer(fd, const_cast<char *>(key.data()), length, true) &&
            transfer(fd, &count, sizeof(count), false) &&
            count <= uidfilter::kMaxUids) {
            uids.resize(count);
            if (!transfer(fd, uids.data(), count * sizeof(uint32_t), false)) uids.clear();
        }

        close(fd);
        return uids;
    }
};

}  // namespace

REGISTER_ZYGISK_MODULE(UidFilter)
REGISTER_ZYGISK_COMPANION(companion)
