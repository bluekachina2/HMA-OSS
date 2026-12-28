#include <android/log.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>

#include <vector>

#include "filter.h"
#include "zygisk.hpp"

#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "HMA-UidFilter", __VA_ARGS__)

namespace {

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
std::vector<uint32_t> readList(int uid) {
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

        snprintf(path, sizeof(path), "/data/misc/%s/uid_filter/%d", entry->d_name, uid);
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
    int uid;
    if (!transfer(fd, &uid, sizeof(uid), false)) return;

    std::vector<uint32_t> uids = readList(uid);
    uint32_t count = uids.size();
    if (!transfer(fd, &count, sizeof(count), true)) return;
    transfer(fd, uids.data(), count * sizeof(uint32_t), true);
}

class UidFilter : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *) override { api_ = api; }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);

        int uid = args->uid;
        int app_id = uid % 100000;
        if (app_id < 10000 || app_id > 19999) return;

        std::vector<uint32_t> uids = fetch(uid);
        if (uids.empty()) return;

        // Installed now, while the process still has the privileges to do so
        // without setting no_new_privs.
        std::vector<sock_filter> program = uidfilter::build(uidfilter::kArchs, uids);
        sock_fprog prog = {static_cast<unsigned short>(program.size()), program.data()};
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
            LOGW("uid %d: filter not installed: %s", uid, strerror(errno));
        }
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api *api_ = nullptr;

    std::vector<uint32_t> fetch(int uid) {
        std::vector<uint32_t> uids;
        int fd = api_->connectCompanion();
        if (fd < 0) return uids;

        uint32_t count = 0;
        if (transfer(fd, &uid, sizeof(uid), true) &&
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
