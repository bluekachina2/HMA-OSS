// Builds the seccomp program which makes hidden UIDs look like they own no processes.
#pragma once

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>

#include <vector>

namespace uidfilter {

struct Arch {
    uint32_t audit;
    uint32_t setpriority, getpriority, ioprio_set, ioprio_get;
};

// Both ARM ABIs are covered, because a filter survives execve() into the other one.
constexpr Arch kArchs[] = {
    {AUDIT_ARCH_AARCH64, 140, 141, 30, 31},
    {AUDIT_ARCH_ARM, 97, 96, 314, 315},
};

constexpr uint32_t kPrioUser = 2;    // PRIO_USER
constexpr uint32_t kIoprioUser = 3;  // IOPRIO_WHO_USER
constexpr size_t kMaxUids = 1500;    // two instructions each, the kernel limit is 4096

// ARM is little endian, so the low half of an argument comes first.
constexpr uint32_t arg(int n) {
    return offsetof(struct seccomp_data, args) + n * sizeof(uint64_t);
}

template <size_t N>
std::vector<sock_filter> build(const Arch (&archs)[N], const std::vector<uint32_t> &uids) {
    std::vector<sock_filter> p;
    auto load = [&](uint32_t off) { p.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off)); };
    auto ret = [&](uint32_t value) { p.push_back(BPF_STMT(BPF_RET | BPF_K, value)); };
    auto skip_unless = [&](uint32_t k, uint8_t n) {
        p.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, k, 0, n));
    };
    // Unconditional jumps have 32-bit offsets; targets are filled in later.
    auto jump = [&]() {
        p.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
        return p.size() - 1;
    };
    auto land = [&](size_t from) { p[from].k = static_cast<uint32_t>(p.size() - from - 1); };

    std::vector<size_t> to_prio, to_ioprio, to_list;

    for (const Arch &a : archs) {
        load(offsetof(struct seccomp_data, arch));
        const size_t check = p.size();
        skip_unless(a.audit, 0);
        load(offsetof(struct seccomp_data, nr));
        for (uint32_t nr : {a.setpriority, a.getpriority}) {
            skip_unless(nr, 1);
            to_prio.push_back(jump());
        }
        for (uint32_t nr : {a.ioprio_set, a.ioprio_get}) {
            skip_unless(nr, 1);
            to_ioprio.push_back(jump());
        }
        ret(SECCOMP_RET_ALLOW);
        p[check].jf = static_cast<uint8_t>(p.size() - check - 1);
    }
    ret(SECCOMP_RET_ALLOW);

    auto check_which = [&](std::vector<size_t> &from, uint32_t user_value) {
        for (size_t i : from) land(i);
        load(arg(0));
        skip_unless(user_value, 1);
        to_list.push_back(jump());
        ret(SECCOMP_RET_ALLOW);
    };
    check_which(to_prio, kPrioUser);
    check_which(to_ioprio, kIoprioUser);

    for (size_t i : to_list) land(i);
    load(arg(1));
    for (size_t i = 0; i < uids.size() && i < kMaxUids; i++) {
        skip_unless(uids[i], 1);
        ret(SECCOMP_RET_ERRNO | ESRCH);
    }
    ret(SECCOMP_RET_ALLOW);

    return p;
}

}  // namespace uidfilter
