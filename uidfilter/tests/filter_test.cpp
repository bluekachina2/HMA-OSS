// Host test (x86_64 Linux): installs the real program and makes real syscalls,
// then interprets the ARM program which cannot run on the host.
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../jni/filter.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, #cond); failures++; } } while (0)

static uint32_t run(const std::vector<sock_filter> &p, const seccomp_data &d) {
    uint32_t a = 0;
    for (size_t pc = 0; pc < p.size(); pc++) {
        const sock_filter &i = p[pc];
        switch (i.code) {
            case BPF_LD | BPF_W | BPF_ABS: memcpy(&a, reinterpret_cast<const char *>(&d) + i.k, 4); break;
            case BPF_JMP | BPF_JEQ | BPF_K: pc += a == i.k ? i.jt : i.jf; break;
            case BPF_JMP | BPF_JA: pc += i.k; break;
            case BPF_RET | BPF_K: return i.k;
            default: return 0;
        }
    }
    return 0;
}

static seccomp_data call(uint32_t arch, uint32_t nr, uint64_t a0, uint64_t a1) {
    seccomp_data d = {};
    d.arch = arch;
    d.nr = static_cast<int>(nr);
    d.args[0] = a0;
    d.args[1] = a1;
    return d;
}

int main() {
    std::vector<uint32_t> uids;
    for (uint32_t i = 0; i < uidfilter::kMaxUids; i++) uids.push_back(10100 + i);
    const uint32_t hidden = SECCOMP_RET_ERRNO | ESRCH;

    for (size_t size : {size_t(1), size_t(200), uidfilter::kMaxUids}) {
        std::vector<uint32_t> list(uids.begin(), uids.begin() + size);
        auto p = uidfilter::build(uidfilter::kArchs, list);
        CHECK(p.size() <= 4096);
        for (const auto &a : uidfilter::kArchs) {
            for (uint32_t nr : {a.getpriority, a.setpriority}) {
                CHECK(run(p, call(a.audit, nr, 2, list.front())) == hidden);
                CHECK(run(p, call(a.audit, nr, 2, list.back())) == hidden);
                CHECK(run(p, call(a.audit, nr, 2, 10001)) == SECCOMP_RET_ALLOW);
                CHECK(run(p, call(a.audit, nr, 0, list.front())) == SECCOMP_RET_ALLOW);
            }
            for (uint32_t nr : {a.ioprio_get, a.ioprio_set}) {
                CHECK(run(p, call(a.audit, nr, 3, list.back())) == hidden);
                CHECK(run(p, call(a.audit, nr, 1, list.back())) == SECCOMP_RET_ALLOW);
            }
            CHECK(run(p, call(a.audit, 9999, 2, list.front())) == SECCOMP_RET_ALLOW);
        }
        CHECK(run(p, call(AUDIT_ARCH_X86_64, 141, 2, list.front())) == SECCOMP_RET_ALLOW);
    }

    const uidfilter::Arch host[] = {{AUDIT_ARCH_X86_64, SYS_setpriority, SYS_getpriority,
                                     SYS_ioprio_set, SYS_ioprio_get}};
    pid_t pid = fork();
    if (pid == 0) {
        uint32_t me = getuid();
        auto p = uidfilter::build(host, {me});
        sock_fprog prog = {static_cast<unsigned short>(p.size()), p.data()};
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0);
        errno = 0;
        CHECK(syscall(SYS_getpriority, PRIO_USER, me) == -1 && errno == ESRCH);
        errno = 0;
        CHECK(syscall(SYS_ioprio_get, 3, me) == -1 && errno == ESRCH);
        CHECK(syscall(SYS_getpriority, PRIO_PROCESS, 0) > 0);
        fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    printf(failures ? "%d failures\n" : "all checks passed\n", failures);
    return failures != 0;
}
