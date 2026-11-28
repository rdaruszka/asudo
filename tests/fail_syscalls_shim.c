// LD_PRELOAD shim for tests/test_prompt_binary.py: records asudo-prompt's hardening
// calls and makes one of them fail on request.
//
//   SHIM_LOG=<file>   append "prctl" / "setrlimit" when PR_SET_DUMPABLE / RLIMIT_CORE is set
//   SHIM_FAIL=prctl|setrlimit   make that call fail with EPERM
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SHIM_PR_SET_DUMPABLE 4
#define SHIM_RLIMIT_CORE 4

struct shim_rlimit {
    unsigned long cur, max;
};

static void note(const char *what) {
    const char *path = getenv("SHIM_LOG");
    if (!path) return;
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0) return;
    ssize_t r = write(fd, what, strlen(what));
    (void)r;
    close(fd);
}

static int failing(const char *what) {
    const char *f = getenv("SHIM_FAIL");
    return f && strcmp(f, what) == 0;
}

int prctl(int option, ...) {
    va_list ap;
    va_start(ap, option);
    unsigned long a2 = va_arg(ap, unsigned long), a3 = va_arg(ap, unsigned long);
    unsigned long a4 = va_arg(ap, unsigned long), a5 = va_arg(ap, unsigned long);
    va_end(ap);
    if (option == SHIM_PR_SET_DUMPABLE) {
        note("prctl\n");
        if (failing("prctl")) {
            errno = EPERM;
            return -1;
        }
    }
    int (*real)(int, ...) = (int (*)(int, ...))dlsym(RTLD_NEXT, "prctl");
    return real(option, a2, a3, a4, a5);
}

int setrlimit(int resource, const struct shim_rlimit *rlim) {
    if (resource == SHIM_RLIMIT_CORE) {
        note("setrlimit\n");
        if (failing("setrlimit")) {
            errno = EPERM;
            return -1;
        }
    }
    int (*real)(int, const struct shim_rlimit *) =
        (int (*)(int, const struct shim_rlimit *))dlsym(RTLD_NEXT, "setrlimit");
    return real(resource, rlim);
}
