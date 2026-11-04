#include <ft_pestilence.h>

bool check_ptrace(void)
{
    long ret = syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0);
    return (ret == -1);
}

bool check_tracer_pid(void)
{
    char buf[4096];
    int tracer_pid = 0;

    long fd = syscall(SYS_openat, AT_FDCWD, "/proc/self/status", O_RDONLY, 0);
    if (fd < 0)
        return true;

    long n = syscall(SYS_read, fd, buf, sizeof(buf) - 1);
    syscall(SYS_close, fd);

    if (n <= 0)
        return true;
    buf[n] = '\0';

    char *p = strstr(buf, "TracerPid:");
    if (p)
        tracer_pid = atoi(p + 10);

    return (tracer_pid != 0);
}

bool check_ld_preload(void)
{
    char buf[4096];
    bool found = false;

    long fd = syscall(SYS_openat, AT_FDCWD, "/proc/self/environ", O_RDONLY, 0);
    if (fd < 0)
        return false;

    long n = syscall(SYS_read, fd, buf, sizeof(buf) - 1);
    syscall(SYS_close, fd);

    if (n <= 0)
        return false;
    buf[n] = '\0';

    char *p = buf;
    char *end = buf + n;
    while (p < end)
    {
        size_t len = strnlen(p, (size_t)(end - p));
        if (len >= 11 && strncmp(p, "LD_PRELOAD=", 11) == 0 && p[11] != '\0') {
            found = true;
            break;
        }
        p += len + 1;
    }

    return (found == true);
}