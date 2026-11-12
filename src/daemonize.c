#include <ft_pestilence.h>

void daemonize(void) {
    pid_t pid;

    /* First fork: parent exits, child continues.
       This ensures the child is not a process group leader,
       which is required for syscall(SYS_setsid) to succeed. */
    pid = (pid_t)syscall(SYS_fork);
    if (pid < 0) {
        syscall(SYS_exit_group, EXIT_FAILURE);
    }
    if (pid > 0) {
        syscall(SYS_exit_group, EXIT_SUCCESS);   /* parent */
    }

    /* Become session leader and detach from controlling terminal. */
    if (syscall(SYS_setsid) < 0) {
        syscall(SYS_exit_group, EXIT_FAILURE);
    }

    /* Clear file mode creation mask so we control permissions fully. */
    syscall(SYS_umask, 0);

    /* Second fork: the session leader exits, so the daemon can never
       reacquire a controlling terminal (it's no longer a session leader). */
    pid = (pid_t)syscall(SYS_fork);
    if (pid < 0) {
        syscall(SYS_exit_group, EXIT_FAILURE);
    }
    if (pid > 0) {
        syscall(SYS_exit_group, EXIT_SUCCESS);   /* first child */
    }

    /* Flush stdio buffers before we replace the descriptors. */
    fflush(stdout);
    fflush(stderr);

    /* Redirect stdin, stdout, stderr to /dev/null. */
    uint32_t enc[4] = {0x90525313, 0xe5a1e33b, 0x205c7392, 0x61b0eb27};
    char *p = decrypt_xtea(sizeof(enc) / sizeof(uint32_t), enc);
    if(!p)
        syscall(SYS_exit_group, EXIT_FAILURE);
    long fd = syscall(SYS_openat, AT_FDCWD, p, O_RDWR);
    memset(p, 0, strlen(p));
    free(p);
    if (fd < 0) {
        syscall(SYS_exit_group, EXIT_FAILURE);
    }

    if (syscall(SYS_dup2, fd, STDIN_FILENO) < 0 ||
        syscall(SYS_dup2, fd, STDOUT_FILENO) < 0 ||
        syscall(SYS_dup2, fd, STDERR_FILENO) < 0) {
        syscall(SYS_exit_group, EXIT_FAILURE);
    }

    /* If the original fd isn't one of the standard ones, close it. */
    if (fd > STDERR_FILENO) {
        syscall(SYS_close, fd);
    }
}