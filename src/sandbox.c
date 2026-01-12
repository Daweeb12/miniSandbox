#include "sandbox.h"
#include <sys/syscall.h>   
#include <unistd.h>
#include <sys/prctl.h>
#include <seccomp.h>
#include <errno.h>
#include <stdlib.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <stdio.h>



int allow_syscalls[] = {
    SCMP_SYS(brk),
    SCMP_SYS(mmap),
    SCMP_SYS(munmap),
    SCMP_SYS(mprotect),
    SCMP_SYS(arch_prctl),
    SCMP_SYS(set_tid_address),
    SCMP_SYS(set_robust_list),
    SCMP_SYS(rt_sigaction),
    SCMP_SYS(rt_sigprocmask),
    SCMP_SYS(sigaltstack),
    SYS_exit_group,
    SCMP_SYS(futex),
    SCMP_SYS(getpid),
    SCMP_SYS(exit),
    SCMP_SYS(exit_group),
    SCMP_SYS(openat),
    SCMP_SYS(close),
    SCMP_SYS(read),
    SCMP_SYS(write),
    SCMP_SYS(lseek),
    SCMP_SYS(fstat),
    SCMP_SYS(stat),
    SCMP_SYS(access),
    SCMP_SYS(statx),
    SCMP_SYS(pread64),
    SCMP_SYS(getrandom),
    SCMP_SYS(madvise),
    SCMP_SYS(prlimit64),
    SCMP_SYS(clock_gettime),
    SCMP_SYS(clone3),
    SCMP_SYS(clone),
    SCMP_SYS(ioctl),
    SCMP_SYS(gettid), SCMP_SYS(wait4), SCMP_SYS(waitid),
    SCMP_SYS(openat),
    SCMP_SYS(newfstatat),
    SCMP_SYS(execve),
    SCMP_SYS(pread64),
    SCMP_SYS(set_tid_address),
    SCMP_SYS(mprotect),
    SCMP_SYS(set_robust_list),
    SCMP_SYS(prlimit64),
    SCMP_SYS(rseq),
    SCMP_SYS(munmap),
    SCMP_SYS(exit_group),
    // SCMP_SYS(connect),
    // SCMP_SYS(bind),
    // SCMP_SYS(listen),
    // SCMP_SYS(accept),
    SCMP_SYS(socket),
    SCMP_SYS(socketpair),
    SYS_process_vm_readv,
    SCMP_SYS(dup2), 
    SCMP_SYS(dup), 
    SYS_fcntl



};

int sandbox_init() {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
    if (!ctx) { perror("seccomp_init"); exit(1); }
    // printf("%ld\n",sizeof(allow_syscalls)/sizeof(int));
    for (int i=0;i<sizeof(allow_syscalls)/sizeof(int);i++){
        seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow_syscalls[i], 0);
    }
    for (int i=0;i<sizeof(allow_syscalls)/sizeof(int);i++){
        seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow_syscalls[i], 0);
    }
    seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(connect), 0);
    seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(accept), 0);
    seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(bind), 0);
    seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SYS_mkdir, 0);
    if (seccomp_load(ctx) < 0) { perror("seccomp_load"); exit(1); }

    int fd = seccomp_notify_fd(ctx);
    if (fd < 0) { perror("seccomp_notify_fd"); exit(1); }
    seccomp_release(ctx);

    return fd;
}
