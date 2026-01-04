#include "sandbox.h"
#include <sys/syscall.h>    /* Definition of SYS_* constants */
#include <unistd.h>
#include <sys/prctl.h>
#include <seccomp.h>
#include <errno.h>
#include <stdlib.h>
#include <stdlib.h>
#include <stdio.h>


scmp_filter_ctx sandbox_init(scmp_filter_ctx ctx) {

    ctx = seccomp_init(SCMP_ACT_ALLOW);  // kill by default
    if (!(ctx)) { perror("seccomp_init"); exit(1); }
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(read), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(mmap), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(munmap), 0);

    write(1, "the filter has been initialized!\n", 34);

    return ctx;
}

void load_network_filter(scmp_filter_ctx ctx){
    if (ctx == NULL) {
        perror("ctx");
        exit(1);
    }
    seccomp_rule_add(ctx, SCMP_ACT_TRAP, SCMP_SYS(socket), 0);
    seccomp_rule_add(ctx, SCMP_ACT_TRAP, SCMP_SYS(connect), 0);
    seccomp_rule_add(ctx, SCMP_ACT_TRAP, SCMP_SYS(sendto), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(recvfrom), 0);
    seccomp_load(ctx);
}


