#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <seccomp.h>
#include "sandbox.h"
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/user.h>
#include <sys/syscall.h>
#include <signal.h>
#include <stdlib.h>

void sigsys_handler(int sig, siginfo_t *info, void *ctx) {
    printf("Blocked syscall! Syscall number: %d\n", info->si_syscall);
    exit(1);
}

int main() {

    scmp_filter_ctx ctx;
    sandbox_init(&ctx);
    load_network_filter(ctx);
    if (!fork()){
        if (write(1,"trying write\n", 10) < 0){
            perror("write");
        }
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execl("./tests/net_test", "./tests/net_test", NULL);
    }else{
        int status ; 
        waitpid(0, &status, 0);
        if(WIFEXITED(status) || WIFSIGNALED(status))
            printf("Child exited with status %d\n", WEXITSTATUS(status));
    }
    seccomp_release(ctx);

    return 0;
}