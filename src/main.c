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
#include <stdlib.h>

int main() {

    scmp_filter_ctx ctx = sandbox_init();
    if (!ctx) { perror("seccomp_init"); exit(1); }

    load_network_filter(ctx);
    pid_t child = fork();
    if (child == 0){
        if (write(1,"trying write\n", 10) < 0){
            perror("write");
        }
        execl("./tests/net_test", "./tests/net_test", NULL);
        exit(1);
    }else{
        int status ; 
        pid_t wait_pid  = waitpid(child, &status, 0);
        if (wait_pid == -1){
            perror("waitpid");
            exit(1);
        }
        if(WIFEXITED(status) || WIFSIGNALED(status))
            printf("Child exited with status %d\n Signaled %d\n", WEXITSTATUS(status), WTERMSIG(status));
    }
    seccomp_release(ctx);

    return 0;
}