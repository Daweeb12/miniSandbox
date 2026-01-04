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
#include <signal.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>

void print_reg_info(struct user_regs_struct *regs)
{
    if (regs == NULL)
        return;
    printf("RAX: %llx\n", regs->rax);
    printf("RBX: %llx\n", regs->rbx);
    printf("RCX: %llx\n", regs->rcx);
    printf("RDX: %llx\n", regs->rdx);
    printf("RSI: %llx\n", regs->rsi);
    printf("RDI: %llx\n", regs->rdi);
    printf("RIP: %llx\n", regs->rip);
    printf("RSP: %llx\n", regs->rsp);
}
int read_child_sockaddr(pid_t child, void *remote_addr, struct sockaddr_in *addr)
{
    struct iovec local = {addr, sizeof(*addr)};
    struct iovec remote = {remote_addr, sizeof(*addr)};
    ssize_t n = process_vm_readv(child, &local, 1, &remote, 1, 0);
    return (n == sizeof(*addr));
}
int main()
{
    static int in_syscall = 0;
    scmp_filter_ctx ctx = sandbox_init();
    if (!ctx)
    {
        perror("seccomp_init");
        exit(1);
    }

    load_network_filter(ctx);
    pid_t child = fork();
    if (child == 0)
    {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execl("./tests/net_test", "./tests/net_test", NULL);
        exit(1);
    }
    while (1)
    {
        int status;
        waitpid(child, &status, 0);

        if (WIFEXITED(status))
        {
            printf("Child exited with status %d\n", WEXITSTATUS(status));
            break;
        }

        if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSYS)
        {
            struct user_regs_struct regs;
            ptrace(PTRACE_GETREGS, child, 0, &regs);
            if (regs.orig_rax == SYS_connect)
            {

                // Try reading sockaddr_in from child memory
                struct sockaddr_in addr;
                if (read_child_sockaddr(child, (void *)regs.rsi, &addr))
                {
                    if (ntohs(addr.sin_port) == 3939 && in_syscall == 0)
                    {
                        printf("Connection to port 3939 blocked by sandbox!\n");
                        printf("Blocked connect() syscall!\n");
                        printf("sockfd = %lld\n", regs.rdi);
                        printf("Attempted connect to %s:%d\n",
                        inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));
                    }else if (in_syscall){
                        
                    }
                }
                else
                {
                    printf("Failed to read child sockaddr\n");
                }
            }
        }
        ptrace(PTRACE_SYSCALL, child, 0, 0);
    }
    seccomp_release(ctx);

    return 0;
}