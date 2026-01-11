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
#include <sys/ioctl.h>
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
#include <stdlib.h>
#include "handler.h"
#include <linux/seccomp.h>
#include <errno.h>



static int kseccomp(unsigned int op, unsigned int flags, void *args)
{
    return syscall(__NR_seccomp, op, flags, args);
}

struct seccomp_notif *req;
struct seccomp_notif_resp *resp;
struct seccomp_notif_sizes sizes;

void print_reg_info(struct user_regs_struct *regs);
// int read_child_sockaddr(pid_t child, void *remote_addr, struct sockaddr_in *addr);

int main()
{
    if (kseccomp(SECCOMP_GET_NOTIF_SIZES, 0, &sizes) < 0) {
        perror("SECCOMP_GET_NOTIF_SIZES");
        exit(1);
    }

    req  = calloc(1, sizes.seccomp_notif);
    resp = calloc(1, sizes.seccomp_notif_resp);

    if (!req || !resp) {
        perror("calloc");
        exit(1);
    }
  
    int notify_fd = sandbox_init();
    if (notify_fd < 0) {
        perror("sandbox_init");
        exit(1);
    }
    pid_t child = fork();
    if (child == 0)
    {
        
        execl("./tests/net_test", "./tests/net_test", NULL);
        exit(1);
    }
    while (1) {
        memset(req, 0, sizes.seccomp_notif);
        memset(resp, 0, sizes.seccomp_notif_resp);
        if (seccomp_notify_receive(notify_fd, req) < 0) {
             if (errno == ENOENT) {
                // Target process has exited
                printf("Target process exited\n");
                break;
            } else if (errno == EINTR) {
                // Interrupted by signal (like SIGCHLD), continue
                continue;
            }
            perror("seccomp_notify_receive");
            break;
            perror("seccomp_notify_receive");
            exit(1);
        }

        resp->id = req->id;
        printf("Received notification for syscall %d from pid %d\n", req->data.nr, child);
        if (handle_syscall(req, resp,notify_fd) < 0) {
            printf("Failed to handle syscall\n");
        }

        if (seccomp_notify_respond(notify_fd , resp) < 0) {
            perror("seccomp_notify_respond");
            exit(1);
        }


    }

    return 0;
}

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
