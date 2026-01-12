#include "handler.h"
#include "network.h"
#include "get_file_path.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>
#include <seccomp.h>
#include <errno.h>

#define MAX_PATH 100
#define MAX_PATH 100

int read_child_sockaddr(pid_t child, void *remote_addr, struct sockaddr_in *addr);
int handle_connect_syscall(struct seccomp_notif *req, struct seccomp_notif_resp *resp);
int handle_mkdir_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_chmod_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_mkdir_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_chmod_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);

static int allowed_ports[] = {3933,8080};

int handle_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp,  int notify_fd)
{
    printf("Intercepted syscall: %d\n", req->data.nr);
    switch (req->data.nr)
    {
        case __NR_connect:
            handle_connect_syscall(req, resp);
            break;
        case __NR_mkdir:
            handle_mkdir_syscall(req,resp);
            break ; 
        case __NR_chmod:
            handle_chmod_syscall(req,resp);
            break ; 
        case __NR_mkdir:
            handle_mkdir_syscall(req,resp);
            break ; 
        case __NR_chmod:
            handle_chmod_syscall(req,resp);
            break ; 
        default:
            resp->id = req->id;
            resp->error = 0;
            resp->val = 0;
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return -1;
    }
    return 0;

};


int read_child_sockaddr(pid_t child, void *remote_addr, struct sockaddr_in *addr)
{
    struct iovec local = {addr, sizeof(*addr)};
    struct iovec remote = {remote_addr, sizeof(*addr)};
    ssize_t n = process_vm_readv(child, &local, 1, &remote, 1, 0);
    return (n == sizeof(*addr));
}

int handle_connect_syscall(struct seccomp_notif *req, struct seccomp_notif_resp *resp)
{
        pid_t child = req->pid;
        resp->error = 0;
        resp->val = 0 ; 
        resp->flags = 0;
        write(1,"entering handler",14);
        struct sockaddr_in addr;
        printf("handling request");
        if (read_child_sockaddr(child, (void*)req->data.args[1], &addr)<0) {
            resp->error = 0;
            resp->val   = 0;
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            perror("read_child");
            return -1 ;
        }
        if (addr.sin_family == AF_INET) {
            if (!is_port_allowed(&addr, allowed_ports, sizeof(allowed_ports) / sizeof(allowed_ports[0]))) {
                
                printf("Denying connection to %s:%d\n",
                    inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));
                resp->error = -EPERM;
                resp->flags = 0 ;
                resp->val= -1 ;
                printf("RESP: id=%llx val=%lld err=%d flags=%u\n",
resp->id, resp->val, resp->error, resp->flags);
                return EPERM ; 
            }
                printf("Allowing connection to %s:%d\n",
                inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));
        } else if (addr.sin_family == AF_INET6) {
            printf("Intercepted connect() to [IPv6]:%d\n",
                ntohs(addr.sin_port));
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                
                return 0 ; 
        }else{
            resp->flags = 0;
            printf("Unknown address family: %d\n", addr.sin_family);
resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return 0 ; 
        }
        
        resp->flags = 0;
        resp->error = 0 ; 
        
        return 0;
}


int handle_mkdir_syscall(struct seccomp_notif *req, struct seccomp_notif_resp *resp)
int handle_mkdir_syscall(struct seccomp_notif *req, struct seccomp_notif_resp *resp)
{

    write(1,"mkdir was called\n",17);
    resp->flags = 0 ;
    resp->error = EPERM ; 
    
    return 0;
}

int handle_chmod_syscall(struct seccomp_notif *req , struct seccomp_notif_resp* resp){
    return 0 ;
}
