#ifndef HANDLER_H
#define HANDLER_H

#include <sys/user.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <linux/seccomp.h>
#include <seccomp.h>

int handle_connect_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_read_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_write_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);

#endif // HANDLER_H