#ifndef HANDLER_H
#define HANDLER_H

#include <sys/user.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <linux/seccomp.h>
#include <seccomp.h>
#include "get_file_path.h"

int handle_connect_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_mkdir_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp);
int handle_syscall(struct seccomp_notif *req , struct seccomp_notif_resp *resp , int notify_fd);
#endif // HANDLER_H