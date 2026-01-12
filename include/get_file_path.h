#ifndef GET_FILE_PATH
#define handler 
#include <seccomp.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
int get_target_pathname(struct seccomp_notif *req,struct seccomp_notif_resp* resp, int notify_fd,
                    int arg_num, char *path, size_t len);
#endif