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
#include <string.h>


#define PATH_MAX 100

static int cookie_is_valid(int notify_fd , uint64_t id);

int get_target_pathname(struct seccomp_notif *req, struct seccomp_notif_resp* resp,  int notify_fd,
                    int arg_num, char *path, size_t len)
{
    int procMemFd;
    char procMemPath[PATH_MAX];
    ssize_t nread;
    snprintf(procMemPath, sizeof(procMemPath), "/proc/%d/mem\0", req->pid);
    write(1, procMemPath ,strlen(procMemPath));
    write(1,"\n",1);

    procMemFd = open(procMemPath, O_RDONLY | O_CLOEXEC);
    if (procMemFd == -1)
        return 0;

    /* Check that the process whose info we are accessing is still alive
       and blocked in the system call that caused the notification.
       If the SECCOMP_IOCTL_NOTIF_ID_VALID operation (performed in
       cookieIsValid()) succeeded, we know that the /proc/PID/mem file
       descriptor that we opened corresponded to the process for which we
       received a notification. If that process subsequently terminates,
       then read() on that file descriptor will return 0 (EOF). */

    if (!cookie_is_valid(notify_fd, req->id))
    {
        close(procMemFd);
        return 0;
    }

    /* Read bytes at the location containing the pathname argument */

    nread = pread(procMemFd, path, len, req->data.args[arg_num]);

    close(procMemFd);

    if (nread <= 0)
        return 0;

    /* Once again check that the notification ID is still valid. The
       case we are particularly concerned about here is that just
       before we fetched the pathname, the target's blocked system
       call was interrupted by a signal handler, and after the handler
       returned, the target carried on execution (past the interrupted
       system call). In that case, we have no guarantees about what we
       are reading, since the target's memory may have been arbitrarily
       changed by subsequent operations. */

    if (!cookie_is_valid(notify_fd, req->id))
    {
        perror("\tS: notification ID check failed!!!");
        return 0;
    }
    return 1 ; 
}


  static int
       cookie_is_valid(int notifyFd, uint64_t id)
       {
           return ioctl(notifyFd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
       }
