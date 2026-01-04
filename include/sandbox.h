#ifndef SANDBOX_H
#define SANDBOX_H
#include <seccomp.h>
scmp_filter_ctx sandbox_init();
void load_network_filter(scmp_filter_ctx ctx);
#endif
