#ifndef NETWORK_H
#define NETWORK_H

#include <netinet/in.h>
int is_port_allowed(struct sockaddr_in *addr , int* port, size_t len);
#endif // NETWORK_H