#include "network.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int is_port_allowed(struct sockaddr_in *addr, int* allowed_ports , size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (allowed_ports[i] == ntohs(addr->sin_port)) {
            return 1;
        }
    }
    return 0;
}


void log_attempt(struct sockaddr_in *addr , int fd){
    if (write(fd, "Connection attempt logged\n", 26)<0){
        perror("write");
        return;
    }
    char log_message[100];
    snprintf(log_message, sizeof(log_message), "IP: %s, Port: %d\n",
             inet_ntoa(addr->sin_addr), ntohs(addr->sin_port));
    if (write(fd, log_message, strlen(log_message))<0){
        perror("write");
        return;
    }
}


int is_path_allowed(char* path , char** paths , size_t len){
    if (paths == NULL || path == NULL)return -1 ; 
    for (int i = 0 ; i < len ; i++){
        if (paths[i]!=NULL && strlen(paths[i]) == strlen(path) && strncmp(paths[i] , path , strlen(path)))
            return 0 ; 
    }
    return 1 ;

    
}