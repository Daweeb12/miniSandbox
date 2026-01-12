#include <sys/socket.h>
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include<errno.h>
#include <netdb.h>
#include <errno.h>
#include <stdio.h>

int main() {
    int sockfd;
    struct addrinfo hints, *res;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo("localhost", "3939", &hints, &res) != 0) {
        perror("getaddrinfo");
        exit(1);
    }
    printf("getaddrinfo succeeded\n");

    sockfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sockfd < 0) {
        perror("socket");
        freeaddrinfo(res);
        exit(1);
    }


    if ((errno = connect(sockfd, res->ai_addr, res->ai_addrlen) )!= 0 ) {
        perror("connect");
        close(sockfd);
        freeaddrinfo(res);
        exit(errno);
    }else{
        printf("Connected successfully\n");
    }
    freeaddrinfo(res);
    close(sockfd);

    return 0;
}