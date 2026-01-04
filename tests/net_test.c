#include <sys/socket.h>
#include <stdio.h>

int main() {
    if (socket(AF_INET, SOCK_STREAM, 0) == -1) {
        perror("socket");
    }
    return 0;
}