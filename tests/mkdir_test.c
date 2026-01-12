#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <syscall.h>
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>

int main(){

    write(1,"test started",12);
    if(mkdir("myfolder",1)<0){
        perror("mkdir");
        exit(errno);
    }
    write(1,"test over",9);
}