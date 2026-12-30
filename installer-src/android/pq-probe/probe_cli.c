/* Local integration test harness only: socket is pre-connected to the loopback test server. */
#include "pq_probe.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <signal.h>
int main(int argc,char **argv){
    if(argc!=4)return 99;
    signal(SIGPIPE,SIG_IGN);
    FILE *f=fopen(argv[3],"rb");if(!f)return 99;
    char pem[60001];size_t n=fread(pem,1,sizeof(pem),f);fclose(f);if(n>=sizeof(pem))return 99;pem[n]=0;
    int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return 99;
    struct sockaddr_in addr;memset(&addr,0,sizeof(addr));addr.sin_family=AF_INET;addr.sin_port=htons((unsigned short)atoi(argv[1]));addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(connect(fd,(struct sockaddr *)&addr,sizeof(addr))<0){close(fd);return 99;}
    int result=vigilyn_pq_probe(fd,argv[2],pem);
    close(fd);printf("PQ probe result: %d\n",result);return result;
}
