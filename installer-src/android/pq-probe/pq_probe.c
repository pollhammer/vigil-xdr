#define _POSIX_C_SOURCE 200809L
#include "pq_probe.h"
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int64_t millis(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)!=0)return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int mldsa65(X509 *cert) {
    EVP_PKEY *p=X509_get_pubkey(cert);
    int ok=p && EVP_PKEY_is_a(p,"ML-DSA-65") && X509_get_signature_nid(cert)==NID_ML_DSA_65;
    EVP_PKEY_free(p);return ok;
}
int vigilyn_pq_probe(int fd,const char *host,const char *pem) {
    int result=1,flags=-1;
    SSL_CTX *ctx=NULL;SSL *ssl=NULL;BIO *mem=NULL;X509 *ca=NULL,*peer=NULL;
    unsigned char ip[16];
    if(fd<0||!host||!pem||strlen(host)==0||strlen(host)>253||strlen(pem)>60000||strstr(pem,"PRIVATE KEY"))return 1;
    if(OpenSSL_version_num()<0x30500000L)return 2;
    /* Never load host configuration or system trust roots for this isolated probe. */
    if(!OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG,NULL))return 2;
    ctx=SSL_CTX_new(TLS_client_method());
    if(!ctx||!SSL_CTX_set_min_proto_version(ctx,TLS1_3_VERSION)||!SSL_CTX_set_max_proto_version(ctx,TLS1_3_VERSION)
       ||!SSL_CTX_set1_groups_list(ctx,"X25519MLKEM768")){result=2;goto done;}
    SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,NULL);
    mem=BIO_new_mem_buf(pem,-1);
    if(!mem){result=3;goto done;}
    ca=PEM_read_bio_X509(mem,NULL,NULL,NULL);
    if(!ca||!X509_check_ca(ca)||!mldsa65(ca)||X509_cmp_current_time(X509_get0_notBefore(ca))>=0
       ||X509_cmp_current_time(X509_get0_notAfter(ca))<=0){result=3;goto done;}
    /* One explicitly supplied CA; reject any further block or non-whitespace. */
    char trailing[256];int n;
    while((n=BIO_read(mem,trailing,sizeof(trailing)))>0)
        for(int i=0;i<n;i++)if(trailing[i]!=' '&&trailing[i]!='\r'&&trailing[i]!='\n'&&trailing[i]!='\t'){result=3;goto done;}
    if(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx),ca)!=1){result=3;goto done;}
    ssl=SSL_new(ctx);
    if(!ssl||SSL_set_fd(ssl,fd)!=1){result=2;goto done;}
    X509_VERIFY_PARAM *verify=SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(verify,X509_CHECK_FLAG_NEVER_CHECK_SUBJECT|X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if(inet_pton(AF_INET,host,ip)==1||inet_pton(AF_INET6,host,ip)==1){
        if(!X509_VERIFY_PARAM_set1_ip_asc(verify,host)){result=3;goto done;}
    }else if(!SSL_set1_host(ssl,host)||!SSL_set_tlsext_host_name(ssl,host)){result=3;goto done;}
    flags=fcntl(fd,F_GETFL,0);
    if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0){result=4;goto done;}
    int64_t start=millis();
    if(start<0){result=4;goto done;}
    for(;;){
        int rc=SSL_connect(ssl);
        if(rc==1)break;
        int e=SSL_get_error(ssl,rc);
        if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE){result=5;goto done;}
        int64_t now=millis(),left=start+10000-now;
        if(now<0||left<=0){result=4;goto done;}
        struct pollfd p={fd,e==SSL_ERROR_WANT_READ?POLLIN:POLLOUT,0};
        int r=poll(&p,1,(int)left);
        if(r<0&&errno==EINTR)continue;
        if(r<=0){result=4;goto done;}
    }
    peer=SSL_get1_peer_certificate(ssl);
    const char *group=SSL_get0_group_name(ssl);
    if(SSL_version(ssl)!=TLS1_3_VERSION||SSL_get_verify_result(ssl)!=X509_V_OK||!group||strcmp(group,"X25519MLKEM768")
       ||!peer||!mldsa65(peer)){result=6;goto done;}
    result=0;
done:
    /* The Java caller owns the socket. Do not send HTTP, tokens or any application bytes. */
    if(flags>=0)(void)fcntl(fd,F_SETFL,flags);
    X509_free(peer);SSL_free(ssl);X509_free(ca);BIO_free(mem);SSL_CTX_free(ctx);
    return result;
}
