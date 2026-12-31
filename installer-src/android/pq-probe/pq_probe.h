#ifndef VIGIL_PQ_PROBE_H
#define VIGIL_PQ_PROBE_H
/* Checks an already connected TCP socket. No application data or credentials. */
int vigil_pq_probe(int fd,const char *host,const char *pem);
#endif
