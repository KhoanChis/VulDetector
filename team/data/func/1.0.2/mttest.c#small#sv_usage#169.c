static void sv_usage(void)
{
    fprintf(stderr, "usage: ssltest [args ...]\n");
    fprintf(stderr, "\n");
    fprintf(stderr, " -server_auth  - check server certificate\n");
    fprintf(stderr, " -client_auth  - do client authentication\n");
    fprintf(stderr, " -v            - more output\n");
    fprintf(stderr, " -CApath arg   - PEM format directory of CA's\n");
    fprintf(stderr, " -CAfile arg   - PEM format file of CA's\n");
    fprintf(stderr, " -threads arg  - number of threads\n");
    fprintf(stderr, " -loops arg    - number of 'connections', per thread\n");
    fprintf(stderr, " -reconnect    - reuse session-id's\n");
    fprintf(stderr, " -stats        - server session-id cache stats\n");
    fprintf(stderr, " -cert arg     - server certificate/key\n");
    fprintf(stderr, " -ccert arg    - client certificate/key\n");
    fprintf(stderr, " -ssl3         - just SSLv3n\n");
}
