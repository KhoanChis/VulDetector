static int init_server(int *sock, int port, int type)
{
    return (init_server_long(sock, port, NULL, type));
}
