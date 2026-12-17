RSA *d2i_Netscape_RSA(RSA **a, const unsigned char **pp, long length,
                      int (*cb) (char *buf, int len, const char *prompt,
                                 int verify))
{
    return d2i_RSA_NET(a, pp, length, cb, 0);
}
