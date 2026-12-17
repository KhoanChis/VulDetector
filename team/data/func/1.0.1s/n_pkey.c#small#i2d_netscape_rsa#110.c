int i2d_Netscape_RSA(const RSA *a, unsigned char **pp,
                     int (*cb) (char *buf, int len, const char *prompt,
                                int verify))
{
    return i2d_RSA_NET(a, pp, cb, 0);
}
