char *_ossl_old_crypt(const char *buf, const char *salt)
{
    return DES_crypt(buf, salt);
}
