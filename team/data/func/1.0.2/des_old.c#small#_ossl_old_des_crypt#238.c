char *_ossl_old_des_crypt(const char *buf, const char *salt)
{
    return DES_crypt(buf, salt);
}
