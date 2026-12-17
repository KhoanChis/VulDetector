int _ossl_old_des_read_password(_ossl_old_des_cblock *key, const char *prompt,
                                int verify)
{
    return DES_read_password(key, prompt, verify);
}
