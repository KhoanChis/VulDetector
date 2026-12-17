int _ossl_old_des_enc_read(int fd, char *buf, int len, des_key_schedule sched,
                           _ossl_old_des_cblock *iv)
{
    return DES_enc_read(fd, buf, len, (DES_key_schedule *)sched, iv);
}
