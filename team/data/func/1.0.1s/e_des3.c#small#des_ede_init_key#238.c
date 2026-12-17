static int des_ede_init_key(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                            const unsigned char *iv, int enc)
{
    DES_cblock *deskey = (DES_cblock *)key;
#  ifdef EVP_CHECK_DES_KEY
    if (DES_set_key_checked(&deskey[0], &data(ctx)->ks1)
        || DES_set_key_checked(&deskey[1], &data(ctx)->ks2))
        return 0;
#  else
    DES_set_key_unchecked(&deskey[0], &data(ctx)->ks1);
    DES_set_key_unchecked(&deskey[1], &data(ctx)->ks2);
#  endif
    memcpy(&data(ctx)->ks3, &data(ctx)->ks1, sizeof(data(ctx)->ks1));
    return 1;
}
