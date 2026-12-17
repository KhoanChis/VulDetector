static int des_ede3_init_key(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                             const unsigned char *iv, int enc)
{
    DES_cblock *deskey = (DES_cblock *)key;
#  ifdef KSSL_DEBUG
    {
        int i;
        fprintf(stderr, "des_ede3_init_key(ctx=%p)\n", ctx);
        fprintf(stderr, "\tKEY= ");
        for (i = 0; i < 24; i++)
            fprintf(stderr, "%02X", key[i]);
        fprintf(stderr, "\n");
        if (iv) {
            fprintf(stderr, "\t IV= ");
            for (i = 0; i < 8; i++)
                fprintf(stderr, "%02X", iv[i]);
            fprintf(stderr, "\n");
        }
    }
#  endif                        /* KSSL_DEBUG */

#  ifdef EVP_CHECK_DES_KEY
    if (DES_set_key_checked(&deskey[0], &data(ctx)->ks1)
        || DES_set_key_checked(&deskey[1], &data(ctx)->ks2)
        || DES_set_key_checked(&deskey[2], &data(ctx)->ks3))
        return 0;
#  else
    DES_set_key_unchecked(&deskey[0], &data(ctx)->ks1);
    DES_set_key_unchecked(&deskey[1], &data(ctx)->ks2);
    DES_set_key_unchecked(&deskey[2], &data(ctx)->ks3);
#  endif
    return 1;
}
