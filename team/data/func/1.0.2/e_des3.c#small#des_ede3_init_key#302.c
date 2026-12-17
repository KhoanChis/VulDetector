static int des_ede3_init_key(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                             const unsigned char *iv, int enc)
{
    DES_cblock *deskey = (DES_cblock *)key;
    DES_EDE_KEY *dat = data(ctx);

# ifdef KSSL_DEBUG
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
# endif                         /* KSSL_DEBUG */

    dat->stream.cbc = NULL;
# if defined(SPARC_DES_CAPABLE)
    if (SPARC_DES_CAPABLE) {
        int mode = ctx->cipher->flags & EVP_CIPH_MODE;

        if (mode == EVP_CIPH_CBC_MODE) {
            des_t4_key_expand(&deskey[0], &dat->ks1);
            des_t4_key_expand(&deskey[1], &dat->ks2);
            des_t4_key_expand(&deskey[2], &dat->ks3);
            dat->stream.cbc = enc ? des_t4_ede3_cbc_encrypt :
                des_t4_ede3_cbc_decrypt;
            return 1;
        }
    }
# endif
# ifdef EVP_CHECK_DES_KEY
    if (DES_set_key_checked(&deskey[0], &dat->ks1)
        || DES_set_key_checked(&deskey[1], &dat->ks2)
        || DES_set_key_checked(&deskey[2], &dat->ks3))
        return 0;
# else
    DES_set_key_unchecked(&deskey[0], &dat->ks1);
    DES_set_key_unchecked(&deskey[1], &dat->ks2);
    DES_set_key_unchecked(&deskey[2], &dat->ks3);
# endif
    return 1;
}
