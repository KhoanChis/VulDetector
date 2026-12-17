unsigned long EVP_CIPHER_flags(const EVP_CIPHER *cipher)
{
#ifdef OPENSSL_FIPS
    const EVP_CIPHER *fcipher;
    fcipher = evp_get_fips_cipher(cipher);
    if (fcipher && fcipher->flags & EVP_CIPH_FLAG_FIPS)
        return cipher->flags | EVP_CIPH_FLAG_FIPS;
#endif
    return cipher->flags;
}
