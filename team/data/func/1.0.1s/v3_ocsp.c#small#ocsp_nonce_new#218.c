static void *ocsp_nonce_new(void)
{
    return ASN1_OCTET_STRING_new();
}
