static void ocsp_nonce_free(void *a)
{
    M_ASN1_OCTET_STRING_free(a);
}
