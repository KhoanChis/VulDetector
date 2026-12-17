X509_EXTENSION *OCSP_crlID_new(char *url, long *n, char *tim)
{
    X509_EXTENSION *x = NULL;
    OCSP_CRLID *cid = NULL;

    if (!(cid = OCSP_CRLID_new()))
        goto err;
    if (url) {
        if (!(cid->crlUrl = ASN1_IA5STRING_new()))
            goto err;
        if (!(ASN1_STRING_set(cid->crlUrl, url, -1)))
            goto err;
    }
    if (n) {
        if (!(cid->crlNum = ASN1_INTEGER_new()))
            goto err;
        if (!(ASN1_INTEGER_set(cid->crlNum, *n)))
            goto err;
    }
    if (tim) {
        if (!(cid->crlTime = ASN1_GENERALIZEDTIME_new()))
            goto err;
        if (!(ASN1_GENERALIZEDTIME_set_string(cid->crlTime, tim)))
            goto err;
    }
    x = X509V3_EXT_i2d(NID_id_pkix_OCSP_CrlID, 0, cid);
 err:
    if (cid)
        OCSP_CRLID_free(cid);
    return x;
}
