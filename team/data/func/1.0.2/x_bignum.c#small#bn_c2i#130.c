static int bn_c2i(ASN1_VALUE **pval, const unsigned char *cont, int len,
                  int utype, char *free_cont, const ASN1_ITEM *it)
{
        BIGNUM *bn;
        if(!*pval) bn_new(pval, it);
        bn  = (BIGNUM *)*pval;
        if(!BN_bin2bn(cont, len, bn)) {
                bn_free(pval, it);
                return 0;
        }
        return 1;
}
