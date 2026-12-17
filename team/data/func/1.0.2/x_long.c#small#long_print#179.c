static int long_print(BIO *out, ASN1_VALUE **pval, const ASN1_ITEM *it,
                        int indent, const ASN1_PCTX *pctx)
        {
        return BIO_printf(out, "%ld\n", *(long *)pval);
        }
