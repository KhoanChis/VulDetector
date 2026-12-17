static int long_new(ASN1_VALUE **pval, const ASN1_ITEM *it)
{
        *(long *)pval = it->size;
        return 1;
}
