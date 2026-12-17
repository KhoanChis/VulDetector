static int alg_get(X509_ALGOR *alg, int *pnid, int *piter, int *psaltlen)
{
        PBEPARAM *pbe;
        const unsigned char *p;

        p = alg->parameter->value.sequence->data;
        pbe = d2i_PBEPARAM(NULL, &p, alg->parameter->value.sequence->length);
	if (!pbe)
		return 0;
        *pnid = OBJ_obj2nid(alg->algorithm);
	*piter = ASN1_INTEGER_get(pbe->iter);
	*psaltlen = pbe->salt->length;
        PBEPARAM_free(pbe);
        return 1;
}
