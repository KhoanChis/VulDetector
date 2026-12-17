static int sig_sk_cmp(const nid_triple * const *a, const nid_triple * const *b)
	{
	return (*a)->sign_id - (*b)->sign_id;
	}
