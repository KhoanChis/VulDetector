int SHA512_Init (SHA512_CTX *c)
	{
#if defined(SHA512_ASM) && (defined(__arm__) || defined(__arm))
	/* maintain dword order required by assembler module */
	unsigned int *h = (unsigned int *)c->h;

	h[0]  = 0x6a09e667; h[1]  = 0xf3bcc908;
	h[2]  = 0xbb67ae85; h[3]  = 0x84caa73b;
	h[4]  = 0x3c6ef372; h[5]  = 0xfe94f82b;
	h[6]  = 0xa54ff53a; h[7]  = 0x5f1d36f1;
	h[8]  = 0x510e527f; h[9]  = 0xade682d1;
	h[10] = 0x9b05688c; h[11] = 0x2b3e6c1f;
	h[12] = 0x1f83d9ab; h[13] = 0xfb41bd6b;
	h[14] = 0x5be0cd19; h[15] = 0x137e2179;
#else
	c->h[0]=U64(0x6a09e667f3bcc908);
	c->h[1]=U64(0xbb67ae8584caa73b);
	c->h[2]=U64(0x3c6ef372fe94f82b);
	c->h[3]=U64(0xa54ff53a5f1d36f1);
	c->h[4]=U64(0x510e527fade682d1);
	c->h[5]=U64(0x9b05688c2b3e6c1f);
	c->h[6]=U64(0x1f83d9abfb41bd6b);
	c->h[7]=U64(0x5be0cd19137e2179);
#endif
        c->Nl=0;        c->Nh=0;
        c->num=0;       c->md_len=SHA512_DIGEST_LENGTH;
        return 1;
	}
