int SHA384_Init (SHA512_CTX *c)
	{
#if defined(SHA512_ASM) && (defined(__arm__) || defined(__arm))
	/* maintain dword order required by assembler module */
	unsigned int *h = (unsigned int *)c->h;

	h[0]  = 0xcbbb9d5d; h[1]  = 0xc1059ed8;
	h[2]  = 0x629a292a; h[3]  = 0x367cd507;
	h[4]  = 0x9159015a; h[5]  = 0x3070dd17;
	h[6]  = 0x152fecd8; h[7]  = 0xf70e5939;
	h[8]  = 0x67332667; h[9]  = 0xffc00b31;
	h[10] = 0x8eb44a87; h[11] = 0x68581511;
	h[12] = 0xdb0c2e0d; h[13] = 0x64f98fa7;
	h[14] = 0x47b5481d; h[15] = 0xbefa4fa4;
#else
	c->h[0]=U64(0xcbbb9d5dc1059ed8);
	c->h[1]=U64(0x629a292a367cd507);
	c->h[2]=U64(0x9159015a3070dd17);
	c->h[3]=U64(0x152fecd8f70e5939);
	c->h[4]=U64(0x67332667ffc00b31);
	c->h[5]=U64(0x8eb44a8768581511);
	c->h[6]=U64(0xdb0c2e0d64f98fa7);
	c->h[7]=U64(0x47b5481dbefa4fa4);
#endif
        c->Nl=0;        c->Nh=0;
        c->num=0;       c->md_len=SHA384_DIGEST_LENGTH;
        return 1;
	}
