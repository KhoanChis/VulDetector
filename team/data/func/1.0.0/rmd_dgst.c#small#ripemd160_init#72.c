int RIPEMD160_Init(RIPEMD160_CTX *c)
	{
	memset (c,0,sizeof(*c));
	c->A=RIPEMD160_A;
	c->B=RIPEMD160_B;
	c->C=RIPEMD160_C;
	c->D=RIPEMD160_D;
	c->E=RIPEMD160_E;
	return 1;
	}
