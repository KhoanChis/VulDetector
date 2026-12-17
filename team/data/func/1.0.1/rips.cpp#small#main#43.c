void main(int argc,char *argv[])
	{
	unsigned char buffer[64*256];
	RIPEMD160_CTX ctx;
	unsigned long s1,s2,e1,e2;
	unsigned char k[16];
	unsigned long data[2];
	unsigned char iv[8];
	int i,num=0,numm;
	int j=0;

	if (argc >= 2)
		num=atoi(argv[1]);

	if (num == 0) num=16;
	if (num > 250) num=16;
	numm=num+2;
#if 0
	num*=64;
	numm*=64;
#endif

	for (j=0; j<6; j++)
		{
		for (i=0; i<10; i++) /**/
			{
			ripemd160_block_x86(&ctx,buffer,numm);
			GetTSC(s1);
			ripemd160_block_x86(&ctx,buffer,numm);
			GetTSC(e1);
			GetTSC(s2);
			ripemd160_block_x86(&ctx,buffer,num);
			GetTSC(e2);
			ripemd160_block_x86(&ctx,buffer,num);
			}
		printf("ripemd160 (%d bytes) %d %d (%.2f)\n",num*64,
			e1-s1,e2-s2,(double)((e1-s1)-(e2-s2))/2);
		}
	}
