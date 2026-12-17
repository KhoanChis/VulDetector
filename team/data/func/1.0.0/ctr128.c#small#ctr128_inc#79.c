static void ctr128_inc(unsigned char *counter) {
	u32 c,n=16;

	do {
		n -= 4;
		c = GETU32(counter+n);
		++c;	c &= 0xFFFFFFFF;
		PUTU32(counter + n, c);
		if (c) return;
	} while (n);
}
