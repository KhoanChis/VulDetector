const char * BIO_method_name(const BIO *b)
	{
	return b->method->name;
	}
