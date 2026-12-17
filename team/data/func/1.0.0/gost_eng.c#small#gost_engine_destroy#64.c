static int gost_engine_destroy(ENGINE *e)
	{ 
	gost_param_free();
	return 1;
	}
