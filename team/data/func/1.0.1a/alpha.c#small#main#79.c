main()
        {
        TYPE data[5]={1L,2L,3L,4L,5L};
        TYPE *p;
        int i;

        p=data;

        for (i=0; i<4; i++)
                {
                func(p,*(p++));
                }
        }
