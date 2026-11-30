#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int inner(char *data)
{
    int tag = 0xdead;
    char small[16];
    strcpy(small, data);
    return tag;
}

int main(int argc, char *argv[])
{
    char outer[400];
    FILE *file;

    if (argc != 2)
    {
        printf("usage: %s file_name\n", argv[0]);
        exit(0);
    }

    file = fopen(argv[1], "rb");
    if (!file)
    {
        fprintf(stderr, "file not opened\n");
        return 0;
    }

    fread(outer, 399, 1, file);
    fclose(file);
    inner(outer);

    printf("Returned Properly\n");
    return 0;
}
