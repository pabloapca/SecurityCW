#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int overflow(char *data)
{
    char decoy[64];
    char target[20];
    memset(decoy, 'D', sizeof(decoy));
    strcpy(target, data);
    return 0;
}

int main(int argc, char *argv[])
{
    char buf[500];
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

    fread(buf, 499, 1, file);
    fclose(file);
    overflow(buf);

    printf("Returned Properly\n");
    return 0;
}
