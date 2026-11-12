#!/bin/bash
gcc -fno-stack-protector -m32 -static vuln3.c -o vuln3-32
