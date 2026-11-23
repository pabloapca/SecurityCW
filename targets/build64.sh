#!/bin/bash
set -e
gcc -fno-stack-protector -static vuln3.c -o vuln3-64
