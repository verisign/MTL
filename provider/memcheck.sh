#!/bin/bash

clear
libtool --mode=execute valgrind --leak-check=full --show-leak-kinds=all ./test_mtl_provider
