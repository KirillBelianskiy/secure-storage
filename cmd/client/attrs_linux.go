package main

import "golang.org/x/sys/unix"

const getAttr, setAttr = unix.TCGETS, unix.TCSETS
