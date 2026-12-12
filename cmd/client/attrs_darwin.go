package main

import "golang.org/x/sys/unix"

const getAttr, setAttr = unix.TIOCGETA, unix.TIOCSETA
