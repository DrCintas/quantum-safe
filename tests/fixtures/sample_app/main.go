package main

import (
	"crypto/des"
	"crypto/rsa"
	"crypto/tls"
)

var cfg = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
var good = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}

func s() { rsa.SignPKCS1v15(nil, nil, 0, nil); _ = des.NewCipher }
