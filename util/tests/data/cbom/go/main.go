package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
)

func main() {
	sum := sha256.Sum256([]byte("public fixture input"))
	println(sum[0])
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	println(gcm.NonceSize())
}
