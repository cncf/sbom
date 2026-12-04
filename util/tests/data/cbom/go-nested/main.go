package main

import "crypto/sha512"

func main() {
	sum := sha512.Sum512([]byte("second module public fixture"))
	println(sum[0])
}
