#!/bin/sh
openssl dgst -sha256 input
openssl enc -aes-128-gcm -in input
