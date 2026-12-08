<?php
hash("sha256", $data);
openssl_encrypt($data, "aes-128-gcm", $key);
