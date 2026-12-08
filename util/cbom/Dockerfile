# syntax=docker/dockerfile:1
FROM ghcr.io/cbomkit/cbomkit-action@sha256:47c2505267dc5f055152616ffa0d0076b7d0824fe9e0de670b572d1ebad2fc4b AS cbomkit
FROM registry.access.redhat.com/ubi9/openjdk-21@sha256:c678250a86ac195d85e42ecdb978f26fa8f930cc9d96efc108569cb126a9b6c1 AS swift-tools
ADD --checksum=sha256:85c8a89c7e1414100223aa711922bdf4828d006c8f3b3f02fc0cbf72d98b8c48 https://codeload.github.com/Cloud-Strategy-Inc/pqc-scanner/tar.gz/0b5215a86b1e7706313bad5375461e53836d99f0 /tmp/bulwark.tar.gz
ADD --checksum=sha256:863752aa039a960ac41123a5faf92618b2307b337555323dfa94227fe4b82a83 https://codeload.github.com/fstirlitz/luaparse/tar.gz/fa4ba476841b9ca4891848dfe96e42336f54f932 /tmp/luaparse.tar.gz
ADD --checksum=sha256:2fc22187ff0f84142061112bb34fa8e1f5161172f0735b8aa98ba45917fa2369 https://nodejs.org/dist/v24.23.0/node-v24.23.0-linux-x64.tar.xz /tmp/node.tar.xz
ADD --checksum=sha256:5fd60905d44b4aeb4c8e60ebdc60afba0eb5023cfc826b8c0a60ddc40e75225f https://files.pythonhosted.org/packages/55/12/96c6f72fe360092227f4f3a3b3b6d6997618cdf5bffc849f37a2763fdd78/tree_sitter-0.27.0-cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl /tmp/tree_sitter.whl
ADD --checksum=sha256:16ee007f60fb7d089dc87bc18ba5e9e2c13059194fe6f2948f9b0e865274aa95 https://files.pythonhosted.org/packages/8d/92/4bace0357a61bc5490e737da3863ec407e2f41a5e09d01333c0a27110756/tree_sitter_perl-2.1.2-cp39-abi3-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl /tmp/tree_sitter_perl.whl
USER root
RUN microdnf install -y gzip-1.12-2.el9_8.x86_64 xz python3.11-3.11.13-10.el9_8.x86_64 && mkdir /node /bulwark /tree-sitter \
    && python3.11 -m zipfile -e /tmp/tree_sitter.whl /tree-sitter \
    && python3.11 -m zipfile -e /tmp/tree_sitter_perl.whl /tree-sitter \
    && tar -xJf /tmp/node.tar.xz -C /node --strip-components=1 node-v24.23.0-linux-x64/bin/node \
    && tar -xzf /tmp/bulwark.tar.gz -C /bulwark --strip-components=2 \
       pqc-scanner-0b5215a86b1e7706313bad5375461e53836d99f0/dist/cli.cjs \
    && tar -xzf /tmp/bulwark.tar.gz -C /bulwark --strip-components=1 \
       pqc-scanner-0b5215a86b1e7706313bad5375461e53836d99f0/LICENSE \
    && mkdir /luaparse \
    && tar -xzf /tmp/luaparse.tar.gz -C /luaparse --strip-components=1 \
       luaparse-fa4ba476841b9ca4891848dfe96e42336f54f932/luaparse.js \
       luaparse-fa4ba476841b9ca4891848dfe96e42336f54f932/LICENSE
FROM registry.access.redhat.com/ubi9/openjdk-21@sha256:c678250a86ac195d85e42ecdb978f26fa8f930cc9d96efc108569cb126a9b6c1 AS powershell
ADD --checksum=sha256:c89d9c682d2c403dfe726f3df948e359675235a5bd6fab535776de69729ca0cb https://github.com/PowerShell/PowerShell/releases/download/v7.7.0/powershell-7.7.0-linux-x64.tar.gz /tmp/powershell.tar.gz
USER root
RUN microdnf install -y gzip-1.12-2.el9_8.x86_64 && mkdir /powershell \
    && tar -xzf /tmp/powershell.tar.gz -C /powershell && chmod 755 /powershell/pwsh
FROM registry.access.redhat.com/ubi9/openjdk-21@sha256:c678250a86ac195d85e42ecdb978f26fa8f930cc9d96efc108569cb126a9b6c1 AS rust-tools
ADD --checksum=sha256:4e7fc3cbe98e23c88a3c6ce37f834e3ffbc91536789782c4c4a9670df6b16a49 https://static.rust-lang.org/dist/cargo-1.100.0-x86_64-unknown-linux-gnu.tar.gz /tmp/cargo.tar.gz
ADD --checksum=sha256:67b0e85ff4b3eee83c48b8ae1da10dd0bcd60b43d02cd0e7df78c59d19f6b960 https://static.rust-lang.org/dist/rustc-1.100.0-x86_64-unknown-linux-gnu.tar.gz /tmp/rustc.tar.gz
USER root
RUN microdnf install -y gzip-1.12-2.el9_8.x86_64 && mkdir /rust-tools \
    && tar -xzf /tmp/cargo.tar.gz -C /rust-tools --strip-components=2 cargo-1.100.0-x86_64-unknown-linux-gnu/cargo/bin/cargo \
    && tar -xzf /tmp/rustc.tar.gz -C /rust-tools --strip-components=2 rustc-1.100.0-x86_64-unknown-linux-gnu/rustc/bin rustc-1.100.0-x86_64-unknown-linux-gnu/rustc/lib
FROM registry.access.redhat.com/ubi9/openjdk-21@sha256:c678250a86ac195d85e42ecdb978f26fa8f930cc9d96efc108569cb126a9b6c1 AS zagware
ADD --checksum=sha256:0cbad43a732e8c9cbb830e2977cca2f96cd9920bcb74d12c91ecb29931d26772 https://codeload.github.com/zagware/zagware-scanner/tar.gz/088da097354e79cb7f62875b42f0431048ec6a34 /tmp/zagware.tar.gz
ADD --checksum=sha256:7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 https://go.dev/dl/go1.27.4.linux-amd64.tar.gz /tmp/go.tar.gz
USER root
RUN microdnf install -y gzip-1.12-2.el9_8.x86_64 && mkdir /zagware \
    && tar -xzf /tmp/zagware.tar.gz -C /zagware --strip-components=1 \
       zagware-scanner-088da097354e79cb7f62875b42f0431048ec6a34/src \
       zagware-scanner-088da097354e79cb7f62875b42f0431048ec6a34/tools/cryptoscan-go \
    && tar -xzf /tmp/go.tar.gz -C /tmp \
    && cd /zagware/tools/cryptoscan-go \
    && GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 /tmp/go/bin/go build -o /zagware/cryptoscan-go .
FROM registry.access.redhat.com/ubi9/openjdk-21@sha256:c678250a86ac195d85e42ecdb978f26fa8f930cc9d96efc108569cb126a9b6c1
USER root
RUN microdnf install -y libatomic-11.5.0-17.el9_9.x86_64 python3.11-3.11.13-10.el9_8.x86_64 && microdnf clean all
COPY --from=cbomkit /cbomkit-action /cbomkit-action
COPY --from=rust-tools /rust-tools /opt/rust
COPY --from=zagware /zagware/src /opt/zagware
COPY --from=zagware /zagware/cryptoscan-go /usr/local/bin/zagware-cryptoscan-go
COPY --from=powershell /powershell /opt/powershell
COPY --from=swift-tools /node /opt/node
COPY --from=swift-tools /bulwark /opt/bulwark
COPY --from=swift-tools /luaparse /opt/luaparse
COPY --from=swift-tools /tree-sitter /opt/tree-sitter
COPY zagware-cbom.py /opt/zagware-cbom.py
COPY shell-cbom.py /opt/shell-cbom.py
COPY powershell-cbom.ps1 /opt/powershell-cbom.ps1
COPY swift-cbom.py /opt/swift-cbom.py
COPY lua-cbom.js /opt/lua-cbom.js
COPY perl-cbom.py /opt/perl-cbom.py
ENV CBOMKIT_JAVA_JAR_DIR=/cbomkit-action/java/scan
ENV PATH="/opt/rust/bin:${PATH}" DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
ADD --checksum=sha256:5e4960e692569f487331709aa112c9ef04428be97de267188e0f5fcf5fe5d47c --chmod=755 https://github.com/cdxgen/cdxgen/releases/download/v13.9.0/cdxgen-linux-amd64 /usr/local/bin/cdxgen
ADD --checksum=sha256:9da786f111406b44c98998cbd09df6af42480d9345d2b202ea10c06c803a0590 --chmod=755 https://github.com/cdxgen/cdxgen-plugins-bin/releases/download/v4.4.0/rusi-linux-amd64 /usr/local/bin/rusi
ADD --checksum=sha256:75934ea2837df0715c47f04333ae736092da9f7d2cf76ed284f45bbb92d5777b --chmod=755 https://github.com/owasp-dep-scan/dosai/releases/download/v5.0.0/Dosai-linux-amd64-full /usr/local/bin/dosai
ADD --checksum=sha256:f2492d84c0608cccadabf7b1f94f0b669352f17c5d19ecac5f1418b6835f5e41 --chmod=755 https://github.com/mvdan/sh/releases/download/v3.15.0/shfmt_v3.15.0_linux_amd64 /usr/local/bin/shfmt
