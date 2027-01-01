# 编 Linux x86_64 版用的环境。系统选旧一点的，编出来的程序在新系统上都能跑。
FROM rust:1.99-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake libclang-dev g++-x86-64-linux-gnu gcc-x86-64-linux-gnu && rm -rf /var/lib/apt/lists/*
RUN rustup target add x86_64-unknown-linux-gnu
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    CXX_x86_64_unknown_linux_gnu=x86_64-linux-gnu-g++ \
    BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_gnu="--sysroot=/usr/x86_64-linux-gnu -I/usr/x86_64-linux-gnu/include"
