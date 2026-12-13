The decoder and its dependencies come from [Google Brotli v1.2.1](https://github.com/google/brotli/tree/v1.2.1)
under the adjacent MIT license. Local changes are in `dec/decode.c`,
`dec/state.c`, and `dec/state.h`. The decoder retains up to 64 KiB of history
in its output ring and uses the Python spool for older references. It emits
decoded bytes to the spool before it wraps and reuses the ring.
