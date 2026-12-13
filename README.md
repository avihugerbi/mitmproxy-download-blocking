# mitmproxy download blocking

This build of [mitmproxy](https://github.com/mitmproxy/mitmproxy) blocks HTTP downloads whose decoded content matches a SHA-256 denylist. It applies the same policy to HTTP/1.1, HTTP/2, and HTTP/3.

## Use it

Install from the source checkout with [uv](https://docs.astral.sh/uv/), then pass the SHA-256 digest of the file you want to block. Building from source requires a C compiler for the Brotli extension.

```powershell
uv sync
uv run mitmdump --set "download_blocking_hashes=<sha256>"
```

Set `download_blocking_disk_quota` to limit aggregate temporary storage in bytes and `download_blocking_idle_timeout` to limit upstream inactivity during verification in seconds.

## How it works

- The proxy holds response headers and encoded bytes while hashing the decoded content. It supports identity, gzip, deflate, Brotli, and Zstandard.
- A digest match returns HTTP `403` with zero origin body bytes. Approved responses replay the original encoded bytes with downstream flow control.
- Encoded responses and Brotli decoder history use transformed temporary spools. Brotli keeps a 64 KiB in-memory ring and reads older back-references from disk.
- An incomplete range may trigger one bounded conditional full fetch. The proxy checks the strong ETag and overlapping bytes before using that digest. Approved and unverifiable ranges keep their original `206` response. Server-sent events stream immediately.

## Verification

The implementation was exercised over plaintext and TLS HTTP/1.1, TLS HTTP/2, and reverse-mode HTTP/3. A Windows Local Capture run confirmed Chrome downloaded 1 GiB over HTTP/3 and matched the expected SHA-256. The sampled combined peak for mitmproxy and the Windows capture redirector was 1.36 MiB above warmed idle. A separate reverse-mode 1 GiB run verified replay after a deliberate client stall.

The source is distributed under the [MIT license](LICENSE). The vendored Brotli decoder retains its [upstream license](mitmproxy/contrib/download_brotli/LICENSE).
