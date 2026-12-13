"""Bounded verification and transformed temporary storage for HTTP responses."""

from __future__ import annotations

import hashlib
import io
import re
import sys
import tempfile
import zlib
from typing import TYPE_CHECKING

from mitmproxy import http
from mitmproxy.net.http.headers import parse_content_type

if sys.version_info >= (3, 14):
    from compression import zstd
else:  # pragma: no cover
    from backports import zstd

BLOCK_SIZE = 4096
CHUNK_SIZE = 65536
XOR_MASK = 0xA5

if TYPE_CHECKING:
    _SpoolFile = io.FileIO | tempfile._TemporaryFileWrapper[bytes]


def transform(data: bytearray, offset: int) -> None:
    for index in range(-offset % BLOCK_SIZE, len(data), BLOCK_SIZE):
        data[index] ^= XOR_MASK


class Spool:
    # All HTTP connections run on the same event loop.
    total_size = 0

    def __init__(self, quota: int):
        self.quota = quota
        self.file: _SpoolFile | None = None
        self.size = 0
        self.reserved = 0

    def write(self, data: bytes) -> None:
        if not data:
            return
        if Spool.total_size + len(data) > self.quota:
            raise ValueError("download spool quota exceeded")
        if self.file is None:
            self.file = tempfile.TemporaryFile(buffering=0)
        transformed = bytearray(data)
        transform(transformed, self.size)
        self.file.seek(self.size)
        self.reserved += len(data)
        Spool.total_size += len(data)
        if self.file.write(transformed) != len(data):
            raise OSError("incomplete write to download spool")
        self.size += len(data)

    def read(self, offset: int, size: int) -> bytes:
        if not size:
            return b""
        if self.file is None or offset < 0 or offset + size > self.size:
            raise OSError("invalid download spool read")
        self.file.seek(offset)
        data = bytearray(size)
        if self.file.readinto(data) != size:
            raise OSError("incomplete read from download spool")
        transform(data, offset)
        return bytes(data)

    def close(self) -> None:
        if self.file is not None:
            try:
                self.file.close()
            finally:
                self.file = None
                Spool.total_size -= self.reserved
                self.size = 0
                self.reserved = 0


class DecodedHistory(Spool):
    def __init__(self, quota: int, digest):
        super().__init__(quota)
        self.digest = digest
        self.cache = b""
        self.cache_offset = 0

    def write(self, data: bytes) -> None:
        self.digest.update(data)
        super().write(data)

    def read(self, offset: int, size: int) -> bytes:
        if not (
            self.cache_offset <= offset
            and offset + size <= self.cache_offset + len(self.cache)
        ):
            self.cache = super().read(offset, min(CHUNK_SIZE, self.size - offset))
            self.cache_offset = offset
        start = offset - self.cache_offset
        return self.cache[start : start + size]


def content_coding(response: http.Response) -> str:
    values = response.headers.get_all("content-encoding")
    return ",".join(values).strip().lower() or "identity"


class Verifier:
    def __init__(self, coding: str, quota: int):
        self.coding = coding
        self.digest = hashlib.sha256()
        self.history: DecodedHistory | None = None
        self.finished = coding == "identity"
        self.zstd_decoder: zstd.ZstdDecompressor | None = None
        self.deflate_decoder: zlib._Decompress | None = None
        self.brotli_decoder: object | None = None
        self.prefix = b""
        if coding == "br":
            from mitmproxy import _download_brotli

            self.brotli = _download_brotli
            self.brotli_decoder = self.brotli.create()
            self.history = DecodedHistory(quota, self.digest)
        elif coding not in ("identity", "gzip", "deflate", "zstd"):
            raise ValueError(f"unsupported HTTP content coding {coding!r}")

    def write(self, data: bytes) -> None:
        if self.coding == "identity":
            self.digest.update(data)
        elif self.coding == "br":
            assert self.history is not None
            if self.finished:
                raise ValueError("trailing bytes after Brotli stream")
            self.finished = self.brotli.process(self.brotli_decoder, data, self.history)
        elif self.coding == "zstd":
            self.write_zstd(data)
        else:
            self.write_deflate(data)

    def write_zstd(self, data: bytes) -> None:
        decoder = self.zstd_decoder
        while data:
            if decoder is None or decoder.eof:
                decoder = zstd.ZstdDecompressor(
                    options={zstd.DecompressionParameter.window_log_max: 23}
                )
            self.digest.update(decoder.decompress(data, CHUNK_SIZE))
            while not (decoder.eof or decoder.needs_input):
                self.digest.update(decoder.decompress(b"", CHUNK_SIZE))
            self.finished = decoder.eof
            data = decoder.unused_data
        self.zstd_decoder = decoder

    def write_deflate(self, data: bytes) -> None:
        data = self.prefix + data
        self.prefix = b""
        decoder = self.deflate_decoder
        while data:
            if decoder is None:
                if self.coding == "gzip":
                    window = 31
                elif len(data) < 2:
                    self.prefix = data
                    return
                else:
                    # Also accept the raw DEFLATE variant used by some HTTP servers.
                    cmf, flg = data[:2]
                    wrapped = (
                        cmf & 15 == 8 and cmf >> 4 <= 7 and (cmf * 256 + flg) % 31 == 0
                    )
                    window = 15 if wrapped else -15
                decoder = zlib.decompressobj(window)
            self.digest.update(decoder.decompress(data, CHUNK_SIZE))
            self.finished = decoder.eof
            if self.finished:
                data = decoder.unused_data
                if self.coding == "gzip":
                    decoder = None
                elif data:
                    raise ValueError("trailing bytes after DEFLATE stream")
            else:
                data = decoder.unconsumed_tail
        self.deflate_decoder = decoder

    def finish(self) -> str:
        if not self.finished:
            raise ValueError("incomplete compressed response")
        return self.digest.hexdigest()

    def close(self) -> None:
        self.zstd_decoder = None
        self.deflate_decoder = None
        self.brotli_decoder = None
        if self.history is not None:
            self.history.close()


VERIFICATION_ERRORS = (OSError, ValueError, zlib.error, zstd.ZstdError, EOFError)


def strong_etag(response: http.Response) -> str | None:
    (tag, *other) = response.headers.get_all("etag") or [""]

    if not other and re.fullmatch(
        rb'"[!#-~\x80-\xff]*"', tag.encode(errors="surrogateescape")
    ):
        return tag
    return None


def parse_range(value: str) -> tuple[int, int, int | None] | None:
    match = re.fullmatch(
        r"bytes (\d{1,19})-(\d{1,19})/(\d{1,19}|\*)", value, re.I | re.ASCII
    )
    if match:
        start, last = map(int, match.groups()[:2])
        total = None if match[3] == "*" else int(match[3])
        if start <= last and (total is None or last < total):
            return start, last + 1, total
    return None


class HeldRanges:
    def __init__(self, response: http.Response, spool: Spool):
        self.spool = spool
        self.coding = content_coding(response)
        self.parts: list[tuple[int, int, int]] = []
        content_type = parse_content_type(response.headers.get("content-type", ""))
        if content_type and content_type[:2] == ("multipart", "byteranges"):
            boundary = content_type[2].get("boundary", "").strip('"')
            if (
                self.coding != "identity"
                or not boundary.isascii()
                or not 1 <= len(boundary) <= 70
            ):
                raise ValueError("unverifiable multipart byte ranges")
            self.total = self.read_multipart(boundary.encode("ascii"))
        else:
            parsed = parse_range(response.headers.get("content-range", ""))
            if not parsed or parsed[1] - parsed[0] != spool.size:
                raise ValueError("invalid Content-Range")
            start, end, self.total = parsed
            self.parts.append((start, end, 0))
        self.minimum_size = max(end for _, end, _ in self.parts)
        if self.total is not None and self.minimum_size > self.total:
            raise ValueError("invalid Content-Range")

    def read_multipart(self, boundary: bytes) -> int | None:
        delimiter = b"--" + boundary
        position = 0
        total = None
        while len(self.parts) < 128:
            header = self.spool.read(position, min(16384, self.spool.size - position))
            first, separator, rest = header.partition(b"\r\n")
            if first == delimiter + b"--" and self.parts:
                return total
            if not separator or first != delimiter:
                break
            fields, separator, _ = rest.partition(b"\r\n\r\n")
            if not separator:
                break
            ranges = [
                value.strip().decode("ascii", errors="replace")
                for line in fields.split(b"\r\n")
                for key, _, value in [line.partition(b":")]
                if key.lower() == b"content-range"
            ]
            parsed = parse_range(ranges[0]) if len(ranges) == 1 else None
            if not parsed:
                break
            start, end, size = parsed
            if size is not None and total is not None and size != total:
                break
            if total is None:
                total = size
            position += len(first) + len(fields) + 6
            self.parts.append((start, end, position))
            position += end - start
            if (
                position + 2 > self.spool.size
                or self.spool.read(position, 2) != b"\r\n"
            ):
                break
            position += 2
        raise ValueError("unverifiable multipart byte ranges")

    def compare(self, offset: int, data: bytes) -> None:
        for start, stop, source in self.parts:
            first = max(start, offset)
            last = min(stop, offset + len(data))
            if (
                first < last
                and self.spool.read(source + first - start, last - first)
                != data[first - offset : last - offset]
            ):
                raise ValueError("full response disagrees with held range")

    def complete_parts(self) -> list[tuple[int, int, int]]:
        position = 0
        complete = []
        for first, last, source in sorted(self.parts):
            if first > position:
                return []
            if last > position:
                complete.append((position, last, source + position - first))
                position = last
        return complete if position == self.total else []
