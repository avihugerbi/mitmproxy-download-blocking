import gzip
import hashlib
import io
import random
import zlib

import brotli
import pytest

from mitmproxy import http
from mitmproxy.net import encoding
from mitmproxy.proxy.layers.http import _download


@pytest.mark.parametrize(
    "coding, encode",
    [
        ("identity", bytes),
        ("gzip", gzip.compress),
        ("deflate", zlib.compress),
        ("br", brotli.compress),
        ("zstd", _download.zstd.compress),
    ],
)
def test_decoded_hash(coding, encode):
    data = b"file bytes after HTTP coding" * 100_000
    encoded = encode(data)
    verifier = _download.Verifier(coding, 16 * 1024**2)
    try:
        for index in range(0, len(encoded), 733):
            verifier.write(encoded[index : index + 733])
        assert verifier.finish() == hashlib.sha256(data).hexdigest()
    finally:
        verifier.close()
    assert _download.Spool.total_size == 0


@pytest.mark.timeout(5)
def test_brotli_copy_ends_at_small_ring_boundary():
    raw = (random.Random(0).randbytes(257) * 4)[:1024]
    encoded = brotli.compress(raw, quality=0, lgwin=10)
    verifier = _download.Verifier("br", 4096)
    try:
        verifier.write(encoded)
        assert verifier.finish() == hashlib.sha256(raw).hexdigest()
    finally:
        verifier.close()


def test_brotli_disk_history(monkeypatch):
    prefix = random.Random(71).randbytes(65536)
    expected = prefix + b"w" * (13 * 1024**2 + 317) + prefix[113:62000]
    encoded = brotli.compress(expected, quality=7, lgwin=24)
    reference = hashlib.sha256(brotli.decompress(encoded)).hexdigest()
    misses = []
    original_read = _download.DecodedHistory.read

    def record_disk_read(spool, offset, size):
        if not (
            spool.cache_offset <= offset
            and offset + size <= spool.cache_offset + len(spool.cache)
        ):
            misses.append((offset, size, spool.size))
        return original_read(spool, offset, size)

    monkeypatch.setattr(_download.DecodedHistory, "read", record_disk_read)
    verifier = _download.Verifier("br", 16 * 1024**2)
    try:
        for pos in range(0, len(encoded), 8192):
            verifier.write(encoded[pos : pos + 8192])
        assert verifier.finish() == reference
    finally:
        verifier.close()
    assert any(
        offset % 4096
        and offset // 4096 != (offset + size - 1) // 4096
        and produced - offset > 10 * 1024**2
        for offset, size, produced in misses
    )
    assert _download.Spool.total_size == 0


def test_transformed_spools(monkeypatch):
    files = []

    def tempfile(**kwargs):
        file = io.BytesIO()
        files.append(file)
        return file

    monkeypatch.setattr(_download.tempfile, "TemporaryFile", tempfile)
    original = bytes(range(256)) * 70
    first = _download.Spool(len(original) * 2)
    second = _download.DecodedHistory(first.quota, hashlib.sha256())
    try:
        first.write(b"")
        second.write(b"")
        assert not files
        for spool in (first, second):
            for index in range(0, len(original), 3500):
                spool.write(original[index : index + 3500])
            raw = spool.file.getvalue()
            for index in range(0, len(original), 4096):
                assert raw[index] ^ _download.XOR_MASK == original[index]
                assert (
                    raw[index + 1 : index + 4096] == original[index + 1 : index + 4096]
                )
            assert spool.read(4030, 9000) == original[4030:13030]
        second.file.seek(0)
        assert second.read(4040, 8000) == original[4040:12040]
        assert second.file.tell() == 0
        with pytest.raises(ValueError, match="quota"):
            first.write(b"over quota")
        assert second.digest.hexdigest() == hashlib.sha256(original).hexdigest()
    finally:
        first.close()
        second.close()
    assert all(file.closed for file in files)
    assert _download.Spool.total_size == 0


def test_multipart_coverage():
    data = (
        b"--test\r\nContent-Range: bytes 5-9/10\r\n\r\nfghij\r\n"
        b"--test\r\nContent-Range: bytes 0-4/10\r\n\r\nabcde\r\n"
        b"--test--\r\n"
    )
    response = http.Response.make(
        206, headers={"content-type": "multipart/byteranges; boundary=test"}
    )
    spool = _download.Spool(4096)
    try:
        spool.write(data)
        ranges = _download.HeldRanges(response, spool)
        assert ranges.total == 10
        assert (
            b"".join(
                spool.read(offset, last - first)
                for first, last, offset in ranges.complete_parts()
            )
            == b"abcdefghij"
        )
        ranges.compare(4, b"efg")
        with pytest.raises(ValueError, match="disagrees"):
            ranges.compare(4, b"exg")
    finally:
        spool.close()


@pytest.mark.parametrize("coding", ["gzip", "deflate", "br", "zstd"])
def test_incomplete_stream(coding):
    encoded = encoding.encode(b"fixture" * 1000, coding)
    verifier = _download.Verifier(coding, 1024**2)
    try:
        verifier.write(encoded[:-1])
        with pytest.raises(ValueError, match="incomplete"):
            verifier.finish()
    finally:
        verifier.close()


@pytest.mark.parametrize("coding", ["gzip", "zstd"])
def test_concatenated_frames(coding):
    left = b"first" * 40000
    right = b"second" * 40000
    encoded = encoding.encode(left, coding) + encoding.encode(right, coding)
    verifier = _download.Verifier(coding, 1024**2)
    try:
        verifier.write(encoded)
        assert verifier.finish() == hashlib.sha256(left + right).hexdigest()
    finally:
        verifier.close()


@pytest.mark.parametrize("coding", ["br", "deflate"])
def test_trailing_data(coding):
    verifier = _download.Verifier(coding, 100)
    try:
        verifier.write(encoding.encode(b"body", coding))
        with pytest.raises(ValueError, match="trailing"):
            verifier.write(b"extra bytes")
    finally:
        verifier.close()


def test_raw_deflate():
    raw = b"x" * 70000
    compressor = zlib.compressobj(wbits=-15)
    encoded = compressor.compress(raw) + compressor.flush()
    verifier = _download.Verifier("deflate", 1024**2)
    try:
        verifier.write(encoded[:1])
        verifier.write(encoded[1:])
        assert verifier.finish() == hashlib.sha256(raw).hexdigest()
    finally:
        verifier.close()


def test_zstd_http_window():
    window = 8 * 1024**2
    prefix = random.Random(23).randbytes(65536)
    raw = prefix + b"x" * (window - 2 * len(prefix)) + prefix
    parameter = _download.zstd.CompressionParameter
    encoded = _download.zstd.compress(
        raw,
        options={
            parameter.window_log: 23,
            parameter.content_size_flag: 0,
            parameter.enable_long_distance_matching: 1,
        },
    )
    # Window Descriptor 0x68 encodes an 8 MiB window.
    assert not encoded[4] & 0x20 and encoded[5] == 0x68
    verifier = _download.Verifier("zstd", window)
    try:
        for index in range(0, len(encoded), 8192):
            verifier.write(encoded[index : index + 8192])
        assert verifier.finish() == hashlib.sha256(raw).hexdigest()
    finally:
        verifier.close()


def test_disk_failures(monkeypatch):
    class ShortDiskFile(io.BytesIO):
        def write(self, data):
            return super().write(data[:-1])

        def readinto(self, buffer):
            return super().readinto(memoryview(buffer)[:-1])

    monkeypatch.setattr(
        _download.tempfile, "TemporaryFile", lambda **kwargs: ShortDiskFile()
    )
    spool = _download.Spool(1024)
    try:
        assert spool.read(0, 0) == b""
        with pytest.raises(OSError, match="invalid"):
            spool.read(0, 1)
        with pytest.raises(OSError, match="incomplete write"):
            spool.write(b"partial")
        assert spool.size == 0
        assert _download.Spool.total_size == len(b"partial")
    finally:
        spool.close()
    spool.file = ShortDiskFile(b"body")
    spool.size = 4
    try:
        with pytest.raises(OSError, match="incomplete read"):
            spool.read(0, 4)
    finally:
        spool.close()
    assert _download.Spool.total_size == 0


def test_identity_header_and_etag():
    response = http.Response.make(200, headers={"etag": '"\u20ac"'})
    assert _download.content_coding(response) == "identity"
    assert _download.strong_etag(response) == '"\u20ac"'
    response.headers.add("etag", '"duplicate"')
    assert _download.strong_etag(response) is None
    with pytest.raises(ValueError, match="unsupported"):
        _download.Verifier("unknown", 100)


@pytest.mark.parametrize(
    "headers, raw",
    [
        ({"content-range": "bytes 4-5/7"}, b"x"),
        ({"content-range": "bytes 6-7/7"}, b"xx"),
        ({"content-type": "multipart/byteranges"}, b"x"),
        ({"content-type": "multipart/byteranges; boundary=x"}, b"bad"),
        ({"content-type": "multipart/byteranges; boundary=x"}, b"--x\r\nincomplete"),
        ({"content-type": "multipart/byteranges; boundary=x"}, b"--x\r\n\r\n\r\n"),
        (
            {"content-type": "multipart/byteranges; boundary=x"},
            b"--x\r\nContent-Range: bytes 0-1/3\r\n\r\na",
        ),
        (
            {"content-type": "multipart/byteranges; boundary=x"},
            b"--x\r\nContent-Range: bytes 0-1/3\r\n\r\nab\r\n--x\r\nContent-Range: bytes 0-1/4\r\n\r\nab\r\n--x--\r\n",
        ),
        (
            {"content-type": "multipart/byteranges; boundary=x"},
            b"--x\r\nContent-Range: bytes 4-5/*\r\n\r\nab\r\n--x\r\nContent-Range: bytes 0-1/3\r\n\r\nab\r\n--x--\r\n",
        ),
    ],
)
def test_unverifiable_ranges(headers, raw):
    response = http.Response.make(206, headers=headers)
    spool = _download.Spool(1024)
    try:
        spool.write(raw)
        with pytest.raises(ValueError, match="Content-Range|unverifiable"):
            _download.HeldRanges(response, spool)
    finally:
        spool.close()


def test_range_with_unknown_total():
    response = http.Response.make(206, headers={"content-range": "bytes 4-5/*"})
    spool = _download.Spool(1024)
    try:
        spool.write(b"ef")
        held = _download.HeldRanges(response, spool)
        assert held.total is None
        assert held.minimum_size == 6
        assert not held.complete_parts()
    finally:
        spool.close()
