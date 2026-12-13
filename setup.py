from pathlib import Path
from sys import platform

from setuptools import Extension
from setuptools import setup

brotli = Path("mitmproxy/contrib/download_brotli")
sources = [brotli / "binding.c"]
for directory in ("common", "dec"):
    sources.extend(sorted((brotli / directory).glob("*.c")))

setup(
    ext_modules=[
        Extension(
            "mitmproxy._download_brotli",
            sources=[path.as_posix() for path in sources],
            include_dirs=[(brotli / path).as_posix() for path in ("include", "dec")],
            define_macros=[("Py_LIMITED_API", "0x030C0000")],
            extra_compile_args=[] if platform == "win32" else ["-fvisibility=hidden"],
            py_limited_api=True,
        )
    ],
    options={"bdist_wheel": {"py_limited_api": "cp312"}},
)
