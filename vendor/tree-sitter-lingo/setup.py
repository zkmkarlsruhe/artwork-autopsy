"""Build the compiled tree-sitter Lingo grammar as the ``tree_sitter_lingo._binding`` extension.

Compiles the generated ``src/parser.c`` together with the thin ``binding.c`` that exposes
``language()``. No external scanner (the grammar is pure ``grammar.js``), so ``src/scanner.c`` is
included only if present.
"""

from os.path import isfile
from platform import system

from setuptools import Extension, setup
from wheel.bdist_wheel import bdist_wheel


class BdistWheel(bdist_wheel):
    def get_tag(self):
        python, abi, platform = super().get_tag()
        if python.startswith("cp"):
            python, abi = "cp39", "abi3"
        return python, abi, platform


sources = ["bindings/python/tree_sitter_lingo/binding.c", "src/parser.c"]
if isfile("src/scanner.c"):
    sources.append("src/scanner.c")

macros: list[tuple[str, str | None]] = [("PY_SSIZE_T_CLEAN", None)]
cflags = ["-std=c11", "-fvisibility=hidden"] if system() != "Windows" else ["/std:c11", "/utf-8"]

setup(
    packages=["tree_sitter_lingo"],
    package_dir={"tree_sitter_lingo": "bindings/python/tree_sitter_lingo"},
    package_data={"tree_sitter_lingo": ["*.pyi", "py.typed"]},
    ext_package="tree_sitter_lingo",
    ext_modules=[
        Extension(
            name="_binding",
            sources=sources,
            extra_compile_args=cflags,
            define_macros=[("Py_LIMITED_API", "0x03090000"), *macros],
            include_dirs=["src"],
            py_limited_api=True,
        )
    ],
    cmdclass={"bdist_wheel": BdistWheel},
    zip_safe=False,
)
