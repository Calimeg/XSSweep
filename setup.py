from setuptools import setup, find_packages

setup(
    name="xssweep",
    version="1.0.0",
    description="Modern reflected & stored XSS scanner with automatic WAF bypass",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    author="XSSweep contributors",
    license="MIT",
    url="https://github.com/YOUR_USERNAME/XSSweep",
    py_modules=["pwnxss"],
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "requests>=2.25.0",
        "beautifulsoup4>=4.9.0",
    ],
    entry_points={
        "console_scripts": [
            "xssweep=pwnxss:start",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Information Technology",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
    ],
)
