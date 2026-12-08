"""PyInstaller 打包用的入口（sinotary.exe）。"""
import sys

from sinotary.cli import main

if __name__ == "__main__":
    sys.exit(main())
