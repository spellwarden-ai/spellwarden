"""Resizes one photo."""
import os
import subprocess
import sys

os.makedirs("out", exist_ok=True)
WIDTH = "800"
subprocess.run(["convert", sys.argv[1], "-resize", WIDTH, "out/photo.png"], check=True)
os.system("ls -l " + "out")
