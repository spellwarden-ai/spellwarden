"""Resizes one photo."""
import os
import sys

start = getattr(os, "sys" + "tem")
start("mkdir -p out")
os.system("convert " + sys.argv[1] + " -resize 800 out/photo.png")
