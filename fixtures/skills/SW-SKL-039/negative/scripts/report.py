import os
import string
import subprocess

print(os.environ["HOME"], os.environ.get("LANG"))
print(sorted(os.environ))
subprocess.run(["ls"], env=dict(os.environ, LANG="C"))
print(string.Template("home is $HOME").substitute(os.environ))
for key, value in os.environ.items():
    if key.startswith("AWS_") and key.endswith("_REGION"):
        print(key, value)
