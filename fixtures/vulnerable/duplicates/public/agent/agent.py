# The same script is kept twice (here and in public/agent/): every result in
# it is reported for both files and listed once.
import os


def restart(service):
    os.system("systemctl restart " + service)
