# Kept twice (here and in public/agent/), and written safely: no result.
import subprocess


def restart(service):
    subprocess.run(["systemctl", "restart", service], check=True)
