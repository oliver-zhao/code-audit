# Sample for the SARIF import tests: a shell command built from input.
import subprocess


def archive(name):
    subprocess.call("tar czf /tmp/out.tgz " + name, shell=True)


def listing(path):
    return subprocess.check_output(["ls", "-l", path])
